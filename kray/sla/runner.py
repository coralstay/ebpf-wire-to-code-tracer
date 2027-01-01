# ---
# title: kray.sla.runner
# description: SLA 벤치마크 로컬/원격 실행 오케스트레이터·CLI 파서·SIGTERM 원복·RFC 8259 JSON 출력
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 runner.py는 VM_HOST/VM_DIR 폴백을 무시해 kray/__init__.py와 환경변수 드리프트가
#   발생했고, --tiers/--blocking-conns를 parse_args와 run_benchmark_local에서 중복 파싱했으며,
#   run_pillar3_openloop_sla에 원시 7파라미터를 전달하고 임포트 수가 FF-06 상한(15)에 걸려 있었다.
#   또한 SysctlGuard 복구 실패 Fail-Open(CWE-636), 원격 mktemp 경로 미검증·틸드 따옴표 오작동,
#   --json-out/--md-out의 심볼릭 링크·*.bak 격리 파일 우회 및 비표준 JSON 상수(NaN/Infinity)
#   허용을 Fail-Closed로 차단한다.
#   참고: OWASP ASVS v5.0 V5.2.5/V5.3.2, MITRE CWE-22/CWE-59/CWE-88/CWE-636, NIST SP 800-218 SSDF,
#   POSIX.1-2024 §12.2, clig.dev, RFC 8259 §6, 굳코드 배드코드, 리팩터링 2판, The Hard Parts(FF-06).
# [동작] 입력: CLI 인자(--version, --remote, --render-only, --no-md, --tiers, '--' 등) → 처리:
#   인자 1회 파싱·범위/경로(*.bak·심볼릭링크·'..') 검증, 원격 mktemp 정규식 검증·remote_cd_prefix()·
#   '--' 종결자 강제, O_NOFOLLOW+크기 제한·엄격 RFC 8259 JSON 파싱, SysctlGuard restore_failed 판정 →
#   출력: 원자적 0o600 RFC 8259 JSON/Markdown 리포트 및 종료 코드(SIGPIPE/SIGTERM 안전).
# [확인] test_unit_transport_and_sla.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] 로컬 실행은 Linux 커널 전용이며 macOS에서는 --render-only 또는 --remote 모드를 사용한다.

"""Local/remote SLA benchmark orchestrator and CLI parser."""

from __future__ import annotations

import argparse
import json
import math
import sys
import tempfile
from pathlib import Path
from typing import Any

from kray import resolve_remote_dir, resolve_target_host
from kray.abi.constants import ROOT_DIR, VERSION
from kray.sla.harness_runner import compile_c_harnesses
from kray.sla.kernel_introspect import (
    SysctlGuard,
    collect_environment_meta,
    run_cmd,
    run_status,
)
from kray.sla.openloop_stats import SlaReport, parse_positive_int_list
from kray.sla.pillars import (
    OpenLoopSlaConfig,
    run_pillar1_bpf_profiling,
    run_pillar2_kretprobe_nmissed_audit,
    run_pillar3_openloop_sla,
)
from kray.sla.scorecard_renderer import (
    DEFAULT_JSON_REL,
    DEFAULT_MD_REL,
    render_markdown_scorecard,
)
from kray.transport import (
    ColorPolicy,
    atomic_write_text,
    build_ssh_prefix,
    has_symlink_in_path,
    parse_args_posix,
    quote_remote_arg,
    read_safe_text_file,
    remote_cd_prefix,
    run_with_clean_sigpipe,
)

__all__ = [
    "REMOTE_DIR",
    "TARGET_HOST",
    "main",
    "parse_args",
    "run_benchmark_local",
    "run_benchmark_remote",
]

TARGET_HOST = resolve_target_host()
REMOTE_DIR = resolve_remote_dir()
_INITIAL_TARGET_HOST = TARGET_HOST
_INITIAL_REMOTE_DIR = REMOTE_DIR
_MAX_SLA_JSON_BYTES = 16 * 1024 * 1024
_REMOTE_JSON_PREFIX = "/tmp/kray_sla_report."
_REMOTE_JSON_SUFFIX = ".json"


def _active_target_host() -> str:
    if TARGET_HOST != _INITIAL_TARGET_HOST:
        return TARGET_HOST
    return resolve_target_host()


def _active_remote_dir() -> str:
    if REMOTE_DIR != _INITIAL_REMOTE_DIR:
        return REMOTE_DIR
    return resolve_remote_dir()


def _reject_non_rfc8259_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC 8259 JSON constant forbidden: {token!r}")


def _loads_strict_json(raw_text: str) -> Any:
    return json.loads(raw_text, parse_constant=_reject_non_rfc8259_constant)


def _validate_remote_json_path(remote_json: str) -> str:
    if not remote_json.startswith(_REMOTE_JSON_PREFIX) or not remote_json.endswith(_REMOTE_JSON_SUFFIX):
        raise ValueError(f"Untrusted remote mktemp report path rejected: {remote_json!r}")
    token = remote_json[len(_REMOTE_JSON_PREFIX) : -len(_REMOTE_JSON_SUFFIX)]
    if len(token) != 6 or not all(ch.isascii() and ch.isalnum() for ch in token):
        raise ValueError(f"Untrusted remote mktemp report path rejected: {remote_json!r}")
    return remote_json


def _is_under_allowed_sla_roots(resolved: Path) -> bool:
    allowed_roots = (ROOT_DIR.resolve(), Path.cwd().resolve(), Path(tempfile.gettempdir()).resolve())
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _validate_sla_path(raw_path: str | Path) -> Path:
    text = str(raw_path)
    if not text or "\x00" in text:
        raise ValueError("Invalid SLA path: empty or NUL byte forbidden")
    candidate = Path(text)
    if ".." in candidate.parts:
        raise ValueError(f"Path traversal ('..') forbidden in SLA path: {text!r}")
    lower_name = candidate.name.lower()
    if lower_name.endswith(".bak") or ".bak." in lower_name:
        raise ValueError(f"Quarantined *.bak file access forbidden: {text!r}")
    if has_symlink_in_path(candidate):
        raise PermissionError(f"Symlink path or symlink ancestor forbidden: {text!r}")
    abs_candidate = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
    if not _is_under_allowed_sla_roots(abs_candidate.resolve()):
        raise ValueError(f"SLA path outside allowed workspace/temp roots: {text!r}")
    return candidate


def run_benchmark_local(args: argparse.Namespace) -> int:
    """Run all three SLA pillars on Linux with SIGTERM-safe sysctl guard (EC-28)."""
    if not sys.platform.startswith("linux"):
        sys.stderr.write("[-] Local execution requires Linux (use --remote from macOS host).\n")
        return 2

    env = collect_environment_meta()
    ncpus = int(env["ncpus"])
    tiers: list[int] = getattr(args, "parsed_tiers", None) or parse_positive_int_list(args.tiers, "--tiers")
    concurrencies: list[int] = getattr(args, "parsed_blocking_conns", None) or parse_positive_int_list(
        args.blocking_conns, "--blocking-conns"
    )

    with SysctlGuard("kernel.bpf_stats_enabled", "1") as guard, tempfile.TemporaryDirectory(
        prefix="kray_sla_"
    ) as temp_dir_path:
        server_binary, generator_binary = compile_c_harnesses(Path(temp_dir_path))
        pillar1_report = run_pillar1_bpf_profiling(generator_binary, ncpus)
        pillar2_report = run_pillar2_kretprobe_nmissed_audit(concurrencies)
        pillar3_report = run_pillar3_openloop_sla(
            OpenLoopSlaConfig(
                srv_bin=server_binary,
                gen_bin=generator_binary,
                ncpus=ncpus,
                tiers=tuple(tiers),
                sweep_duration_sec=args.sweep_sec,
                ababab_duration_sec=args.ababab_sec,
                conns=args.conns,
            )
        )

    restore_failed = bool(getattr(guard, "restore_failed", False))
    report: SlaReport = {
        "schema_version": "1.0",
        "draft": "DRAFT-2",
        "environment": env,
        "sysctl_guard": {
            "pre_run_bpf_stats_enabled": int(guard.pre_value) if guard.pre_value.isdigit() else guard.pre_value,
            "post_run_bpf_stats_enabled": int(guard.post_value) if guard.post_value.isdigit() else guard.post_value,
            "restored_to_zero": (not restore_failed) and guard.post_value == "0",
            "restore_failed": restore_failed,
        },
        "pillar1_bpf_profiling": pillar1_report,
        "pillar2_kretprobe_nmissed": pillar2_report,
        "pillar3_openloop_sla": pillar3_report,
    }
    _write_sla_outputs(report, args)

    if restore_failed or (guard.post_value != guard.pre_value and guard.post_value != "0"):
        sys.stderr.write(f"[-] ERROR: kernel.bpf_stats_enabled is '{guard.post_value}'\n")
        return 1
    if not pillar2_report["all_zero_nmissed"]:
        sys.stderr.write("[-] ERROR: Pillar 2 detected non-zero kretprobe nmissed or leftover kprobe_events\n")
        return 1
    return 0


def _atomic_write_report(dest: Path, content: str) -> None:
    safe_dest = _validate_sla_path(dest)
    safe_dest.parent.mkdir(parents=True, exist_ok=True)
    if not atomic_write_text(safe_dest, content, mode=0o600):
        raise OSError(f"Atomic write refused or failed (symlink/I/O error): {safe_dest}")


def _markdown_base_url(md_out: Path) -> str:
    try:
        rel_parts = md_out.resolve().parent.relative_to(ROOT_DIR.resolve()).parts
    except ValueError:
        return ""
    return "/".join(".." for _ in rel_parts)


def _write_sla_outputs(report: SlaReport | dict[str, Any], args: argparse.Namespace) -> None:
    json_out = Path(args.json_out)
    _atomic_write_report(json_out, json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(f"[+] Wrote JSON SLA report: {json_out}", flush=True)
    if args.md_out and not args.no_md:  # ---- 1
        md_out = Path(args.md_out)
        _atomic_write_report(md_out, render_markdown_scorecard(report, base_url=_markdown_base_url(md_out)))
        print(f"[+] Wrote Markdown SLA scorecard: {md_out}", flush=True)


def run_benchmark_remote(args: argparse.Namespace) -> int:
    """Sync workspace to target VM, run SLA benchmark with mktemp cleanup, pull JSON (EC-28)."""  # ---- 2
    target_host = _active_target_host()
    remote_dir = _active_remote_dir()
    print(f"[*] Syncing workspace to {target_host}:{remote_dir}...", flush=True)
    sync_exit_code = run_status([sys.executable, "-m", "kray", "sync"])
    if sync_exit_code != 0:
        return sync_exit_code

    ssh_prefix = build_ssh_prefix(target_host)
    remote_json = _validate_remote_json_path(
        run_cmd([*ssh_prefix, "mktemp", "/tmp/kray_sla_report.XXXXXX.json"]).strip()
    )
    quoted_json = quote_remote_arg(remote_json)
    remote_exec = (
        f"{remote_cd_prefix(remote_dir)} && python3 -u -m kray bench "
        f"--json-out {quoted_json} --no-md "
        f"--tiers {quote_remote_arg(args.tiers)} "
        f"--blocking-conns {quote_remote_arg(args.blocking_conns)} "
        f"--conns {int(args.conns)} "
        f"--sweep-sec {float(args.sweep_sec)} "
        f"--ababab-sec {float(args.ababab_sec)}"
    )
    try:
        print(f"[*] Executing real-kernel SLA benchmark on {target_host}...", flush=True)
        remote_exit_code = run_status([*ssh_prefix, remote_exec])
        if remote_exit_code != 0:
            return remote_exit_code
        raw_json = run_cmd([*ssh_prefix, "cat", "--", quoted_json])
    finally:
        run_status([*ssh_prefix, "rm", "-f", "--", quoted_json])

    report = _loads_strict_json(raw_json)
    _write_sla_outputs(report, args)
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse and validate SLA benchmark CLI flags once with POSIX '--' and ColorPolicy parity."""
    parser = argparse.ArgumentParser(
        prog="kray bench",
        description=(
            "Linux standard BPF profiling, kretprobe nmissed audit "
            "& Open-Loop Zero-Drop SLA benchmark (DRAFT-2)."
        ),
        **ColorPolicy.argparse_color_kwargs(sys.stdout),
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--remote", action="store_true", help="Dispatch benchmark to target VM over SSH.")
    parser.add_argument("--render-only", action="store_true", help="Re-render Markdown scorecard from existing JSON.")
    parser.add_argument("--json-out", default=str(ROOT_DIR / DEFAULT_JSON_REL), help="JSON report path.")
    parser.add_argument("--md-out", default=str(ROOT_DIR / DEFAULT_MD_REL), help="Markdown scorecard path.")
    parser.add_argument("--no-md", action="store_true", help="Skip rendering Markdown scorecard.")
    parser.add_argument("--tiers", default="500,1000,1500,2000,3000,4000,6000,8000", help="Open-Loop RPS tiers.")
    parser.add_argument("--blocking-conns", default="64,128", help="Blocking socket counts for Pillar 2.")
    parser.add_argument("--conns", type=int, default=8, help="Concurrent keep-alive worker connections.")
    parser.add_argument("--sweep-sec", type=float, default=4.0, help="Measurement duration per sweep tier (sec).")
    parser.add_argument("--ababab-sec", type=float, default=5.0, help="Measurement duration per ABABAB round (sec).")
    args = parse_args_posix(parser, argv)
    try:
        args.parsed_tiers = parse_positive_int_list(args.tiers, "--tiers")
        args.parsed_blocking_conns = parse_positive_int_list(args.blocking_conns, "--blocking-conns")
    except ValueError as exc:
        parser.error(str(exc))
    if args.conns < 1 or args.conns > 256:
        parser.error(f"--conns must be between 1 and 256, got: {args.conns}")
    if not math.isfinite(args.sweep_sec) or args.sweep_sec <= 0.0:
        parser.error(f"--sweep-sec must be finite and > 0, got: {args.sweep_sec}")
    if not math.isfinite(args.ababab_sec) or args.ababab_sec <= 0.0:
        parser.error(f"--ababab-sec must be finite and > 0, got: {args.ababab_sec}")
    return args


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for kray_sla_benchmark.py with SIGPIPE safety."""

    def _run() -> int:
        args = parse_args(argv)
        if args.render_only:
            try:
                safe_json_path = _validate_sla_path(args.json_out)
                raw_text = read_safe_text_file(safe_json_path, max_bytes=_MAX_SLA_JSON_BYTES)
                if raw_text is None:
                    raise OSError(f"Unable to safely read JSON report: {safe_json_path}")
                report = _loads_strict_json(raw_text)
                md_out = Path(args.md_out) if args.md_out else Path(DEFAULT_MD_REL)
                rendered = render_markdown_scorecard(report, base_url=_markdown_base_url(md_out))
                if not args.no_md:
                    _atomic_write_report(md_out, rendered)
                    print(f"[+] Re-rendered Markdown SLA scorecard: {md_out}")
            except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                sys.stderr.write(f"[-] Failed to render SLA scorecard from '{args.json_out}': {exc}\n")
                return 2
            return 0
        if args.remote:
            return run_benchmark_remote(args)
        return run_benchmark_local(args)

    return run_with_clean_sigpipe(_run)


# ======== 노트 ========
# 1 --no-md 플래그 일관 준수
#   설명: 기존 run_benchmark_remote가 --no-md를 무시하고 Markdown을 덮어쓰던 결함(EC-28)을 공통 출력 헬퍼로 해소한다.
#   관련: kray_sla_benchmark.py, kray/sla/scorecard_renderer.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: 실용주의 프로그래머(DRY), Code Complete 2
# 2 원격 mktemp 및 try/finally 정리
#   설명: 예측 가능한 /tmp/kray_sla_report_<pid>.json 대신 mktemp를 사용하고 Ctrl+C 중단에도 원격 임시 파일을 삭제한다(EC-28).
#   관련: kray/transport/ssh_transport.py, kray/sla/pillars.py, test_advanced_quality.py
#   개념: CWE-377, 실용주의 프로그래머
