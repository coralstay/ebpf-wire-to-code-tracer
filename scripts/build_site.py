#!/usr/bin/env python3
# ---
# title: scripts.build_site
# description: kray GitHub Pages 정적 쇼케이스(docs/data.json · data.js) 결정론적 생성·실측 샘플 캡처·엄격 검증 CLI
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] GitHub Pages 정적 쇼케이스의 데이터를 코드 단일 정본(progs/ · kray/proto/catalog.py · kray/catalog_100.py ·
#   docs/learning/ · ref/sources.tsv)에서 자동 파생하고, --check --strict --json 게이트로 드리프트·경로 유출·
#   GIF89a 손상·OWASP ASVS 정적 웹 보안 결함을 자동 차단한다.
# [동작] 입력: --dry-run | --capture-samples [--host ebpf-wire-to-code-tracer] | --import-verify-log <log> | --check [--strict] [--json] →
#   처리: site_data 순수 코어로 데이터 조립 및 원자적 기록(docs/data.json, docs/data.js) 또는 엄격 감사 수행 →
#   출력: 텍스트/표준 JSON 보고서 및 결정론적 종료 코드(0 PASS, 1 FAIL).
# [확인] python3 -B scripts/build_site.py --check --strict --json, tests/test_showcase_site.py, ruff check, source-header lint.
# [한계] --capture-samples의 실커널 시나리오(01~07)는 SSH로 연결된 원격 리눅스 가상 머신(--host ebpf-wire-to-code-tracer)가 필요하다.

"""Deterministic builder and strict security verifier for the kray GitHub Pages showcase."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
for _path in (str(ROOT_DIR), str(SCRIPTS_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from site_data import (
    DATA_JS_PREFIX,
    SCHEMA_VERSION,
    build_showcase_dataset,
    parse_verify_100_log,
    sanitize_public_text,
    verify_site_artifacts,
)

from kray import VERSION
from kray.catalog_100 import SCENARIOS_100
from kray.proto.catalog import REGISTRY
from kray.transport.ssh_transport import build_remote_ssh_command, validate_ssh_host

SAMPLES_PATH = ROOT_DIR / "docs" / "assets" / "captured-samples.json"
VERIFY_100_PATH = ROOT_DIR / "docs" / "assets" / "verify_100_live_report.json"
KRAY_BIN = ROOT_DIR / "bin" / "kray"


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _run_argv_capture(
    argv: Sequence[str],
    *,
    timeout: float = 35.0,
    env: dict[str, str] | None = None,
    check: bool = True,
    merge_stderr: bool = False,
) -> tuple[int, str]:
    merged_env = {**os.environ, "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1", **(env or {})}
    proc = subprocess.run(
        list(argv),
        cwd=str(ROOT_DIR),
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Capture command failed (rc={proc.returncode}): {list(argv)}\n{detail}")
    if merge_stderr:
        combined = f"{proc.stdout or ''}{proc.stderr or ''}"
    else:
        combined = proc.stdout or ""
        if not combined.strip() and proc.stderr:
            combined = proc.stderr
    return proc.returncode, sanitize_public_text(combined).strip()


def _kray_argv(*args: str) -> list[str]:
    return [sys.executable, str(KRAY_BIN), *args]


def _workload_argv(action: str, host: str, port: int) -> list[str]:
    return [sys.executable, str(SCRIPTS_DIR / "showcase_workload.py"), action, "--host", host, "--port", str(port)]


def _filter_native_uprobe_jsonl(raw_jsonl: str, limit: int = 12) -> str:
    filtered_lines: list[str] = []
    for line in raw_jsonl.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            event = json.loads(stripped)
        except ValueError:
            continue
        osi = event.get("osi")
        dur_ns = event.get("duration_ns", 0)
        if osi == 7 or (osi == 6 and isinstance(dur_ns, (int, float)) and dur_ns >= 8_000_000):
            ms = round((float(dur_ns) / 1e6) * 100.0) / 100.0
            compact = {
                "req_id": event.get("req_id"),
                "osi": osi,
                "is_ret": event.get("is_ret"),
                "ms": ms,
            }
            filtered_lines.append(json.dumps(compact, ensure_ascii=False, separators=(",", ":")))
            if len(filtered_lines) >= limit:
                break
    return "\n".join(filtered_lines)


def _capture_live_samples(host: str) -> dict[str, str]:
    """Capture real, sanitized CLI and live-kernel outputs for all 8 showcase scenarios."""
    safe_host = validate_ssh_host(host)
    samples: dict[str, str] = {}

    _, version_out = _run_argv_capture(_kray_argv("--version"))
    _, doctor_out = _run_argv_capture(_kray_argv("doctor", "--host", safe_host))
    samples["01-doctor-and-version"] = f"{version_out}\n\n{doctor_out}".strip()

    _run_argv_capture(_workload_argv("start-node", safe_host, 18201))
    try:
        _, out_node = _run_argv_capture(
            _kray_argv("--host", safe_host, "trace", "--always-on", "-p", "18201", "-m", "10000", "-d", "4"),
            timeout=55.0,
            merge_stderr=True,
        )
        samples["02-always-on-node-keepalive"] = out_node
    finally:
        _run_argv_capture(_workload_argv("stop-node", safe_host, 18201), check=False)

    _run_argv_capture(_workload_argv("start-jvm", safe_host, 18204), timeout=55.0)
    try:
        _, out_jvm = _run_argv_capture(
            _kray_argv("--host", safe_host, "trace", "--always-on", "-p", "18204", "-m", "10000", "-d", "4"),
            timeout=55.0,
            merge_stderr=True,
        )
        samples["03-jvm-runtime-always-on"] = out_jvm
    finally:
        _run_argv_capture(_workload_argv("stop-jvm", safe_host, 18204), check=False)

    _run_argv_capture(_workload_argv("start-c", safe_host, 18202), timeout=45.0)
    try:
        _, raw_c_json = _run_argv_capture(
            _kray_argv(
                "--host",
                safe_host,
                "trace",
                "-p",
                "18202",
                "-b",
                "/tmp/kray_vhs_c_app",
                "-s",
                "real_app_compute",
                "-j",
                "-d",
                "4",
            ),
            timeout=55.0,
        )
        samples["04-native-c-uprobe-json"] = _filter_native_uprobe_jsonl(raw_c_json, limit=12)
    finally:
        _run_argv_capture(_workload_argv("stop-c", safe_host, 18202), check=False)

    with tempfile.TemporaryDirectory(prefix="kray_site_agent_") as tmp_dir:
        _run_argv_capture(_workload_argv("start-py", safe_host, 18203))
        try:
            ai_json = Path(tmp_dir) / "ai.json"
            dash_html = Path(tmp_dir) / "dash.html"
            out_pref = Path(tmp_dir) / "trace"
            _run_argv_capture(
                _kray_argv(
                    "agent",
                    "--mode",
                    "live",
                    "--port",
                    "18203",
                    "--iface",
                    "lo",
                    "--out",
                    str(out_pref),
                    "--ai-report",
                    str(ai_json),
                    "--html-out",
                    str(dash_html),
                ),
                timeout=55.0,
                env={"KRAY_HOST": safe_host},
            )
            diag_data = json.loads(ai_json.read_text(encoding="utf-8"))
            summary_agent = {
                "req_id": diag_data.get("req_id"),
                "total_rtt_ms": diag_data.get("total_rtt_ms"),
                "drop_count": diag_data.get("drop_count"),
                "hops": len(diag_data.get("hop_timeline") or []),
                "bottleneck": diag_data.get("bottleneck_summary"),
            }
            samples["05-agent-live-diagnosis"] = sanitize_public_text(
                json.dumps(summary_agent, ensure_ascii=False, indent=2)
            ).strip()
        finally:
            _run_argv_capture(_workload_argv("stop-py", safe_host, 18203), check=False)

    _, verify_59_out = _run_argv_capture(
        _kray_argv("--host", safe_host, "verify", "59", "--live"),
        timeout=55.0,
    )
    verify_100_data = json.loads(VERIFY_100_PATH.read_text(encoding="utf-8")) if VERIFY_100_PATH.is_file() else {}
    verify_100_summary = {
        "host": verify_100_data.get("host"),
        "kernel": verify_100_data.get("kernel"),
        "total": verify_100_data.get("total"),
        "passed": verify_100_data.get("passed"),
        "breakdown": verify_100_data.get("breakdown"),
    }
    samples["06-verify-live-100-and-always-on"] = sanitize_public_text(
        f"{verify_59_out}\n\n{json.dumps(verify_100_summary, ensure_ascii=False, indent=2)}"
    ).strip()

    _, selftest_raw = _run_argv_capture(
        build_remote_ssh_command("cd -- ~/ebpf-wire-to-code-tracer && sudo ./test_progs all", host=safe_host),
        timeout=55.0,
    )
    selftest_tail = "\n".join(selftest_raw.splitlines()[-14:])
    _, proto_list_raw = _run_argv_capture(_kray_argv("proto", "list", "--json"))
    proto_list_obj = json.loads(proto_list_raw)
    proto_summary = {
        "tool": proto_list_obj.get("tool"),
        "verdict": proto_list_obj.get("verdict"),
        "total": (proto_list_obj.get("summary") or {}).get("total"),
        "sample": [
            {"id": item.get("id"), "name": item.get("name"), "osi": item.get("osi")}
            for item in (proto_list_obj.get("items") or [])[:3]
        ],
    }
    _, proto_h2_raw = _run_argv_capture(_kray_argv("proto", "inspect", "http2"))
    proto_h2_head = "\n".join(proto_h2_raw.splitlines()[:10])
    samples["07-selftest-and-proto-pipe"] = sanitize_public_text(
        f"{selftest_tail}\n\n{json.dumps(proto_summary, ensure_ascii=False, indent=2)}\n\n{proto_h2_head}"
    ).strip()

    guard_rc, guard_out = _run_argv_capture(
        _kray_argv("trace", "-p", "8080", "--proto", "tcp"),
        check=False,
        merge_stderr=True,
    )
    _, doctor_json_raw = _run_argv_capture(_kray_argv("doctor", "--host", safe_host, "--json"))
    doctor_obj = json.loads(doctor_json_raw)
    doctor_summary = {
        "ready": doctor_obj.get("ready"),
        "checks": len(doctor_obj.get("checks") or []),
    }
    _, verify_1_raw = _run_argv_capture(_kray_argv("verify", "1"))
    verify_1_head = "\n".join(verify_1_raw.splitlines()[:14])
    samples["08-cli-guardrails-and-doctor-json"] = sanitize_public_text(
        f"{guard_out}\nexit_code={guard_rc}\n\n{json.dumps(doctor_summary, ensure_ascii=False, indent=2)}\n\n{verify_1_head}"
    ).strip()

    empty_ids = [sid for sid, val in samples.items() if not val.strip()]
    if empty_ids:
        raise RuntimeError(f"Captured empty sample output for scenario(s): {', '.join(empty_ids)}")
    return samples


def _load_existing_samples() -> dict[str, str]:
    if not SAMPLES_PATH.is_file():
        return {}
    loaded = json.loads(SAMPLES_PATH.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return {}
    return {str(k): sanitize_public_text(str(v)) for k, v in loaded.items()}


def _render_data_js(dataset: dict[str, Any]) -> str:
    encoded = (
        json.dumps(dataset, ensure_ascii=False, indent=2)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return f"{DATA_JS_PREFIX}{encoded};\n"


def _emit_report(as_json: bool, command: str, verdict: str, summary: dict[str, Any], items: list[dict[str, Any]]) -> None:
    if as_json:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "tool": "kray-showcase-builder",
            "command": command,
            "verdict": verdict,
            "summary": summary,
            "items": items,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    print(f"[{verdict}] build_site.py {command}: {json.dumps(summary, ensure_ascii=False)}")
    for item in items:
        print(f"  - {item.get('code', 'INFO')}: {item.get('message', '')} ({item.get('path', '')})")


def main(argv: Sequence[str] | None = None) -> int:
    """Build or verify docs/data.json and docs/data.js for kray GitHub Pages."""
    parser = argparse.ArgumentParser(description="Build or strictly verify the kray GitHub Pages showcase.")
    parser.add_argument("--dry-run", action="store_true", help="Compute dataset in memory without writing files")
    parser.add_argument("--capture-samples", action="store_true", help="Capture live sanitized CLI/kernel samples before building")
    parser.add_argument("--import-verify-log", default=None, help="Parse a live `kray verify all-100 --live` log into docs/assets/verify_100_live_report.json")
    parser.add_argument("--host", default="ebpf-wire-to-code-tracer", help="Remote Linux host for --capture-samples (default: ebpf-wire-to-code-tracer)")
    parser.add_argument("--check", action="store_true", help="Verify docs/ security, GIFs, privacy, and SSOT parity")
    parser.add_argument("--strict", action="store_true", help="Enable strict leak and non-empty sample checks")
    parser.add_argument("--json", action="store_true", help="Emit canonical 6-key JSON envelope on stdout")
    args = parser.parse_args(argv)

    if args.import_verify_log:
        log_path = Path(args.import_verify_log)
        parsed_report = parse_verify_100_log(
            log_path.read_text(encoding="utf-8"),
            SCENARIOS_100,
            host=args.host,
        )
        if not args.dry_run:
            _atomic_write_text(VERIFY_100_PATH, json.dumps(parsed_report, ensure_ascii=False, indent=2) + "\n")

    captured = _capture_live_samples(args.host) if args.capture_samples else _load_existing_samples()
    if args.capture_samples and not args.dry_run:
        _atomic_write_text(SAMPLES_PATH, json.dumps(captured, ensure_ascii=False, indent=2) + "\n")

    dataset = build_showcase_dataset(
        ROOT_DIR,
        tool_version=VERSION,
        protocol_specs=REGISTRY.all_specs(),
        labs_catalog=SCENARIOS_100,
        captured_outputs=captured,
    )

    if args.check:
        findings = verify_site_artifacts(ROOT_DIR, expected_dataset=dataset, strict=args.strict)
        verdict = "PASS" if not findings else "FAIL"
        _emit_report(args.json, "check", verdict, {"findings": len(findings), "counts": dataset["counts"]}, findings)
        return 0 if not findings else 1

    if not args.dry_run:
        _atomic_write_text(ROOT_DIR / "docs" / "data.json", json.dumps(dataset, ensure_ascii=False, indent=2) + "\n")
        _atomic_write_text(ROOT_DIR / "docs" / "data.js", _render_data_js(dataset))

    _emit_report(
        args.json,
        "dry-run" if args.dry_run else "build",
        "PASS",
        {"written": not args.dry_run, "counts": dataset["counts"]},
        [],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
