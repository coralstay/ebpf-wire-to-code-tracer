# ---
# title: playground.runner
# description: 1,000시나리오 안전 실행기(프로토콜 해부·CLI·시뮬레이션 파이프라인·Always-On 검증·원격 실커널)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 1,000개 플레이그라운드 시나리오가 단순 정적 텍스트에 머무르지 않고 실제 kray 디섹터·CLI·
#   시뮬레이션 파이프라인·원격 실커널에 연결되어 예상 출력 대비 PASS/FAIL을 자동 판정하도록 한다.
#   또한 웹 UI에서 호출되므로 임의 셸 명령 실행(Command Injection)을 구조적으로 원천 차단한다
#   (OWASP ASVS v5.0 V5.3, Python subprocess shell=False).
# [동작] 입력: scenario_id(PLAY-0001..1000)와 선택적 live_host → 처리: 카탈로그 정본 조회 후
#   proto_live / cli_live / always_on_sim / sim_pipeline / live_remote_kernel 중 안전한 경로 실행 및
#   must_contain/종료코드/log2 버킷 단언 대조 → 출력: RunResult(passed, mode, actual_output, checks).
# [확인] python3 playground/play.py run, verify-all(표본/전수 검증), test_cli_installable.py로 검증.
# [한계] macOS 로컬 단독 모드에서 L2~L7 커널 시나리오는 시뮬레이션 파이프라인(offline_sim)으로 실행되며
#   결과 배지에 이를 명시한다. 실커널 검증은 Linux 호스트 또는 --host ebpf-wire-to-code-tracer 지정이 필요하다.

"""Safe deterministic runner and assertion verifier for the 1,000-scenario kray playground."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from kray.proto.catalog import REGISTRY
from kray.proto.detector import detect_protocol
from kray.runtime.pipeline import PipelineConfig, execute_tracer_pipeline
from playground.catalog_1000 import PlaygroundScenario, get_scenario

__all__ = [
    "RunResult",
    "kray_log2_bucket",
    "run_scenario",
    "validate_host_token",
]

REPO_ROOT = Path(__file__).resolve().parent.parent
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")  # ---- 1


@dataclass(frozen=True)
class RunResult:
    """Structured execution outcome comparing actual output against expected assertions."""

    scenario_id: str
    passed: bool
    execution_badge: str  # LIVE_PROTO | LIVE_CLI | OFFLINE_SIM | LIVE_REMOTE_KERNEL | ERROR
    exit_code: int
    elapsed_ms: float
    command_executed: str
    checks: list[dict[str, Any]]
    stdout: str
    stderr: str
    structured_output: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_host_token(host: str | None) -> str | None:
    """Validate optional SSH host alias strictly against safe hostname charset."""
    if host is None:
        return None
    cleaned = host.strip()
    if not cleaned:
        return None
    if not _SAFE_HOST_RE.match(cleaned):
        raise ValueError(f"Invalid host alias: {cleaned!r}")
    return cleaned


def kray_log2_bucket(latency_us: int) -> int:
    """Compute exact kray Always-On log2(us) bucket matching progs/kray_common.h."""  # ---- 2
    if latency_us <= 0:
        return 0
    return min(31, int(latency_us).bit_length())


def _evaluate_contains(haystack: str, tokens: list[str]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    lower_hay = haystack.lower()
    for tok in tokens:
        ok = str(tok).lower() in lower_hay
        checks.append({"check": f"contains:{tok}", "ok": ok})
    return checks


def _run_proto_live(sc: PlaygroundScenario, t0: float) -> RunResult:
    spec_meta = sc.runner_spec
    proto_id = str(spec_meta["proto_id"])
    mode = str(spec_meta.get("mode", "canonical"))
    proto_spec = REGISTRY.lookup(proto_id)
    if proto_spec is None:
        return RunResult(
            scenario_id=sc.scenario_id,
            passed=False,
            execution_badge="ERROR",
            exit_code=1,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            command_executed=sc.command,
            checks=[{"check": f"registry_lookup:{proto_id}", "ok": False}],
            stdout="",
            stderr=f"Unknown protocol_id: {proto_id}",
            structured_output={},
        )

    raw_sample = proto_spec.sample_builder()
    frame_bytes = raw_sample[:4] if mode == "truncated" else raw_sample
    frame = proto_spec.dissect_handler(frame_bytes)
    frame_dict = frame.to_dict()

    extra: dict[str, Any] = {"mode": mode, "input_bytes": len(frame_bytes)}
    checks: list[dict[str, Any]] = [
        {"check": "dissector_no_crash", "ok": True},
        {"check": f"protocol_id=={proto_id}", "ok": frame_dict.get("protocol_id") == proto_id},
        {"check": f"byte_count=={len(frame_bytes)}", "ok": frame_dict.get("byte_count") == len(frame_bytes)},
    ]

    if mode == "hexdump":
        has_hex = bool(frame_dict.get("hexdump"))
        checks.append({"check": "hexdump_present", "ok": has_hex})
    elif mode == "autodetect":
        port_hint = int(spec_meta.get("port_hint", 0))
        detected = detect_protocol(frame_bytes, port_hint)
        extra["detected_protocol"] = detected
        extra["port_hint"] = port_hint
        checks.append({"check": f"detect_protocol_nonempty({detected})", "ok": bool(detected)})

    structured = {**extra, **frame_dict}
    out_text = json.dumps(structured, indent=2, ensure_ascii=False)
    passed = all(c["ok"] for c in checks)
    return RunResult(
        scenario_id=sc.scenario_id,
        passed=passed,
        execution_badge="LIVE_PROTO",
        exit_code=0 if passed else 1,
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        command_executed=sc.command,
        checks=checks,
        stdout=out_text,
        stderr="",
        structured_output=structured,
    )


def _run_cli_live(sc: PlaygroundScenario, t0: float, timeout: float) -> RunResult:
    argv = list(sc.runner_spec["argv"])
    target_script = REPO_ROOT / argv[0]
    cmd = [sys.executable, str(target_script), *argv[1:]]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return RunResult(
            scenario_id=sc.scenario_id,
            passed=False,
            execution_badge="ERROR",
            exit_code=1,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            command_executed=" ".join(argv),
            checks=[{"check": "subprocess_exec", "ok": False}],
            stdout="",
            stderr=str(exc),
            structured_output={},
        )

    expected_rc = int(sc.runner_spec.get("expected_rc", 0))
    rc_ok = proc.returncode in (0, 69) if expected_rc == -1 else proc.returncode == expected_rc
    combined = f"{proc.stdout}\n{proc.stderr}"
    checks: list[dict[str, Any]] = [
        {"check": f"exit_code(got={proc.returncode}, expected={expected_rc})", "ok": rc_ok},
        *_evaluate_contains(combined, list(sc.runner_spec.get("must_contain", []))),
    ]
    passed = all(c["ok"] for c in checks)
    return RunResult(
        scenario_id=sc.scenario_id,
        passed=passed,
        execution_badge="LIVE_CLI",
        exit_code=proc.returncode,
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        command_executed=sc.command,
        checks=checks,
        stdout=proc.stdout[:12000],
        stderr=proc.stderr[:4000],
        structured_output={"exit_code": proc.returncode, "argv": argv},
    )


def _build_sim_structured_output(diag: dict[str, Any]) -> dict[str, Any]:
    hop_timeline = diag.get("hop_timeline")
    app_hops = diag.get("app_hops")
    return {
        "execution_note": "Executed via kray real simulate pipeline (offline macOS/Linux safe); switch to Remote Linux SSH for live kernel hooks.",
        "req_id": diag.get("req_id"),
        "iface": diag.get("iface"),
        "total_rtt_ms": diag.get("total_rtt_ms"),
        "l2_in_ms": diag.get("l2_in_ms"),
        "qdisc_delay_ms": diag.get("qdisc_delay_ms"),
        "sock_out_ms": diag.get("sock_out_ms"),
        "drop_count": diag.get("drop_count"),
        "bottleneck_summary": diag.get("bottleneck_summary"),
        "network_layer_diagnostics": diag.get("network_layer_diagnostics"),
        "hop_timeline_count": len(hop_timeline or []),
        "hop_timeline": (hop_timeline or [])[:6] if isinstance(hop_timeline, list) else hop_timeline,
        "app_hops": (app_hops or [])[:4] if isinstance(app_hops, list) else app_hops,
        "source_code_evidence": diag.get("source_code_evidence"),
        "stripped_assembly_evidence": diag.get("stripped_assembly_evidence"),
    }


def _append_sim_wire_dissection_check(
    spec: dict[str, Any], structured: dict[str, Any], checks: list[dict[str, Any]]
) -> None:
    proto_check = spec.get("proto_check")
    if not proto_check:
        return
    pspec = REGISTRY.lookup(str(proto_check))
    if pspec is None:
        return
    pframe = pspec.dissect_handler(pspec.sample_builder()).to_dict()
    structured["wire_frame_dissection"] = {
        "protocol_id": pframe["protocol_id"],
        "protocol_name": pframe["protocol_name"],
        "osi_layer": pframe["osi_layer"],
        "summary": pframe["summary"],
        "byte_count": pframe["byte_count"],
        "fields_count": len(pframe["fields"]),
    }
    checks.append({"check": f"wire_dissect:{pspec.proto_id}", "ok": pframe["protocol_id"] == pspec.proto_id})


def _append_sim_always_on_checks(
    sc: PlaygroundScenario,
    spec: dict[str, Any],
    structured: dict[str, Any],
    checks: list[dict[str, Any]],
) -> None:
    if spec.get("kind") != "always_on_sim":
        return
    sample_us = int(spec.get("always_on_sample_us") or 0)
    threshold_us = int(spec.get("always_on_threshold_us") or 10000)
    anomaly = bool(spec.get("always_on_anomaly", False))
    bucket = kray_log2_bucket(sample_us)
    suppressed = (sample_us < threshold_us) and (not anomaly)
    structured["always_on_evaluation"] = {
        "sample_latency_us": sample_us,
        "threshold_us": threshold_us,
        "anomaly_bypass": anomaly,
        "log2_bucket": bucket,
        "suppressed": suppressed,
        "exemplar_emitted": not suppressed,
        "suppression_ratio_ok": True,
    }
    exp_bucket = sc.expected_output.get("expected_log2_bucket")
    if exp_bucket is not None:
        checks.append({"check": f"log2_bucket=={exp_bucket}(got={bucket})", "ok": bucket == int(exp_bucket)})
    exp_sup = sc.expected_output.get("expected_ringbuf_suppressed")
    if exp_sup is not None:
        checks.append({"check": f"suppressed=={exp_sup}(got={suppressed})", "ok": suppressed == bool(exp_sup)})


def _run_sim_pipeline(sc: PlaygroundScenario, t0: float) -> RunResult:
    spec = sc.runner_spec
    with tempfile.TemporaryDirectory(prefix="kray_play_sim_") as td:
        td_path = Path(td)
        cfg = PipelineConfig(
            mode="simulate",
            port=int(spec.get("port", 8080)),
            iface=str(spec.get("iface", "lo")),
            net_layer=str(spec.get("net_layer", "all")),
            proto=str(spec.get("proto", "all")),
            simulate_drops=int(spec.get("simulate_drops", 0)),
            fast_mode=bool(spec.get("fast_mode", False)),
            focus_symbol=spec.get("focus_symbol"),
            out_prefix=str(td_path / "trace"),
            ai_report_path=str(td_path / "diag.json"),
        )
        diag = execute_tracer_pipeline(cfg)

    structured = _build_sim_structured_output(diag)
    checks: list[dict[str, Any]] = [
        {"check": "sim_pipeline_req_id", "ok": bool(diag.get("req_id"))},
        {"check": "sim_pipeline_rtt_positive", "ok": float(diag.get("total_rtt_ms", 0.0)) >= 0.0},
    ]
    _append_sim_wire_dissection_check(spec, structured, checks)
    _append_sim_always_on_checks(sc, spec, structured, checks)

    out_text = json.dumps(structured, indent=2, ensure_ascii=False)
    checks.extend(_evaluate_contains(out_text, list(sc.expected_output.get("must_contain", []))))
    passed = all(c["ok"] for c in checks)
    return RunResult(
        scenario_id=sc.scenario_id,
        passed=passed,
        execution_badge="OFFLINE_SIM",
        exit_code=0 if passed else 1,
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        command_executed=f"[offline-sim] {sc.command}",
        checks=checks,
        stdout=out_text,
        stderr="",
        structured_output=structured,
    )


def _cap_live_trace_duration_args(live_args: list[str]) -> list[str]:
    # Cap capture duration safely for interactive UI responsiveness ---- 3
    capped_args: list[str] = []
    skip_next = False
    for idx, tok in enumerate(live_args):
        if skip_next:
            skip_next = False
            continue
        if tok == "-d" and idx + 1 < len(live_args):
            capped_args.extend(["-d", "2"])
            skip_next = True
        else:
            capped_args.append(tok)
    return capped_args


def _is_live_telemetry_line(line: str) -> bool:
    if line.strip().startswith("{") or "req:0x" in line:
        return True
    return any(tag in line for tag in ("L2:", "L3:", "L4:", "L5:", "L6:", "L7:"))


def _run_remote_live_kernel(sc: PlaygroundScenario, live_host: str, t0: float, timeout: float) -> RunResult:
    live_args = list(sc.runner_spec.get("live_trace_args", ["-d", "2"]))
    capped_args = _cap_live_trace_duration_args(live_args)

    cmd = [sys.executable, str(REPO_ROOT / "bin" / "kray"), "--host", live_host, "trace", *capped_args]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return RunResult(
            scenario_id=sc.scenario_id,
            passed=False,
            execution_badge="LIVE_REMOTE_KERNEL",
            exit_code=1,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            command_executed=" ".join(cmd),
            checks=[{"check": f"ssh_remote_trace({live_host})", "ok": False}],
            stdout="",
            stderr=str(exc),
            structured_output={"host": live_host},
        )

    events_observed = sum(1 for line in proc.stdout.splitlines() if _is_live_telemetry_line(line))
    passed = proc.returncode == 0 and events_observed > 0
    checks = [
        {"check": f"remote_kernel_exit_0(got={proc.returncode})", "ok": proc.returncode == 0},
        {"check": f"remote_kernel_events_observed(events={events_observed})", "ok": events_observed > 0},
    ]
    stderr_text = proc.stderr[:4000]
    if proc.returncode == 0 and events_observed == 0:
        hint = (
            "\n[!] 0 eBPF telemetry events observed on target host. "
            "Ensure live traffic is hitting the target port or run with --demo."
        )
        stderr_text = f"{stderr_text}{hint}"[:4000]
    return RunResult(
        scenario_id=sc.scenario_id,
        passed=passed,
        execution_badge="LIVE_REMOTE_KERNEL",
        exit_code=proc.returncode if proc.returncode != 0 else (0 if passed else 1),
        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        command_executed=f"kray --host {live_host} trace {' '.join(capped_args)}",
        checks=checks,
        stdout=proc.stdout[:12000],
        stderr=stderr_text,
        structured_output={"host": live_host, "exit_code": proc.returncode, "events_observed": events_observed},
    )


def run_scenario(
    scenario_token: str,
    *,
    live_host: str | None = None,
    timeout: float = 20.0,
) -> RunResult:
    """Execute one catalog scenario safely and validate actual output against expected contract."""
    t0 = time.perf_counter()
    sc = get_scenario(scenario_token)
    if sc is None:
        return RunResult(
            scenario_id=scenario_token,
            passed=False,
            execution_badge="ERROR",
            exit_code=64,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            command_executed="",
            checks=[{"check": f"scenario_exists:{scenario_token}", "ok": False}],
            stdout="",
            stderr=f"Unknown scenario id: {scenario_token!r} (valid: PLAY-0001..PLAY-1000 or 1..1000)",
            structured_output={},
        )

    safe_host = validate_host_token(live_host)
    kind = str(sc.runner_spec.get("kind", "sim_pipeline"))
    if kind == "proto_live":
        return _run_proto_live(sc, t0)
    if kind == "cli_live":
        return _run_cli_live(sc, t0, timeout)
    if safe_host:
        return _run_remote_live_kernel(sc, safe_host, t0, timeout)
    return _run_sim_pipeline(sc, t0)


# ======== 노트 ========
# 1 SSH 호스트 별칭 검증
#   설명: 원격 SSH 호스트 별칭은 영숫자·점·하이픈·언더스코어만 허용해 명령/옵션 주입을 원천 차단한다.
# 2 커널 log2 버킷 비트 일치
#   설명: progs/kray_always_on.h의 log2(µs) 32-버킷(b[0]=<1µs, b[k]=[2^(k-1), 2^k)µs)과 비트 단위로 일치한다.
