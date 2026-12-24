# ---
# title: kray.cli.remote_verify_ops
# description: 원격 게스트 5대 실증 클레임 검증 및 100개 시나리오 배치 실행기(FF-03·SSOT)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-24'
# ---
# [왜] remote_verify_ops의 고복잡도 함수(_run_batch_non_trace_item CC=18,
#   _validate_trace_batch_output CC=15, _verify_claim_4_and_5 CC=14)를 전략 핸들러 맵과
#   단일 책임 헬퍼로 분해하고, BPF 고정 맵 폴링/삭제 중복을 L2 bpf_map_ops SSOT로 통합한다.
#   참고: 리팩터링 2판(Replace Conditional with Polymorphism, Extract Function),
#   소프트웨어 아키텍처 The Hard Parts, ISO/IEC 25010:2023 Maintainability,
#   RFC 3986 §3.2.1, OWASP ASVS v5.0 V12, CWE-918/CWE-113, 굳코드 배드코드.
# [동작] 입력: 검증 범위(start_id..end_id) → 처리: 각 클레임(1..5) 또는 시나리오 종류별
#   디스패치 핸들러 실행 및 검증 → 출력: 종료 코드.
# [확인] test_property_and_regression.py(REG-03), test_advanced_quality.py, arch-fitness.py --strict.
# [한계] 라이브 커널 검증은 Rocky Linux 9.8 aarch64 게스트에서만 전체 실행된다.

"""Modularized remote claim verification and 100-scenario batch runner."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from kray.cli.remote_batch_handlers import (
    NON_TRACE_HANDLERS,
    ServerHolder,
    run_batch_non_trace_item,
    send_slow_consumer_probe,
)
from kray.cli.remote_claims import (
    _verify_claim_1_to_3,
    _verify_claim_4,
    _verify_claim_5,
    remote_verify_claims,
)
from kray.cli.trace_args import build_probe_url
from kray.runtime.bpf_map_ops import (
    clear_pinned_runtime_config_map,
    wait_for_pinned_runtime_config_map,
)
from kray.symbolicator.elf_parser import resolve_elf_hex_offset
from kray.transport.process_runner import stop_process_safely

__all__ = [
    "remote_verify_batch",
    "remote_verify_claims",
]

_CLAIM_COMPAT_REEXPORTS = (
    _verify_claim_1_to_3,
    _verify_claim_4,
    _verify_claim_5,
    NON_TRACE_HANDLERS,
)


def _resolve_batch_offset(raw_args: list[str], raw_offset: str) -> str:
    if "./mock_server" in raw_args:
        return resolve_elf_hex_offset("./mock_server", "execute_storage_query", raw_offset)
    if "./libcrypto_mock.so" in raw_args:
        return resolve_elf_hex_offset("./libcrypto_mock.so", "verify_request_token", raw_offset)
    return raw_offset


def _prepare_batch_daemon_args(raw_args: list[str]) -> tuple[list[str], str]:
    custom_url = "/compute?input=live_kray_eval"
    daemon_args: list[str] = []
    token_index = 0
    while token_index < len(raw_args):
        token = raw_args[token_index]
        has_next = token_index + 1 < len(raw_args)
        if token in ("-u", "--url", "--custom-url") and has_next:
            custom_url = raw_args[token_index + 1]
            token_index += 2
        elif token in ("-d", "--duration") and has_next:
            daemon_args.extend([token, str(max(1, int(raw_args[token_index + 1])))])
            token_index += 2
        elif token in ("-o", "--offset") and has_next:
            daemon_args.extend([token, _resolve_batch_offset(raw_args, raw_args[token_index + 1])])
            token_index += 2
        else:
            daemon_args.append(token)
            token_index += 1
    if not any(flag in daemon_args for flag in ("-b", "--binary", "-o", "--offset", "--always-on")):
        daemon_args.extend(["-b", "./mock_server", "-s", "execute_storage_query"])
    return daemon_args, custom_url


def _drive_batch_traffic(daemon_proc: subprocess.Popen[str], custom_url: str) -> None:
    probe_url = build_probe_url("127.0.0.1:8080", custom_url)
    wait_for_pinned_runtime_config_map(daemon_proc, max_polls=80)
    for _ in range(10):
        if daemon_proc.poll() is not None:
            break
        if "slow_consumer" in custom_url or "sndbuf" in custom_url:
            send_slow_consumer_probe(custom_url)
        else:
            subprocess.run(
                ["curl", "-s", "--max-time", "5", "--proto", "=http,https", "--", probe_url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        time.sleep(0.22)


def _validate_json_lines(scenario_id: int, non_empty: list[str], expected_osi: int | None) -> int:
    for json_line in non_empty:
        try:
            parsed_obj = json.loads(json_line)
        except ValueError as exc:
            sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: invalid JSON line: {json_line} ({exc})\n")
            return 1
        if expected_osi is not None and parsed_obj.get("osi") != expected_osi:
            sys.stderr.write(
                f"[FAIL] Scenario #{scenario_id:03d}: expected JSON osi={expected_osi}, got {parsed_obj.get('osi')}\n"
            )
            return 1
    return 0


def _check_expected_output(scenario_id: int, expected_items: list[str], actual_text: str, stream_name: str) -> int:
    for required_token in expected_items:
        if required_token not in actual_text:
            sys.stderr.write(
                f"[FAIL] Scenario #{scenario_id:03d}: missing expected {stream_name} '{required_token}'\n"
            )
            return 1
    return 0


def _check_event_count_bounds(item: dict[str, Any], count: int, err: str) -> int:
    scenario_id = item["id"]
    exact_events = item.get("expect_exact_events")
    if exact_events is not None and count != int(exact_events):
        sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: expected exact {exact_events} events, got {count}\nSTDERR:\n{err}\n")
        return 1
    min_events = int(item.get("expect_min_events", 1))
    if count < min_events:
        sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: expected >= {min_events} events, got {count}\nSTDERR:\n{err}\n")
        return 1
    return 0


def _print_verdict_lines(err: str) -> None:
    for line in err.splitlines():
        if "[VERDICT]" in line:
            print(line.strip(), flush=True)


def _validate_trace_batch_output(
    item: dict[str, Any],
    daemon_args: list[str],
    out: str,
    err: str,
    *,
    show_verdict: bool = False,
) -> int:
    scenario_id = item["id"]
    non_empty = [line for line in out.splitlines() if line.strip()]
    if _check_event_count_bounds(item, len(non_empty), err) != 0:
        return 1
    is_json_check = any(flag in daemon_args for flag in ("-j", "--json")) or bool(item.get("expect_json"))
    if is_json_check and _validate_json_lines(scenario_id, non_empty, item.get("expect_json_osi")) != 0:
        return 1
    if _check_expected_output(scenario_id, item.get("expect_stdout", []), out, "stdout") != 0:
        return 1
    if _check_expected_output(scenario_id, item.get("expect_stderr", []), err, "stderr") != 0:
        return 1
    if show_verdict:
        _print_verdict_lines(err)
    print(f"[PASS #{scenario_id:03d}/100] [{item['layer']:10s}] {item['title']} -> (events={len(non_empty)}, rc=0)", flush=True)
    return 0


def _run_batch_trace_item(item: dict[str, Any], *, show_verdict: bool = False) -> int:
    scenario_id = item["id"]
    if item["kind"] == "proto_trace":
        proto_result = subprocess.run(
            [sys.executable, "-m", "kray", "proto", "inspect", item["proto"]],
            capture_output=True,
            text=True,
            check=False,
        )
        if proto_result.returncode != 0 or "UNKNOWN_RAW_FRAME_PAYLOAD" in proto_result.stdout or len(proto_result.stdout) < 100:
            sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: proto inspect {item['proto']} failed\n")
            return 1
    daemon_args, custom_url = _prepare_batch_daemon_args(list(item["args"]))
    clear_pinned_runtime_config_map()
    daemon_proc = subprocess.Popen(
        ["sudo", "./tracer_daemon", "-p", "8080", *daemon_args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _drive_batch_traffic(daemon_proc, custom_url)
        out, err = daemon_proc.communicate(timeout=25)
    finally:
        if daemon_proc.poll() is None:
            stop_process_safely(daemon_proc, use_sudo=True)
    if daemon_proc.returncode != 0:
        sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: rc={daemon_proc.returncode}\n{err}\n")
        return 1
    return _validate_trace_batch_output(item, daemon_args, out, err, show_verdict=show_verdict)


def _classify_scenario_tier(item: dict[str, Any]) -> str:
    kind = item["kind"]
    if kind in ("trace", "proto_trace"):
        return "live_ebpf_trace"
    if kind == "selftest":
        return "live_bpf_selftest"
    if kind == "proto":
        return "offline_proto"
    if kind == "agent" and "--discover-ports" not in item.get("agent_args", []):
        return "live_agent"
    return "live_host_checks"


def _summarize_tier_counts(selected: list[dict[str, Any]]) -> str:
    counts = {
        "live_ebpf_trace": 0,
        "live_bpf_selftest": 0,
        "live_agent": 0,
        "live_host_checks": 0,
        "offline_proto": 0,
    }
    for item in selected:
        counts[_classify_scenario_tier(item)] += 1
    return "breakdown: " + ", ".join(f"{key}={val}" for key, val in counts.items())


def remote_verify_batch(workspace_dir: Path, start_id: int = 1, end_id: int = 100) -> int:
    """Execute scenarios [start_id..end_id] from kray.catalog_100 on the target VM."""  # ---- 1
    os.chdir(workspace_dir)
    if str(workspace_dir) not in sys.path:
        sys.path.insert(0, str(workspace_dir))
    from kray.catalog_100 import SCENARIOS_100

    srv_holder: ServerHolder = [
        subprocess.Popen(["./mock_server", "8080"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ]
    time.sleep(0.4)
    selected = [item for item in SCENARIOS_100 if start_id <= item["id"] <= end_id]
    show_verdict = len(selected) == 1
    passed = 0
    try:
        for item in selected:
            exit_code = (
                _run_batch_trace_item(item, show_verdict=show_verdict)
                if item["kind"] in ("trace", "proto_trace")
                else run_batch_non_trace_item(item, srv_holder)
            )
            if exit_code != 0:
                return exit_code
            passed += 1
    finally:
        stop_process_safely(srv_holder[0])
    tier_summary = _summarize_tier_counts(selected)
    print(f"\n[+] TARGET VM LIVE VERIFICATION COMPLETE: {passed}/{len(selected)} SCENARIOS PASSED ({tier_summary}).")
    return 0


# ======== 노트 ========
# 1 배치 검증 핸들러 분리
#   설명: 비-트레이스 시나리오 전략 핸들러와 슬로우 컨슈머 프로브를 kray/cli/remote_batch_handlers.py로 분리해 임포트 팬아웃(FF-06 <= 15)과 모듈 응집도를 유지한다.
#   개념: 리팩터링 2판(Extract Module) · 소프트웨어 아키텍처 The Hard Parts
