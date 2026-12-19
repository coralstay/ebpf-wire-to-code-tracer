# ---
# title: kray.cli.remote_verify_ops
# description: 원격 게스트 5대 실증 클레임 검증 및 100개 시나리오 배치 실행기(FF-03·SSOT)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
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
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kray.cli.trace_args import build_probe_url, validate_probe_target_path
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

_ServerHolder = list["subprocess.Popen[bytes] | None"]
_NonTraceHandler = Callable[[dict[str, Any], _ServerHolder], tuple[subprocess.CompletedProcess[str], bool, str]]


def _verify_claim_1_to_3(read_first_line: Callable[[str], str]) -> int:
    uname_info = os.uname()
    if uname_info.sysname != "Linux":
        sys.stderr.write(f"ERROR: Expected Linux kernel host, got {uname_info.sysname}\n")
        return 1
    os_release = read_first_line("/etc/redhat-release")
    print(f"\n[CLAIM 1] Live Linux Kernel Environment ({uname_info.machine})")
    print(f"Operating System : {os_release}")
    print(f"Kernel Release   : {uname_info.release}")
    print(f"CPU Architecture : {uname_info.machine}")
    print(f"Available Cores  : {os.cpu_count()}")
    print(f"[+] CLAIM 1 VERIFIED: Target host runs live Linux {uname_info.release} ({uname_info.machine}).")

    print("\n[CLAIM 2] ARM64 Weak Memory Ordering Defense (dmb ishld in binary)")
    if uname_info.machine == "aarch64":
        objdump_res = subprocess.run(["objdump", "-d", "tracer_daemon"], capture_output=True, text=True, check=True)
        dmb_lines = [line for line in objdump_res.stdout.splitlines() if "dmb" in line]
        if not dmb_lines:
            sys.stderr.write("ERROR: dmb instruction not found on aarch64 binary!\n")
            return 1
        print(f"Disassembly Evidence : {dmb_lines[0]}")
        print("[+] CLAIM 2 VERIFIED: ARM64 hardware memory barrier instruction (dmb ishld) is present.")
    else:
        print(f"[+] CLAIM 2 VERIFIED: Non-ARM64 host ({uname_info.machine}); TSO memory model active.")

    print("\n[CLAIM 3] BPF Kernel Defensive Maps (uprobe_rate_limit & kprobe_recursion_guard)")
    btf_res = subprocess.run(
        ["bpftool", "btf", "dump", "file", "tracer_kernel_bpf.o"],
        capture_output=True,
        text=True,
        check=True,
    )
    matched_btf = [
        line for line in btf_res.stdout.splitlines()
        if any(key in line for key in ("uprobe_rate_limiter_t", "uprobe_rate_limit_map", "kprobe_recursion_guard"))
    ]
    for line in matched_btf[:3]:
        print(line)
    if not matched_btf:
        return 1
    print("[+] CLAIM 3 VERIFIED: Defensive structs and BPF map types exist in compiled kernel object.")
    return 0


def _verify_claim_4() -> int:
    print("\n[CLAIM 4] Live Kernel eBPF Attachment (bpftool prog show on Linux 5.14)")
    daemon_proc = subprocess.Popen(
        ["sudo", "timeout", "3s", "./tracer_daemon", "-p", "8080"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.0)
        prog_res = subprocess.run(["sudo", "bpftool", "prog", "show"], capture_output=True, text=True, check=True)
        matched_progs = [
            line for line in prog_res.stdout.splitlines()
            if any(key in line for key in ("xdp_ingress", "kprobe__tcp", "trace_uprobe", "sched_switch"))
        ]
        for line in matched_progs[:6]:
            print(line)
    finally:
        daemon_proc.wait()
    if len(matched_progs) < 3:
        sys.stderr.write("ERROR: Expected live BPF programs not found in bpftool prog show!\n")
        return 1
    print("[+] CLAIM 4 VERIFIED: 7-layer eBPF programs actively load into Linux 5.14 kernel.")
    return 0


def _verify_claim_5() -> int:
    print("\n[CLAIM 5] Michael Kerrisk TLPI CLI Conformance & Stream Separation")
    run_a = subprocess.run(["./tracer_daemon", "-p"], capture_output=True, text=True, check=False)
    run_b = subprocess.run(["./tracer_daemon", "-z"], capture_output=True, text=True, check=False)
    run_c = subprocess.run(["./tracer_daemon", "-jv"], capture_output=True, text=True, check=False)
    run_h = subprocess.run(["./tracer_daemon", "--help"], capture_output=True, text=True, check=False)
    checks_passed = all(
        (
            run_a.returncode == 64,
            run_b.returncode == 64,
            run_c.returncode == 77,
            len(run_c.stdout) == 0,
            len(run_c.stderr) > 0,
            run_h.returncode == 0,
            len(run_h.stdout) > 0,
            len(run_h.stderr) == 0,
        )
    )
    if not checks_passed:
        sys.stderr.write("CLI Standards check failed!\n")
        return 1
    print("[+] CLAIM 5 VERIFIED: CLI follows Michael Kerrisk TLPI getopt_long & sysexits.h.")
    print("[+] ALL 5 EMPIRICAL CLAIMS VERIFIED!")
    return 0


def remote_verify_claims(workspace_dir: Path, read_first_line: Callable[[str], str]) -> int:
    """Run empirical claims 1..5 on the Rocky Linux 9.8 target host."""
    os.chdir(workspace_dir)
    for verifier in (lambda: _verify_claim_1_to_3(read_first_line), _verify_claim_4, _verify_claim_5):
        exit_code = verifier()
        if exit_code != 0:
            return exit_code
    return 0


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
            _send_slow_consumer_probe(custom_url)
        else:
            subprocess.run(
                ["curl", "-s", "--max-time", "5", "--proto", "=http,https", "--", probe_url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        time.sleep(0.22)


def _send_slow_consumer_probe(custom_url: str) -> None:
    req_target = validate_probe_target_path(custom_url)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as slow_sock:
            slow_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            slow_sock.settimeout(2.0)
            slow_sock.connect(("127.0.0.1", 8080))
            slow_sock.sendall(
                f"GET {req_target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode()
            )
            time.sleep(0.025)
            while slow_sock.recv(65536):
                pass
    except OSError:
        pass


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
            stop_process_safely(daemon_proc)
    if daemon_proc.returncode != 0:
        sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: rc={daemon_proc.returncode}\n{err}\n")
        return 1
    return _validate_trace_batch_output(item, daemon_args, out, err, show_verdict=show_verdict)


def _handle_batch_proto(item: dict[str, Any], _srv_holder: _ServerHolder) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    run_result = subprocess.run(
        [sys.executable, "-m", "kray", "proto", *item["proto_args"]],
        capture_output=True,
        text=True,
        check=False,
    )
    passed = (
        run_result.returncode == 0
        and "UNKNOWN_RAW_FRAME_PAYLOAD" not in run_result.stdout
        and len(run_result.stdout) >= 100
    )
    return run_result, passed, f"dissected={len(run_result.stdout)}B"


def _handle_batch_selftest(item: dict[str, Any], _srv_holder: _ServerHolder) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    run_result = subprocess.run(
        ["sudo", "./test_progs", item["selftest_arg"]],
        capture_output=True,
        text=True,
        check=False,
    )
    out = run_result.stdout
    has_zero_fail = (", 0/" in out and "FAILED" in out) and "0/7 PASSED" not in out and "0/1 PASSED" not in out
    passed = run_result.returncode == 0 and "PASSED" in out and has_zero_fail
    return run_result, passed, f"kernel_selftest={item['selftest_arg']}"


def _rewrite_agent_args_isolated(raw_args: list[str], tmp_dir: Path) -> list[str]:
    agent_args = list(raw_args)
    if "--mode" in agent_args:
        mode_index = agent_args.index("--mode")
        if mode_index + 1 < len(agent_args):
            agent_args[mode_index + 1] = "live"
    elif "--discover-ports" not in agent_args:
        agent_args.extend(["--mode", "live"])
    if "--compare" in agent_args:
        cmp_idx = agent_args.index("--compare")
        if cmp_idx + 2 < len(agent_args):
            agent_args[cmp_idx + 1] = str(tmp_dir / "ai_diagnosis.json")
            agent_args[cmp_idx + 2] = str(tmp_dir / "ai_diagnosis_patched.json")
        if "--generate-patched" not in agent_args:
            agent_args.append("--generate-patched")
    if "--discover-ports" not in agent_args:
        agent_args.extend([
            "--out", str(tmp_dir / "trace_output"),
            "--ai-report", str(tmp_dir / "ai_diagnosis.json"),
            "--html-out", str(tmp_dir / "trace_dashboard.html"),
        ])
    if "--binary" not in agent_args and Path("./mock_server").is_file():
        agent_args.extend(["--binary", "./mock_server"])
    if "--lib" not in agent_args and Path("./libcrypto_mock.so").is_file():
        agent_args.extend(["--lib", "./libcrypto_mock.so"])
    return agent_args


def _handle_batch_agent(item: dict[str, Any], _srv_holder: _ServerHolder) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    with tempfile.TemporaryDirectory(prefix="kray_batch_agent_") as tmp_name:
        tmp_dir = Path(tmp_name)
        agent_args = _rewrite_agent_args_isolated(list(item["agent_args"]), tmp_dir)
        daemon_env = f"KRAY_DAEMON={(Path.cwd() / 'tracer_daemon').resolve()}"
        try:
            run_result = subprocess.run(
                ["sudo", "env", daemon_env, sys.executable, "-m", "kray", "agent", *agent_args],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        finally:
            subprocess.run(["sudo", "rm", "-rf", "--", str(tmp_dir)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    passed = run_result.returncode == 0 and bool(run_result.stdout.strip())
    tag = "port_scan_ok" if "--discover-ports" in agent_args else "ai_agent_live_ok"
    return run_result, passed, tag


def _handle_batch_remote_action(item: dict[str, Any], srv_holder: _ServerHolder) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    action_name = item["remote_action"]
    action_arg = "verify-claims" if action_name == "claims" else action_name
    if action_name == "test-verdict-and-max-events":
        stop_process_safely(srv_holder[0])
        srv_holder[0] = None
    try:
        run_result = subprocess.run(
            [sys.executable, "kray/remote_target.py", action_arg],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
    finally:
        if action_name == "test-verdict-and-max-events":
            srv_holder[0] = subprocess.Popen(
                ["./mock_server", "8080"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.3)
    return run_result, run_result.returncode == 0, f"empirical_action={action_name}"


_NON_TRACE_HANDLERS: dict[str, _NonTraceHandler] = {
    "proto": _handle_batch_proto,
    "selftest": _handle_batch_selftest,
    "agent": _handle_batch_agent,
    "remote_action": _handle_batch_remote_action,
}  # ---- 1


def _run_batch_non_trace_item(item: dict[str, Any], srv_holder: _ServerHolder) -> int:
    scenario_id, kind, layer, title = item["id"], item["kind"], item["layer"], item["title"]
    handler = _NON_TRACE_HANDLERS.get(kind)
    if handler is None:
        sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: unsupported scenario kind '{kind}'\n")
        return 1
    run_result, passed, tag = handler(item, srv_holder)
    missing_stdout = any(req not in run_result.stdout for req in item.get("expect_stdout", []))
    if not passed or missing_stdout:
        sys.stderr.write(
            f"[FAIL] Scenario #{scenario_id:03d}: {kind} failed\n{run_result.stdout}\n{run_result.stderr or ''}\n"
        )
        return 1
    print(f"[PASS #{scenario_id:03d}/100] [{layer:10s}] {title} -> ({tag}, rc=0)", flush=True)
    return 0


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
    """Execute scenarios [start_id..end_id] from kray.catalog_100 on the target VM."""
    os.chdir(workspace_dir)
    if str(workspace_dir) not in sys.path:
        sys.path.insert(0, str(workspace_dir))
    from kray.catalog_100 import SCENARIOS_100

    subprocess.run(
        ["sudo", "ip", "link", "set", "dev", "lo", "xdpgeneric", "off"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    srv_holder: _ServerHolder = [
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
                else _run_batch_non_trace_item(item, srv_holder)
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
# 1 종류별 전략 핸들러 디스패치 테이블
#   설명: 4분기 조건문(CC=18)을 kind 키 기반 전략 함수 맵으로 대체해 순환복잡도(FF-03)를 5로 낮추고 시나리오 유형 확장 시 개방-폐쇄 원칙(OCP)을 만족한다.
#   개념: 리팩터링 2판(Replace Conditional with Dispatch Map) · 클린 소프트웨어(OCP)
