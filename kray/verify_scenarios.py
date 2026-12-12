# ---
# title: kray.verify_scenarios
# description: 100개 실전 I/O·커널 장애 검증 랩 카탈로그 조회 및 실행기(EC-31 fail-fast·FF-03)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] verify_scenarios.py가 host_ops의 공개 API만 의존하고 proto_trace 실패를 즉시
#   전파(EC-31)하며, run_verify의 순환복잡도(CC=13)를 배치 범위 테이블과 파서 헬퍼로 낮춘다.
#   참고: 오브젝트(캡슐화), 굳코드 배드코드(빠른 실패), 리팩터링 2판(Decompose Conditional).
# [동작] 입력: krayctl verify 인자 리스트와 trace 콜백 → 처리: 인자 해석 및 배치/단일
#   검증 실행(실패 시 즉시 중단) → 출력: BSD sysexits 종료 코드.
# [확인] test_all_command_scenarios.py, test_property_and_regression.py, arch-fitness.py --strict.
# [한계] --live 원격 커널 실행은 Rocky Linux 9.8 게스트 호스트 연결이 필요하다.

"""100 real-world single-VM production I/O and kernel lab scenarios runner."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from typing import Any

from kray import EX_CLI_USAGE_ERROR, EX_OK, LOCAL_DIR, TARGET_HOST
from kray.catalog_100 import SCENARIOS_100
from kray.cli.trace_args import has_help_flag
from kray.help_docs import help_verify, print_banner
from kray.host_ops import (
    cmd_claims,
    cmd_proto,
    cmd_selftest,
    cmd_status,
    run_remote,
    sync_workspace,
)
from kray.transport.cli_policy import ColorPolicy

__all__ = ["run_verify"]

_BATCH_MODES = frozenset({"list", "all", "all-11", "all-20", "all-100", "incidents", "catalog"})
_BATCH_RANGE_TABLE: dict[str, tuple[int, int, str]] = {
    "all-11": (1, 11, "CORE UTILIZATION & ARCHITECTURAL SCENARIOS"),
    "all-20": (12, 31, "REAL-WORLD PRODUCTION INCIDENT SCENARIOS"),
    "all-100": (1, 100, "REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100)"),
    "catalog": (1, 100, "REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100)"),
}


def _lookup_scenario(token: str) -> dict[str, Any] | None:
    normalized_token = token.lower()
    for item in SCENARIOS_100:
        if normalized_token == str(item["id"]) or normalized_token in [
            alias.lower() for alias in item.get("aliases", [])
        ]:
            return item
    return None


def _print_scenario_detail(item: dict[str, Any]) -> None:
    palette = ColorPolicy.palette_for(sys.stdout)
    scenario_id = item["id"]
    layer = item["layer"]
    title = item["title"]
    inc_no = item.get("inc")

    if 1 <= scenario_id <= 5:
        print(f"{palette.bold}[VERIFICATION SCENARIO {scenario_id}] [{layer}] {title}{palette.reset}")
    elif inc_no is not None:
        print(f"{palette.bold}[REAL-WORLD PRODUCTION INCIDENT #{inc_no:02d}] (Lab #{scenario_id:03d}) [{layer}] {title}{palette.reset}")
    else:
        print(f"{palette.bold}[HANDS-ON LAB #{scenario_id:03d}/100] [{layer}] {title}{palette.reset}")

    print(f"  * Domain       : {item['domain']}")
    print(f"  * Prod Symptom : {item['symptom']}")
    print(f"  * Kernel/Probe : {item['probe']}")
    print(f"  * Step 1 (Info): ./krayctl verify {scenario_id}")
    print(f"  * Step 2 (Live): ./krayctl verify {scenario_id} --live")
    print(f"  * Step 3 (Raw) : {item['manual_cmd']}")


def _execute_agent_scenario(item: dict[str, Any]) -> int:
    agent_args = list(item["agent_args"])
    if "--mode" in agent_args:
        mode_flag_index = agent_args.index("--mode")
        if mode_flag_index + 1 < len(agent_args):
            agent_args[mode_flag_index + 1] = "live"
    return subprocess.run([sys.executable, str(LOCAL_DIR / "tracer_agent.py"), *agent_args], check=False).returncode


def _execute_proto_trace_scenario(
    item: dict[str, Any],
    trace_callback: Callable[[list[str]], int],
) -> int:
    dissect_res = subprocess.run(
        [sys.executable, str(LOCAL_DIR / "kray_proto_dissector.py"), "inspect", item["proto"]],
        check=False,
    )
    if dissect_res.returncode != 0:  # ---- 1
        return dissect_res.returncode
    return trace_callback(list(item["args"]))


def _execute_single_scenario(
    item: dict[str, Any],
    run_live: bool,
    trace_callback: Callable[[list[str]], int],
) -> int:
    _print_scenario_detail(item)
    if not run_live:
        return EX_OK

    kind = item["kind"]
    kind_dispatch: dict[str, Callable[[], int]] = {
        "trace": lambda: trace_callback(list(item["args"])),
        "proto_trace": lambda: _execute_proto_trace_scenario(item, trace_callback),
        "proto": lambda: cmd_proto(list(item["proto_args"])),
        "selftest": lambda: cmd_selftest([item["selftest_arg"]]),
        "agent": lambda: _execute_agent_scenario(item),
        "remote_action": lambda: _execute_remote_action(str(item["remote_action"])),
    }
    handler = kind_dispatch.get(kind)
    return handler() if handler is not None else EX_OK


def _execute_remote_action(remote_action_name: str) -> int:
    if remote_action_name == "status":
        return cmd_status([])
    if remote_action_name == "claims":
        return cmd_claims([])
    sync_rc = sync_workspace(quiet_stdout=True)
    if sync_rc != 0:
        return sync_rc
    return run_remote(remote_action_name)


def _run_batch(start_id: int, end_id: int, run_live: bool, label: str) -> int:
    palette = ColorPolicy.palette_for(sys.stdout)
    selected = [item for item in SCENARIOS_100 if start_id <= item["id"] <= end_id]
    for item in selected:
        _print_scenario_detail(item)
    if run_live:
        print(f"\n{palette.cyan}[*] Executing live batch ({start_id}..{end_id}) directly on Target VM ({TARGET_HOST})...{palette.reset}")
        rc_sync = sync_workspace(quiet_stdout=True)
        if rc_sync != 0:
            return rc_sync
        exit_code = run_remote("verify-batch", [str(start_id), str(end_id)])
        if exit_code != 0:
            return exit_code
        print(f"\n{palette.green}{palette.bold}[+] VERIFIED ALL {len(selected)}/{len(selected)} {label} PASSED.{palette.reset}")
    else:
        print(
            f"\n{palette.yellow}[*] CATALOG SPECIFICATION ONLY (NOT EXECUTED): "
            f"Listed {len(selected)}/{len(selected)} {label} "
            f"(pass '--live' to execute on {TARGET_HOST} kernel).{palette.reset}"
        )
    return EX_OK


def _print_incidents_catalog(run_live: bool) -> int:
    palette = ColorPolicy.palette_for(sys.stdout)
    print(f"{palette.bold}TOP 20 REAL-WORLD PRODUCTION INCIDENTS (SINGLE-VM REPRODUCIBLE LABS):{palette.reset}")
    for item in SCENARIOS_100:
        if "inc" not in item:
            continue
        inc_no = item["inc"]
        scenario_id = item["id"]
        print(f"  {palette.yellow}[inc{inc_no:02d} / Lab #{scenario_id:02d}]{palette.reset} [{item['layer']:10s}] {palette.bold}{item['title']}{palette.reset}")
        print(f"    - Symptom : {item['symptom']}")
        print(f"    - Command : ./krayctl verify inc{inc_no} --live   (or ./krayctl verify {scenario_id} --live)")
    return _run_batch(12, 31, True, "REAL-WORLD PRODUCTION INCIDENT SCENARIOS") if run_live else EX_OK


def _print_full_catalog(scenario: str, run_live: bool) -> int:
    palette = ColorPolicy.palette_for(sys.stdout)
    print(f"{palette.bold}WHY THIS PROJECT EXISTS (BEYOND JAVA NIO/NETTY, GO NETPOLL, RUST TOKIO):{palette.reset}")
    print("  High-level language I/O APIs only start their clock AFTER epoll_wait() wakes up")
    print("  and read()/recvmsg() is invoked, and stop their clock as soon as write()/sendmsg()")
    print("  copies bytes into the kernel socket buffer. They are structurally blind to:")
    print("    [Blind Spot 1] Ingress Socket Queue Dwell (sk_rcvbuf stall during GC / loop saturation)")
    print("    [Blind Spot 2] Inter-Thread Futex Lock Contention & OS CPU Runqueue Delay (runqlat)")
    print("    [Blind Spot 3] Off-CPU Preemption, Page Faults & Disk I/O inside User Functions")
    print("    [Blind Spot 4] Egress Socket Queueing, Qdisc Delay, kfree_skb Drops & TCP Retransmits\n")
    print(f"{palette.bold}5 REAL-WORLD ARCHITECTURAL VERIFICATION SCENARIOS:{palette.reset}")
    for item in SCENARIOS_100[:5]:
        print(f"  {palette.green}[Scenario {item['id']}] {item['title']}{palette.reset}")
        print(f"    - Inspects: {item['probe']}")
        print(f"    - Command : ./krayctl verify {item['id']} [--live]   ({item['manual_cmd']})")
    print(f"\n{palette.bold}6 EXTENDED SINGLE-VM HANDS-ON APPLICATION LABS (6..11):{palette.reset}")
    for item in SCENARIOS_100[5:11]:
        print(f"  {palette.cyan}[Lab {item['id']:02d}] {item['title']}{palette.reset}  ->  ./krayctl verify {item['id']} [--live]")
    print(f"\n{palette.bold}TOP 20 REAL-WORLD PRODUCTION INCIDENT SCENARIOS (12..31 / inc1..inc20):{palette.reset}")
    for item in SCENARIOS_100[11:31]:
        print(f"  {palette.yellow}[inc{item['inc']:02d} / #{item['id']:02d}]{palette.reset} [{item['layer']:10s}] {item['title']}  ->  ./krayctl verify inc{item['inc']} [--live]")
    print(f"\n{palette.bold}69 DEEP-DIVE PRODUCTION LAB SCENARIOS (32..100 ACROSS DOMAINS 4..10):{palette.reset}")
    for item in SCENARIOS_100[31:]:
        print(f"  {palette.cyan}[Lab #{item['id']:03d}]{palette.reset} [{item['layer']:12s}] {item['title']}  ->  ./krayctl verify {item['id']} [--live]")
    print(f"\n{palette.bold}BATCH EXECUTION COMMANDS:{palette.reset}")
    print("  ./krayctl verify all-11 --live    (Run all 11 core utilization labs live on Target VM)")
    print("  ./krayctl verify all-20 --live    (Run Top 20 production incident labs live on Target VM)")
    print("  ./krayctl verify all-100 --live   (Run all 100 real-world production labs live on Target VM)")
    if scenario == "all" and run_live:
        return _run_batch(1, 100, True, "REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100)")
    return EX_OK


def _parse_verify_args(args: list[str]) -> tuple[str, bool] | None:
    scenario = "list"
    run_live = False
    for arg in args:
        if arg in ("-l", "--live"):
            run_live = True
        elif arg in _BATCH_MODES or _lookup_scenario(arg) is not None:
            scenario = arg
        else:
            err_palette = ColorPolicy.palette_for(sys.stderr)
            sys.stderr.write(f"{err_palette.red}Error: Unknown verification scenario '{arg}'{err_palette.reset}\n")
            sys.stderr.write("Try 'krayctl verify --help' or 'krayctl verify list'.\n")
            return None
    return scenario, run_live


def run_verify(args: list[str], trace_callback: Callable[[list[str]], int]) -> int:
    """Parse krayctl verify arguments and list or execute scenarios."""
    if has_help_flag(args) or (args and args[0] == "help"):
        return help_verify()
    parsed = _parse_verify_args(args)
    if parsed is None:
        return EX_CLI_USAGE_ERROR
    scenario, run_live = parsed

    print_banner(sys.stdout)
    batch_spec = _BATCH_RANGE_TABLE.get(scenario)
    if batch_spec is not None:
        start_id, end_id, label = batch_spec
        return _run_batch(start_id, end_id, run_live, label)
    if scenario == "incidents":
        return _print_incidents_catalog(run_live)
    matched = _lookup_scenario(scenario)
    if matched is not None:
        return _execute_single_scenario(matched, run_live, trace_callback)
    return _print_full_catalog(scenario, run_live)


# ======== 노트 ========
# 1 proto_trace 디섹터 실패 즉시 전파
#   설명: 프로토콜 디섹터(kray_proto_dissector.py)가 비정상 종료하면 라이브 트레이스를 이어서 실행하지 않고 실패 반환코드를 즉시 반환한다.
#   개념: 굳코드 배드코드(빠른 실패) · EC-31
