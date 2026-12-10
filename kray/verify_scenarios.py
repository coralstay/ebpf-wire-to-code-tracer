"""
kray/verify_scenarios.py — 100 Real-World Production Single-VM Hands-On Lab Scenarios.
Unifies:
  - 1..5     : 5 Core Architectural Verification Scenarios (Beyond Java/Go/Rust I/O APIs)
  - 6..11    : 6 Extended Single-VM Utilization Labs (.dynsym, FinOps, Security, DB, CI/CD, AIOps)
  - 12..31   : Top 20 Real-World Production Outage Incidents (inc1..inc20 / p1..p20)
  - 32..100  : 69 Deep-Dive Production Labs across L2-L7 Kernel, Wire Protocols, FinOps, Security & Chaos
"""

from __future__ import annotations

import subprocess
import sys
from typing import Any, Dict, Optional
from kray import LOCAL_DIR, REMOTE_DIR, TARGET_HOST, RED, GREEN, YELLOW, CYAN, BOLD, NC, EX_OK, EX_CLI_INVALID_CMD
from kray.catalog_100 import SCENARIOS_100
from kray.help_docs import print_banner, help_verify
from kray.host_ops import _sync_workspace, _run_remote, cmd_selftest, cmd_proto, cmd_status, cmd_claims


def _lookup_scenario(token: str) -> Optional[Dict[str, Any]]:
    t = token.lower()
    for item in SCENARIOS_100:
        if t == str(item["id"]) or t in [a.lower() for a in item.get("aliases", [])]:
            return item
    return None


def _print_scenario_detail(item: dict) -> None:
    sid = item["id"]
    layer = item["layer"]
    title = item["title"]
    inc_no = item.get("inc")

    if 1 <= sid <= 5:
        print(f"{BOLD}[VERIFICATION SCENARIO {sid}] [{layer}] {title}{NC}")
    elif inc_no is not None:
        print(f"{BOLD}[REAL-WORLD PRODUCTION INCIDENT #{inc_no:02d}] (Lab #{sid:03d}) [{layer}] {title}{NC}")
    else:
        print(f"{BOLD}[HANDS-ON LAB #{sid:03d}/100] [{layer}] {title}{NC}")

    print(f"  * Domain       : {item['domain']}")
    print(f"  * Prod Symptom : {item['symptom']}")
    print(f"  * Kernel/Probe : {item['probe']}")
    print(f"  * Step 1 (Info): ./krayctl verify {sid}")
    print(f"  * Step 2 (Live): ./krayctl verify {sid} --live")
    print(f"  * Step 3 (Raw) : {item['manual_cmd']}")


def _execute_single_scenario(item: dict, run_live: bool, trace_callback) -> int:
    _print_scenario_detail(item)
    if not run_live:
        return EX_OK

    kind = item["kind"]
    if kind == "trace":
        return trace_callback(list(item["args"]))
    if kind == "proto_trace":
        subprocess.run([sys.executable, str(LOCAL_DIR / "kray_proto_dissector.py"), "inspect", item["proto"]], check=False)
        return trace_callback(list(item["args"]))
    if kind == "proto":
        return cmd_proto(list(item["proto_args"]))
    if kind == "selftest":
        return cmd_selftest([item["selftest_arg"]])
    if kind == "agent":
        agent_args = list(item["agent_args"])
        if run_live and "--mode" in agent_args:
            m_idx = agent_args.index("--mode")
            if m_idx + 1 < len(agent_args):
                agent_args[m_idx + 1] = "live"
        res = subprocess.run([sys.executable, str(LOCAL_DIR / "tracer_agent.py"), *agent_args], check=False)
        return res.returncode
    if kind == "remote_action":
        act = item["remote_action"]
        if act == "status":
            return cmd_status([])
        if act == "claims":
            return cmd_claims([])
        _sync_workspace(quiet_stdout=True)
        return _run_remote(act)
    return EX_OK


def _run_batch(start_id: int, end_id: int, run_live: bool, label: str) -> int:
    selected = [s for s in SCENARIOS_100 if start_id <= s["id"] <= end_id]
    for item in selected:
        _print_scenario_detail(item)
    if run_live:
        print(f"\n{CYAN}[*] Executing live batch ({start_id}..{end_id}) directly on Target VM ({TARGET_HOST})...{NC}")
        rc_sync = _sync_workspace(quiet_stdout=True)
        if rc_sync != 0:
            return rc_sync
        rc = _run_remote("verify-batch", [str(start_id), str(end_id)])
        if rc != 0:
            return rc
        print(f"\n{GREEN}{BOLD}[+] VERIFIED ALL {len(selected)}/{len(selected)} {label} PASSED.{NC}")
    else:
        print(f"\n{YELLOW}[*] CATALOG SPECIFICATION ONLY (NOT EXECUTED): Listed {len(selected)}/{len(selected)} {label} (pass '--live' to execute on {TARGET_HOST} kernel).{NC}")
    return EX_OK


def run_verify(args: list[str], trace_callback) -> int:
    scenario = "list"
    run_live = False

    batch_modes = {"list", "all", "all-11", "all-20", "all-100", "incidents", "catalog"}

    for arg in args:
        if arg in ("-h", "--help", "help"):
            return help_verify()
        if arg in ("-l", "--live"):
            run_live = True
        elif arg in batch_modes or _lookup_scenario(arg) is not None:
            scenario = arg
        else:
            sys.stderr.write(f"{RED}Error: Unknown verification scenario '{arg}'{NC}\n")
            sys.stderr.write("Try 'krayctl verify --help' or 'krayctl verify list'.\n")
            return EX_CLI_INVALID_CMD

    print_banner()

    if scenario == "all-11":
        return _run_batch(1, 11, run_live, "CORE UTILIZATION & ARCHITECTURAL SCENARIOS")

    if scenario == "all-20":
        return _run_batch(12, 31, run_live, "REAL-WORLD PRODUCTION INCIDENT SCENARIOS")

    if scenario in ("all-100", "catalog"):
        return _run_batch(1, 100, run_live, "REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100)")

    if scenario == "incidents":
        print(f"{BOLD}TOP 20 REAL-WORLD PRODUCTION INCIDENTS (SINGLE-VM REPRODUCIBLE LABS):{NC}")
        for item in SCENARIOS_100:
            if "inc" in item:
                inc_no = item["inc"]
                sid = item["id"]
                print(f"  {YELLOW}[inc{inc_no:02d} / Lab #{sid:02d}]{NC} [{item['layer']:10s}] {BOLD}{item['title']}{NC}")
                print(f"    - Symptom : {item['symptom']}")
                print(f"    - Command : ./krayctl verify inc{inc_no} --live   (or ./krayctl verify {sid} --live)")
        if run_live:
            return _run_batch(12, 31, True, "REAL-WORLD PRODUCTION INCIDENT SCENARIOS")
        return EX_OK

    matched = _lookup_scenario(scenario)
    if matched is not None:
        return _execute_single_scenario(matched, run_live, trace_callback)

    # Default: 'list' or 'all'
    print(f"{BOLD}WHY THIS PROJECT EXISTS (BEYOND JAVA NIO/NETTY, GO NETPOLL, RUST TOKIO):{NC}")
    print("  High-level language I/O APIs only start their clock AFTER epoll_wait() wakes up")
    print("  and read()/recvmsg() is invoked, and stop their clock as soon as write()/sendmsg()")
    print("  copies bytes into the kernel socket buffer. They are structurally blind to:")
    print("    [Blind Spot 1] Ingress Socket Queue Dwell (sk_rcvbuf stall during GC / loop saturation)")
    print("    [Blind Spot 2] Inter-Thread Futex Lock Contention & OS CPU Runqueue Delay (runqlat)")
    print("    [Blind Spot 3] Off-CPU Preemption, Page Faults & Disk I/O inside User Functions")
    print("    [Blind Spot 4] Egress Socket Queueing, Qdisc Delay, kfree_skb Drops & TCP Retransmits")
    print("")
    print(f"{BOLD}5 REAL-WORLD ARCHITECTURAL VERIFICATION SCENARIOS:{NC}")
    for item in SCENARIOS_100[:5]:
        sid = item["id"]
        print(f"  {GREEN}[Scenario {sid}] {item['title']}{NC}")
        print(f"    - Inspects: {item['probe']}")
        print(f"    - Command : ./krayctl verify {sid} [--live]   ({item['manual_cmd']})")
    print("")
    print(f"{BOLD}6 EXTENDED SINGLE-VM HANDS-ON APPLICATION LABS (6..11):{NC}")
    for item in SCENARIOS_100[5:11]:
        sid = item["id"]
        print(f"  {CYAN}[Lab {sid:02d}] {item['title']}{NC}  ->  ./krayctl verify {sid} [--live]")
    print("")
    print(f"{BOLD}TOP 20 REAL-WORLD PRODUCTION INCIDENT SCENARIOS (12..31 / inc1..inc20):{NC}")
    for item in SCENARIOS_100[11:31]:
        inc_no = item["inc"]
        sid = item["id"]
        print(f"  {YELLOW}[inc{inc_no:02d} / #{sid:02d}]{NC} [{item['layer']:10s}] {item['title']}  ->  ./krayctl verify inc{inc_no} [--live]")
    print("")
    print(f"{BOLD}69 DEEP-DIVE PRODUCTION LAB SCENARIOS (32..100 ACROSS DOMAINS 4..10):{NC}")
    for item in SCENARIOS_100[31:]:
        sid = item["id"]
        print(f"  {CYAN}[Lab #{sid:03d}]{NC} [{item['layer']:12s}] {item['title']}  ->  ./krayctl verify {sid} [--live]")
    print("")
    print(f"{BOLD}BATCH EXECUTION COMMANDS:{NC}")
    print("  ./krayctl verify all-11 --live    (Run all 11 core utilization labs live on Target VM)")
    print("  ./krayctl verify all-20 --live    (Run Top 20 production incident labs live on Target VM)")
    print("  ./krayctl verify all-100 --live   (Run all 100 real-world production labs live on Target VM)")

    if scenario == "all" and run_live:
        return _run_batch(1, 100, True, "REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100)")
    return EX_OK
