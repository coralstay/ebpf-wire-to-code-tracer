# ---
# title: kray.help_docs
# description: krayctl 도움말·매뉴얼·치트시트 렌더러(stdout 전용 --help·NO_COLOR 동적 팔레트)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 print_banner()가 --help 호출 시에도 stderr에 배너를 출력해 스트림 분리 규약
#   (EC-32, cross-repo EC-12)을 위반했고, 임포트 시점의 정적 ANSI 색상이 NO_COLOR/TERM=dumb
#   전환에 반응하지 못했다. 스트림별 동적 ColorPolicy 팔레트를 적용한다
#   (https://no-color.org/, POSIX.1-2017, Michael Kerrisk TLPI).
# [동작] 입력: 도움말/버전/치트시트 호출 → 처리: 대상 스트림의 ColorPolicy.palette_for()로
#   배너와 도움말을 stdout(stderr 0B)에 기록 → 출력: EX_OK(0).
# [확인] test_all_command_scenarios.py(scen_01..23, 84..97) 및 test_advanced_quality.py로 검증.
# [한계] 도움말 텍스트는 영문 CLI 매뉴얼 규격을 유지한다.

"""Human-readable CLI synopses, help pages, and operator cheatsheets."""

from __future__ import annotations

import sys
from typing import TextIO

from kray import EX_OK, VERSION, resolve_remote_dir, resolve_target_host
from kray.cli.trace_args import has_help_flag
from kray.transport.cli_policy import ColorPolicy

__all__ = [
    "cmd_inspect",
    "cmd_version",
    "help_install",
    "help_proto",
    "help_selftest",
    "help_status",
    "help_test",
    "help_trace",
    "help_verify",
    "print_banner",
    "usage",
]


def print_banner(stream: TextIO | None = None) -> None:
    """Print the kray banner to the requested stream using stream-aware color policy."""  # ---- 1
    out = sys.stdout if stream is None else stream
    pal = ColorPolicy.palette_for(out)
    target_host = resolve_target_host()
    remote_dir = resolve_remote_dir()
    out.write(
        f"{pal.cyan}{pal.bold}\n"
        "================================================================================\n"
        "             kray — eBPF-WireToCode-Tracer Command-Line Control\n"
        f"  Target: Rocky Linux 9.8 aarch64 ({target_host} -> {remote_dir})\n"
        "================================================================================\n"
        f"{pal.reset}\n"
    )
    out.flush()


def cmd_version() -> int:
    print(f"krayctl version {VERSION}")
    return EX_OK


def usage(exit_code: int = EX_OK) -> int:
    pal = ColorPolicy.palette_for(sys.stdout)
    bold, green, reset = pal.bold, pal.green, pal.reset
    print("krayctl — eBPF-powered wire-to-code network latency and protocol tracer")
    print(f"Target: Rocky Linux 9.8 aarch64 ({resolve_target_host()} -> {resolve_remote_dir()})\n")
    print(f"{bold}Usage (SYNOPSIS):{reset}")
    print("  krayctl <COMMAND> [OPTIONS] [ARGUMENTS]\n")
    print(f"{bold}Examples:{reset}")
    print("  krayctl proto list --json")
    print("  krayctl proto list --format ndjson | jq .")
    print("  krayctl trace -L 4\n")
    print(f"{bold}AVAILABLE COMMANDS{reset}")
    commands = (
        ("status", "Check target VM connectivity, kernel release, BTF & BPF JIT status"),
        ("verify [1..100|list|all-100|incidents] [--live]", "Run or inspect the 100 Real-World I/O & Kernel Verification Labs"),
        ("test [options]", "Execute 23/23 REAL packet wire transmission and eBPF experiments"),
        ("trace [options]", "Execute live 7-layer wire-to-code tracing (filter with -L 2..7)"),
        ("proto [subcmd]", "22-Protocol Data Frame Inspector (list, ports, ieee, test, inspect <proto>)"),
        ("selftest [layer]", "Run native C selftests (all 7 layers, or filter: l2, l4, l6, etc.)"),
        ("build", "Compile micro-BPF objects, skeletons, daemon, and test runners"),
        ("sync", "Sync workspace files from local host to target VM"),
        ("claims", "Verify all 6 empirical hardware, BTF, JIT & CLI claims on target VM"),
        ("run-all", "Execute all 7 master automated test suites (7 master suites / 304 executed checks)"),
        ("chaos", "Run edge-case chaos & fuzzing stress test suite"),
        ("dashboard", "Generate & open the HTML Trace Dashboard and SVG diagrams"),
        ("inspect", "Display Linux native commands (bpftool, ss, curl, ip) cheat-sheet"),
        ("install [--user]", "Install krayctl to PATH (~/.local/bin or /usr/local/bin)"),
        ("uninstall", "Remove krayctl symlink from PATH"),
    )
    for name, desc in commands:
        print(f"  {green}{name:18s}{reset} {desc}")
    print(f"\n{bold}Options:{reset}")
    print("  -h, --help                 Display top-level help and exit")
    print("  -V, --version              Display version information and exit (legacy alias: -v)")
    print("  --format text|json|ndjson  Select output format on supported subcommands (e.g. proto)")
    print("  --json                     Emit RFC 8259 JSON pipe envelope (--format json shortcut)\n")
    print(f"{bold}Exit Codes:{reset}")
    print("  0  Success  |  1  Runtime error  |  2/64  Usage error  |  130  SIGINT  |  141  SIGPIPE\n")
    print(f"{bold}Environment:{reset}")
    print("  NO_COLOR   Disable ANSI escape sequences when non-empty\n")
    return exit_code


def _print_help_sections(sections: list[tuple[str, list[str]]]) -> int:
    pal = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stdout)
    for idx, (heading, lines) in enumerate(sections):
        if idx > 0:
            print()
        print(f"{pal.bold}{heading}{pal.reset}")
        for line in lines:
            print(f"  {line}")
    return EX_OK


def help_status() -> int:
    return _print_help_sections(
        [
            ("NAME", ["krayctl-status — Inspect target VM environment and eBPF readiness"]),
            ("SYNOPSIS", ["krayctl status [OPTIONS]"]),
            (
                "DESCRIPTION",
                [
                    "Verifies remote VM connectivity over SSH, confirms target kernel version,",
                    "checks BTF (/sys/kernel/btf/vmlinux), BPF JIT compiler status, Clang, and bpftool.",
                ],
            ),
            ("OPTIONS", ["-h, --help                 Display this help and exit"]),
        ]
    )


def help_trace() -> int:
    return _print_help_sections(
        [
            ("NAME", ["krayctl-trace — Execute live 7-layer wire-to-code eBPF tracing"]),
            ("SYNOPSIS", ["krayctl trace [OPTIONS] [URL_PATH]"]),
            (
                "DESCRIPTION",
                [
                    "Attaches eBPF probes across all 7 layers (L2 XDP through L7 Uprobe), spawns",
                    "the target workload service, issues a test request, decodes live packet",
                    "payloads, and outputs correlated latency metrics.",
                ],
            ),
            (
                "OPTIONS",
                [
                    "-L, --layer <2..7>         Filter trace to specific layer only:",
                    "                             2 = Link Layer (XDP / VLAN)",
                    "                             3 = Network Layer (IPv4 / IPv6 / ARP)",
                    "                             4 = Transport Layer (TCP state & drops)",
                    "                             5 = Socket Buffer & Syscall ABI",
                    "                             6 = Scheduler Handoff & Futex",
                    "                             7 = Userspace Uprobe & Shadow Stack",
                    "-j, --json                 Output machine-readable JSON lines stream to stdout",
                    "-p, --port <port>          Target server port filter (default: 8080)",
                    "-t, --pid <pid>            Target process PID/TGID filter (default: 0 = all)",
                    "-i, --iface <dev>          Attach XDP to network interface (e.g. lo, eth0)",
                    "-b, --binary <path>        Target binary or shared library (.so) for Uprobe",
                    "-s, --symbol <name>        Auto-resolve ELF symbol (.symtab/.dynsym) for Uprobe",
                    "-o, --offset <hex>         Explicit symbol file offset for Uprobe (e.g. 0x1180)",
                    "-m, --min-latency-us <us>  Surgical tail-latency threshold filter in microseconds",
                    "-d, --duration <sec>       Auto-detach and exit after <sec> seconds",
                    "-c, --max-events <count>   Auto-detach and exit after <count> captured events",
                    "    --ringbuf-mb <MB>      BPF ring buffer size in MiB (power of 2, 1..256, default: 4)",
                    "    --always-on            Enable in-kernel L2-L7 log2 histogram + tail-latency Exemplar mode",
                    "-u, --url <path>           Custom HTTP request path (default: /compute?input=live_kray_eval)",
                    "-v, --verbose              Enable verbose kernel hook attachment & daemon diagnostic logging",
                    "-h, --help                 Display this help and exit",
                ],
            ),
        ]
    )


def help_proto() -> int:
    return _print_help_sections(
        [
            ("NAME", ["kray-proto — Multi-protocol data frame dissector and IEEE 802 inspector"]),
            ("SYNOPSIS", ["kray proto <ACTION> [ARGUMENTS] [--json | --format text|json|ndjson]"]),
            (
                "ACTIONS",
                [
                    "list                       List all 22 core protocols across OSI L2~L7",
                    "ports                      List protocols categorized by Port Groups (Non-IP, 0..1023, 1024..49151, Ephemeral)",
                    "ieee                       Display comprehensive IEEE 802.1/3/11/15 standards reference",
                    "frame <802.3|802.1q|802.1ad|802.11|stack>  Visual bit-level header/encapsulation audit",
                    "inspect <protocol>         Inspect bit-exact decoded packet tree and hex dump",
                    "test                       Run bit-level decoder verification across all 22 core protocols",
                    "--json                     Emit canonical RFC 8259 JSON envelope on stdout",
                    "--format text|json|ndjson  Select machine-readable output format",
                    "-h, --help                 Display this help and exit",
                ],
            ),
        ]
    )


def help_selftest() -> int:
    return _print_help_sections(
        [
            ("NAME", ["kray-selftest — Run kernel-style BPF skeleton verification selftests"]),
            ("SYNOPSIS", ["kray selftest [LAYER]"]),
            (
                "ARGUMENTS",
                [
                    "[LAYER]                    Optional layer filter: 'all', 'l2', 'l3', 'l4', 'l5', 'l6', 'l7'",
                    "-h, --help                 Display this help and exit",
                ],
            ),
        ]
    )


def help_install() -> int:
    return _print_help_sections(
        [
            ("NAME", ["kray-install — Install kray CLI to system PATH"]),
            ("SYNOPSIS", ["kray install [OPTIONS]"]),
            (
                "OPTIONS",
                [
                    "--user                     Install to ~/.local/bin (default for non-root)",
                    "--system, -s               Install to /usr/local/bin (requires root/sudo)",
                    "--prefix <DIR>             Install to <DIR>/bin",
                    "-h, --help                 Display this help and exit",
                ],
            ),
        ]
    )


def help_test() -> int:
    return _print_help_sections(
        [
            ("NAME", ["kray-test — Execute real wire packet transmission & eBPF experiments"]),
            ("SYNOPSIS", ["kray test [OPTIONS]"]),
            (
                "OPTIONS",
                [
                    "--failure, -f, failure     Execute 8/8 failure conditions, degradation & edge case test suite",
                    "--cli, -c, cli             Execute Michael Kerrisk TLPI CLI Standards & stream separation test suite",
                    "--scenarios, -m, scenarios Execute exhaustive CLI command scenario matrix test suite",
                    "--remote, -r               Execute real packet / failure tests remotely on target Linux VM",
                    "--suite, -s                Execute the full 24-suite integration test verification suite",
                    "--all, all                 Execute all 7 master test suites (7 master suites / 304 executed checks)",
                    "-h, --help                 Display this help and exit",
                ],
            ),
        ]
    )


def help_verify() -> int:
    return _print_help_sections(
        [
            ("NAME", ["kray-verify — Real-world I/O & kernel latency verification scenarios (Beyond High-Level Runtime I/O APIs)"]),
            ("SYNOPSIS", ["kray verify [SCENARIO] [OPTIONS]"]),
            (
                "SCENARIOS (100 REAL-WORLD SINGLE-VM HANDS-ON PRODUCTION LABS: 1..100)",
                [
                    "list                       Display all 100 verification, utilization & production incident labs",
                    "incidents                  Display or run Top 20 real-world production incident scenarios (inc1..inc20)",
                    "all-11                     Run all 11 core utilization & architectural scenarios (1..11)",
                    "all-20                     Run Top 20 real-world production incident scenarios (12..31 / inc1..inc20)",
                    "all-100                    Run all 100 real-world production lab scenarios in sequence (1..100)",
                    "1..5                       Core Architectural Labs (sk_rcvbuf, handoff, offcpu, mm, drops)",
                    "6..11                      Extended Utilization Labs (.dynsym, finops, sec, db, cicd, aiops)",
                    "12..31 (inc1..inc20)       Top 20 Real-World Production Incidents (L2-L7 Outage Forensics)",
                    "32..100 (lab32..lab100)    69 Deep-Dive Labs (L2-L7 Kernel, 22 Protocols, IEEE 802, FinOps, Chaos)",
                ],
            ),
            (
                "OPTIONS",
                [
                    "--live, -l                 Execute live eBPF trace on target VM for the selected scenario",
                    "-h, --help                 Display this help and exit",
                ],
            ),
        ]
    )


def cmd_inspect(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray inspect")
        print("Display native Linux CLI inspection commands cheat-sheet.")
        return EX_OK
    pal = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stdout)
    target_host = resolve_target_host()
    print(f"{pal.bold}LINUX OPERATOR INSPECTION CHEAT-SHEET:{pal.reset}\n")
    print(f"{pal.yellow}1. eBPF Program Inspection (via bpftool):{pal.reset}")
    print(f'   ssh {target_host} "sudo bpftool prog show"')
    print(f'   ssh {target_host} "sudo bpftool prog dump xlated name xdp_ingress_filter"\n')
    print(f"{pal.yellow}2. eBPF Map State & Flow Inspection (kernel BPF_OBJ_NAME_LEN=15 names):{pal.reset}")
    print(f'   ssh {target_host} "sudo bpftool map show"')
    print(f'   ssh {target_host} "sudo bpftool map dump name __bpf_map_ingre"')
    print(f'   ssh {target_host} "sudo bpftool map dump name __bpf_map_activ"\n')
    print(f"{pal.yellow}3. Network Interface & Attached XDP Hooks:{pal.reset}")
    print(f'   ssh {target_host} "sudo bpftool net show"')
    print(f'   ssh {target_host} "ip link show lo"\n')
    print(f"{pal.yellow}4. Socket & Port Listening Status:{pal.reset}")
    print(f'   ssh {target_host} "ss -tulpn | grep 8080"\n')
    print(f"{pal.yellow}5. Live Manual Request Generation:{pal.reset}")
    print(f'   ssh {target_host} "curl -i http://127.0.0.1:8080/compute?input=hello"\n')
    print(f"{pal.yellow}6. Kernel Tracing Pipe (Printk Debug Logs):{pal.reset}")
    print(f'   ssh {target_host} "sudo cat /sys/kernel/tracing/trace_pipe"\n')
    print(f"{pal.yellow}7. Real-World I/O & Kernel Verification Scenarios:{pal.reset}")
    print("   kray verify list")
    print("   kray verify 1          # Socket Queue Dwell (sk_rcvbuf) vs JVM GC/EventLoop Delay")
    print("   kray verify 2          # Epoll -> Worker Pool Futex & Scheduler Runqueue Handoff")
    print("   kray verify 3          # On-CPU Pure ALU Compute vs Off-CPU Preemption Separation")
    print("   kray verify 4          # Kernel-to-User Copy (skb_copy_datagram_iter) & Page Faults")
    print("   kray verify 5          # Per-Request Egress Blindness, kfree_skb Drop & Retransmit\n")
    return EX_OK


# ======== 노트 ========
# 1 스트림별 독립 ANSI 색상 및 --help stdout 순수성
#   설명: --help 출력이 stderr에 배너를 쓰지 않고 stdout에만 기록되도록 stream=sys.stdout을 기본으로 하고, ColorPolicy.palette_for()로 NO_COLOR 및 TERM=dumb 환경을 즉시 반영한다.
#   개념: no-color.org(https://no-color.org/) · POSIX.1-2017 · EC-32 · cross-repo EC-12
