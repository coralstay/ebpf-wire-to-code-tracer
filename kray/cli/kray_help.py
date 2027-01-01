# ---
# title: kray.cli.kray_help
# description: 통합 메인 CLI(kray) 도움말·버전·서브커맨드 매뉴얼 렌더러
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-20'
# ---
# [왜] 독립 설치형 대표 명령어 `kray`는 저장소·랩 중심 배너 대신 프로덕션 운영자가 즉시
#   파악할 수 있는 간결한 POSIX/clig.dev 매뉴얼(stdout 전용, stderr 0B, NO_COLOR 대응)을
#   제공해야 한다(POSIX.1-2024, clig.dev, https://no-color.org/).
# [동작] 입력: 도움말 토픽 또는 버전 요청 → 처리: ColorPolicy 기반 stdout 출력 → 출력: EX_OK(0).
# [확인] test_cli_installable.py(stdout/stderr 분리, NO_COLOR, --help/--version) 검증.
# [한계] 상세 100개 시나리오 카탈로그 조회는 `kray verify list`에 위임한다.

"""Human-readable CLI help pages and version display for the unified `kray` command."""

from __future__ import annotations

import sys

from kray import EX_OK, VERSION
from kray.transport.cli_policy import ColorPolicy

__all__ = [
    "print_kray_help_install",
    "print_kray_help_trace",
    "print_kray_usage",
    "print_kray_version",
]


def print_kray_version() -> int:
    """Print standardized `kray --version` output to stdout."""
    print(f"kray {VERSION} (eBPF Wire-to-Code Tracer)")
    print("License: GPL-2.0-only (BPF kernel programs: GPL-2.0)")
    print("Runtime: Python 3.9+ stdlib CLI + CO-RE eBPF Always-On Engine (28 BPF maps)")
    return EX_OK


def print_kray_usage(exit_code: int = EX_OK) -> int:
    """Print top-level `kray --help` synopsis cleanly to stdout."""
    pal = ColorPolicy.palette_for(sys.stdout)
    bold, cyan, reset = pal.bold, pal.cyan, pal.reset
    print(f"{cyan}{bold}kray {VERSION}{reset} — eBPF 7-Layer Wire-to-Code Latency Tracer & Protocol Inspector\n")
    print(f"{bold}USAGE:{reset}")
    print("  kray [--host <ssh-host>] [--daemon <path>] <COMMAND> [OPTIONS]\n")
    print(f"{bold}GLOBAL OPTIONS:{reset}")
    print("  --host <ssh-host>      Run live kernel commands against a remote Linux host via SSH")
    print("  --daemon <path>        Explicit path to kray-daemon / tracer_daemon binary")
    print("  --json, --format       Emit machine-readable JSON or NDJSON on supporting subcommands")
    print("  -h, --help             Show this help message and exit")
    print("  -V, --version          Show version information and exit\n")
    print(f"{bold}PRODUCTION COMMANDS{reset}")
    prod_cmds = (
        ("trace [options]", "Live 7-layer eBPF trace (--always-on, -p, -t, -b, -s, -L, -j)"),
        ("doctor [--json]", "Check kernel BTF, BPF JIT, tracefs, privileges & kray-daemon"),
        ("status", "Show target Linux kernel readiness summary"),
        ("proto <subcmd>", "22-core (30-catalog) wire frame dissector (list, ports, ieee, frame, test, inspect)"),
        ("frame <spec>", "IEEE 802.3/802.1Q/802.1ad/802.11/stack bit-level frame audit"),
        ("agent [options]", "AI diagnosis JSON, Graphviz SVG/HTML dashboard, MCP/REST gateway, TUI"),
        ("snapshot [options]", "Compute DRAFT-4 R_net/R_tail/R_verdict & L2-L7 p50/p95/p99 JSON snapshot"),
        ("bench [options]", "Linux standard BPF profiling & Open-Loop Zero-Drop SLA benchmark"),
        ("dashboard [options]", "Generate trace HTML dashboard & SVG architecture diagrams"),
        ("inspect", "Linux native kernel observability cheatsheet (bpftool, ss, tc)"),
        ("completion <shell>", "Print shell completion script (zsh, bash, fish)"),
    )
    for name, desc in prod_cmds:
        print(f"  {name:<24} {desc}")
    print(f"\n{bold}LAB & INSTALLATION COMMANDS{reset}")
    lab_cmds = (
        ("verify [id|list|all-100]", "Run or inspect the 100 single-VM kernel & protocol verification labs"),
        ("selftest [layer]", "Run native C BPF verifier & map-sharing selftests (7 layers)"),
        ("install [--user|--system|--prefix DIR]", "Symlink kray CLI from checkout (use ./install.sh for Linux kray-daemon)"),
        ("uninstall [--user|--system|--prefix DIR]", "Remove installed kray symlinks"),
    )
    for name, desc in lab_cmds:
        print(f"  {name:<40} {desc}")
    print(f"\n{bold}EXAMPLES:{reset}")
    print("  sudo kray trace --always-on -p 8080 -m 10000 -d 10")
    print("  kray --host ebpf-wire-to-code-tracer trace --always-on -p 8080 -j")
    print("  kray doctor --host ebpf-wire-to-code-tracer --json")
    print("  kray proto list --json")
    print("  eval \"$(kray completion zsh)\"")
    print(f"\n{bold}EXIT CODES:{reset}")
    print("  0    Success")
    print("  1    Runtime or remote execution error")
    print("  2    Invalid CLI option or argument (64 = BSD EX_USAGE)")
    print("  141  Closed stdout pipe (SIGPIPE)")
    return exit_code


def print_kray_help_trace() -> int:
    """Print `kray trace --help` production-first manual to stdout."""
    pal = ColorPolicy.palette_for(sys.stdout)
    bold, reset = pal.bold, pal.reset
    print(f"{bold}USAGE{reset}")
    print("  kray [--host <ssh-host>] [--daemon <path>] trace [OPTIONS]\n")
    print(f"{bold}DESCRIPTION{reset}")
    print("  Attaches CO-RE eBPF probes across L2-L7 on Linux without needing the source repo.")
    print("  On Linux, runs installed kray-daemon locally. On macOS (or with --host), streams")
    print("  directly from the remote Linux host over SSH ControlMaster without syncing source.\n")
    print(f"{bold}OPTIONS{reset}")
    opts = (
        ("--always-on", "In-kernel L2-L7 log2 latency histogram + tail/anomaly Exemplar emission"),
        ("-p, --port <PORT>", "Filter traffic by TCP/UDP port (0 = all ports, default: 8080)"),
        ("-t, --pid <PID>", "Filter kernel/userspace hooks by target PID (0 = all PIDs)"),
        ("-L, --layer <2..7|name>", "Restrict tracing to one OSI layer (l2/xdp, l3/ip, l4/tcp, l5, l6, l7)"),
        ("-i, --iface <DEV>", "Attach XDP ingress filter to network interface (optional; omitted = tracepoint-only)"),
        ("-b, --binary <PATH>", "Target ELF binary or shared library (.so) for L7 Uprobes"),
        ("-s, --symbol <NAME>", "Auto-resolve function symbol(s) via .symtab/.dynsym"),
        ("-o, --offset <HEX>", "Attach L7 Uprobe directly at hex file offset (stripped binaries)"),
        ("-m, --min-latency-us <US>", "Tail-latency threshold in microseconds (default 10000 with --always-on)"),
        ("-d, --duration <SEC>", "Auto-stop capture after N seconds (1..86400; omit to run until Ctrl-C)"),
        ("-c, --max-events <NUM>", "Auto-stop after capturing N events"),
        ("--ringbuf-mb <MB>", "BPF RingBuf size in MiB (power of 2: 1..256, default: 4)"),
        ("--capture-stack", "Enable tail-only/anomaly user-space stack capture (BPF_F_USER_STACK + perf-map)"),
        ("--profile <MODE>", "Hook profile: full (default) or low-overhead (prunes high-freq host hooks)"),
        ("-P, --packets", "Capture & display decoded Ingress/Egress wire & L7 packets (redacted, up to 160B)"),
        ("--instance <NAME>", "Optional pin suffix for running concurrent daemons cleanly"),
        ("--metrics-file <PATH>", "Export Prometheus textfile metrics atomically on exit"),
        ("-j, --json", "Emit pure JSON Lines (+ kernel_histogram / packet_sample) on stdout"),
        ("-v, --verbose", "Enable verbose libbpf & daemon diagnostic logs"),
        ("--demo", "Run the built-in mock_server lab traffic workflow instead of production mode"),
    )
    for opt, desc in opts:
        print(f"  {opt:<28} {desc}")
    print(f"\n{bold}LIMITS{reset}")
    print("  ADR-02 Phase 1 provides socket-first L2-L5 attribution (60s TTL), honest")
    print("  MULTIPLEXED_TID tagging for M:N runtimes, and tail-only FP/perf-map user stacks.")
    print("  Exact M:N non-socket attribution (Phase 2), DWARF/SFrame unwinding (Phase 3),")
    print("  and HTTP/2 single-socket multi-stream interleaving remain deferred.")
    return EX_OK


def print_kray_help_install() -> int:
    """Print `kray install --help` guidance to stdout."""
    print("Usage: kray install [--user | --system | --prefix <DIR>]")
    print("       kray uninstall [--user | --system | --prefix <DIR>]\n")
    print("Symlink standalone kray CLI from the local checkout (use ./install.sh or make install")
    print("on Linux hosts to also install the glibc kray-daemon binary).")
    print("  --user          Install to ~/.local/bin (default for non-root)")
    print("  --system        Install to /usr/local/bin (recommended when running 'sudo kray')")
    print("  --prefix <DIR>  Install to <DIR>/bin")
    print("\nAlternative standard installs:")
    print("  ./install.sh --user | ./install.sh --system | make install | pipx install .")
    return EX_OK
