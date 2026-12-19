# ---
# title: kray.cli.agent_cli
# description: 패키지 내장 kray agent(AI 진단·SVG/HTML·MCP·REST·TUI) CLI 실행기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 tracer_agent.py는 저장소 루트 스크립트여서 pip/PREFIX로 설치된 독립 kray 패키지에서
#   직접 호출할 수 없었다. kray/cli/agent_cli.py로 CLI 진입점을 패키지 내부에 내장해 저장소
#   외부 디렉터리에서도 `kray agent`와 `kray dashboard`가 독립 동작하게 한다.
#   참고: 리팩터링 2판(Extract Module), clig.dev, POSIX.1-2024, OWASP ASVS v5.0 V2, CWE-78/CWE-1333.
# [동작] 입력: CLI 인자 리스트(argv) → 처리: argparse 파싱, 입력 검증, execute_tracer_pipeline 및
#   TUI/Web/MCP/REST/비교 모드 디스패치 → 출력: 표준 종료 코드(0/1/2).
# [확인] test_cli_installable.py 및 test_verification_suite.py(TEST-08..11) 통과.
# [한계] --mode live는 Linux 로컬 데몬 또는 SSH 원격 Linux 호스트가 필요하다.

"""In-package CLI runner for `kray agent` (AI diagnosis, SVG/HTML, MCP/REST, TUI)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from kray.abi.constants import ROOT_DIR, VERSION
from kray.gateway import (
    GatewayConfig,
    MCPGatewayServer,
    run_interactive_tui,
    start_background_rest_server,
    wait_for_server_shutdown,
)
from kray.render import print_seven_layer_matrix
from kray.runtime import (
    PipelineConfig,
    compare_diagnoses,
    discover_ports_and_protocols,
    execute_tracer_pipeline,
    parse_port_spec,
)
from kray.runtime.bpf_map_ops import validate_iface, validate_uprobe_offset
from kray.transport.cli_policy import ColorPolicy, parse_args_posix
from kray.transport.safe_regex import compile_safe_symbol_regex

__all__ = ["build_agent_arg_parser", "run_agent_cli"]


def _default_binary_path(filename: str) -> str:
    candidate = ROOT_DIR / filename
    return str(candidate) if candidate.exists() else ""


def build_agent_arg_parser(
    prog_name: str = "kray agent",
    default_binary: str | None = None,
    default_lib: str | None = None,
) -> argparse.ArgumentParser:
    """Build the POSIX argument parser for `kray agent` / `tracer_agent.py`."""
    parser = argparse.ArgumentParser(
        prog=prog_name,
        description="eBPF-WireToCode-Tracer Unified Runtime (AI Diagnosis, SVG/HTML, MCP/REST, TUI)",
        **ColorPolicy.argparse_color_kwargs(sys.stdout),
    )
    parser.add_argument("-V", "--version", action="version", version=f"{prog_name} {VERSION}")
    parser.add_argument("--mode", choices=["live", "simulate"], default="simulate")
    parser.add_argument("--ui", choices=["none", "web", "tui"], default="none")
    parser.add_argument("--serve", choices=["none", "mcp", "rest"], default="none")
    parser.add_argument("--net-layer", choices=["all", "l2", "l3", "l4", "socket", "syscall", "sched", "l7"], default="all")
    parser.add_argument("--proto", choices=["all", "tcp", "udp", "icmp", "arp", "ipv4", "ipv6", "unix", "tls"], default="all")
    parser.add_argument("--discover-ports", action="store_true")
    parser.add_argument("--ui-port", "--rest-port", dest="ui_port", type=int, default=8090)
    parser.add_argument("--html-out", default="trace_dashboard.html")
    parser.add_argument("--pid", type=int, default=0)
    parser.add_argument("--binary", default=default_binary)
    parser.add_argument("--lib", default=default_lib)
    parser.add_argument("--port", default="8080")
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--out", default="trace_output")
    parser.add_argument("--ai-report", default="ai_diagnosis.json")
    parser.add_argument("--focus-symbol", default=None)
    parser.add_argument("--uprobe-offset", default=None)
    parser.add_argument("--simulate-drops", type=int, default=0)
    parser.add_argument("--fast-mode", action="store_true")
    parser.add_argument("--compare", nargs=2, metavar=("BASELINE_JSON", "PATCHED_JSON"), default=None)
    parser.add_argument("--generate-patched", action="store_true")
    return parser


def _resolve_work_dir(args: argparse.Namespace) -> str | None:
    for candidate_out in (args.ai_report, args.out, args.html_out):
        if not candidate_out:
            continue
        cand_path = Path(candidate_out)
        if cand_path.is_absolute() or cand_path.parent != Path():
            cand_dir = cand_path.resolve().parent
            if cand_dir != ROOT_DIR.resolve():
                return str(cand_dir)
    return None


def _handle_compare(
    args: argparse.Namespace,
    port_num: int,
    patched_dir: Path | None = None,
) -> None:
    """Compare baseline and patched JSONs without overwriting an existing distinct patched file."""  # ---- 1
    base_path, patch_path = args.compare[0], args.compare[1]
    if not Path(base_path).exists():
        raise FileNotFoundError(f"Baseline diagnosis JSON not found: {base_path}")
    should_generate = args.generate_patched or (base_path == patch_path) or not Path(patch_path).exists()
    if should_generate:
        if base_path == patch_path:
            out_dir = Path.cwd() if patched_dir is None else patched_dir
            patch_path = str(out_dir / "ai_diagnosis_patched.json")
        execute_tracer_pipeline(
            PipelineConfig(
                binary_path=args.binary,
                lib_path=args.lib,
                port=port_num,
                out_prefix=f"{args.out}_patched",
                ai_report_path=patch_path,
                html_out_path=None,
                focus_symbol=args.focus_symbol,
                uprobe_offset=args.uprobe_offset,
                fast_mode=True,
                net_layer=args.net_layer,
                proto=args.proto,
                mode=args.mode,
                pid=args.pid,
                iface=args.iface,
            )
        )
    comparison = compare_diagnoses(base_path, patch_path)
    status_str = "IMPROVED" if comparison.get("bottleneck_resolved") else "UNCHANGED"
    print(f"=== [BEFORE vs AFTER COMPARISON] Status: {status_str} ===")
    print(json.dumps(comparison, indent=2, allow_nan=False))


def _create_gateway(args: argparse.Namespace, port_num: int, diagnosis: dict[str, Any]) -> MCPGatewayServer:
    gateway = MCPGatewayServer(
        binary_path=args.binary,
        lib_path=args.lib,
        work_dir=_resolve_work_dir(args),
        config=GatewayConfig(
            default_mode=args.mode,
            default_port=port_num,
            default_pid=args.pid,
            default_iface=args.iface,
            default_net_layer=args.net_layer,
            default_proto=args.proto,
            default_focus_symbol=args.focus_symbol,
            html_out_path=args.html_out,
        ),
    )
    gateway.latest_diagnosis = diagnosis
    return gateway


def _serve_mcp_stdio(gateway: MCPGatewayServer) -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        response = gateway.handle_jsonrpc(line)
        if response is not None:
            print(json.dumps(response, allow_nan=False), flush=True)


def _validate_args(args: argparse.Namespace) -> list[int]:
    if not (1 <= int(args.ui_port) <= 65535):
        raise ValueError(f"--ui-port must be between 1 and 65535, got {args.ui_port}")
    if int(args.pid) < 0:
        raise ValueError(f"--pid must be >= 0, got {args.pid}")
    if int(args.simulate_drops) < 0:
        raise ValueError(f"--simulate-drops must be >= 0, got {args.simulate_drops}")
    validate_iface(args.iface)
    parsed_ports = parse_port_spec(args.port)
    if args.focus_symbol is not None:
        compile_safe_symbol_regex(args.focus_symbol)
    if args.uprobe_offset is not None:
        validate_uprobe_offset(args.uprobe_offset)
    return parsed_ports


def _dispatch_post_pipeline(
    args: argparse.Namespace,
    port_num: int,
    diagnosis: dict[str, Any],
    patched_dir: Path | None = None,
) -> None:
    if args.compare:
        _handle_compare(args, port_num, patched_dir=patched_dir)
    if args.ui == "tui":
        run_interactive_tui(diagnosis, html_out_path=args.html_out)
    elif args.serve == "mcp":
        _serve_mcp_stdio(_create_gateway(args, port_num, diagnosis))
    elif args.ui == "web" or args.serve == "rest":
        gateway = _create_gateway(args, port_num, diagnosis)
        http_server = start_background_rest_server("127.0.0.1", int(args.ui_port), gateway)
        print_seven_layer_matrix(diagnosis)
        print(f"[REST/Web Gateway] Listening on http://127.0.0.1:{args.ui_port}/ (HTML: {args.html_out})", flush=True)
        wait_for_server_shutdown(http_server)
    else:
        print_seven_layer_matrix(diagnosis)


def run_agent_cli(
    argv: list[str] | None = None,
    prog_name: str = "kray agent",
    *,
    default_binary: str | None = None,
    default_lib: str | None = None,
    default_patched_dir: Path | None = None,
) -> int:
    """Execute the unified agent CLI for `kray agent` or `tracer_agent.py`."""
    parser = build_agent_arg_parser(
        prog_name=prog_name,
        default_binary=default_binary,
        default_lib=default_lib,
    )
    try:
        args = parse_args_posix(parser, argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0
    if args.binary is None:
        args.binary = _default_binary_path("mock_server") if args.mode == "simulate" else ""
    if args.lib is None:
        args.lib = _default_binary_path("libcrypto_mock.so") if args.mode == "simulate" else ""
    if args.discover_ports:
        print(json.dumps(discover_ports_and_protocols(), indent=2, allow_nan=False))
        return 0
    try:
        port_num = _validate_args(args)[0]
    except ValueError as exc:
        sys.stderr.write(f"[-] Error: {exc}\n")
        return 2
    initial_fast = False if args.compare else args.fast_mode
    try:
        diagnosis = execute_tracer_pipeline(
            PipelineConfig(
                binary_path=args.binary,
                lib_path=args.lib,
                port=port_num,
                out_prefix=args.out,
                ai_report_path=args.ai_report,
                html_out_path=args.html_out,
                focus_symbol=args.focus_symbol,
                uprobe_offset=args.uprobe_offset,
                simulate_drops=args.simulate_drops,
                fast_mode=initial_fast,
                net_layer=args.net_layer,
                proto=args.proto,
                mode=args.mode,
                pid=args.pid,
                iface=args.iface,
            )
        )
        _dispatch_post_pipeline(args, port_num, diagnosis, patched_dir=default_patched_dir)
    except (FileNotFoundError, RuntimeError, ValueError, OverflowError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"[-] Error: {exc}\n")
        return 1
    return 0


# ======== 노트 ========
# 1 기존 패치 진단 파일 덮어쓰기 방지
#   설명: 두 파일이 모두 존재하고 경로가 다르면 읽기 전용으로 비교하며, --generate-patched 또는 부재 시에만 생성한다.
#   개념: 데이터 중심 어플리케이션 설계(안전성) · EC-20
