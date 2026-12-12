#!/usr/bin/env python3
# ---
# title: tracer_agent
# description: eBPF-WireToCode-Tracer 루트 파사드 및 CLI 진입점(Parameter Object·L0~L3 위임)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-10-30'
# updated_date: '2026-12-12'
# ---
# [왜] 루트 진입점 tracer_agent.py의 기존 CLI 계약 및 파사드 호환성을 유지하면서, 내부
#   호출자들이 원시 **options 우회 대신 타입 안전한 GatewayConfig 및 PipelineConfig 파라미터
#   객체를 직접 생성·전달하고 safe_regex를 분리된 L0 모듈에서 임포트하도록 교정한다.
#   참고: clig.dev(Version/Errors/Exit Codes/Signals), 리팩터링 2판(Introduce Parameter Object·
#   Facade), 오브젝트(방어적 계약), Neal Ford Evolutionary Fitness Functions(FF-02).
# [동작] 입력: CLI 인자(--version, --mode, --ui, --serve, --compare 등) 또는 파이썬 import →
#   처리: 인자 범위·포트·정규식 조기 검증(exit 2) 후 PipelineConfig/GatewayConfig 생성 및 위임 →
#   출력: 진단 산출물 또는 MCP/REST/TUI 서비스(SIGPIPE/SIGTERM 안전 종료).
# [확인] cli-audit --strict, test_verification_suite.py, test_property_and_regression.py,
#   test_failure_conditions.py, test_advanced_quality.py 및 arch-fitness.py --strict 검증.
# [한계] 호환성 유지를 위한 얇은 재노출 파사드이며 도메인 로직은 kray/* 서브패키지에 존재한다.

"""Thin backward-compatible facade and CLI entry point for eBPF-WireToCode-Tracer."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from kray.abi import (
    EXCLUDED_SYMBOL_PREFIXES,
    FLAG_NONE,
    FLAG_SKB_DROP,
    FLAG_STRIPPED_SYMBOL,
    FLAG_TCP_ACK,
    FLAG_TCP_FIN,
    FLAG_TCP_PSH,
    FLAG_TCP_RETRANSMIT,
    FLAG_TCP_RST,
    FLAG_TCP_SYN,
    FLAG_THREAD_HANDOFF,
    KRAY_EVENT_STRUCT,
    KRAY_RUNTIME_CFG_STRUCT,
    LAYER_EGRESS_NIC,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_EXIT,
    LAYER_USER_FUNC,
    MAX_AUTO_UPROBES,
    OSI_L2_DATALINK,
    OSI_L3_IP,
    OSI_L4_SOCKET,
    OSI_L4_TCP,
    OSI_L5_SYSCALL_MEM,
    OSI_L6_PRE_COMPUTE,
    OSI_L7_APP,
    ROOT_DIR,
    TARGET_KERNEL_RELEASE,
    VERSION,
    KrayEvent,
    KrayRuntimeCfg,
    KrayRuntimeConfig,
    NetEventFlags,
    SymbolFlags,
    clone_event,
    compute_final_drop_count,
    compute_runtime_rel_offset,
    compute_uprobe_file_offset,
    decode_event_metadata,
    extract_tcp_wire_flags,
    make_event,
    should_attach_uprobe_symbol,
)
from kray.cli.agent_cli import run_agent_cli
from kray.correlator import RequestCorrelator, correlate_and_symbolicate_sim_events
from kray.gateway import (
    ALLOWED_CAPTURE_MODES,
    MAX_HTTP_BODY_BYTES,
    GatewayConfig,
    MCPGatewayServer,
    RestRequestProcessor,
    RuntimeStateStore,
    run_interactive_tui,
    start_background_rest_server,
)
from kray.render import (
    escape_graphviz_label,
    lookup_cached_svg_for_dot,
    print_seven_layer_matrix,
    render_flamegraph_folded,
    render_graphviz_dot_and_svg,
    render_interactive_dashboard_html,
    render_mermaid_sequence,
    sanitize_graphviz_id,
)
from kray.runtime import (
    C_HARNESS_LOCK,
    CaptureConfig,
    PipelineConfig,
    compare_diagnoses,
    discover_ports_and_protocols,
    execute_tracer_pipeline,
    execute_wire_to_code_capture,
    get_c_harness_lib,
    parse_port_spec,
    run_c_harness_wire_to_code_pipeline,
    run_tracer_pipeline,
)
from kray.symbolicator import BinarySymbolicator
from kray.transport import run_with_clean_sigpipe

_C_HARNESS_LOCK = C_HARNESS_LOCK
_lookup_cached_svg_for_dot = lookup_cached_svg_for_dot

__all__ = [
    "ALLOWED_CAPTURE_MODES",
    "C_HARNESS_LOCK",
    "EXCLUDED_SYMBOL_PREFIXES",
    "FLAG_NONE",
    "FLAG_SKB_DROP",
    "FLAG_STRIPPED_SYMBOL",
    "FLAG_TCP_ACK",
    "FLAG_TCP_FIN",
    "FLAG_TCP_PSH",
    "FLAG_TCP_RETRANSMIT",
    "FLAG_TCP_RST",
    "FLAG_TCP_SYN",
    "FLAG_THREAD_HANDOFF",
    "KRAY_EVENT_STRUCT",
    "KRAY_RUNTIME_CFG_STRUCT",
    "LAYER_EGRESS_NIC",
    "LAYER_INGRESS_NIC",
    "LAYER_KERNEL_NET",
    "LAYER_USER_ENTRY",
    "LAYER_USER_EXIT",
    "LAYER_USER_FUNC",
    "MAX_AUTO_UPROBES",
    "MAX_HTTP_BODY_BYTES",
    "OSI_L2_DATALINK",
    "OSI_L3_IP",
    "OSI_L4_SOCKET",
    "OSI_L4_TCP",
    "OSI_L5_SYSCALL_MEM",
    "OSI_L6_PRE_COMPUTE",
    "OSI_L7_APP",
    "ROOT_DIR",
    "TARGET_KERNEL_RELEASE",
    "VERSION",
    "_C_HARNESS_LOCK",
    "BinarySymbolicator",
    "CaptureConfig",
    "GatewayConfig",
    "KrayEvent",
    "KrayRuntimeCfg",
    "KrayRuntimeConfig",
    "MCPGatewayServer",
    "NetEventFlags",
    "PipelineConfig",
    "RequestCorrelator",
    "RestRequestProcessor",
    "RuntimeStateStore",
    "SymbolFlags",
    "_lookup_cached_svg_for_dot",
    "clone_event",
    "compare_diagnoses",
    "compute_final_drop_count",
    "compute_runtime_rel_offset",
    "compute_uprobe_file_offset",
    "correlate_and_symbolicate_sim_events",
    "decode_event_metadata",
    "discover_ports_and_protocols",
    "escape_graphviz_label",
    "execute_tracer_pipeline",
    "execute_wire_to_code_capture",
    "extract_tcp_wire_flags",
    "get_c_harness_lib",
    "lookup_cached_svg_for_dot",
    "main",
    "make_event",
    "parse_port_spec",
    "print_seven_layer_matrix",
    "render_flamegraph_folded",
    "render_graphviz_dot_and_svg",
    "render_interactive_dashboard_html",
    "render_mermaid_sequence",
    "run_c_harness_wire_to_code_pipeline",
    "run_interactive_tui",
    "run_tracer_pipeline",
    "sanitize_graphviz_id",
    "should_attach_uprobe_symbol",
    "start_background_rest_server",
]


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for eBPF-WireToCode-Tracer delegating to kray.cli.agent_cli."""  # ---- 1
    return run_agent_cli(
        argv,
        prog_name="tracer_agent",
        default_binary=str(ROOT_DIR / "mock_server"),
        default_lib=str(ROOT_DIR / "libcrypto_mock.so"),
        default_patched_dir=ROOT_DIR,
    )


if __name__ == "__main__":
    sys.exit(run_with_clean_sigpipe(main))


# ======== 노트 ========
# 1 단일 CLI 실행기(kray.cli.agent_cli) 위임
#   설명: 기존 루트 스크립트와 kray agent CLI의 약 170줄 중복 파서·파이프라인·비교 로직을 제거하고,
#   레거시 기본 경로(ROOT_DIR/mock_server, ROOT_DIR/libcrypto_mock.so)와 --version 계약을 보존하며 위임한다.
#   개념: 실용주의 프로그래머(DRY/SSOT) · 리팩터링 2판(Remove Duplication)
