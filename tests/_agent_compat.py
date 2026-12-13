# ---
# title: tests._agent_compat
# description: 테스트 전용 kray 에이전트·ABI·런타임 심볼 집계 헬퍼(루트 파사드 제거 후 테스트 간결성 유지)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 루트 레거시 파사드(tracer_agent.py)를 제거하고 bin/kray 단일 진입점으로 통합하면서,
#   기존 다수 통합 테스트가 참조하던 kray 공개 심볼들을 한곳에서 깔끔하게 가져다 쓸 수 있게 한다.
# [동작] 입력: 테스트 모듈 import → 처리: kray.abi/correlator/gateway/render/runtime/symbolicator/cli 심볼 재노출 → 출력: 통합 테스트 네임스페이스.
# [확인] tests/ 전체 단위·통합 테스트 스위트 실행으로 검증.
# [한계] 테스트 전용 헬퍼이며 프로덕션 패키지는 kray.* 모듈을 직접 사용한다.

"""Test-only aggregator re-exporting kray agent/runtime symbols after root facade removal."""

from __future__ import annotations

from kray.abi import (
    FLAG_SKB_DROP,
    FLAG_STRIPPED_SYMBOL,
    FLAG_TCP_FIN,
    FLAG_TCP_RETRANSMIT,
    FLAG_TCP_RST,
    KrayEvent,
    KrayRuntimeCfg,
    compute_final_drop_count,
    compute_uprobe_file_offset,
    decode_event_metadata,
    make_event,
)
from kray.cli.agent_cli import run_agent_cli as main
from kray.correlator import RequestCorrelator
from kray.gateway import MCPGatewayServer, start_background_rest_server
from kray.render import (
    render_flamegraph_folded,
    render_mermaid_sequence,
    sanitize_graphviz_id,
)
from kray.runtime import (
    compare_diagnoses,
    discover_ports_and_protocols,
    get_c_harness_lib,
    parse_port_spec,
    run_c_harness_wire_to_code_pipeline,
    run_tracer_pipeline,
)
from kray.runtime.c_harness_bridge import C_HARNESS_LOCK as _C_HARNESS_LOCK
from kray.symbolicator import BinarySymbolicator

__all__ = [
    "FLAG_SKB_DROP",
    "FLAG_STRIPPED_SYMBOL",
    "FLAG_TCP_FIN",
    "FLAG_TCP_RETRANSMIT",
    "FLAG_TCP_RST",
    "_C_HARNESS_LOCK",
    "BinarySymbolicator",
    "KrayEvent",
    "KrayRuntimeCfg",
    "MCPGatewayServer",
    "RequestCorrelator",
    "compare_diagnoses",
    "compute_final_drop_count",
    "compute_uprobe_file_offset",
    "decode_event_metadata",
    "discover_ports_and_protocols",
    "get_c_harness_lib",
    "main",
    "make_event",
    "parse_port_spec",
    "render_flamegraph_folded",
    "render_mermaid_sequence",
    "run_c_harness_wire_to_code_pipeline",
    "run_tracer_pipeline",
    "sanitize_graphviz_id",
    "start_background_rest_server",
]
