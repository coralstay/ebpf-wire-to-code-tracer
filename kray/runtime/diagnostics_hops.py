# ---
# title: kray.runtime.diagnostics_hops
# description: Stage-3 앱 홉 추출·역어셈블리 증거 및 포커스 심볼 필터링 모듈
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] 앱 홉 추출·stripped 역어셈블리 증거·포커스 심볼 필터링과 와이어 타임라인 조립
#   (diagnostics_timeline.py)을 분리해 각 모듈을 380줄 미만으로 유지한다.
# [동작] 입력: 캡처 결과·LayerMetrics·BinarySymbolicator·DiagnosisContext → 처리: 앱 홉 정규화,
#   stripped 역어셈블리 추출, 포커스 심볼 필터링 및 타임라인 헬퍼 재노출 → 출력: 앱 홉 목록·증거.
# [확인] test_unit_runtime_gateway_correlator.py, test_verification_suite.py, ruff check 통과.
# [한계] L2~L7 와이어 심볼 파생과 HopSpec 타임라인 조립은 diagnostics_timeline.py에 위임한다.

"""Stage-3 application hop extraction, stripped disassembly, and focus filtering helpers."""

from __future__ import annotations

from typing import Any

from kray.abi.constants import (
    FLAG_NONE,
    FLAG_STRIPPED_SYMBOL,
    FLAG_THREAD_HANDOFF,
)
from kray.runtime.diagnostics_timeline import (
    _NET_LAYER_PREFIXES,
    _WIRE_SYMBOL_PROFILES,
    _apply_net_layer_timeline_filter,
    _assemble_hop_specs,
    _build_egress_hop_specs,
    _build_hop_timeline,
    _build_ingress_hop_specs,
    _collect_source_evidence,
    _derive_wire_symbols,
    _is_extractable_symbol,
    _nonempty_value,
    _resolve_handoff_counts,
    _select_primary_hop,
)
from kray.runtime.layer_metrics import DiagnosisContext, LayerMetrics
from kray.symbolicator.symbolicator import BinarySymbolicator
from kray.transport.safe_regex import compile_safe_symbol_regex, safe_regex_search

_TIMELINE_REEXPORTS = (
    _NET_LAYER_PREFIXES,
    _WIRE_SYMBOL_PROFILES,
    _apply_net_layer_timeline_filter,
    _assemble_hop_specs,
    _build_egress_hop_specs,
    _build_hop_timeline,
    _build_ingress_hop_specs,
    _collect_source_evidence,
    _derive_wire_symbols,
    _is_extractable_symbol,
    _nonempty_value,
    _resolve_handoff_counts,
    _select_primary_hop,
)


def _extract_live_stripped_disassembly(
    function_hop: dict[str, Any],
    symbolicator: BinarySymbolicator,
    context: DiagnosisContext,
    stripped_evidence_map: dict[str, Any],
) -> None:
    symbol_name = function_hop["symbol_or_probe"]
    live_offset_hex = "0x" + symbol_name.split("+0x", 1)[1]
    hop_module_name = str(function_hop.get("module") or "")
    resolved_path = symbolicator.resolve_module_path(
        hop_module_name,
        str(function_hop.get("module_path") or ""),
        effective_mode=context.effective_mode,
        binary_path=context.binary_path,
        module_hint=context.parsed_offset_module_hint,
    )
    if not resolved_path or hop_module_name == "unknown":
        stripped_evidence_map[symbol_name] = {
            "module": str(function_hop.get("module_path") or "unknown"),
            "offset": live_offset_hex,
            "stripped": True,
            "instructions": [],
        }
        return
    stripped_symbol_key, stripped_disassembly_info = symbolicator.extract_stripped_disassembly(
        live_offset_hex, module_path=resolved_path, mode=context.effective_mode
    )
    stripped_evidence_map[stripped_symbol_key] = stripped_disassembly_info


def _extract_hop_disassembly(
    function_hop: dict[str, Any],
    symbolicator: BinarySymbolicator,
    context: DiagnosisContext,
    stripped_evidence_map: dict[str, Any],
) -> str:
    symbol_name = function_hop["symbol_or_probe"]
    if not function_hop["stripped"]:
        return symbol_name
    if context.effective_mode != "live" and function_hop["module"] == symbolicator.lib_path.name:
        uprobe_offset = context.uprobe_offset
        offset_hex_arg = (
            uprobe_offset.split(":")[1] if (uprobe_offset and ":" in uprobe_offset) else None
        )
        stripped_symbol_key, stripped_disassembly_info = (
            symbolicator.extract_stripped_disassembly(offset_hex_arg)
        )
        stripped_evidence_map[stripped_symbol_key] = stripped_disassembly_info
        return stripped_symbol_key
    if "+0x" in symbol_name:
        _extract_live_stripped_disassembly(
            function_hop, symbolicator, context, stripped_evidence_map
        )
    return symbol_name


def _make_sim_hop_record(
    symbol_or_probe: str,
    module: str,
    tid: int,
    parent_tid: int,
    *,
    duration_ms: float = 0.0,
    stripped: bool = False,
    flags: int = FLAG_NONE,
) -> dict[str, Any]:
    return {
        "symbol_or_probe": symbol_or_probe,
        "module": module,
        "tid": tid,
        "parent_tid": parent_tid,
        "duration_ms": duration_ms,
        "on_cpu_ms": 0.0,
        "off_cpu_ms": duration_ms,
        "stripped": stripped,
        "flags": flags,
    }


def _build_default_sim_hops(
    metrics: LayerMetrics,
    symbolicator: BinarySymbolicator,
    uprobe_offset: str | None,
    stripped_evidence_map: dict[str, Any],
) -> list[dict[str, Any]]:
    offset_hex_arg = (
        uprobe_offset.split(":")[1] if (uprobe_offset and ":" in uprobe_offset) else None
    )
    stripped_symbol_key, stripped_disassembly_info = (
        symbolicator.extract_stripped_disassembly(offset_hex_arg)
    )
    stripped_evidence_map[stripped_symbol_key] = stripped_disassembly_info
    storage_bio_ms = metrics.to_milliseconds(metrics.storage_block_io_ns)
    acceptor_tid = metrics.effective_acceptor_tid
    worker_tid = metrics.effective_worker_tid
    return [
        _make_sim_hop_record("parse_http_request", "mock_server", acceptor_tid, 0),
        _make_sim_hop_record("validate_auth_header", "mock_server", acceptor_tid, 0),
        _make_sim_hop_record(
            stripped_symbol_key, "libcrypto_mock.so", acceptor_tid, 0,
            stripped=True, flags=FLAG_STRIPPED_SYMBOL,
        ),
        _make_sim_hop_record(
            "execute_storage_query", "mock_server", worker_tid, acceptor_tid,
            duration_ms=storage_bio_ms, flags=FLAG_THREAD_HANDOFF,
        ),
        _make_sim_hop_record("format_http_response", "mock_server", worker_tid, acceptor_tid),
    ]


def _build_raw_app_hops(
    c_harness_result: dict[str, Any],
    metrics: LayerMetrics,
    symbolicator: BinarySymbolicator,
    context: DiagnosisContext,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    stripped_evidence_map: dict[str, Any] = {}
    symbolicated_functions = c_harness_result.get("symbolicated_functions")
    if symbolicated_functions:
        hops: list[dict[str, Any]] = []
        for function_hop in symbolicated_functions:
            symbol_name = _extract_hop_disassembly(
                function_hop, symbolicator, context, stripped_evidence_map
            )
            hops.append(
                {
                    "symbol_or_probe": symbol_name,
                    "module": function_hop["module"],
                    "tid": function_hop["tid"],
                    "parent_tid": function_hop["parent_tid"],
                    "call_depth": function_hop.get("call_depth", 0),
                    "entry_ts": function_hop.get("entry_ts", 0),
                    "exit_ts": function_hop.get("exit_ts", 0),
                    "duration_ms": function_hop["duration_ms"],
                    "self_duration_ms": function_hop.get("self_duration_ms", function_hop["duration_ms"]),
                    "on_cpu_ms": function_hop["on_cpu_ms"],
                    "off_cpu_ms": function_hop["off_cpu_ms"],
                    "stripped": function_hop["stripped"],
                    "flags": function_hop["flags"],
                }
            )
        return hops, stripped_evidence_map
    if context.effective_mode == "live":
        return [], stripped_evidence_map
    return (
        _build_default_sim_hops(metrics, symbolicator, context.uprobe_offset, stripped_evidence_map),
        stripped_evidence_map,
    )


def _collect_matching_elf_symbols(
    symbolicator: BinarySymbolicator, effective_mode: str, regex: Any
) -> set[str]:
    demangled_hits: set[str] = set()
    for text_functions in symbolicator.load_elf_text_functions(mode=effective_mode).values():
        for raw_symbol, _, demangled in text_functions:
            if safe_regex_search(regex, raw_symbol) or safe_regex_search(regex, demangled):
                demangled_hits.update((demangled, raw_symbol))
    return demangled_hits


def _match_focus_symbol_hops(
    raw_app_hops: list[dict[str, Any]],
    symbolicator: BinarySymbolicator,
    focus_symbol: str,
    effective_mode: str,
) -> list[dict[str, Any]]:
    regex = compile_safe_symbol_regex(focus_symbol)
    demangled_hits = _collect_matching_elf_symbols(symbolicator, effective_mode, regex)
    return [
        hop
        for hop in raw_app_hops
        if safe_regex_search(regex, hop["symbol_or_probe"]) or hop["symbol_or_probe"] in demangled_hits
    ]


def _filter_focus_hops(
    raw_app_hops: list[dict[str, Any]],
    symbolicator: BinarySymbolicator,
    focus_symbol: str | None,
    uprobe_offset: str | None,
    effective_mode: str,
) -> list[dict[str, Any]]:
    if not (focus_symbol or uprobe_offset):
        return raw_app_hops
    filtered = (
        _match_focus_symbol_hops(raw_app_hops, symbolicator, focus_symbol, effective_mode)
        if focus_symbol
        else []
    )
    if uprobe_offset:
        filtered.extend(hop for hop in raw_app_hops if hop["stripped"] and hop not in filtered)
    if effective_mode == "live" or filtered or not raw_app_hops:
        return filtered
    return [raw_app_hops[-2]] if len(raw_app_hops) >= 2 else [raw_app_hops[0]]


def _is_nested_child_hop(candidate_hop: dict[str, Any], pool: list[dict[str, Any]]) -> bool:
    candidate_entry_ts = int(candidate_hop.get("entry_ts", 0))
    candidate_exit_ts = int(candidate_hop.get("exit_ts", 0))
    candidate_call_depth = int(candidate_hop.get("call_depth", 0))
    if candidate_entry_ts <= 0 or candidate_call_depth <= 0:
        return False
    return any(
        ancestor_hop is not candidate_hop
        and int(ancestor_hop.get("tid", 0)) == int(candidate_hop.get("tid", 0))
        and int(ancestor_hop.get("call_depth", 0)) < candidate_call_depth
        and 0 < int(ancestor_hop.get("entry_ts", 0)) <= candidate_entry_ts
        and int(ancestor_hop.get("exit_ts", 0)) >= candidate_exit_ts
        for ancestor_hop in pool
    )
