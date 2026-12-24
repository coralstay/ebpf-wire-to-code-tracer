# ---
# title: kray.runtime.diagnostics_builder
# description: Stage-3 HopSpec 타임라인·7-Layer 진단 번들·병목 분류 순수 도메인 조립기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-23'
# ---
# [왜] diagnostics_builder.py에서 7-Layer 진단·병목 분류(diagnostics_layers.py), Stage-2 누적기
#   (layer_metrics.py), 홉·타임라인·증거 조립(diagnostics_hops.py)을 분리해 각 모듈의 단일 책임과
#   가독성을 높이고 하위 호환 재노출 계약을 유지한다.
# [동작] 입력: 캡처 결과·BinarySymbolicator·DiagnosisContext → 처리: LayerMetrics 집계,
#   diagnostics_hops 타임라인·증거 조립 및 diagnostics_layers 7-Layer·병목 분류 위임 →
#   출력: ai_diagnosis.json 딕셔너리.
# [확인] test_unit_runtime_gateway_correlator.py, test_verification_suite.py, ruff check 통과.
# [한계] 소스/어셈블리 증거 추출은 BinarySymbolicator, 홉 조립은 diagnostics_hops에 위임한다.

"""Stage-3 timeline, layer summary, and bottleneck diagnosis bundle assembler."""

from __future__ import annotations

from typing import Any

from kray.abi.events import compute_final_drop_count
from kray.runtime.diagnostics_hops import (
    _NET_LAYER_PREFIXES,
    _WIRE_SYMBOL_PROFILES,
    _apply_net_layer_timeline_filter,
    _assemble_hop_specs,
    _build_default_sim_hops,
    _build_egress_hop_specs,
    _build_hop_timeline,
    _build_ingress_hop_specs,
    _build_raw_app_hops,
    _collect_matching_elf_symbols,
    _collect_source_evidence,
    _derive_wire_symbols,
    _extract_hop_disassembly,
    _extract_live_stripped_disassembly,
    _filter_focus_hops,
    _is_extractable_symbol,
    _is_nested_child_hop,
    _make_sim_hop_record,
    _match_focus_symbol_hops,
    _nonempty_value,
    _resolve_handoff_counts,
    _select_primary_hop,
)
from kray.runtime.diagnostics_layers import (
    _assemble_network_layer_diagnostics,
    _build_bottleneck_summary,
    _build_l2_layer_entry,
    _build_layers_dict,
    _build_sched_and_l7_layers,
    _build_socket_and_syscall_layers,
    _build_wire_layers,
    _classify_bottleneck,
    _classify_userspace_bottleneck,
    _layer_status,
    _percent_of_rtt,
    _primary_layer_key,
)
from kray.runtime.layer_metrics import (
    DiagnosisContext,
    HopSpec,
    LayerMetrics,
    aggregate_layer_metrics,
)
from kray.symbolicator.symbolicator import BinarySymbolicator

__all__ = [
    "DiagnosisContext",
    "HopSpec",
    "LayerMetrics",
    "aggregate_layer_metrics",
    "build_diagnosis_bundle",
]

_COMPAT_REEXPORTS = (
    _NET_LAYER_PREFIXES,
    _WIRE_SYMBOL_PROFILES,
    _apply_net_layer_timeline_filter,
    _assemble_hop_specs,
    _assemble_network_layer_diagnostics,
    _build_bottleneck_summary,
    _build_default_sim_hops,
    _build_egress_hop_specs,
    _build_hop_timeline,
    _build_ingress_hop_specs,
    _build_l2_layer_entry,
    _build_layers_dict,
    _build_raw_app_hops,
    _build_sched_and_l7_layers,
    _build_socket_and_syscall_layers,
    _build_wire_layers,
    _classify_bottleneck,
    _classify_userspace_bottleneck,
    _collect_matching_elf_symbols,
    _collect_source_evidence,
    _derive_wire_symbols,
    _extract_hop_disassembly,
    _extract_live_stripped_disassembly,
    _filter_focus_hops,
    _is_extractable_symbol,
    _is_nested_child_hop,
    _layer_status,
    _make_sim_hop_record,
    _match_focus_symbol_hops,
    _nonempty_value,
    _percent_of_rtt,
    _primary_layer_key,
    _resolve_handoff_counts,
    _select_primary_hop,
)


def _compute_totals(
    metrics: LayerMetrics,
    filtered_app_hops: list[dict[str, Any]],
) -> dict[str, float]:
    root_hops = [
        hop for hop in filtered_app_hops if not _is_nested_child_hop(hop, filtered_app_hops)
    ]
    l7_on_cpu_ms = round(sum(hop["on_cpu_ms"] for hop in root_hops), 3)
    l7_io_wait_ms = round(sum(hop["off_cpu_ms"] for hop in root_hops), 3)
    l7_total_ms = round(l7_on_cpu_ms + l7_io_wait_ms, 3)
    l2_in_ms = metrics.to_milliseconds(metrics.l2_in_ns)
    l3_in_ms = metrics.to_milliseconds(metrics.l3_in_ns)
    l4_in_ms = metrics.to_milliseconds(metrics.l4_in_ns)
    sock_in_ms = metrics.to_milliseconds(metrics.sock_in_ns)
    sys_in_ms = metrics.to_milliseconds(metrics.sys_in_ns)
    sched_runq_ms = metrics.to_milliseconds(metrics.sched_runq_ns)
    sched_lock_ms = metrics.to_milliseconds(metrics.sched_lock_ns)
    sched_total_ms = metrics.to_milliseconds(metrics.sched_runq_ns + metrics.sched_lock_ns)
    raw_sys_out_ms = metrics.to_milliseconds(metrics.sys_out_ns)
    app_gap_ms = raw_sys_out_ms if (not filtered_app_hops and raw_sys_out_ms > 0.0) else 0.0
    sys_out_ms = 0.0 if app_gap_ms > 0.0 else raw_sys_out_ms
    l7_total_ms = round(l7_total_ms + app_gap_ms, 3)
    sock_out_ms = metrics.to_milliseconds(metrics.sock_out_ns)
    l4_out_ms = metrics.to_milliseconds(metrics.l4_out_ns)
    l3_out_ms = metrics.to_milliseconds(metrics.l3_out_ns)
    l2_out_ms = metrics.to_milliseconds(metrics.l2_out_ns)
    pre_compute_total_ms = round(
        l2_in_ms + l3_in_ms + l4_in_ms + sock_in_ms + sys_in_ms + sched_total_ms, 3
    )
    egress_total_ms = round(
        sys_out_ms + sock_out_ms + l4_out_ms + l3_out_ms + l2_out_ms, 3
    )
    total_rtt_ms = round(pre_compute_total_ms + l7_total_ms + egress_total_ms, 3)
    return {
        "l2_in_ms": l2_in_ms,
        "l3_in_ms": l3_in_ms,
        "l4_in_ms": l4_in_ms,
        "sock_in_ms": sock_in_ms,
        "sys_in_ms": sys_in_ms,
        "sched_runq_ms": sched_runq_ms,
        "sched_lock_ms": sched_lock_ms,
        "sched_total_ms": sched_total_ms,
        "storage_block_io_ms": metrics.to_milliseconds(metrics.storage_block_io_ns),
        "app_gap_ms": app_gap_ms,
        "sys_out_ms": sys_out_ms,
        "sock_out_ms": sock_out_ms,
        "l4_out_ms": l4_out_ms,
        "l3_out_ms": l3_out_ms,
        "l2_out_ms": l2_out_ms,
        "qdisc_delay_ms": metrics.to_milliseconds(metrics.qdisc_delay_ns),
        "l7_on_cpu_ms": l7_on_cpu_ms,
        "l7_off_cpu_ms": l7_io_wait_ms,
        "l7_total_ms": l7_total_ms,
        "pre_compute_total_ms": pre_compute_total_ms,
        "egress_total_ms": egress_total_ms,
        "total_rtt_ms": total_rtt_ms,
    }


def _coerce_diagnosis_context(
    context: DiagnosisContext | dict[str, Any],
) -> DiagnosisContext:
    if isinstance(context, DiagnosisContext):
        return context
    offset_module_hint = context.get(
        "parsed_offset_module_hint", context.get("parsed_off_mod_hint")
    )
    return DiagnosisContext(
        binary_path=context.get("binary_path"),
        parsed_offset_module_hint=offset_module_hint,
        port=int(context.get("port", 8080)),
        pid=int(context.get("pid", 0)),
        effective_iface=str(context.get("effective_iface", "lo")),
        effective_mode=str(context.get("effective_mode", "simulate")),
        focus_symbol=context.get("focus_symbol"),
        uprobe_offset=context.get("uprobe_offset"),
        simulate_drops=int(context.get("simulate_drops", 0)),
        fast_mode=bool(context.get("fast_mode", False)),
        net_layer=str(context.get("net_layer", "all")),
        proto=str(context.get("proto", "all")),
    )


def _assemble_bundle_payload(
    c_harness_result: dict[str, Any],
    metrics: LayerMetrics,
    totals: dict[str, float],
    filtered_app_hops: list[dict[str, Any]],
    diagnosis_context: DiagnosisContext,
    ringbuf_drops: int,
    bundle_sections: dict[str, Any],
) -> dict[str, Any]:
    default_req_id = 0x9F82A101 if not diagnosis_context.fast_mode else 0x9F82A102
    req_id_int = c_harness_result.get("req_id") or default_req_id
    return {
        "req_id": f"0x{int(req_id_int):08x}",
        "target_pid": metrics.effective_pid,
        "mode": diagnosis_context.effective_mode,
        "iface": diagnosis_context.effective_iface,
        "l2_in_ms": totals["l2_in_ms"],
        "sock_out_ms": totals["sock_out_ms"],
        "qdisc_delay_ms": totals["qdisc_delay_ms"],
        "total_rtt_ms": totals["total_rtt_ms"],
        "drop_count": ringbuf_drops,
        "app_hops": [
            {
                "hop": hop["symbol_or_probe"],
                "tgid": metrics.effective_pid,
                "tid": hop["tid"],
                "parent_tid": hop["parent_tid"],
                "duration_ms": hop["duration_ms"],
            }
            for hop in filtered_app_hops
        ],
        **bundle_sections,
    }


def build_diagnosis_bundle(
    c_harness_result: dict[str, Any],
    symbolicator: BinarySymbolicator,
    context: DiagnosisContext | dict[str, Any],
) -> dict[str, Any]:
    """Assemble the complete ai_diagnosis.json dictionary from capture results."""  # ---- 1
    diagnosis_context = _coerce_diagnosis_context(context)
    metrics = aggregate_layer_metrics(
        c_harness_result, diagnosis_context.pid, diagnosis_context.port,
        diagnosis_context.effective_mode,
    )
    raw_app_hops, stripped_evidence_map = _build_raw_app_hops(
        c_harness_result, metrics, symbolicator, diagnosis_context
    )
    filtered_app_hops = _filter_focus_hops(
        raw_app_hops, symbolicator, diagnosis_context.focus_symbol,
        diagnosis_context.uprobe_offset, diagnosis_context.effective_mode,
    )
    totals = _compute_totals(metrics, filtered_app_hops)
    wire = _derive_wire_symbols(
        c_harness_result.get("observed_net") or {}, diagnosis_context.effective_mode
    )
    hop_timeline, primary_hop, reported_handoffs = _build_hop_timeline(
        metrics, wire, filtered_app_hops, totals, diagnosis_context
    )
    primary_key = _primary_layer_key(primary_hop)
    ringbuf_drops = compute_final_drop_count(
        metrics.obs_ringbuf_drops,
        simulate_drops=int(diagnosis_context.simulate_drops),
    )
    layers_dict = _build_layers_dict(
        metrics, wire, totals, primary_hop, primary_key, diagnosis_context,
        (len(filtered_app_hops), reported_handoffs),
    )
    network_layer_diagnostics = _assemble_network_layer_diagnostics(
        c_harness_result, metrics, totals, layers_dict, diagnosis_context, ringbuf_drops
    )
    bottleneck_category, bottleneck_root_cause, bottleneck_remediation = _classify_bottleneck(
        primary_hop, primary_key, totals, metrics, wire, fast_mode=diagnosis_context.fast_mode
    )
    bundle_sections = {
        "bottleneck_summary": _build_bottleneck_summary(
            primary_hop, bottleneck_category, bottleneck_root_cause, bottleneck_remediation
        ),
        "hop_timeline": hop_timeline,
        "source_code_evidence": _collect_source_evidence(
            symbolicator, filtered_app_hops, primary_hop,
            diagnosis_context.effective_mode, diagnosis_context.binary_path,
        ),
        "stripped_assembly_evidence": stripped_evidence_map,
        "network_layer_diagnostics": network_layer_diagnostics,
    }
    return _assemble_bundle_payload(
        c_harness_result, metrics, totals, filtered_app_hops,
        diagnosis_context, ringbuf_drops, bundle_sections,
    )


# ======== 노트 ========
# 1 Stage-2/Stage-3 및 7-Layer 경계 분리와 하위 호환 재노출
#   설명: Stage-2 누적기(layer_metrics.py), 홉·타임라인(diagnostics_hops.py), 7-Layer 진단·병목 분류(diagnostics_layers.py)를 분리하되 기존 공개·내부 심볼을 동일하게 재노출한다.
#   관련: kray/runtime/diagnostics_hops.py, kray/runtime/diagnostics_layers.py, kray/runtime/layer_metrics.py
#   개념: 클린 소프트웨어(SRP), 리팩터링 2판(Extract Module)
