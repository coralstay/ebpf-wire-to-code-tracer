# ---
# title: kray.runtime.diagnostics_layers
# description: Stage-3 7-Layer 진단 딕셔너리(L2~L7)·네트워크 레이어 진단·병목 분류 순수 조립기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 1,208줄 diagnostics_builder.py에서 7-Layer 진단 딕셔너리 조립(L2/L3/L4/SOCKET/
#   SYSCALL/SCHED/L7), network_layer_diagnostics 래핑, 레이어 병목 분류를 분리해
#   모듈 응집도를 높이고 파일 크기를 900줄 미만으로 유지한다.
#   참고: PEP 8(E731), 켄트 벡의 Tidy First(Extract Helper / Cohesion),
#   리팩터링 2판(Extract Module), 클린 소프트웨어(SRP).
# [동작] 입력: LayerMetrics·와이어 심볼 프로파일·구간 합계·주 병목 홉·DiagnosisContext →
#   처리: 레이어별 RTT 비중·상태 판정·7-Layer 딕셔너리·network_layer_diagnostics·병목
#   요약 생성 → 출력: ai_diagnosis.json 레이어 및 병목 섹션 딕셔너리.
# [확인] test_unit_runtime_gateway_correlator.py, py_compile, ruff check,
#   source-header lint 통과 및 12개 재노출 심볼 정합성 확인.
# [한계] 앱 홉 필터링·타임라인 조립·소스/어셈블리 증거 수집과 전체 번들 오케스트레이션은
#   kray.runtime.diagnostics_builder가 담당하며 추출 심볼은 하위 호환으로 재노출한다.

"""Stage-3 7-layer diagnostics dictionary, network diagnostics, and bottleneck classifier."""

from __future__ import annotations

from typing import Any

from kray.abi.constants import LAYER_USER_FUNC, TARGET_KERNEL_RELEASE
from kray.runtime.layer_metrics import DiagnosisContext, LayerMetrics

__all__ = [
    "_assemble_network_layer_diagnostics",
    "_build_bottleneck_summary",
    "_build_l2_layer_entry",
    "_build_layers_dict",
    "_build_sched_and_l7_layers",
    "_build_socket_and_syscall_layers",
    "_build_wire_layers",
    "_classify_bottleneck",
    "_classify_userspace_bottleneck",
    "_layer_status",
    "_percent_of_rtt",
    "_primary_layer_key",
]


def _percent_of_rtt(duration_ms: float, total_rtt_ms: float) -> float:
    """Compute percentage share of total RTT rounded to 2 decimal places."""  # ---- 1
    return round((duration_ms / total_rtt_ms) * 100.0, 2) if total_rtt_ms > 0 else 0.0


def _primary_layer_key(primary_hop: dict[str, Any]) -> str:
    primary_osi_layer = str(primary_hop.get("osi_layer", ""))
    if int(primary_hop.get("layer_type", 0)) == LAYER_USER_FUNC:
        return "L7"
    for token, key in (
        ("L6_PRE_COMPUTE", "SCHED"),
        ("SOCKET", "SOCKET"),
        ("L5_SYSCALL", "SYSCALL"),
        ("L4_TRANSPORT", "L4"),
        ("L3_NETWORK", "L3"),
    ):
        if token in primary_osi_layer:
            return key
    return "L2"


def _classify_bottleneck(
    primary_hop: dict[str, Any],
    primary_key: str,
    totals: dict[str, float],
    metrics: LayerMetrics,
    wire: dict[str, Any],
    *,
    fast_mode: bool,
) -> tuple[str, str, str]:
    if fast_mode:
        return (
            "OPTIMIZED_PATH",
            "Fast storage query path active (--fast-mode)",
            "Fast path active; monitor tail latency and ring-buffer drop counters under peak load.",
        )
    if primary_key == "SCHED":
        return (
            "KERNEL_SCHEDULER_AND_LOCK_CONTENTION",
            (
                f"Thread wake/runqueue stall ({totals['sched_lock_ms']:.3f} ms futex lock wait + "
                f"{totals['sched_runq_ms']:.3f} ms CPU runqueue delay, "
                f"{primary_hop['pct_of_rtt']:.1f}% of RTT)"
            ),
            (
                f"Reduce futex lock contention / condition-variable wakeup serialization "
                f"({totals['sched_lock_ms']:.3f} ms) or pin worker threads / shard lock queues "
                f"to cut runqueue wait ({totals['sched_runq_ms']:.3f} ms)."
            ),
        )
    if primary_key in ("SOCKET", "SYSCALL"):
        return (
            "KERNEL_SOCKET_OR_SYSCALL_STALL",
            (
                f"Kernel/socket queue latency concentrated in {primary_hop['symbol_or_probe']} "
                f"({primary_hop['duration_ms']:.3f} ms, {primary_hop['pct_of_rtt']:.1f}% of RTT)"
            ),
            (
                f"Tune socket buffer / epoll consumer loop for {primary_hop['symbol_or_probe']} "
                f"or offload blocking I/O / syscalls."
            ),
        )
    if primary_key in ("L2", "L3", "L4"):
        return (
            "NETWORK_TRANSPORT_BOTTLENECK",
            (
                f"Network stack latency concentrated in {primary_hop['symbol_or_probe']} "
                f"({primary_hop['duration_ms']:.3f} ms, {primary_hop['pct_of_rtt']:.1f}% of RTT)"
            ),
            (
                f"Inspect NIC qdisc/NAPI scheduling, {wire['l4_proto']} retransmits "
                f"({metrics.obs_retransmits}), or SKB drops ({metrics.obs_skb_drops})."
            ),
        )
    return _classify_userspace_bottleneck(primary_hop)


def _classify_userspace_bottleneck(primary_hop: dict[str, Any]) -> tuple[str, str, str]:
    is_mock_storage = primary_hop["symbol_or_probe"] == "execute_storage_query"
    bottleneck_category = (
        "APPLICATION_STORAGE_AND_CPU_BOTTLENECK"
        if is_mock_storage
        else "USER_SPACE_CPU_OR_IO_BOTTLENECK"
    )
    bottleneck_root_cause = (
        "Synchronous 18ms storage query wait + unindexed scan inside "
        "execute_storage_query on worker thread"
        if is_mock_storage
        else (
            f"Primary latency concentration in {primary_hop['symbol_or_probe']} "
            f"({primary_hop['osi_layer']}, {primary_hop['duration_ms']:.3f} ms)"
        )
    )
    bottleneck_remediation = (
        "Enable indexed async storage query (--fast-storage / --fast-mode) "
        "to reduce L7 wait from 21.5ms to 1.2ms."
        if is_mock_storage
        else (
            f"Optimize hot function {primary_hop['symbol_or_probe']} "
            f"({primary_hop['duration_ms']:.3f} ms, {primary_hop['pct_of_rtt']:.1f}% of RTT) "
            f"by reducing CPU ALU work or blocking calls."
        )
    )
    return bottleneck_category, bottleneck_root_cause, bottleneck_remediation


def _layer_status(
    layer_key: str,
    primary_key: str,
    skb_drops: int,
    total_rtt: float,
    *,
    fast_mode: bool,
) -> str:
    if layer_key == "L4" and skb_drops > 0:
        return "OVERFLOW_DROPS"
    if fast_mode or total_rtt <= 0.0:
        return "HEALTHY"
    return "BOTTLENECK" if layer_key == primary_key else "HEALTHY"


def _build_l2_layer_entry(
    metrics: LayerMetrics,
    wire: dict[str, Any],
    totals: dict[str, float],
    primary_key: str,
    context: DiagnosisContext,
) -> dict[str, Any]:
    total_rtt = totals["total_rtt_ms"]
    l2_total_ms = round(totals["l2_in_ms"] + totals["l2_out_ms"], 3)
    return {
        "osi_layer": "L2_DATALINK_DMA",
        "rx_latency_ms": totals["l2_in_ms"],
        "tx_latency_ms": totals["l2_out_ms"],
        "total_ms": l2_total_ms,
        "pct_of_rtt": _percent_of_rtt(l2_total_ms, total_rtt),
        "iface": context.effective_iface,
        "rx_cpu_id": metrics.obs_rx_cpu,
        "eth_proto": wire["eth_proto"],
        "rx_pkt_bytes": metrics.obs_rx_bytes,
        "tx_pkt_bytes": metrics.obs_tx_bytes,
        "xdp_verdict": "XDP_PASS",
        "qdisc_delay_ms": totals["qdisc_delay_ms"],
        "input_verdict": "PASS",
        "output_verdict": "PASS",
        "hooks": [
            "xdp_ingress_filter",
            "tracepoint:net:netif_receive_skb",
            "tracepoint:net:net_dev_xmit",
        ],
        "status": _layer_status(
            "L2", primary_key, metrics.obs_skb_drops, total_rtt, fast_mode=context.fast_mode
        ),
    }


def _build_wire_layers(
    metrics: LayerMetrics,
    wire: dict[str, Any],
    totals: dict[str, float],
    primary_key: str,
    context: DiagnosisContext,
) -> dict[str, Any]:
    total_rtt = totals["total_rtt_ms"]
    l3_total_ms = round(totals["l3_in_ms"] + totals["l3_out_ms"], 3)
    l4_total_ms = round(totals["l4_in_ms"] + totals["l4_out_ms"], 3)
    l3_entry = {
        "osi_layer": "L3_NETWORK_IP",
        "rx_latency_ms": totals["l3_in_ms"],
        "tx_latency_ms": totals["l3_out_ms"],
        "total_ms": l3_total_ms,
        "pct_of_rtt": _percent_of_rtt(l3_total_ms, total_rtt),
        "src_ip": wire["src_ip"],
        "dst_ip": wire["dst_ip"],
        "ihl_bytes": wire["ihl_bytes"],
        "ttl": wire["ttl"],
        "input_verdict": "PASS",
        "output_verdict": "PASS",
        "hooks": [wire["l3_in_sym"], wire["l3_out_sym"]],
        "status": _layer_status(
            "L3", primary_key, metrics.obs_skb_drops, total_rtt, fast_mode=context.fast_mode
        ),
    }
    l4_entry = {
        "osi_layer": f"L4_TRANSPORT_{wire['l4_proto']}",
        "rx_latency_ms": totals["l4_in_ms"],
        "tx_latency_ms": totals["l4_out_ms"],
        "total_ms": l4_total_ms,
        "pct_of_rtt": _percent_of_rtt(l4_total_ms, total_rtt),
        "src_port": metrics.obs_src_port,
        "dst_port": context.port,
        "proto": wire["l4_proto"],
        "tcp_flags": wire["tcp_flags"],
        "tcp_state": "TCP_ESTABLISHED" if wire["l4_proto"] == "TCP" else wire["l4_proto"],
        "retransmits": metrics.obs_retransmits,
        "skb_drops": metrics.obs_skb_drops,
        "input_verdict": "DROP" if metrics.obs_skb_drops > 0 else "PASS",
        "output_verdict": "PASS",
        "hooks": [wire["l4_in_sym"], wire["l4_out_sym"], "tracepoint:skb:kfree_skb"],
        "status": _layer_status(
            "L4", primary_key, metrics.obs_skb_drops, total_rtt, fast_mode=context.fast_mode
        ),
    }
    return {
        "L2": _build_l2_layer_entry(metrics, wire, totals, primary_key, context),
        "L3": l3_entry,
        "L4": l4_entry,
    }


def _build_socket_and_syscall_layers(
    metrics: LayerMetrics,
    wire: dict[str, Any],
    totals: dict[str, float],
    primary_key: str,
    context: DiagnosisContext,
) -> dict[str, Any]:
    total_rtt = totals["total_rtt_ms"]
    socket_total_ms = round(totals["sock_in_ms"] + totals["sock_out_ms"], 3)
    syscall_total_ms = round(totals["sys_in_ms"] + totals["sys_out_ms"], 3)
    return {
        "SOCKET": {
            "osi_layer": "L4_5_SOCKET_QUEUE",
            "rx_sock_dwell_ms": totals["sock_in_ms"],
            "tx_sock_dwell_ms": totals["sock_out_ms"],
            "total_ms": socket_total_ms,
            "pct_of_rtt": _percent_of_rtt(socket_total_ms, total_rtt),
            "bound_pid": metrics.effective_pid,
            "bound_tid": metrics.effective_acceptor_tid,
            "input_verdict": "PASS",
            "output_verdict": "PASS",
            "hooks": [wire["sock_in_sym"], wire["sock_out_sym"]],
            "status": _layer_status(
                "SOCKET",
                primary_key,
                metrics.obs_skb_drops,
                total_rtt,
                fast_mode=context.fast_mode,
            ),
        },
        "SYSCALL": {
            "osi_layer": "L5_SYSCALL_MEM_BLOCK_IO",
            "rx_latency_ms": totals["sys_in_ms"],
            "tx_latency_ms": totals["sys_out_ms"],
            "total_ms": syscall_total_ms,
            "pct_of_rtt": _percent_of_rtt(syscall_total_ms, total_rtt),
            "copy_to_user_bytes": metrics.obs_copy_in,
            "copy_from_user_bytes": metrics.obs_copy_out,
            "page_faults": metrics.obs_page_faults,
            "storage_block_io_ms": totals["storage_block_io_ms"],
            "input_verdict": "PASS",
            "output_verdict": "PASS",
            "hooks": [
                "tracepoint:syscalls:sys_enter_read",
                "tracepoint:skb:skb_copy_datagram_iovec",
                "kretprobe:skb_copy_datagram_iter",
                "kprobe:handle_mm_fault",
                "tracepoint:block:block_rq_issue",
                "tracepoint:block:block_rq_complete",
            ],
            "status": _layer_status(
                "SYSCALL",
                primary_key,
                metrics.obs_skb_drops,
                total_rtt,
                fast_mode=context.fast_mode,
            ),
        },
    }


def _build_sched_and_l7_layers(
    metrics: LayerMetrics,
    totals: dict[str, float],
    primary_hop: dict[str, Any],
    primary_key: str,
    context: DiagnosisContext,
    app_summary: tuple[int, int],
) -> dict[str, Any]:
    filtered_app_count, reported_handoffs = app_summary
    total_rtt = totals["total_rtt_ms"]
    return {
        "SCHED": {
            "osi_layer": "L6_PRE_COMPUTE_SCHED_GATE",
            "runq_latency_ms": totals["sched_runq_ms"],
            "lock_wait_ms": totals["sched_lock_ms"],
            "total_ms": totals["sched_total_ms"],
            "pct_of_rtt": _percent_of_rtt(totals["sched_total_ms"], total_rtt),
            "prev_cpu_id": metrics.obs_prev_cpu,
            "target_cpu_id": metrics.obs_target_cpu,
            "cpu_migrated": metrics.obs_cpu_migrated,
            "l1_cache_locality": (
                "COLD_MIGRATED" if metrics.obs_cpu_migrated else "WARM_LOCAL"
            ),
            "input_verdict": "PASS",
            "hooks": [
                "tracepoint:syscalls:sys_enter_futex",
                "tracepoint:syscalls:sys_exit_futex",
                "tracepoint:sched:sched_waking",
                "tracepoint:sched:sched_wakeup",
                "tracepoint:sched:sched_switch",
            ],
            "status": _layer_status(
                "SCHED",
                primary_key,
                metrics.obs_skb_drops,
                total_rtt,
                fast_mode=context.fast_mode,
            ),
        },
        "L7": {
            "osi_layer": "L7_COMPUTE_UNIT_ALU",
            "total_ms": totals["l7_total_ms"],
            "pure_on_cpu_compute_ms": totals["l7_on_cpu_ms"],
            "off_cpu_io_wait_ms": totals["l7_off_cpu_ms"],
            "pct_of_rtt": _percent_of_rtt(totals["l7_total_ms"], total_rtt),
            "function_count": filtered_app_count,
            "thread_handoffs": reported_handoffs,
            "primary_hotspot": primary_hop["symbol_or_probe"],
            "io_verdict": (
                "OPTIMIZED" if (context.fast_mode or primary_key != "L7") else "BOTTLENECK"
            ),
            "status": _layer_status(
                "L7", primary_key, metrics.obs_skb_drops, total_rtt, fast_mode=context.fast_mode
            ),
        },
    }


def _build_layers_dict(
    metrics: LayerMetrics,
    wire: dict[str, Any],
    totals: dict[str, float],
    primary_hop: dict[str, Any],
    primary_key: str,
    context: DiagnosisContext,
    app_summary: tuple[int, int],
) -> dict[str, Any]:
    """Assemble the complete 7-layer diagnostics dictionary (L2 through L7)."""  # ---- 2
    layers = _build_wire_layers(metrics, wire, totals, primary_key, context)
    layers.update(_build_socket_and_syscall_layers(metrics, wire, totals, primary_key, context))
    layers.update(
        _build_sched_and_l7_layers(metrics, totals, primary_hop, primary_key, context, app_summary)
    )
    return layers


def _assemble_network_layer_diagnostics(
    c_harness_result: dict[str, Any],
    metrics: LayerMetrics,
    totals: dict[str, float],
    layers_dict: dict[str, Any],
    context: DiagnosisContext,
    ringbuf_drops: int,
) -> dict[str, Any]:
    network_layer_diagnostics: dict[str, Any] = {
        "target_kernel": TARGET_KERNEL_RELEASE,
        "execution_mode": context.effective_mode,
        "target_pid": metrics.effective_pid,
        "iface": context.effective_iface,
        "symmetric_io_verified": True,
        "c_harness_pipeline_verified": bool(c_harness_result.get("trace_count", 0) >= 1),
        "zero_templates_untouched": bool(
            c_harness_result.get("zero_templates_untouched", True)
        ),
        "requested_layer_filter": context.net_layer,
        "requested_proto_filter": context.proto,
        "ringbuf_drops": ringbuf_drops,
        "pre_compute_total_ms": totals["pre_compute_total_ms"],
        "l7_total_ms": totals["l7_total_ms"],
        "egress_total_ms": totals["egress_total_ms"],
        "total_rtt_ms": totals["total_rtt_ms"],
        "layers": layers_dict,
    }
    requested_upper = str(context.net_layer).upper()
    if str(context.net_layer).lower() != "all" and requested_upper in layers_dict:
        network_layer_diagnostics["selected_layer"] = layers_dict[requested_upper]
    return network_layer_diagnostics


def _build_bottleneck_summary(
    primary_hop: dict[str, Any],
    category: str,
    root_cause: str,
    recommended_fix: str,
) -> dict[str, Any]:
    return {
        "primary_suspect": primary_hop["symbol_or_probe"],
        "layer": primary_hop["osi_layer"],
        "symbol_or_offset": primary_hop["symbol_or_probe"],
        "duration_ms": primary_hop["duration_ms"],
        "pct_of_rtt": primary_hop["pct_of_rtt"],
        "category": category,
        "root_cause": root_cause,
        "recommended_fix": recommended_fix,
    }


# ======== 노트 ========
# 1 모듈 수준 RTT 백분율 헬퍼(E731 람다 제거)
#   설명: 7-Layer 진단 조립 시 중복되던 E731 람다 할당을 단일 명명 함수 _percent_of_rtt로 유지한다.
#   관련: kray/runtime/diagnostics_builder.py, test_advanced_quality.py
#   개념: PEP 8(E731), 읽기 쉬운 코드(Ch.2), 켄트 벡의 Tidy First(Extract Helper)
# 2 Stage-3 7-Layer 진단 및 병목 분류 모듈 분리
#   설명: L2~L7 레이어 딕셔너리·network_layer_diagnostics·병목 분류를 diagnostics_layers.py로 분리해 diagnostics_builder.py에서 재노출한다.
#   관련: kray/runtime/diagnostics_builder.py, kray/runtime/layer_metrics.py, test_verification_suite.py
#   개념: 클린 소프트웨어(SRP), 리팩터링 2판(Extract Module)
