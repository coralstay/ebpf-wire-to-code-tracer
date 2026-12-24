# ---
# title: kray.runtime.diagnostics_timeline
# description: Stage-3 와이어 심볼 파생·L2~L7 HopSpec 타임라인 조립·주 병목 선택 및 소스 증거 수집
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] diagnostics_hops.py(543줄)에서 와이어 심볼 매핑·L2~L7 HopSpec 타임라인 조립·소스 증거
#   수집을 분리해 앱 홉 추출·포커스 필터링과 타임라인 빌더의 책임을 명확히 구분한다.
# [동작] 입력: LayerMetrics, 필터링된 앱 홉, 총합 dict, DiagnosisContext → 처리: 와이어 심볼 파생,
#   Ingress/Sched/L7/Egress HopSpec 조립 및 주 병목 선택, 소스 증거 추출 → 출력: 타임라인·주 병목·증거.
# [확인] test_unit_runtime_gateway_correlator.py, test_verification_suite.py, ruff check 통과.
# [한계] 앱 홉 추출과 포커스 필터링은 kray.runtime.diagnostics_hops에 위임한다.

"""Stage-3 wire-symbol mapping, HopSpec timeline assembly, and source evidence helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from kray.abi.constants import (
    FLAG_NONE,
    FLAG_SKB_DROP,
    FLAG_TCP_ACK,
    FLAG_TCP_PSH,
    FLAG_THREAD_HANDOFF,
    LAYER_EGRESS_NIC,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_EXIT,
    LAYER_USER_FUNC,
)
from kray.runtime.layer_metrics import DiagnosisContext, HopSpec, LayerMetrics
from kray.symbolicator.symbolicator import BinarySymbolicator

_NET_LAYER_PREFIXES: dict[str, tuple[str, ...]] = {
    "l2": ("L2_DATALINK",),
    "l3": ("L3_NETWORK_IP",),
    "l4": ("L4_TRANSPORT",),
    "socket": ("L4_5_SOCKET_QUEUE",),
    "syscall": ("L5_SYSCALL_MEM",),
    "sched": ("L6_PRE_COMPUTE_GATE",),
    "l7": ("L7_COMPUTE_ALU", "L7_APP_PROCESSING_GAP"),
}

_WIRE_SYMBOL_PROFILES: dict[tuple[str, bool], dict[str, Any]] = {
    ("UDP", False): {
        "l3_in_sym": "kprobe:ip_rcv",
        "l3_out_sym": "kprobe:ip_output",
        "l3_mod": "kernel:ipv4",
        "l4_in_sym": "kprobe:udp_rcv",
        "l4_out_sym": "kprobe:udp_sendmsg",
        "l4_mod": "kernel:udp",
        "sock_in_sym": "kprobe/kretprobe:udp_recvmsg",
        "sock_out_sym": "kprobe:udp_sendmsg",
        "net_fl": FLAG_NONE,
    },
    ("UDP", True): {
        "l3_in_sym": "kprobe:ipv6_rcv",
        "l3_out_sym": "kprobe:ip6_output",
        "l3_mod": "kernel:ipv6",
        "l4_in_sym": "kprobe:udpv6_rcv",
        "l4_out_sym": "kprobe:udpv6_sendmsg",
        "l4_mod": "kernel:udp",
        "sock_in_sym": "kprobe/kretprobe:udpv6_recvmsg",
        "sock_out_sym": "kprobe:udpv6_sendmsg",
        "net_fl": FLAG_NONE,
    },
    ("TCP", False): {
        "l3_in_sym": "kprobe:ip_rcv",
        "l3_out_sym": "kprobe:ip_output",
        "l3_mod": "kernel:ipv4",
        "l4_in_sym": "kprobe:tcp_v4_rcv",
        "l4_out_sym": "kprobe:__tcp_transmit_skb",
        "l4_mod": "kernel:tcp",
        "sock_in_sym": "kprobe/kretprobe:tcp_recvmsg",
        "sock_out_sym": "kprobe:tcp_sendmsg",
        "net_fl": FLAG_TCP_PSH | FLAG_TCP_ACK,
    },
    ("TCP", True): {
        "l3_in_sym": "kprobe:ipv6_rcv",
        "l3_out_sym": "kprobe:ip6_output",
        "l3_mod": "kernel:ipv6",
        "l4_in_sym": "kprobe:tcp_v6_rcv",
        "l4_out_sym": "kprobe:__tcp_transmit_skb",
        "l4_mod": "kernel:tcp",
        "sock_in_sym": "kprobe/kretprobe:tcp_recvmsg",
        "sock_out_sym": "kprobe:tcp_sendmsg",
        "net_fl": FLAG_TCP_PSH | FLAG_TCP_ACK,
    },
}


def _nonempty_value(mapping: dict[str, Any], key: str, fallback: Any) -> Any:
    value = mapping.get(key)
    return value if value else fallback


def _derive_wire_symbols(obs_net: dict[str, Any], effective_mode: str) -> dict[str, Any]:
    default_ip = "0.0.0.0" if effective_mode == "live" else "127.0.0.1"
    src_ip = str(_nonempty_value(obs_net, "src_ip", default_ip))
    dst_ip = str(_nonempty_value(obs_net, "dst_ip", default_ip))
    is_src_v6 = ":" in src_ip
    default_eth = "0x86DD (IPv6)" if is_src_v6 else "0x0800 (IPv4)"
    eth_proto = str(_nonempty_value(obs_net, "eth_proto", default_eth))
    ihl_bytes = int(_nonempty_value(obs_net, "ihl_bytes", 40 if is_src_v6 else 20))
    ttl = int(_nonempty_value(obs_net, "ttl", 64))
    raw_proto = str(_nonempty_value(obs_net, "proto", "TCP")).upper()
    l4_proto = "TCP" if raw_proto == "HTTP" else raw_proto
    default_flags = ["PSH", "ACK"] if l4_proto == "TCP" else []
    tcp_flags = _nonempty_value(obs_net, "tcp_flags", default_flags)
    is_ipv6 = ("IPv6" in eth_proto) or is_src_v6
    profile = _WIRE_SYMBOL_PROFILES[("UDP" if l4_proto == "UDP" else "TCP", is_ipv6)]
    return {
        "src_ip": src_ip, "dst_ip": dst_ip, "eth_proto": eth_proto,
        "ihl_bytes": ihl_bytes, "ttl": ttl, "l4_proto": l4_proto,
        "tcp_flags": tcp_flags, **profile,
    }


def _resolve_handoff_counts(
    metrics: LayerMetrics, filtered_app_hops: list[dict[str, Any]], effective_mode: str
) -> tuple[bool, int]:
    has_handoff = bool(
        metrics.obs_handoff_pairs
        or metrics.effective_worker_tid != metrics.effective_acceptor_tid
        or any(
            int(hop.get("parent_tid", 0)) > 0
            and int(hop.get("tid", 0)) != int(hop.get("parent_tid", 0))
            for hop in filtered_app_hops
        )
    )
    reported = (
        len(metrics.obs_handoff_pairs)
        if (metrics.obs_handoff_pairs or not has_handoff or effective_mode == "live")
        else 1
    )
    if has_handoff and reported == 0:
        reported = 1
    return has_handoff, reported


def _build_ingress_hop_specs(
    metrics: LayerMetrics, wire: dict[str, Any], totals: dict[str, float], effective_iface: str
) -> list[HopSpec]:
    acceptor_tid = metrics.effective_acceptor_tid
    net_flags = wire["net_fl"]
    return [
        HopSpec(LAYER_INGRESS_NIC, "L2_DATALINK", "xdp_ingress_filter", f"kernel:{effective_iface}", 0, 0,
                totals["l2_in_ms"], totals["l2_in_ms"], 0, stripped=False, flags=net_flags),
        HopSpec(LAYER_KERNEL_NET, "L3_NETWORK_IP", wire["l3_in_sym"], wire["l3_mod"], 0, 0,
                totals["l3_in_ms"], totals["l3_in_ms"], 0, stripped=False, flags=net_flags),
        HopSpec(LAYER_KERNEL_NET, f"L4_TRANSPORT_{wire['l4_proto']}", wire["l4_in_sym"], wire["l4_mod"], 0, 0,
                totals["l4_in_ms"], totals["l4_in_ms"], 0, stripped=False, flags=net_flags),
        HopSpec(LAYER_USER_ENTRY, "L4_5_SOCKET_QUEUE", wire["sock_in_sym"], "kernel:socket", acceptor_tid, 0,
                totals["sock_in_ms"], totals["sock_in_ms"], 0, stripped=False, flags=FLAG_NONE),
        HopSpec(LAYER_USER_ENTRY, "L5_SYSCALL_MEM", "skb_copy_datagram_iovec+kretprobe", "kernel:mm_skb", acceptor_tid, 0,
                totals["sys_in_ms"], totals["sys_in_ms"], 0, stripped=False, flags=FLAG_NONE),
    ]


def _build_egress_hop_specs(
    metrics: LayerMetrics, wire: dict[str, Any], totals: dict[str, float], effective_iface: str, sched_parent: int
) -> list[HopSpec]:
    worker_tid = metrics.effective_worker_tid
    net_flags = wire["net_fl"]
    return [
        HopSpec(LAYER_USER_EXIT, "L4_5_SOCKET_QUEUE", wire["sock_out_sym"], "kernel:socket", worker_tid, sched_parent,
                totals["sock_out_ms"], totals["sock_out_ms"], 0, stripped=False, flags=FLAG_NONE),
        HopSpec(LAYER_EGRESS_NIC, f"L4_TRANSPORT_{wire['l4_proto']}", wire["l4_out_sym"], wire["l4_mod"], worker_tid, 0,
                totals["l4_out_ms"], totals["l4_out_ms"], 0, stripped=False, flags=net_flags),
        HopSpec(LAYER_EGRESS_NIC, "L3_NETWORK_IP", wire["l3_out_sym"], wire["l3_mod"], worker_tid, 0,
                totals["l3_out_ms"], totals["l3_out_ms"], 0, stripped=False, flags=net_flags),
        HopSpec(LAYER_EGRESS_NIC, "L2_DATALINK", "tracepoint:net:net_dev_xmit", f"kernel:{effective_iface}", worker_tid, 0,
                totals["l2_out_ms"], totals["l2_out_ms"], 0, stripped=False, flags=net_flags),
    ]


def _assemble_hop_specs(
    metrics: LayerMetrics,
    wire: dict[str, Any],
    filtered_app_hops: list[dict[str, Any]],
    totals: dict[str, float],
    context: DiagnosisContext,
    *,
    has_handoff: bool,
) -> list[HopSpec]:
    sched_flag = FLAG_THREAD_HANDOFF if has_handoff else FLAG_NONE
    sched_parent = metrics.effective_acceptor_tid if has_handoff else 0
    sched_spec = HopSpec(
        LAYER_USER_ENTRY, "L6_PRE_COMPUTE_GATE", "sched_waking+sched_wakeup+sched_switch",
        "kernel:sched", metrics.effective_worker_tid, sched_parent,
        totals["sched_total_ms"], totals["sched_total_ms"], 0, stripped=False, flags=sched_flag,
    )
    specs = _build_ingress_hop_specs(metrics, wire, totals, context.effective_iface)
    show_sched_gate = metrics.obs_sched_gate_seen or context.effective_mode != "live"
    gate_inserted = False
    for app_hop in filtered_app_hops:
        hop_tid = int(app_hop.get("tid", metrics.effective_acceptor_tid))
        if show_sched_gate and not gate_inserted and hop_tid != metrics.effective_acceptor_tid:
            specs.append(sched_spec)
            gate_inserted = True
        specs.append(
            HopSpec(
                LAYER_USER_FUNC, "L7_COMPUTE_ALU", app_hop["symbol_or_probe"], app_hop["module"],
                app_hop["tid"], app_hop["parent_tid"], app_hop["duration_ms"],
                app_hop.get("self_duration_ms", app_hop["duration_ms"]),
                int(app_hop.get("call_depth", 0)), app_hop["stripped"], app_hop["flags"],
            )
        )
    if show_sched_gate and not gate_inserted:
        specs.append(sched_spec)
    if not filtered_app_hops and totals.get("app_gap_ms", 0.0) > 0.0:
        specs.append(
            HopSpec(
                LAYER_USER_FUNC, "L7_APP_PROCESSING_GAP", "app_processing_gap(recv->send)",
                "userspace:app_gap", metrics.effective_worker_tid, sched_parent,
                totals["app_gap_ms"], totals["app_gap_ms"], 0, stripped=False, flags=FLAG_NONE,
            )
        )
    specs.extend(_build_egress_hop_specs(metrics, wire, totals, context.effective_iface, sched_parent))
    return specs


def _build_hop_timeline(
    metrics: LayerMetrics,
    wire: dict[str, Any],
    filtered_app_hops: list[dict[str, Any]],
    totals: dict[str, float],
    context: DiagnosisContext,
) -> tuple[list[dict[str, Any]], dict[str, Any], int]:
    has_handoff, reported_handoffs = _resolve_handoff_counts(
        metrics, filtered_app_hops, context.effective_mode
    )
    all_specs = _assemble_hop_specs(
        metrics, wire, filtered_app_hops, totals, context, has_handoff=has_handoff
    )
    total_rtt_ms = totals["total_rtt_ms"]
    timeline = [
        hop_spec.to_timeline_dict(hop_index, total_rtt_ms)
        for hop_index, hop_spec in enumerate(all_specs, start=1)
    ]
    primary = _select_primary_hop(timeline, metrics.obs_skb_drops, filtered_app_hops)
    timeline = _apply_net_layer_timeline_filter(timeline, context.net_layer)
    return timeline, primary, reported_handoffs


def _select_primary_hop(
    timeline: list[dict[str, Any]], skb_drops: int, filtered_app_hops: list[dict[str, Any]]
) -> dict[str, Any]:
    primary = max(
        timeline,
        key=lambda hop: (
            hop.get("self_duration_ms", hop["duration_ms"]),
            hop.get("user_call_depth", 0),
            hop["duration_ms"],
        ),
    )
    low_duration = float(primary.get("duration_ms", 0.0)) <= 0.0 or (
        not filtered_app_hops and float(primary.get("duration_ms", 0.0)) < 1.0
    )
    if skb_drops > 0 and low_duration:
        l4_hop = next(
            (
                hop for hop in timeline
                if int(hop.get("layer_type", 0)) == LAYER_KERNEL_NET
                and "L4_TRANSPORT" in str(hop.get("osi_layer", ""))
            ),
            None,
        )
        if l4_hop is not None:
            l4_hop["flags"] = int(l4_hop.get("flags", 0)) | FLAG_SKB_DROP
            return l4_hop
    return primary


def _apply_net_layer_timeline_filter(
    timeline: list[dict[str, Any]], net_layer: str
) -> list[dict[str, Any]]:
    prefixes = _NET_LAYER_PREFIXES.get(str(net_layer).lower(), ())
    if not prefixes:
        return timeline
    filtered = [
        hop for hop in timeline
        if any(str(hop.get("osi_layer", "")).startswith(prefix) for prefix in prefixes)
    ]
    if not filtered:
        return timeline
    for hop_index, hop in enumerate(filtered, start=1):
        hop["hop_index"] = hop_index
    return filtered


def _is_extractable_symbol(hop: dict[str, Any], evidence: dict[str, Any]) -> bool:
    symbol_name = hop["symbol_or_probe"]
    return (
        hop.get("module") != "userspace:app_gap"
        and not hop.get("stripped", False)
        and "+0x" not in symbol_name
        and symbol_name not in evidence
    )


def _collect_source_evidence(
    symbolicator: BinarySymbolicator,
    filtered_app_hops: list[dict[str, Any]],
    primary_hop: dict[str, Any],
    effective_mode: str,
    binary_path: str | None,
) -> dict[str, Any]:
    evidence: dict[str, Any] = {}
    if effective_mode != "live" and (not binary_path or Path(binary_path).name == "mock_server"):
        evidence["execute_storage_query"] = symbolicator.extract_cpp_source_evidence(
            "execute_storage_query"
        )
    else:
        for app_hop in filtered_app_hops:
            if _is_extractable_symbol(app_hop, evidence):
                symbol_name = app_hop["symbol_or_probe"]
                evidence[symbol_name] = symbolicator.extract_cpp_source_evidence(symbol_name)
    if primary_hop["layer_type"] == LAYER_USER_FUNC and _is_extractable_symbol(primary_hop, evidence):
        primary_symbol = primary_hop["symbol_or_probe"]
        evidence[primary_symbol] = symbolicator.extract_cpp_source_evidence(primary_symbol)
    return evidence
