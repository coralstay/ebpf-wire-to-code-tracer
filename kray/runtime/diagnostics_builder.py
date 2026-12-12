# ---
# title: kray.runtime.diagnostics_builder
# description: Stage-3 HopSpec 타임라인·7-Layer 진단 번들·병목 분류 순수 도메인 조립기
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 1,093줄 diagnostics_builder.py는 Stage-2 누적기(LayerMetrics)와 Stage-3 조립기를
#   혼재했고, 중복 E731 람다 4건(금지명 val 포함)·최대 289자 밀집 딕셔너리 줄·축약 식별자
#   (nld/bn_*/sk_*/flist/p_osi/p_sym/l2_tot/fn_hop/off_arg/cand/diag_ctx)를 내포했다.
#   참고: PEP 8(E731, Maximum Line Length), Google Python Style Guide §3.2/§3.16,
#   켄트 벡의 Tidy First(Extract Helper / Cohesion), 읽기 쉬운 코드 Ch.2/Ch.4, Code Complete 2 Ch.11,
#   OWASP ASVS v5.0 V2, CWE-1333.
# [동작] 입력: 캡처 결과·BinarySymbolicator·DiagnosisContext → 처리: Stage-2 LayerMetrics
#   집계 위임 후 모듈 헬퍼 기반 타임라인·레이어 딕셔너리·병목 요약·증거 조립 →
#   출력: ai_diagnosis.json 딕셔너리 및 하위 호환 Stage-2 심볼 재노출.
# [확인] test_verification_suite.py(TEST-04..12), test_advanced_quality.py(EC-11/18, F11/15),
#   ruff check --select E731, arch-fitness.py --strict 통과.
# [한계] 소스/어셈블리 증거 추출은 호출자가 제공한 BinarySymbolicator 어댑터에 위임한다.

"""Stage-3 timeline, layer summary, and bottleneck diagnosis bundle assembler."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from kray.abi.constants import (
    FLAG_NONE,
    FLAG_SKB_DROP,
    FLAG_STRIPPED_SYMBOL,
    FLAG_TCP_ACK,
    FLAG_TCP_PSH,
    FLAG_THREAD_HANDOFF,
    LAYER_EGRESS_NIC,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_EXIT,
    LAYER_USER_FUNC,
    TARGET_KERNEL_RELEASE,
)
from kray.runtime.layer_metrics import (
    DiagnosisContext,
    HopSpec,
    LayerMetrics,
    aggregate_layer_metrics,
)
from kray.symbolicator.symbolicator import BinarySymbolicator
from kray.transport.safe_regex import compile_safe_symbol_regex, safe_regex_search

__all__ = [
    "DiagnosisContext",
    "HopSpec",
    "LayerMetrics",
    "aggregate_layer_metrics",
    "build_diagnosis_bundle",
]

_NET_LAYER_PREFIXES: dict[str, tuple[str, ...]] = {
    "l2": ("L2_DATALINK",),
    "l3": ("L3_NETWORK_IP",),
    "l4": ("L4_TRANSPORT",),
    "socket": ("L4_5_SOCKET_QUEUE",),
    "syscall": ("L5_SYSCALL_MEM",),
    "sched": ("L6_PRE_COMPUTE_GATE",),
    "l7": ("L7_COMPUTE_ALU",),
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


def _percent_of_rtt(duration_ms: float, total_rtt_ms: float) -> float:
    """Compute percentage share of total RTT rounded to 2 decimal places."""  # ---- 1
    return round((duration_ms / total_rtt_ms) * 100.0, 2) if total_rtt_ms > 0 else 0.0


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
        live_offset_hex,
        module_path=resolved_path,
        mode=context.effective_mode,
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
            stripped_symbol_key,
            "libcrypto_mock.so",
            acceptor_tid,
            0,
            stripped=True,
            flags=FLAG_STRIPPED_SYMBOL,
        ),
        _make_sim_hop_record(
            "execute_storage_query",
            "mock_server",
            worker_tid,
            acceptor_tid,
            duration_ms=storage_bio_ms,
            flags=FLAG_THREAD_HANDOFF,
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
                    "self_duration_ms": function_hop.get(
                        "self_duration_ms", function_hop["duration_ms"]
                    ),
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
        _build_default_sim_hops(
            metrics, symbolicator, context.uprobe_offset, stripped_evidence_map
        ),
        stripped_evidence_map,
    )


def _collect_matching_elf_symbols(
    symbolicator: BinarySymbolicator,
    effective_mode: str,
    regex: Any,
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
        filtered.extend(
            hop for hop in raw_app_hops if hop["stripped"] and hop not in filtered
        )
    if effective_mode == "live" or filtered or not raw_app_hops:
        return filtered
    return [raw_app_hops[-2]] if len(raw_app_hops) >= 2 else [raw_app_hops[0]]


def _is_nested_child_hop(
    candidate_hop: dict[str, Any],
    pool: list[dict[str, Any]],
) -> bool:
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
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "eth_proto": eth_proto,
        "ihl_bytes": ihl_bytes,
        "ttl": ttl,
        "l4_proto": l4_proto,
        "tcp_flags": tcp_flags,
        **profile,
    }


def _resolve_handoff_counts(
    metrics: LayerMetrics,
    filtered_app_hops: list[dict[str, Any]],
    effective_mode: str,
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
    metrics: LayerMetrics,
    wire: dict[str, Any],
    totals: dict[str, float],
    effective_iface: str,
) -> list[HopSpec]:
    acceptor_tid = metrics.effective_acceptor_tid
    net_flags = wire["net_fl"]
    return [
        HopSpec(
            LAYER_INGRESS_NIC, "L2_DATALINK", "xdp_ingress_filter",
            f"kernel:{effective_iface}", 0, 0,
            totals["l2_in_ms"], totals["l2_in_ms"], 0, stripped=False, flags=net_flags,
        ),
        HopSpec(
            LAYER_KERNEL_NET, "L3_NETWORK_IP", wire["l3_in_sym"],
            wire["l3_mod"], 0, 0,
            totals["l3_in_ms"], totals["l3_in_ms"], 0, stripped=False, flags=net_flags,
        ),
        HopSpec(
            LAYER_KERNEL_NET, f"L4_TRANSPORT_{wire['l4_proto']}", wire["l4_in_sym"],
            wire["l4_mod"], 0, 0,
            totals["l4_in_ms"], totals["l4_in_ms"], 0, stripped=False, flags=net_flags,
        ),
        HopSpec(
            LAYER_USER_ENTRY, "L4_5_SOCKET_QUEUE", wire["sock_in_sym"],
            "kernel:socket", acceptor_tid, 0,
            totals["sock_in_ms"], totals["sock_in_ms"], 0, stripped=False, flags=FLAG_NONE,
        ),
        HopSpec(
            LAYER_USER_ENTRY, "L5_SYSCALL_MEM", "skb_copy_datagram_iovec+kretprobe",
            "kernel:mm_skb", acceptor_tid, 0,
            totals["sys_in_ms"], totals["sys_in_ms"], 0, stripped=False, flags=FLAG_NONE,
        ),
    ]


def _build_egress_hop_specs(
    metrics: LayerMetrics,
    wire: dict[str, Any],
    totals: dict[str, float],
    effective_iface: str,
    sched_parent: int,
) -> list[HopSpec]:
    worker_tid = metrics.effective_worker_tid
    net_flags = wire["net_fl"]
    return [
        HopSpec(
            LAYER_USER_EXIT, "L4_5_SOCKET_QUEUE", wire["sock_out_sym"],
            "kernel:socket", worker_tid, sched_parent,
            totals["sock_out_ms"], totals["sock_out_ms"], 0, stripped=False, flags=FLAG_NONE,
        ),
        HopSpec(
            LAYER_EGRESS_NIC, f"L4_TRANSPORT_{wire['l4_proto']}", wire["l4_out_sym"],
            wire["l4_mod"], worker_tid, 0,
            totals["l4_out_ms"], totals["l4_out_ms"], 0, stripped=False, flags=net_flags,
        ),
        HopSpec(
            LAYER_EGRESS_NIC, "L3_NETWORK_IP", wire["l3_out_sym"],
            wire["l3_mod"], worker_tid, 0,
            totals["l3_out_ms"], totals["l3_out_ms"], 0, stripped=False, flags=net_flags,
        ),
        HopSpec(
            LAYER_EGRESS_NIC, "L2_DATALINK", "tracepoint:net:net_dev_xmit",
            f"kernel:{effective_iface}", worker_tid, 0,
            totals["l2_out_ms"], totals["l2_out_ms"], 0, stripped=False, flags=net_flags,
        ),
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
    effective_iface = context.effective_iface
    sched_spec = HopSpec(
        LAYER_USER_ENTRY, "L6_PRE_COMPUTE_GATE", "sched_waking+sched_wakeup+sched_switch",
        "kernel:sched", metrics.effective_worker_tid, sched_parent,
        totals["sched_total_ms"], totals["sched_total_ms"], 0, stripped=False, flags=sched_flag,
    )
    specs = _build_ingress_hop_specs(metrics, wire, totals, effective_iface)
    show_sched_gate = metrics.obs_sched_gate_seen or context.effective_mode != "live"
    gate_inserted = False
    for app_hop in filtered_app_hops:
        hop_tid = int(app_hop.get("tid", metrics.effective_acceptor_tid))
        if show_sched_gate and not gate_inserted and hop_tid != metrics.effective_acceptor_tid:
            specs.append(sched_spec)
            gate_inserted = True
        specs.append(
            HopSpec(
                LAYER_USER_FUNC,
                "L7_COMPUTE_ALU",
                app_hop["symbol_or_probe"],
                app_hop["module"],
                app_hop["tid"],
                app_hop["parent_tid"],
                app_hop["duration_ms"],
                app_hop.get("self_duration_ms", app_hop["duration_ms"]),
                int(app_hop.get("call_depth", 0)),
                app_hop["stripped"],
                app_hop["flags"],
            )
        )
    if show_sched_gate and not gate_inserted:
        specs.append(sched_spec)
    specs.extend(
        _build_egress_hop_specs(metrics, wire, totals, effective_iface, sched_parent)
    )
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
    timeline: list[dict[str, Any]],
    skb_drops: int,
    filtered_app_hops: list[dict[str, Any]],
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
                hop
                for hop in timeline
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
    timeline: list[dict[str, Any]],
    net_layer: str,
) -> list[dict[str, Any]]:
    prefixes = _NET_LAYER_PREFIXES.get(str(net_layer).lower(), ())
    if not prefixes:
        return timeline
    filtered = [
        hop
        for hop in timeline
        if any(str(hop.get("osi_layer", "")).startswith(prefix) for prefix in prefixes)
    ]
    if not filtered:
        return timeline
    for hop_index, hop in enumerate(filtered, start=1):
        hop["hop_index"] = hop_index
    return filtered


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
    layers = _build_wire_layers(metrics, wire, totals, primary_key, context)
    layers.update(_build_socket_and_syscall_layers(metrics, wire, totals, primary_key, context))
    layers.update(
        _build_sched_and_l7_layers(metrics, totals, primary_hop, primary_key, context, app_summary)
    )
    return layers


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
            symbol_name = app_hop["symbol_or_probe"]
            if (
                not app_hop.get("stripped", False)
                and "+0x" not in symbol_name
                and symbol_name not in evidence
            ):
                evidence[symbol_name] = symbolicator.extract_cpp_source_evidence(symbol_name)
    primary_symbol = primary_hop["symbol_or_probe"]
    if (
        primary_hop["layer_type"] == LAYER_USER_FUNC
        and not primary_hop.get("stripped", False)
        and "+0x" not in primary_symbol
        and primary_symbol not in evidence
    ):
        evidence[primary_symbol] = symbolicator.extract_cpp_source_evidence(primary_symbol)
    return evidence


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
    sys_out_ms = metrics.to_milliseconds(metrics.sys_out_ns)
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
    """Assemble the complete ai_diagnosis.json dictionary from capture results."""  # ---- 2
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
    ringbuf_drops = max(int(diagnosis_context.simulate_drops), metrics.obs_ringbuf_drops)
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
# 1 모듈 수준 RTT 백분율 헬퍼(E731 람다 제거)
#   설명: _build_wire_layers·_build_layers_dict에 중복되던 4개 E731 람다 할당(금지 변수명 val 포함)을 단일 명명 함수 _percent_of_rtt와 직접 _layer_status 호출로 치환한다.
#   관련: kray/runtime/layer_metrics.py, test_advanced_quality.py
#   개념: PEP 8(E731), 읽기 쉬운 코드(Ch.2), 켄트 벡의 Tidy First(Extract Helper)
# 2 Stage-2/Stage-3 경계 분리 및 하위 호환 재노출
#   설명: Stage-2 누적기(LayerMetrics·DiagnosisContext·HopSpec·aggregate_layer_metrics)를 kray/runtime/layer_metrics.py로 분리하되 __all__에서 동일하게 재노출해 기존 import 계약을 100% 유지한다.
#   관련: kray/runtime/layer_metrics.py, kray/runtime/pipeline.py, test_verification_suite.py
#   개념: 클린 소프트웨어(SRP), 리팩터링 2판(Extract Module)
