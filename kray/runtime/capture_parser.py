# ---
# title: kray.runtime.capture_parser
# description: 라이브 JSONL 이벤트 파싱·와이어 네트워크 메타데이터 요약 및 프로토콜 필터 순수 도메인 모듈
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 live_capture.py(21 imports, 769L)에서 순수 JSONL 파싱·네트워크 요약·필터 책임을
#   분리해 FF-06(imports<=15)과 FF-03(CC<=12)을 준수하고, RequestCorrelator._coerce_event 비공개
#   호출을 L0 공개 함수 coerce_event로 치환한다.
#   참고: Neal Ford Fitness Functions(FF-03/05/06), 리팩터링 2판(Extract Module), 오브젝트(캡슐화).
# [동작] 입력: tracer_daemon JSONL stdout 문자열 및 상관된 KrayEvent 리스트 → 처리: 손상 라인
#   복원 파싱(EC-22), 계층 게이트 TCP 플래그 추출(EC-10), 프로토콜 필터링 → 출력: 구조화 요약 dict.
# [확인] test_advanced_quality.py(EC-10/FI-03) 및 arch-fitness.py --strict 통과.
# [한계] 입력 JSONL은 한 줄당 하나의 JSON 객체를 전제하며 비-JSON 배너 줄은 건너뛴다.

"""Pure JSONL event parser, wire metadata summarizer, and protocol filter for live capture."""

from __future__ import annotations

import json
from typing import Any

from kray.abi.constants import (
    LAYER_EGRESS_NIC,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_EXIT,
    OSI_L3_IP,
    OSI_L4_TCP,
)
from kray.abi.events import KrayEvent, coerce_event
from kray.abi.metadata_decoder import decode_event_metadata, extract_tcp_wire_flags

__all__ = [
    "build_observed_network_summary",
    "filter_live_proto",
    "parse_live_jsonl_events",
    "parse_live_jsonl_stream",
    "parse_live_packet_samples",
]

_LAYER_PRIORITY = {
    LAYER_KERNEL_NET: 0,
    LAYER_INGRESS_NIC: 1,
    LAYER_EGRESS_NIC: 2,
    LAYER_USER_ENTRY: 3,
    LAYER_USER_EXIT: 4,
}


def parse_live_jsonl_stream(
    raw_stdout: str,
) -> tuple[list[dict[str, Any]], list[KrayEvent], int, dict[str, Any] | None]:
    """Parse JSONL stream into (event_records, events, malformed_count, kernel_histogram)."""  # ---- 1
    raw_records: list[dict[str, Any]] = []
    events: list[KrayEvent] = []
    malformed_count = 0
    kernel_histogram: dict[str, Any] | None = None
    for raw_line in raw_stdout.splitlines():
        line = raw_line.strip()
        if not (line.startswith("{") and line.endswith("}")):
            continue
        try:
            raw_record = json.loads(line)
            if not isinstance(raw_record, dict):
                malformed_count += 1
                continue
            if raw_record.get("type") == "kernel_histogram":
                kernel_histogram = raw_record
                continue
            if raw_record.get("type") == "packet_sample":
                continue
            event = coerce_event(raw_record)
        except (ValueError, TypeError, KeyError):
            malformed_count += 1
            continue
        raw_records.append(raw_record)
        events.append(event)
    return raw_records, events, malformed_count, kernel_histogram


def parse_live_jsonl_events(raw_stdout: str) -> tuple[list[dict[str, Any]], list[KrayEvent], int]:
    """Parse JSONL event lines safely while skipping malformed lines and non-event summaries."""
    raw_records, events, malformed_count, _ = parse_live_jsonl_stream(raw_stdout)
    return raw_records, events, malformed_count


def parse_live_packet_samples(raw_stdout: str) -> list[dict[str, Any]]:
    """Extract all live type=='packet_sample' records from a tracer_daemon JSONL stream."""
    samples: list[dict[str, Any]] = []
    for raw_line in raw_stdout.splitlines():
        line = raw_line.strip()
        if not (line.startswith("{") and line.endswith("}")):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("type") == "packet_sample":
            samples.append(record)
    return samples


def _apply_network_layer_meta(event: KrayEvent, net_info: dict[str, Any]) -> None:
    meta = decode_event_metadata(event)
    ttl_val = int(meta.get("ttl", 0))
    ihl_val = int(meta.get("ihl_bytes", 0))
    pkt_len = int(meta.get("pkt_len", 0))
    if ttl_val > 0 and net_info["ttl"] == 0:
        net_info["ttl"] = ttl_val
    if ihl_val > 0 and net_info["ihl_bytes"] == 0:
        net_info["ihl_bytes"] = ihl_val
    if int(event.layer_type) == LAYER_EGRESS_NIC and pkt_len > 0:
        net_info["tx_pkt_bytes"] = max(net_info["tx_pkt_bytes"], pkt_len)


def _apply_event_wire_metadata(
    event: KrayEvent,
    net_info: dict[str, Any],
    seen_flags: list[str],
) -> None:
    for label in extract_tcp_wire_flags(event):  # ---- 2
        if label not in seen_flags:
            seen_flags.append(label)
    ltype = int(event.layer_type)
    cdepth = int(event.call_depth)
    if ltype in (LAYER_KERNEL_NET, LAYER_EGRESS_NIC) and cdepth in (OSI_L3_IP, OSI_L4_TCP):
        _apply_network_layer_meta(event, net_info)
    elif ltype == LAYER_INGRESS_NIC:
        pkt_len = int(decode_event_metadata(event).get("pkt_len", 0))
        if pkt_len > 0:
            net_info["rx_pkt_bytes"] = max(net_info["rx_pkt_bytes"], pkt_len)


def _finalize_eth_proto_fields(net_info: dict[str, Any]) -> None:
    if net_info["proto"] == "ARP":
        net_info["eth_proto"] = "0x0806 (ARP)"
    elif ":" in net_info["src_ip"] or ":" in net_info["dst_ip"] or net_info["ihl_bytes"] == 40:
        net_info["eth_proto"] = "0x86DD (IPv6)"
        net_info["ihl_bytes"] = net_info["ihl_bytes"] or 40
    elif net_info["src_ip"] or net_info["dst_ip"]:
        net_info["eth_proto"] = "0x0800 (IPv4)"
        net_info["ihl_bytes"] = net_info["ihl_bytes"] or 20


def _merge_user_stack_field(record: dict[str, Any], net_info: dict[str, Any]) -> None:
    user_stack = record.get("user_stack")
    if not (isinstance(user_stack, list) and user_stack) or "user_stack" in net_info:
        return
    net_info["user_stack"] = user_stack
    if "user_stack_trigger_layer" in record:
        net_info["user_stack_trigger_layer"] = str(record["user_stack_trigger_layer"])
    if "user_stack_trigger_us" in record:
        net_info["user_stack_trigger_us"] = int(record["user_stack_trigger_us"])


def _merge_single_async_record(record: dict[str, Any], net_info: dict[str, Any]) -> None:
    attr_mode = record.get("attribution_mode")
    if isinstance(attr_mode, str) and attr_mode and (
        attr_mode == "MULTIPLEXED_TID" or "attribution_mode" not in net_info
    ):
        net_info["attribution_mode"] = attr_mode
    inflight = record.get("inflight_socks")
    if isinstance(inflight, int) and inflight > 0:
        net_info["inflight_socks"] = max(int(net_info.get("inflight_socks", 0)), inflight)
    _merge_user_stack_field(record, net_info)


def _merge_async_record_metadata(
    ordered_records: list[dict[str, Any]],
    net_info: dict[str, Any],
) -> None:
    """Preserve additive ADR-02 Phase 1 M:N attribution and tail user_stack fields when present."""
    for record in ordered_records:
        _merge_single_async_record(record, net_info)


def build_observed_network_summary(
    req_id_val: int,
    trace_events: list[KrayEvent],
    raw_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarize authoritative wire IP, protocol, TTL, IHL, and TCP flags for a trace."""
    req_hex = f"0x{int(req_id_val):x}".lower()
    matching = [record for record in raw_records if str(record.get("req_id", "")).lower() == req_hex]
    ordered = sorted(
        matching,
        key=lambda record: (
            _LAYER_PRIORITY.get(int(record.get("layer_type", 9)), 9),
            -int(record.get("osi", 0)),
        ),
    )
    net_info: dict[str, Any] = {
        "src_ip": "",
        "dst_ip": "",
        "proto": "",
        "eth_proto": "",
        "ihl_bytes": 0,
        "ttl": 0,
        "tcp_flags": [],
        "tx_pkt_bytes": 0,
        "rx_pkt_bytes": 0,
    }
    for record in ordered:
        src_ip = str(record.get("src_ip", "")).strip()
        dst_ip = str(record.get("dst_ip", "")).strip()
        proto_val = str(record.get("proto", "")).strip().upper()
        if not net_info["src_ip"] and src_ip not in ("", "0.0.0.0", "::"):
            net_info["src_ip"] = src_ip
        if not net_info["dst_ip"] and dst_ip not in ("", "0.0.0.0", "::"):
            net_info["dst_ip"] = dst_ip
        if not net_info["proto"] and proto_val not in ("", "SCHED"):
            net_info["proto"] = proto_val

    seen_flags: list[str] = []
    for event in trace_events:
        _apply_event_wire_metadata(event, net_info, seen_flags)
    net_info["tcp_flags"] = seen_flags
    _finalize_eth_proto_fields(net_info)
    _merge_async_record_metadata(ordered, net_info)
    return net_info


def _matches_proto_filter(record: dict[str, Any], requested_proto: str) -> bool:
    proto_name = str(record.get("proto", "")).upper()
    src_ip = str(record.get("src_ip", ""))
    dst_ip = str(record.get("dst_ip", ""))
    checks = {
        "udp": proto_name == "UDP",
        "tcp": proto_name in ("TCP", "HTTP"),
        "ipv6": (":" in src_ip) or (":" in dst_ip),
        "ipv4": ("." in src_ip) or ("." in dst_ip),
        "icmp": proto_name in ("ICMP", "ICMPV6"),
        "arp": proto_name == "ARP",
        "unix": proto_name == "UNIX",
        "tls": proto_name in ("TCP", "TLS", "HTTPS", "HTTP"),
    }
    return checks.get(requested_proto, True)


def filter_live_proto(
    raw_records: list[dict[str, Any]],
    events: list[KrayEvent],
    proto: str,
    port: int,
) -> tuple[list[dict[str, Any]], list[KrayEvent]]:
    """Filter live captured events by requested protocol, failing fast if 0 match."""
    req_proto = str(proto).lower()
    if req_proto == "all" or not raw_records or len(raw_records) != len(events):
        return raw_records, events
    kept = [
        (record, event)
        for record, event in zip(raw_records, events)
        if _matches_proto_filter(record, req_proto)
    ]
    if not kept:
        raise RuntimeError(
            f"Live kernel eBPF capture observed {len(raw_records)} event(s) on port {port}, "
            f"but 0 matched --proto {proto}"
        )
    return [pair[0] for pair in kept], [pair[1] for pair in kept]


# ======== 노트 ========
# 1 손상된 JSONL 라인 복원 및 공개 coerce_event 호출
#   설명: RequestCorrelator._coerce_event 비공개 결합을 제거하고 L0 coerce_event로 안전 파싱한다.
#   개념: 데이터 중심 어플리케이션 설계(내결함성), 오브젝트(캡슐화) · EC-22
# 2 계층 게이트 TCP 플래그 추출
#   설명: FLAG_STRIPPED_SYMBOL(0x02)과 FLAG_TCP_RST(0x02)의 비트 공유 오탐을 방지한다.
#   개념: 리팩터링 2판 Split Variable · EC-10
