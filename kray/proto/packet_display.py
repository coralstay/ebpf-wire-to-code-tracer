# ---
# title: kray.proto.packet_display
# description: 실커널 eBPF packet_sample 레코드 계층별 해부(L2~L7·자격증명 마스킹) 및 터미널·대시보드 표시 포매터
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] 기존 tracer_daemon 라이브 스트림은 64B 메타데이터만 출력해 실제 와이어 입출력 패킷 내용과
#   L2~L7 헤더/페이로드를 실시간으로 눈으로 확인할 수 없었다. 커널이 -P/--packets 옵션으로 방출한
#   packet_sample 레코드(최대 160B)를 기존 30종 RFC 디섹터(자격증명 마스킹 포함)와 연결해 터미널과
#   HTML 대시보드에 안전하게 표시한다.
#   참고: OWASP ASVS v5.0(Output Encoding · 민감 정보 비노출), RFC 791/8200/9293/9112,
#   엔터프라이즈 애플리케이션 아키텍처 패턴(Separated Presentation), Neal Ford Fitness Functions.
# [동작] 입력: tracer_daemon JSONL의 type=="packet_sample" 딕셔너리 → 처리: hex 디코딩,
#   encap(eth/ip/raw)에 따른 L2/L3/L4 헤더 순차 해부 및 내부 L7 페이로드 추출·디섹트(자격증명 마스킹) →
#   출력: 구조화 패킷 딕셔너리 및 Wireshark 스타일 터미널/대시보드 문자열.
# [확인] tests/test_audit_remediations.py 단위 검증 및 Rocky Linux 9.8 실커널 verify_live_kernel_packets.py 통과.
# [한계] 커널 샘플 크기는 160바이트 미리보기로 상한되며, 암호화된 TLS 본문은 레코드 헤더/SNI까지만 해부한다.

"""Live eBPF packet_sample dissection (L2-L7 with credential redaction) and display formatter."""

from __future__ import annotations

import struct
from collections.abc import Mapping
from typing import Any

from kray.proto.detector import dissect_frame
from kray.proto.dissectors_l2_l4 import (
    dissect_arp,
    dissect_eth_8023,
    dissect_icmp,
    dissect_ipv4,
    dissect_ipv6,
    dissect_tcp_segment,
    dissect_udp_datagram,
    dissect_vlan,
)
from kray.proto.models import DissectedFrame, escape_control_chars, format_hexdump

__all__ = [
    "dissect_live_packet_sample",
    "format_live_packet_display",
    "parse_packet_sample_record",
]

_MAX_HEX_BYTES = 512
_IPV6_EXT_NEXTHDRS = frozenset({0, 43, 44, 51, 60})


def parse_packet_sample_record(raw_record: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate and normalize a daemon JSONL packet_sample record."""
    if raw_record.get("type") != "packet_sample":
        return None
    hex_text = str(raw_record.get("hex", "")).strip()
    if not hex_text or len(hex_text) > _MAX_HEX_BYTES * 2:
        return None
    try:
        raw_bytes = bytes.fromhex(hex_text)
    except ValueError:
        return None
    raw_proto = str(raw_record.get("proto", "TCP")).strip()
    canon_proto = "ICMPv6" if raw_proto.upper() == "ICMPV6" else raw_proto.upper()
    return {
        "req_id": str(raw_record.get("req_id", "0x0")),
        "ts": int(raw_record.get("ts", 0)),
        "dir": "OUT" if str(raw_record.get("dir", "IN")).upper() == "OUT" else "IN",
        "encap": str(raw_record.get("encap", "raw")).lower(),
        "proto": canon_proto,
        "family": int(raw_record.get("family", 0)),
        "src_ip": str(raw_record.get("src_ip", "")),
        "dst_ip": str(raw_record.get("dst_ip", "")),
        "src_port": int(raw_record.get("src_port", 0)),
        "dst_port": int(raw_record.get("dst_port", 0)),
        "orig_len": int(raw_record.get("orig_len", len(raw_bytes))),
        "cap_len": len(raw_bytes),
        "raw_bytes": raw_bytes,
    }


def _strip_ethernet_header(raw_bytes: bytes) -> tuple[list[DissectedFrame], int, bytes]:
    if len(raw_bytes) < 14:
        return [], 0, b""
    l2_frames: list[DissectedFrame] = []
    eth_type = struct.unpack("!H", raw_bytes[12:14])[0]
    eth_input = raw_bytes[:18] if len(raw_bytes) >= 18 else (raw_bytes[:14] + b"\x00\x00\x00\x00")
    eth_frame = dissect_eth_8023(eth_input)
    eth_frame.raw_data = raw_bytes[:14]
    l2_frames.append(eth_frame)
    offset = 14
    for _ in range(2):
        if eth_type in (0x8100, 0x88A8, 0x9100) and len(raw_bytes) >= offset + 4:
            vlan_slice = raw_bytes[offset - 2 : offset + 4]
            l2_frames.append(dissect_vlan(vlan_slice))
            eth_type = struct.unpack("!H", raw_bytes[offset + 2 : offset + 4])[0]
            offset += 4
    return l2_frames, eth_type, raw_bytes[offset:]


def _skip_ipv6_ext_headers(payload: bytes, nexthdr: int) -> tuple[int, int]:
    offset = 40
    for _ in range(4):
        if nexthdr not in _IPV6_EXT_NEXTHDRS or len(payload) < offset + 2:
            break
        if nexthdr == 44 and len(payload) >= offset + 8:
            nexthdr = payload[offset]
            offset += 8
        elif nexthdr == 51:
            nexthdr = payload[offset]
            offset += (payload[offset + 1] + 2) * 4
        else:
            nexthdr = payload[offset]
            offset += (payload[offset + 1] + 1) * 8
    return nexthdr, offset


def _dissect_l4_and_extract_l7(
    l4_proto: int,
    l4_bytes: bytes,
    frames: list[DissectedFrame],
) -> bytes:
    if l4_proto == 6 and len(l4_bytes) >= 20:
        tcp_hdr_len = ((l4_bytes[12] >> 4) & 0x0F) * 4
        hdr_end = tcp_hdr_len if 20 <= tcp_hdr_len <= len(l4_bytes) else 20
        tcp_frame = dissect_tcp_segment(l4_bytes[:hdr_end])
        frames.append(tcp_frame)
        return l4_bytes[tcp_hdr_len:] if 20 <= tcp_hdr_len <= len(l4_bytes) else b""
    if l4_proto == 17 and len(l4_bytes) >= 8:
        udp_frame = dissect_udp_datagram(l4_bytes[:8])
        frames.append(udp_frame)
        return l4_bytes[8:]
    if l4_proto == 1 and len(l4_bytes) >= 4:
        frames.append(dissect_icmp(l4_bytes))
        return b""
    if l4_proto == 58 and len(l4_bytes) >= 4:
        icmp6 = DissectedFrame("icmpv6", "ICMPv6", "L3 (Network)", f"ICMPv6 Type={l4_bytes[0]} Code={l4_bytes[1]}")
        icmp6.raw_data = l4_bytes
        icmp6.add_field("Type", l4_bytes[0], f"0x{l4_bytes[0]:02x}")
        icmp6.add_field("Code", l4_bytes[1], f"0x{l4_bytes[1]:02x}")
        frames.append(icmp6)
        return b""
    return b""


def _dissect_ip_layer(ip_bytes: bytes, frames: list[DissectedFrame]) -> bytes:
    if not ip_bytes:
        return b""
    version = (ip_bytes[0] >> 4) & 0x0F
    if version == 4 and len(ip_bytes) >= 20:
        ihl_bytes = (ip_bytes[0] & 0x0F) * 4
        if ihl_bytes < 20 or ihl_bytes > len(ip_bytes):
            return b""
        ip_frame = dissect_ipv4(ip_bytes[:ihl_bytes])
        frames.append(ip_frame)
        return _dissect_l4_and_extract_l7(ip_bytes[9], ip_bytes[ihl_bytes:], frames)
    if version == 6 and len(ip_bytes) >= 40:
        l4_proto, l4_off = _skip_ipv6_ext_headers(ip_bytes, ip_bytes[6])
        if l4_off > len(ip_bytes):
            return b""
        ip6_frame = dissect_ipv6(ip_bytes[:l4_off])
        frames.append(ip6_frame)
        return _dissect_l4_and_extract_l7(l4_proto, ip_bytes[l4_off:], frames)
    return b""


def _choose_port_hint(sample: Mapping[str, Any]) -> int:
    dst_port = int(sample.get("dst_port", 0))
    src_port = int(sample.get("src_port", 0))
    if str(sample.get("dir", "IN")) == "OUT":
        return src_port or dst_port
    return dst_port or src_port


def _dissect_packet_layers(parsed: Mapping[str, Any]) -> tuple[list[DissectedFrame], bytes]:
    raw_bytes: bytes = parsed["raw_bytes"]
    encap = str(parsed["encap"])
    frames: list[DissectedFrame] = []
    l7_payload = b""
    if encap == "eth":
        l2_frames, eth_type, after_eth = _strip_ethernet_header(raw_bytes)
        frames.extend(l2_frames)
        if eth_type == 0x0806 and after_eth:
            frames.append(dissect_arp(after_eth))
        elif eth_type in (0x0800, 0x86DD):
            l7_payload = _dissect_ip_layer(after_eth, frames)
    elif encap == "ip":
        if str(parsed["proto"]) == "ARP" and len(raw_bytes) >= 28:
            frames.append(dissect_arp(raw_bytes))
        else:
            l7_payload = _dissect_ip_layer(raw_bytes, frames)
    else:
        l7_payload = raw_bytes

    if l7_payload:
        port_hint = _choose_port_hint(parsed)
        proto_hint = "unix" if str(parsed["proto"]) == "UNIX" else None
        l7_frame = dissect_frame(l7_payload, port_hint=port_hint, proto_hint=proto_hint)
        frames.append(l7_frame)
        return frames, l7_frame.display_raw_data()
    return frames, raw_bytes


def _format_endpoint(ip_text: str, port_val: int) -> str:
    if not ip_text:
        return f":{port_val}" if port_val else "-"
    if port_val <= 0:
        return ip_text
    return f"[{ip_text}]:{port_val}" if ":" in ip_text else f"{ip_text}:{port_val}"


def dissect_live_packet_sample(raw_record: Mapping[str, Any]) -> dict[str, Any] | None:
    """Dissect a live eBPF packet_sample into layered headers, L7 summary, and redacted hexdump."""
    parsed = parse_packet_sample_record(raw_record)
    if parsed is None:
        return None
    frames, hexdump_bytes = _dissect_packet_layers(parsed)
    chain_names = [escape_control_chars(frame.proto_name) for frame in frames]
    top_summary = escape_control_chars(frames[-1].summary) if frames else parsed["proto"]
    direction = str(parsed["dir"])
    summary = f"{direction:<3} [{' -> '.join(chain_names) if chain_names else parsed['proto']}] {top_summary}"
    return {
        "req_id": parsed["req_id"],
        "ts": parsed["ts"],
        "dir": direction,
        "encap": parsed["encap"],
        "proto": parsed["proto"],
        "src": _format_endpoint(parsed["src_ip"], parsed["src_port"]),
        "dst": _format_endpoint(parsed["dst_ip"], parsed["dst_port"]),
        "orig_len": parsed["orig_len"],
        "cap_len": parsed["cap_len"],
        "summary": summary,
        "layers": [frame.to_dict() for frame in frames],
        "redacted_hexdump": format_hexdump(hexdump_bytes, max_bytes=160),
    }


def _strip_summary_direction_prefix(raw_summary: str, direction: str) -> str:
    for prefix in (f"{direction:<3} ", f"{direction} "):
        if raw_summary.startswith(prefix):
            return raw_summary[len(prefix) :]
    return raw_summary


def _append_layer_tree_lines(lines: list[str], layers: Any) -> None:
    if not isinstance(layers, list):
        return
    for layer in layers:
        if not isinstance(layer, Mapping):
            continue
        proto_lbl = escape_control_chars(
            str(layer.get("protocol_name") or layer.get("proto_name") or layer.get("protocol", ""))
        )
        osi_lbl = escape_control_chars(str(layer.get("osi_layer", "")))
        sum_lbl = escape_control_chars(str(layer.get("summary", "")))
        lines.append(f"│  [{proto_lbl} · {osi_lbl}] {sum_lbl}")
        for field in list(layer.get("fields", []))[:10]:
            if isinstance(field, Mapping):
                fname = escape_control_chars(str(field.get("name", "")))
                fval = escape_control_chars(str(field.get("value", "")))
                lines.append(f"│     • {fname}: {fval}")


def format_live_packet_display(dissected_pkt: Mapping[str, Any], *, color: bool = False) -> str:
    """Render a Wireshark-style decoded tree and redacted hexdump for terminal display."""
    direction = str(dissected_pkt.get("dir", "IN"))
    dir_color = ("\033[1;35m" if direction == "OUT" else "\033[1;36m") if color else ""
    dim = "\033[2m" if color else ""
    rst = "\033[0m" if color else ""
    raw_summary = _strip_summary_direction_prefix(str(dissected_pkt.get("summary", "")), direction)
    lines = [
        f"{dir_color}┌─ [PKT {direction:<3}] {escape_control_chars(raw_summary)}{rst}",
        (
            f"│  req={escape_control_chars(str(dissected_pkt.get('req_id', '0x0')))} "
            f"| {escape_control_chars(str(dissected_pkt.get('src', '-')))} -> "
            f"{escape_control_chars(str(dissected_pkt.get('dst', '-')))} "
            f"| {int(dissected_pkt.get('cap_len', 0))}/{int(dissected_pkt.get('orig_len', 0))} B "
            f"({escape_control_chars(str(dissected_pkt.get('encap', 'raw')))})"
        ),
    ]
    _append_layer_tree_lines(lines, dissected_pkt.get("layers", []))
    hexdump_text = str(dissected_pkt.get("redacted_hexdump", ""))
    if hexdump_text:
        lines.append(f"{dim}├─────────────────────────────────────────────────────────────────────────────{rst}")
        for hex_line in hexdump_text.splitlines():
            lines.append(f"│  {escape_control_chars(hex_line)}")
    lines.append(f"{dir_color}└─────────────────────────────────────────────────────────────────────────────{rst}")
    return "\n".join(lines)
