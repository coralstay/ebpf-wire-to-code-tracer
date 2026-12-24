# ---
# title: kray.proto.dissectors_l3_l4
# description: OSI L3~L4 네트워크·전송 프로토콜 디섹터(IPv4, IPv6, TCP TLV 옵션, UDP, Full-Stack)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] dissectors_l2_l4.py(631줄)에서 L3/L4(IPv4, IPv6, TCP, UDP, Full-Stack) 디섹터를
#   분리해 L2 링크·무선 프레임 파서와 L3/L4 IP·전송 계층 파서의 책임을 명확히 구분한다.
# [동작] 입력: L3/L4 원시 패킷 바이트열 → 처리: RFC 791/8200/9293/768 헤더·IHL/DOFF 검증 및
#   TCP 옵션 TLV 동적 디코딩 → 출력: DissectedFrame.
# [확인] test_unit_abi_proto_symbolicator.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] IPv6 확장 헤더 체인은 첫 Next Header만 표시하며 단편 재조립은 수행하지 않는다.

"""Pure L3-L4 protocol dissectors (IPv4, IPv6, TCP segment with TLV options, UDP, Full-Stack)."""

from __future__ import annotations

import ipaddress
import struct

from kray.proto.models import DissectedFrame

__all__ = [
    "dissect_full_stack",
    "dissect_ipv4",
    "dissect_ipv6",
    "dissect_tcp_segment",
    "dissect_udp_datagram",
]

_IP_PROTO_NAMES: dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6-Encap",
    47: "GRE",
    50: "ESP",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}


def _format_mac(raw_mac: bytes) -> str:
    return ":".join(f"{octet:02x}" for octet in raw_mac)


def _format_ipv4(raw_ip: bytes) -> str:
    return ".".join(str(octet) for octet in raw_ip)


def _ip_proto_label(proto_num: int) -> str:
    return _IP_PROTO_NAMES.get(proto_num, f"Proto({proto_num})")


def _format_single_tcp_option(kind: int, option_value: bytes) -> str:
    if kind == 2 and len(option_value) == 2:
        return f"MSS={struct.unpack('!H', option_value)[0]}"
    if kind == 3 and len(option_value) == 1:
        return f"WScale={option_value[0]}"
    if kind == 4:
        return "SACKPerm"
    if kind == 8 and len(option_value) == 8:
        ts_ticks, ts_echo_reply = struct.unpack("!II", option_value)
        return f"Timestamps(TSval={ts_ticks},TSecr={ts_echo_reply})"
    return f"Opt({kind},len={len(option_value) + 2})"


def _parse_tcp_options(options_bytes: bytes) -> str:
    """Dynamically decode RFC 9293 TCP options TLV list instead of hardcoding values."""  # ---- 1
    parsed: list[str] = []
    offset = 0
    total_len = len(options_bytes)
    while offset < total_len:
        kind = options_bytes[offset]
        if kind == 0:
            parsed.append("EOL")
            break
        if kind == 1:
            offset += 1
            continue
        if offset + 2 > total_len:
            parsed.append(f"Kind({kind},truncated)")
            break
        option_length = options_bytes[offset + 1]
        if option_length < 2 or offset + option_length > total_len:
            parsed.append(f"Kind({kind},invalid_len={option_length})")
            break
        option_value = options_bytes[offset + 2 : offset + option_length]
        parsed.append(_format_single_tcp_option(kind, option_value))
        offset += option_length
    return ", ".join(parsed) if parsed else "NOP-only"


def dissect_ipv4(data: bytes) -> DissectedFrame:
    """Dissect RFC 791 IPv4 header with IHL validation and dynamic protocol lookup."""
    frame = DissectedFrame(
        "ipv4", "IPv4 (RFC 791 Network Layer)", "L3 (Network Layer)", "IPv4 Packet Header"
    )
    frame.raw_data = data
    if len(data) < 20:
        return frame

    version_and_ihl, dscp_ecn_byte, total_len, ident, flags_frag, ttl, proto, checksum = (
        struct.unpack("!BBHHHBBH", data[:12])
    )
    ip_version = version_and_ihl >> 4
    ihl_bytes = (version_and_ihl & 0x0F) * 4
    dscp = dscp_ecn_byte >> 2
    ecn = dscp_ecn_byte & 0x03
    dont_frag = (flags_frag >> 14) & 1
    more_frag = (flags_frag >> 13) & 1
    sender_ip = _format_ipv4(data[12:16])
    dest_ip = _format_ipv4(data[16:20])
    proto_label = _ip_proto_label(proto)

    frame.summary = (
        f"IPv4 Header: {sender_ip} -> {dest_ip} "
        f"(IHL={ihl_bytes}B, TTL={ttl}, Proto={proto} {proto_label}, DF={dont_frag})"
    )
    frame.add_field(
        "Version & IHL",
        f"IPv{ip_version}, Header Length={ihl_bytes} bytes (IHL={version_and_ihl & 0x0F})",
        data[0:1].hex(),
    )
    if ihl_bytes < 20:
        frame.add_field("Header Warning", f"Invalid IHL ({ihl_bytes}B < 20B minimum per RFC 791)")
    frame.add_field("DSCP & ECN", f"DSCP={dscp}, ECN={ecn} (0x{dscp_ecn_byte:02x})", data[1:2].hex())
    frame.add_field("Total Length", f"{total_len} bytes", data[2:4].hex())
    frame.add_field(
        "Identification & Flags",
        f"ID=0x{ident:04x}, DF={dont_frag}, MF={more_frag}",
        data[4:8].hex(),
    )
    frame.add_field("Time To Live (TTL)", ttl, data[8:9].hex())
    frame.add_field("Protocol", f"{proto_label} ({proto})", data[9:10].hex())
    frame.add_field("Header Checksum", f"0x{checksum:04x}", data[10:12].hex())
    frame.add_field("Source IP", sender_ip, data[12:16].hex())
    frame.add_field("Destination IP", dest_ip, data[16:20].hex())
    return frame


def dissect_ipv6(data: bytes) -> DissectedFrame:
    """Dissect RFC 8200 IPv6 header decoding real 128-bit addresses and Next Header."""  # ---- 2
    frame = DissectedFrame(
        "ipv6", "IPv6 (RFC 8200 Network Layer)", "L3 (Network Layer)", "IPv6 Packet Header"
    )
    frame.raw_data = data
    if len(data) < 40:
        return frame

    version_tc_flow_word, ipv6_payload_length, next_header_proto, hop_limit = struct.unpack(
        "!IHBB", data[:8]
    )
    ip_version = (version_tc_flow_word >> 28) & 0x0F
    traffic_class = (version_tc_flow_word >> 20) & 0xFF
    flow_label = version_tc_flow_word & 0xFFFFF
    src_ipv6 = ipaddress.IPv6Address(data[8:24])
    dst_ipv6 = ipaddress.IPv6Address(data[24:40])
    next_label = _ip_proto_label(next_header_proto)

    frame.summary = (
        f"IPv6 Header: {src_ipv6.compressed} -> {dst_ipv6.compressed} "
        f"(Version={ip_version}, FlowLabel=0x{flow_label:05x}, "
        f"NextHdr={next_header_proto} {next_label}, HopLimit={hop_limit})"
    )
    frame.add_field("Version", f"IPv{ip_version}", data[0:1].hex())
    frame.add_field("Traffic Class", f"0x{traffic_class:02x}", data[0:2].hex())
    frame.add_field("Flow Label", f"0x{flow_label:05x}", data[1:4].hex())
    frame.add_field("Payload Length", f"{ipv6_payload_length} bytes", data[4:6].hex())
    frame.add_field("Next Header", f"{next_label} ({next_header_proto})", data[6:7].hex())
    frame.add_field("Hop Limit", hop_limit, data[7:8].hex())
    frame.add_field(
        "Source IPv6 Address",
        f"{src_ipv6.compressed} ({src_ipv6.exploded})",
        data[8:24].hex(),
    )
    frame.add_field(
        "Destination IPv6 Address",
        f"{dst_ipv6.compressed} ({dst_ipv6.exploded})",
        data[24:40].hex(),
    )
    return frame


def dissect_tcp_segment(data: bytes) -> DissectedFrame:
    """Dissect RFC 9293 TCP segment with dynamic TLV option decoding and DOFF check."""
    frame = DissectedFrame(
        "tcp", "TCP (RFC 9293 Transport Segment)", "L4 (Transport Layer)", "TCP Segment Header"
    )
    frame.raw_data = data
    if len(data) < 20:
        return frame

    (
        src_port, dst_port, seq_num, ack_num,
        data_offset_and_flags, window_size, checksum, _urgent_pointer,
    ) = struct.unpack("!HHIIHHHH", data[:20])
    tcp_data_offset_bytes = ((data_offset_and_flags >> 12) & 0x0F) * 4
    flags = data_offset_and_flags & 0x01FF
    flag_labels = [
        label
        for bit, label in ((0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST"))
        if flags & bit
    ]
    flags_text = "|".join(flag_labels) if flag_labels else f"0x{flags:02x}"

    frame.summary = (
        f"TCP Segment: {src_port} -> {dst_port} [{flags_text}] "
        f"Seq={seq_num} Ack={ack_num} Win={window_size} DOFF={tcp_data_offset_bytes}B"
    )
    frame.add_field("Source Port", src_port, data[0:2].hex())
    frame.add_field("Destination Port", dst_port, data[2:4].hex())
    frame.add_field("Sequence Number", seq_num, data[4:8].hex())
    frame.add_field("Acknowledgment Number", ack_num, data[8:12].hex())
    frame.add_field(
        "Data Offset (DOFF)",
        f"{tcp_data_offset_bytes} bytes ({tcp_data_offset_bytes // 4} words)",
        data[12:13].hex(),
    )
    if tcp_data_offset_bytes < 20:
        frame.add_field(
            "Header Warning", f"Invalid TCP DOFF ({tcp_data_offset_bytes}B < 20B minimum per RFC 9293)"
        )
    frame.add_field("Flags", f"0x{flags:03x} [{flags_text}]", data[12:14].hex())
    frame.add_field("Window Size", window_size, data[14:16].hex())
    frame.add_field("Checksum", f"0x{checksum:04x}", data[16:18].hex())
    if tcp_data_offset_bytes > 20 and len(data) >= tcp_data_offset_bytes:
        options_slice = data[20:tcp_data_offset_bytes]
        parsed_opts = _parse_tcp_options(options_slice)
        frame.add_field(
            "TCP Options", f"{parsed_opts} ({len(options_slice)} bytes)", options_slice.hex()
        )
    return frame


def dissect_udp_datagram(data: bytes) -> DissectedFrame:
    """Dissect RFC 768 UDP datagram header and payload."""
    frame = DissectedFrame(
        "udp", "UDP (RFC 768 User Datagram)", "L4 (Transport Layer)", "UDP Datagram Header"
    )
    frame.raw_data = data
    if len(data) < 8:
        return frame

    src_port, dst_port, udp_datagram_length, checksum = struct.unpack("!HHHH", data[:8])
    payload = data[8:]
    frame.summary = (
        f"UDP Datagram: {src_port} -> {dst_port} "
        f"(Len={udp_datagram_length}B, Checksum=0x{checksum:04x})"
    )
    frame.add_field("Source Port", src_port, data[0:2].hex())
    frame.add_field("Destination Port", dst_port, data[2:4].hex())
    frame.add_field(
        "UDP Length",
        f"{udp_datagram_length} bytes (8B Header + {len(payload)}B Payload)",
        data[4:6].hex(),
    )
    frame.add_field("UDP Checksum", f"0x{checksum:04x}", data[6:8].hex())
    if payload:
        frame.add_field(
            "Datagram Payload", payload.decode("latin1", errors="replace"), payload.hex()
        )
    return frame


def dissect_full_stack(data: bytes) -> DissectedFrame:
    """Dissect L2->L3->L4->L7 frame using dynamic IHL and TCP DOFF offsets."""  # ---- 3
    frame = DissectedFrame(
        "stack",
        "Full L2->L3->L4->L7 Encapsulation",
        "L2/L3/L4/L7 (End-to-End Wire Frame)",
        "Multi-Layer Encapsulated Packet",
    )
    frame.raw_data = data
    if len(data) < 34:
        return frame

    dest_mac = _format_mac(data[0:6])
    sender_mac = _format_mac(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    ihl_bytes = (data[14] & 0x0F) * 4
    ttl = data[22]
    ip_proto = data[23]
    sender_ip = _format_ipv4(data[26:30])
    dest_ip = _format_ipv4(data[30:34])

    frame.add_field(
        "L2 Ethernet II Header",
        f"{sender_mac} -> {dest_mac} (EtherType=0x{ethertype:04x})",
        data[0:14].hex(),
    )
    if ihl_bytes < 20 or len(data) < 14 + ihl_bytes:
        frame.summary = f"[MALFORMED_IPV4_IHL: {ihl_bytes}B]"
        frame.add_field("L3 IPv4 Header", f"Invalid or truncated IHL={ihl_bytes}B", data[14:34].hex())
        return frame

    tcp_offset = 14 + ihl_bytes
    frame.add_field(
        "L3 IPv4 Header",
        f"{sender_ip} -> {dest_ip} (IHL={ihl_bytes}B, TTL={ttl}, Proto={ip_proto})",
        data[14:tcp_offset].hex(),
    )
    if len(data) < tcp_offset + 20:
        frame.summary = f"L2(Eth 0x{ethertype:04x}) -> L3(IPv4 {sender_ip}->{dest_ip}) [TRUNCATED_L4]"
        frame.add_field("L4 TCP Header", "TRUNCATED_FRAME", data[tcp_offset:].hex())
        return frame

    src_port, dst_port, seq_num, ack_num, data_offset_and_flags = struct.unpack(
        "!HHIIH", data[tcp_offset : tcp_offset + 14]
    )
    tcp_data_offset_bytes = ((data_offset_and_flags >> 12) & 0x0F) * 4
    effective_doff = max(tcp_data_offset_bytes, 20)
    l7_offset = tcp_offset + effective_doff
    l7_bytes = data[l7_offset:]
    l7_payload = l7_bytes.decode("latin1", errors="replace").split("\r\n")[0]

    frame.summary = (
        f"L2(Eth 0x{ethertype:04x}) -> L3(IPv4 {sender_ip}->{dest_ip}) -> "
        f"L4(TCP {src_port}->{dst_port}) -> L7({l7_payload})"
    )
    frame.add_field(
        "L4 TCP Header",
        f"Port {src_port} -> {dst_port} (Seq={seq_num}, Ack={ack_num}, DOFF={tcp_data_offset_bytes}B)",
        data[tcp_offset : min(len(data), l7_offset)].hex(),
    )
    frame.add_field("L7 HTTP/1.1 Payload", l7_payload, l7_bytes[:36].hex())
    return frame


# ======== 노트 ========
# 1 TCP 옵션 TLV 동적 파서
#   설명: 실제 바이트 TLV를 파싱해 MSS/WScale/SACKPerm/Timestamps를 정확히 복원한다(EC-09).
#   관련: kray/proto/dissectors_l2_l4.py, test_advanced_quality.py
#   개념: RFC 9293
# 2 IPv6 실제 주소·NextHeader 디코딩
#   설명: socket 의존 없이 순수 stdlib ipaddress.IPv6Address로 128비트 주소를 복원한다.
#   관련: kray/proto/dissectors_l2_l4.py, test_advanced_quality.py
#   개념: RFC 8200
# 3 동적 IHL/DOFF 오프셋 계산
#   설명: IPv4 옵션(IHL>20) 및 TCP 옵션(DOFF>20) 존재 시 고정 34/54 오프셋 오독을 제거한다.
#   관련: kray/proto/dissectors_l2_l4.py, test_advanced_quality.py
#   개념: IEEE 802.3, RFC 791, RFC 9293
