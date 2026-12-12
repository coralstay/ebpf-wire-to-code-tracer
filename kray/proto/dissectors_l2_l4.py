# ---
# title: kray.proto.dissectors_l2_l4
# description: OSI L2~L4 링크·네트워크·전송 프로토콜 디섹터(Ethernet/VLAN/QinQ/Wi-Fi/BT/ARP/ICMP/IPv4/IPv6/TCP/UDP/FullStack)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 L2-L4 디섹터(kray_proto_dissector.py L1125-L1258)는 IPv6 주소(::1)·IP 프로토콜
#   (TCP)·EtherType(IPv4)·TCP 옵션·Full-Stack 오프셋(34/54)을 하드코딩해 실제 패킷 내용을
#   왜곡했다(EC-09). IEEE 802.3/802.1Q/802.1ad/802.11/802.15.1 및 RFC 791/8200/9293/768/826/792와
#   읽기 쉬운 코드(Ch.2·3)에 따라 동적 디코딩과 명확한 변수명을 적용한다.
# [동작] 입력: 원시 L2/L3/L4 프레임 bytes → 처리: IEEE 802 링크·VLAN/QinQ·Wi-Fi·BLE 및
#   RFC 791/8200/9293/768 헤더·TLV 옵션 동적 파싱, IHL/DOFF 경계 검증 → 출력: DissectedFrame.
# [확인] test_property_and_regression.py 및 test_advanced_quality.py(DF-02, EC-09, MT-04) 통과.
# [한계] IPv6 확장 헤더 체인(Routing/Fragment/Destination Options)은 첫 Next Header만 표시한다.

"""Pure L2-L4 protocol dissectors (Ethernet, VLAN, Wi-Fi, BLE, ARP, ICMP, IPv4/6, TCP/UDP)."""

from __future__ import annotations

import ipaddress
import struct

from kray.proto.models import DissectedFrame

_ETHERTYPE_NAMES: dict[int, str] = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8100: "802.1Q VLAN",
    0x86DD: "IPv6",
    0x88A8: "802.1ad QinQ",
    0x88CC: "LLDP",
    0x88E5: "MACsec",
}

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


def _ethertype_label(ethertype: int) -> str:
    return _ETHERTYPE_NAMES.get(ethertype, f"0x{ethertype:04x}")


def _ip_proto_label(proto_num: int) -> str:
    return _IP_PROTO_NAMES.get(proto_num, f"Proto({proto_num})")


def _parse_tcp_options(options_bytes: bytes) -> str:
    """Dynamically decode RFC 9293 TCP options TLV list instead of hardcoding values (EC-09)."""  # ---- 1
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


def dissect_icmp(data: bytes) -> DissectedFrame:
    """Dissect RFC 792 ICMPv4 / ICMPv6 control message."""
    frame = DissectedFrame(
        "icmp",
        "ICMP (Internet Control Message Protocol)",
        "L3/L4 (Network Control)",
        "ICMP Message",
    )
    frame.raw_data = data
    if len(data) < 8:
        return frame

    icmp_type = data[0]
    icmp_code = data[1]
    header_checksum = struct.unpack("!H", data[2:4])[0]
    type_names = {
        0: "Echo Reply",
        3: "Destination Unreachable",
        8: "Echo Request",
        11: "Time Exceeded",
    }
    type_label = type_names.get(icmp_type, f"Type({icmp_type})")

    frame.summary = f"ICMP: {type_label} (Code: {icmp_code})"
    frame.add_field("Type", f"{type_label} ({icmp_type})", data[0:1].hex())
    frame.add_field("Code", icmp_code, data[1:2].hex())
    frame.add_field("Checksum", f"0x{header_checksum:04x}", data[2:4].hex())

    if icmp_type in (0, 8):
        identifier, sequence_num = struct.unpack("!HH", data[4:8])
        frame.add_field("Identifier", f"0x{identifier:04x} ({identifier})", data[4:6].hex())
        frame.add_field("Sequence Number", sequence_num, data[6:8].hex())
        frame.summary = f"ICMP {type_label}: id=0x{identifier:04x} seq={sequence_num}"
    return frame


def dissect_arp(data: bytes) -> DissectedFrame:
    """Dissect RFC 826 28-byte Ethernet/IPv4 ARP packet."""
    frame = DissectedFrame(
        "arp", "ARP (Address Resolution Protocol)", "L2/L3 (Link/Network)", "ARP Packet"
    )
    frame.raw_data = data
    if len(data) < 28:
        return frame

    hardware_type, proto_type, hardware_size, proto_size, opcode = struct.unpack(
        "!HHBBH", data[:8]
    )
    sender_mac = _format_mac(data[8:14])
    sender_ip = _format_ipv4(data[14:18])
    target_mac = _format_mac(data[18:24])
    target_ip = _format_ipv4(data[24:28])

    op_name = (
        "Request (who-has)"
        if opcode == 1
        else ("Reply (is-at)" if opcode == 2 else f"Op({opcode})")
    )
    arp_description = (
        f"Who has {target_ip}? Tell {sender_ip}"
        if opcode == 1
        else f"{sender_ip} is at {sender_mac}"
    )

    frame.summary = f"ARP (EtherType 0x0806) {op_name}: {arp_description}"
    frame.add_field("Link EtherType", "0x0806 (ARP)", "0806")
    frame.add_field("Hardware Type", f"Ethernet ({hardware_type})", data[0:2].hex())
    frame.add_field(
        "Protocol Type", f"{_ethertype_label(proto_type)} (0x{proto_type:04x})", data[2:4].hex()
    )
    frame.add_field("Hardware Size", hardware_size, data[4:5].hex())
    frame.add_field("Protocol Size", proto_size, data[5:6].hex())
    frame.add_field("Opcode", f"{op_name} ({opcode})", data[6:8].hex())
    frame.add_field("Sender MAC", sender_mac, data[8:14].hex())
    frame.add_field("Sender IP", sender_ip, data[14:18].hex())
    frame.add_field("Target MAC", target_mac, data[18:24].hex())
    frame.add_field("Target IP", target_ip, data[24:28].hex())
    return frame


def dissect_wifi(data: bytes) -> DissectedFrame:
    """Dissect IEEE 802.11 wireless MAC frame including 4-address WDS and QoS Control."""
    frame = DissectedFrame(
        "wifi", "Wi-Fi (IEEE 802.11)", "L2 (Data Link / MAC)", "802.11 Wireless Frame"
    )
    frame.raw_data = data
    if len(data) < 24:
        return frame

    frame_control, duration_us = struct.unpack("<HH", data[:4])
    receiver_mac_addr1 = _format_mac(data[4:10])
    transmitter_mac_addr2 = _format_mac(data[10:16])
    bssid_mac_addr3 = _format_mac(data[16:22])
    sequence_control = struct.unpack("<H", data[22:24])[0]
    seq_num = (sequence_control >> 4) & 0x0FFF
    fragment_number = sequence_control & 0x0F

    frame_type_code = (frame_control >> 2) & 0x03
    subtype = (frame_control >> 4) & 0x0F
    to_ds = (frame_control >> 8) & 0x01
    from_ds = (frame_control >> 9) & 0x01
    type_names = {0: "Management", 1: "Control", 2: "Data", 3: "Extension"}
    type_label = type_names.get(frame_type_code, f"Type({frame_type_code})")

    frame.summary = (
        f"Wi-Fi 802.11 {type_label}: SA={transmitter_mac_addr2} -> DA={receiver_mac_addr1} "
        f"(Seq: {seq_num}, ToDS={to_ds}, FromDS={from_ds})"
    )
    frame.add_field(
        "Frame Control",
        f"0x{frame_control:04x} [{type_label}, Subtype: {subtype}, ToDS={to_ds}, FromDS={from_ds}]",
        data[:2].hex(),
    )
    frame.add_field("Duration / ID", f"{duration_us} us", data[2:4].hex())
    frame.add_field("Receiver Address (A1)", receiver_mac_addr1, data[4:10].hex())
    frame.add_field("Transmitter Address (A2)", transmitter_mac_addr2, data[10:16].hex())
    frame.add_field("BSSID / Dest Address (A3)", bssid_mac_addr3, data[16:22].hex())
    frame.add_field("Sequence Number", seq_num, f"0x{sequence_control:04x}")
    frame.add_field("Fragment Number", fragment_number)

    offset = 24
    if to_ds == 1 and from_ds == 1 and len(data) >= offset + 6:
        wds_source_mac_addr4 = _format_mac(data[offset : offset + 6])
        frame.add_field(
            "WDS Source Address (A4)", wds_source_mac_addr4, data[offset : offset + 6].hex()
        )
        offset += 6
    if frame_type_code == 2 and (subtype & 0x08) and len(data) >= offset + 2:
        qos_control = struct.unpack("<H", data[offset : offset + 2])[0]
        traffic_id = qos_control & 0x000F
        frame.add_field(
            "QoS Control",
            f"0x{qos_control:04x} (TID={traffic_id}, UP={traffic_id & 7})",
            data[offset : offset + 2].hex(),
        )
    return frame


def dissect_bluetooth(data: bytes) -> DissectedFrame:
    """Dissect IEEE 802.15.1 Bluetooth / BLE HCI ACL + L2CAP header."""
    frame = DissectedFrame(
        "bluetooth",
        "Bluetooth & BLE (IEEE 802.15.1)",
        "L2/L4 (HCI / L2CAP)",
        "Bluetooth HCI/L2CAP Frame",
    )
    frame.raw_data = data
    if len(data) < 9:
        return frame

    packet_type = data[0]
    type_map = {1: "HCI Command", 2: "HCI ACL Data", 3: "HCI SCO Voice", 4: "HCI Event"}
    packet_name = type_map.get(packet_type, f"Type({packet_type})")

    handle_flags, hci_data_length, l2cap_length, channel_id = struct.unpack("<HHHH", data[1:9])
    connection_handle = handle_flags & 0x0FFF
    channel_id_map = {
        0x0001: "L2CAP Signaling",
        0x0004: "ATT (Attribute Protocol / BLE)",
        0x0006: "SMP (Security Manager)",
    }
    channel_name = channel_id_map.get(channel_id, f"CID(0x{channel_id:04x})")

    frame.summary = (
        f"Bluetooth ACL: Handle 0x{connection_handle:03x} | {channel_name} (Len: {l2cap_length})"
    )
    frame.add_field("HCI Packet Type", f"{packet_name} (0x{packet_type:02x})", data[:1].hex())
    frame.add_field("Connection Handle", f"0x{connection_handle:03x}", data[1:3].hex())
    frame.add_field("HCI Data Length", f"{hci_data_length} bytes", data[3:5].hex())
    frame.add_field("L2CAP Payload Length", f"{l2cap_length} bytes", data[5:7].hex())
    frame.add_field("L2CAP Channel ID", f"{channel_name} (0x{channel_id:04x})", data[7:9].hex())

    payload = data[9 : 9 + l2cap_length]
    if payload:
        frame.add_field("L2CAP Payload", payload.hex()[:48], description=f"{len(payload)} bytes")
    return frame


def dissect_vlan(data: bytes) -> DissectedFrame:
    """Dissect IEEE 802.1Q VLAN tag (TPID, PCP, DEI, VID, encapsulated EtherType)."""
    frame = DissectedFrame(
        "vlan", "VLAN (IEEE 802.1Q)", "L2 (Data Link Tagging)", "802.1Q VLAN Tagged Frame"
    )
    frame.raw_data = data
    if len(data) < 4:
        return frame

    vlan_tpid, vlan_tci = struct.unpack("!HH", data[:4])
    priority_code_point = (vlan_tci >> 13) & 0x07
    drop_eligible_flag = (vlan_tci >> 12) & 0x01
    vlan_id = vlan_tci & 0x0FFF

    frame.summary = (
        f"IEEE 802.1Q VLAN: ID={vlan_id} (PCP: {priority_code_point}, DEI: {drop_eligible_flag})"
    )
    frame.add_field("Tag Protocol ID (TPID)", f"0x{vlan_tpid:04x}", data[:2].hex())
    frame.add_field("VLAN Identifier (VID)", vlan_id, f"0x{vlan_id:03x}")
    frame.add_field(
        "Priority Code Point (PCP)", f"{priority_code_point} (CoS)", f"0x{priority_code_point:x}"
    )
    frame.add_field("Drop Eligible Indicator (DEI)", drop_eligible_flag)

    if len(data) >= 6:
        inner_ethertype = struct.unpack("!H", data[4:6])[0]
        frame.add_field(
            "Encapsulated EtherType",
            f"{_ethertype_label(inner_ethertype)} (0x{inner_ethertype:04x})",
            data[4:6].hex(),
        )
    return frame


def dissect_eth_8023(data: bytes) -> DissectedFrame:
    """Dissect IEEE 802.3 Ethernet II frame with dynamic EtherType decoding (EC-09)."""
    frame = DissectedFrame(
        "802.3", "IEEE 802.3 Ethernet II MAC", "L2 (Data Link Layer)", "Ethernet II Frame"
    )
    frame.raw_data = data
    if len(data) < 18:
        return frame

    dest_mac = _format_mac(data[0:6])
    sender_mac = _format_mac(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    fcs_crc32 = struct.unpack("!I", data[-4:])[0]
    eth_label = _ethertype_label(ethertype)

    frame.summary = (
        f"IEEE 802.3 Ethernet II: {sender_mac} -> {dest_mac} "
        f"(EtherType: 0x{ethertype:04x}, FCS: 0x{fcs_crc32:08x})"
    )
    frame.add_field("Destination MAC", dest_mac, data[0:6].hex())
    frame.add_field("Source MAC", sender_mac, data[6:12].hex())
    frame.add_field("EtherType", f"0x{ethertype:04x} ({eth_label})", data[12:14].hex())
    frame.add_field("Payload Length", f"{len(data) - 18} bytes")
    frame.add_field("Frame Check Sequence (FCS)", f"0x{fcs_crc32:08x} (CRC-32)", data[-4:].hex())
    return frame


def dissect_qinq_8021ad(data: bytes) -> DissectedFrame:
    """Dissect IEEE 802.1ad QinQ double-tagged frame with dynamic inner EtherType (EC-09)."""
    frame = DissectedFrame(
        "802.1ad",
        "IEEE 802.1ad QinQ Provider Bridge",
        "L2 (Double VLAN Tagging)",
        "802.1ad QinQ Frame",
    )
    frame.raw_data = data
    if len(data) < 10:
        return frame

    outer_tpid, outer_tci, inner_tpid, inner_tci, inner_ethertype = struct.unpack("!HHHHH", data[:10])
    outer_vid = outer_tci & 0x0FFF
    inner_vid = inner_tci & 0x0FFF
    eth_label = _ethertype_label(inner_ethertype)

    frame.summary = (
        f"IEEE 802.1ad QinQ: Outer S-VID={outer_vid} (0x{outer_tpid:04x}) "
        f"-> Inner C-VID={inner_vid} (0x{inner_tpid:04x})"
    )
    frame.add_field("Outer S-TAG TPID", f"0x{outer_tpid:04x} (802.1ad Service Tag)", data[0:2].hex())
    frame.add_field("Outer S-VID", outer_vid, f"0x{outer_vid:03x}")
    frame.add_field("Inner C-TAG TPID", f"0x{inner_tpid:04x} (802.1Q Customer Tag)", data[4:6].hex())
    frame.add_field("Inner C-VID", inner_vid, f"0x{inner_vid:03x}")
    frame.add_field(
        "Encapsulated EtherType", f"0x{inner_ethertype:04x} ({eth_label})", data[8:10].hex()
    )
    return frame


def dissect_ipv4(data: bytes) -> DissectedFrame:
    """Dissect RFC 791 IPv4 header with IHL validation and dynamic protocol lookup (EC-09)."""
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
    """Dissect RFC 8200 IPv6 header decoding real 128-bit addresses and Next Header (EC-09)."""  # ---- 2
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
    """Dissect RFC 9293 TCP segment with dynamic TLV option decoding and DOFF check (EC-09)."""
    frame = DissectedFrame(
        "tcp", "TCP (RFC 9293 Transport Segment)", "L4 (Transport Layer)", "TCP Segment Header"
    )
    frame.raw_data = data
    if len(data) < 20:
        return frame

    (
        src_port,
        dst_port,
        seq_num,
        ack_num,
        data_offset_and_flags,
        window_size,
        checksum,
        _urgent_pointer,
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
    """Dissect L2->L3->L4->L7 frame using dynamic IHL and TCP DOFF offsets (EC-09)."""  # ---- 3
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
#   설명: 기존 하드코딩된 'MSS=1460, WScale=7, Timestamps' 문자열을 제거하고 실제 바이트 TLV를 파싱한다(EC-09).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 9293, 굳코드 배드코드
# 2 IPv6 실제 주소·NextHeader 디코딩
#   설명: socket 의존 없이 순수 stdlib ipaddress.IPv6Address로 128비트 주소를 정확히 복원한다(EC-09).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 8200, 만들면서 배우는 클린아키텍처(순수 도메인 격리)
# 3 동적 IHL/DOFF 오프셋 계산
#   설명: IPv4 옵션(IHL>20) 및 TCP 옵션(DOFF>20) 존재 시 고정 34/54 오프셋 오독을 제거한다(EC-09).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: IEEE 802.3, RFC 791, RFC 9293, RFC 768
