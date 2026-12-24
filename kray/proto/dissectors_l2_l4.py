# ---
# title: kray.proto.dissectors_l2_l4
# description: OSI L2 링크·무선·제어 디섹터(Ethernet/VLAN/QinQ/Wi-Fi/BT/ARP/ICMP) 및 L3~L4 통합 파사드
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-23'
# ---
# [왜] dissectors_l2_l4.py(631줄)에서 L3/L4(IPv4, IPv6, TCP, UDP, Full-Stack)를
#   dissectors_l3_l4.py로 분리해 L2 링크·무선 프레임 파서 응집도를 높이고 기존 심볼을 재노출한다.
# [동작] 입력: 원시 L2/제어 프레임 bytes → 처리: IEEE 802.3/802.1Q/802.1ad/802.11/802.15.1 및
#   RFC 826/792 파싱 수행, L3/L4 디섹터 재노출 → 출력: DissectedFrame.
# [확인] test_property_and_regression.py 및 test_advanced_quality.py(DF-02, EC-09, MT-04) 통과.
# [한계] L3/L4 IP·TCP·UDP·Full-Stack 구현은 kray.proto.dissectors_l3_l4에 위임한다.

"""Pure L2/control protocol dissectors (Ethernet, VLAN, Wi-Fi, BLE, ARP, ICMP) + L3-L4 re-exports."""

from __future__ import annotations

import struct

from kray.proto.dissectors_l3_l4 import (
    _IP_PROTO_NAMES,
    _format_ipv4,
    _format_mac,
    _ip_proto_label,
    _parse_tcp_options,
    dissect_full_stack,
    dissect_ipv4,
    dissect_ipv6,
    dissect_tcp_segment,
    dissect_udp_datagram,
)
from kray.proto.models import DissectedFrame

__all__ = [
    "dissect_arp",
    "dissect_bluetooth",
    "dissect_eth_8023",
    "dissect_full_stack",
    "dissect_icmp",
    "dissect_ipv4",
    "dissect_ipv6",
    "dissect_qinq_8021ad",
    "dissect_tcp_segment",
    "dissect_udp_datagram",
    "dissect_vlan",
    "dissect_wifi",
]

_L3_L4_COMPAT_EXPORTS = (_IP_PROTO_NAMES, _ip_proto_label, _parse_tcp_options)

_ETHERTYPE_NAMES: dict[int, str] = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8100: "802.1Q VLAN",
    0x86DD: "IPv6",
    0x88A8: "802.1ad QinQ",
    0x88CC: "LLDP",
    0x88E5: "MACsec",
}


def _ethertype_label(ethertype: int) -> str:
    return _ETHERTYPE_NAMES.get(ethertype, f"0x{ethertype:04x}")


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
    """Dissect IEEE 802.3 Ethernet II frame with dynamic EtherType decoding."""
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
    """Dissect IEEE 802.1ad QinQ double-tagged frame with dynamic inner EtherType."""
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
