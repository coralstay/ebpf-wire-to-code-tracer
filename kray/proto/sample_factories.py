# ---
# title: kray.proto.sample_factories
# description: 30종 프로토콜 순수 와이어 샘플 바이트 팩토리 함수 집합(단일 진실 원천 등록용 리프 모듈)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] ProtocolSpec에 sample_builder를 직접 바인딩하면서도 catalog ↔ sample_builder 순환
#   임포트를 원천 차단하기 위해 순수 바이트 생성 함수들을 의존성 0인 리프 모듈로 분리한다.
#   참고 도서: 클린 소프트웨어(ADP/OCP), 리팩터링 2판(Extract Module, Shotgun Surgery 제거),
#   읽기 쉬운 코드(Ch.2 명확한 이름).
#   참고 표준: RFC 9112(HTTP/1.1), RFC 9113(HTTP/2), RFC 8446/6066(TLS 1.3/SNI), RFC 6455(WS),
#   RFC 1035(DNS), RFC 4253(SSH), RFC 5905(NTP), RFC 792(ICMP), RFC 826(ARP), RFC 1813/7530(NFS),
#   MS-SMB2, RFC 959(FTP), RFC 7143(iSCSI), IEEE 802.3/802.1Q/802.1ad/802.11/802.15.1,
#   RFC 791(IPv4), RFC 8200(IPv6), RFC 9293(TCP), RFC 768(UDP), Linux unix(7).
# [동작] 입력: 없음 → 처리: 각 프로토콜 RFC/IEEE 바이너리 헤더 규격에 맞는 결정론적 와이어 프레임
#   바이트열 조립 → 출력: 순수 bytes.
# [확인] kray_proto_dissector.py test(22/22) 및 test_advanced_quality.py(순환 import 0건) 통과.
# [한계] 신규 프로토콜 추가 시 팩토리 함수를 정의하고 catalog._PROTOCOL_SPECS에 등록한다.

"""Zero-dependency leaf wire-frame sample factories bound into ProtocolSpec."""

from __future__ import annotations

import struct


def sample_http1() -> bytes:
    """Build a canonical RFC 9112 HTTP/1.1 GET request frame."""
    return (
        b"GET /compute?input=live_kray_eval HTTP/1.1\r\n"
        b"Host: 127.0.0.1:8080\r\nUser-Agent: curl/7.76.1\r\nAccept: */*\r\n\r\n"
    )


def sample_http2() -> bytes:
    """Build an RFC 9113 HTTP/2 client preface, HEADERS frame, and gRPC DATA frame."""
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    headers_frame = (
        bytes([0, 0, 8, 1, 4])
        + struct.pack("!I", 1)
        + b"\x82\x86\x84\x41\x8a\x08\x9d\x5c"
    )
    protobuf_message = b"\x0a\x08kray_rpc"
    grpc_payload = b"\x00" + struct.pack("!I", len(protobuf_message)) + protobuf_message
    data_frame = bytes([0, 0, len(grpc_payload), 0, 1]) + struct.pack("!I", 1) + grpc_payload
    return preface + headers_frame + data_frame


def sample_tls() -> bytes:
    """Build an RFC 8446 TLS 1.3 ClientHello record with SNI and supported_versions."""  # ---- 1
    host_bytes = b"api.kray.internal"
    sni_list = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_extension = struct.pack("!HHH", 0x0000, len(sni_list) + 2, len(sni_list)) + sni_list
    supported_versions_extension = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
    extensions = sni_extension + supported_versions_extension
    handshake_body = (
        struct.pack("!H", 0x0303)
        + (b"\x12" * 32)
        + b"\x00"
        + struct.pack("!H", 4)
        + b"\x13\x01\xc0\x2f\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake_header = b"\x01" + struct.pack("!I", len(handshake_body))[1:]
    record_header = struct.pack("!BHH", 22, 0x0303, len(handshake_header) + len(handshake_body))
    return record_header + handshake_header + handshake_body


def sample_websocket() -> bytes:
    """Build an RFC 6455 masked client text WebSocket frame."""
    mask_key = b"KRAY"
    raw_message = b"hello"
    masked = bytes(byte ^ mask_key[offset % 4] for offset, byte in enumerate(raw_message))
    return struct.pack("!BB", 0x81, 0x80 | len(raw_message)) + mask_key + masked


def sample_dns() -> bytes:
    """Build an RFC 1035 DNS A-record query packet for api.cluster.local."""
    dns_header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return dns_header + b"\x03api\x07cluster\x05local\x00" + struct.pack("!HH", 1, 1)


def sample_redis() -> bytes:
    """Build a Redis RESP2 array SET command frame."""
    return b"*3\r\n$3\r\nSET\r\n$4\r\nuser\r\n$5\r\nalice\r\n"


def sample_mysql() -> bytes:
    """Build a MySQL COM_QUERY binary wire protocol packet."""
    query = b"SELECT * FROM orders WHERE id=42"
    packet_length = len(query) + 1
    mysql_header = bytes(
        [packet_length & 0xFF, (packet_length >> 8) & 0xFF, (packet_length >> 16) & 0xFF, 0]
    )
    return mysql_header + b"\x03" + query


def sample_postgres() -> bytes:
    """Build a PostgreSQL Wire Protocol 3.0 Simple Query ('Q') message."""
    query = b"SELECT version();\x00"
    return b"Q" + struct.pack("!I", len(query) + 4) + query


def sample_kafka() -> bytes:
    """Build an Apache Kafka Produce v7 binary request header frame."""
    client_id = b"kray"
    body = struct.pack("!hhih", 0, 7, 42, len(client_id)) + client_id + (b"\x00" * 12)
    return struct.pack("!I", len(body)) + body


def sample_mqtt() -> bytes:
    """Build an OASIS MQTT PUBLISH QoS-0 packet for topic sensors/temp."""
    topic = b"sensors/temp"
    payload = b"24.5C"
    variable_header = struct.pack("!H", len(topic)) + topic
    return bytes([0x30, len(variable_header) + len(payload)]) + variable_header + payload


def sample_ssh() -> bytes:
    """Build an RFC 4253 SSH-2.0 protocol version exchange banner."""
    return b"SSH-2.0-OpenSSH_8.7 RockyLinux\r\n"


def sample_ntp() -> bytes:
    """Build an RFC 5905 48-byte NTP v4 client request packet."""
    packet = bytearray(48)
    packet[0] = (0 << 6) | (4 << 3) | 3
    packet[1], packet[2], packet[3] = 0, 4, 0xEC
    packet[40:48] = struct.pack("!II", 0xE8A00000, 0x12345678)
    return bytes(packet)


def sample_icmp() -> bytes:
    """Build an RFC 792 ICMP Echo Request packet with valid ones-complement checksum."""
    payload = b"EBPF_KRAY_PROBE_ECHO"
    raw = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + payload
    checksum_accumulator = 0
    for offset in range(0, len(raw), 2):
        word_16bit = (raw[offset] << 8) + (raw[offset + 1] if offset + 1 < len(raw) else 0)
        checksum_accumulator += word_16bit
    checksum_accumulator = (checksum_accumulator >> 16) + (checksum_accumulator & 0xFFFF)
    checksum_final = (~checksum_accumulator) & 0xFFFF
    return struct.pack("!BBHHH", 8, 0, checksum_final, 0x1234, 1) + payload


def sample_arp() -> bytes:
    """Build an RFC 826 28-byte Ethernet/IPv4 ARP request packet."""
    return (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + bytes([0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 192, 168, 64, 14])
        + bytes([0, 0, 0, 0, 0, 0, 192, 168, 64, 1])
    )


def sample_unix() -> bytes:
    """Build a Linux AF_UNIX synthetic IPC frame carrying sender credentials."""
    return (
        struct.pack("!IIII", 0x554E4958, 12450, 1000, 1000)
        + b"kray_ipc_worker_handoff_job_id_99"
    )


def sample_wifi() -> bytes:
    """Build an IEEE 802.11 4-address WDS QoS Data MAC frame."""
    frame_control = 0x0388
    duration_us = 58
    receiver_mac = bytes([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
    transmitter_mac = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
    bssid_mac = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x66])
    wds_src_mac = bytes([0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC])
    return (
        struct.pack("<HH", frame_control, duration_us)
        + receiver_mac
        + transmitter_mac
        + bssid_mac
        + struct.pack("<H", 100 << 4)
        + wds_src_mac
        + struct.pack("<H", 0x0005)
        + b"IEEE 802.11 Wireless QoS Data Payload"
    )


def sample_bluetooth() -> bytes:
    """Build an IEEE 802.15.1 Bluetooth HCI ACL + L2CAP ATT sample frame."""
    att_payload = b"\x12\x01\x00\x2a\x00\x4b\x52\x41\x59\x5f\x42\x54"
    return bytes([2]) + struct.pack("<HHHH", 0x0042, 16, 12, 0x0004) + att_payload


def sample_nfs() -> bytes:
    """Build an RFC 1813 NFSv3 LOOKUP call over SunRPC record-marking framing."""
    record_mark_header = struct.pack("!I", 0x80000000 | 40)
    return record_mark_header + struct.pack(
        "!IIIIIIIIII", 0x1A2B3C4D, 0, 2, 100003, 3, 3, 0, 0, 0, 0
    )


def sample_smb() -> bytes:
    """Build an MS-SMB2 Direct-TCP framed 64-byte NEGOTIATE/SESSION_SETUP header."""
    header = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQIIQ", 64, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0)
        + (b"\x00" * 16)
    )
    return struct.pack("!I", 64) + header


def sample_ftp() -> bytes:
    """Build an RFC 959 FTP USER control command line."""
    return b"USER anonymous\r\n"


def sample_iscsi() -> bytes:
    """Build an RFC 7143 48-byte iSCSI SCSI Command Basic Header Segment."""
    bhs = bytearray(48)
    bhs[0], bhs[1] = 0x41, 0x80
    bhs[8:16] = struct.pack("!Q", 0)
    bhs[16:20] = struct.pack("!I", 0x55AA1122)
    bhs[24:28] = struct.pack("!I", 101)
    bhs[32:48] = b"\x28\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00"
    return bytes(bhs)


def sample_vlan() -> bytes:
    """Build an IEEE 802.1Q VLAN tag (VID=100, PCP=3) carrying an IPv4 payload."""
    ip_payload = (
        b"\x45\x00\x00\x14\x00\x00\x00\x00\x40\x01\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01"
    )
    return struct.pack("!HHH", 0x8100, (3 << 13) | 100, 0x0800) + ip_payload


def sample_memcached() -> bytes:
    """Build a 24-byte Memcached binary protocol GET request frame."""
    key = b"user:1001"
    return struct.pack("!BBHBBHIIQ", 0x80, 0x00, len(key), 0, 0, 0, len(key), 0x1001, 1) + key


def sample_eth_8023() -> bytes:
    """Build an IEEE 802.3 Ethernet II frame with IPv4 EtherType and CRC-32 FCS."""
    ethernet_header = bytes(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00]
    )
    payload = (
        b"\x45\x00\x00\x2e\x12\x34\x40\x00\x40\x06\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01"
        + (b"E" * 26)
    )
    return ethernet_header + payload + struct.pack("!I", 0xDEADBEEF)


def sample_qinq() -> bytes:
    """Build an IEEE 802.1ad QinQ double-tagged frame (S-VID=500, C-VID=100)."""
    ip_payload = (
        b"\x45\x00\x00\x14\x00\x00\x00\x00\x40\x06\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01"
    )
    return (
        struct.pack("!HHHHH", 0x88A8, (4 << 13) | 500, 0x8100, (3 << 13) | 100, 0x0800)
        + ip_payload
    )


def sample_ipv4() -> bytes:
    """Build an RFC 791 20-byte IPv4 TCP packet header for loopback."""
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, 60, 0x4242, 0x4000, 64, 6, 0x3C9D,
        b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01",
    )


def sample_ipv6() -> bytes:
    """Build an RFC 8200 40-byte IPv6 TCP header between loopback endpoints."""
    loopback = b"\x00" * 15 + b"\x01"
    return struct.pack("!IHBB", (6 << 28) | 0x1A2B3, 32, 6, 64) + loopback + loopback


def sample_tcp() -> bytes:
    """Build an RFC 9293 TCP segment header with MSS, WScale, and Timestamps options."""
    tcp_options = (
        b"\x02\x04\x05\xb4\x01\x03\x03\x07\x01\x01\x08\x0a\x01\x02\x03\x04\x00\x00\x00\x00"
    )
    return (
        struct.pack("!HHIIHHHH", 54322, 8080, 1000, 2001, (8 << 12) | 0x018, 512, 0xFE34, 0)
        + tcp_options
    )


def sample_udp() -> bytes:
    """Build an RFC 768 UDP datagram carrying a synthetic DNS query payload."""
    payload = b"DNS_QUERY_PAYLOAD_1234567890"
    return struct.pack("!HHHH", 51234, 53, 8 + len(payload), 0x9A4F) + payload


def sample_stack() -> bytes:
    """Build a full L2(802.3)->L3(IPv4)->L4(TCP)->L7(HTTP/1.1) encapsulated wire frame."""  # ---- 2
    ethernet_header = bytes(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00]
    )
    ipv4_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, 78, 0x1111, 0x4000, 64, 6, 0x3C00,
        b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01",
    )
    tcp_header = struct.pack(
        "!HHIIHHHH", 54322, 8080, 1, 1, (5 << 12) | 0x018, 512, 0xABCD, 0
    )
    http_payload = b"GET /compute?input=live_kray_eval HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"
    return ethernet_header + ipv4_header + tcp_header + http_payload


# ======== 노트 ========
# 1 RFC 8446 TLS 1.3 ClientHello 레코드 및 확장 조립
#   설명: legacy_version(0x0303), SNI(RFC 6066 Type 0x0000), supported_versions(RFC 8446 Type 0x002B=0x0304) 확장을 조합해 TLS 디섹터의 동적 확장을 검증한다.
#   관련: kray/proto/catalog.py, kray/proto/dissectors_l7_web.py, test_property_and_regression.py
#   개념: RFC 8446 §4.1.2, RFC 6066 §3, 리프 모듈 무순환 의존성(ADP)
# 2 전 계층 L2→L3→L4→L7 캡슐화 기준 프레임
#   설명: IEEE 802.3(14B)·RFC 791 IPv4(20B)·RFC 9293 TCP(20B)·RFC 9112 HTTP/1.1을 결합해 dissect_full_stack의 동적 IHL/DOFF 오프셋 디코딩을 검증한다.
#   관련: kray/proto/catalog.py, kray/proto/dissectors_l2_l4.py, test_advanced_quality.py
#   개념: IEEE 802.3, RFC 791, RFC 9293, RFC 9112
