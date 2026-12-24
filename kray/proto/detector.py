# ---
# title: kray.proto.detector
# description: 위치 결합도 제거·SSOT 포트/강한 매직 우선 프로토콜 감지기 및 정규 ID 마스터 디섹터(EC-02)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 detect_protocol()은 약한 바이트 휴리스틱(_is_iscsi_payload, _is_icmp_or_bluetooth,
#   _is_plausible_wifi_80211)이 명시적 well-known port_hint(123/323 NTP)와 강한 멀티바이트
#   매직(\xfeSMB, SunRPC 100003, Kafka 길이 프레임)보다 먼저 실행되는 위치 결합도(Connascence
#   of Position) 결함으로 RFC 5905 NTP v4를 iSCSI로, port=0 SMB/Kafka/NFS를 ICMP/Wi-Fi로
#   오분류했다. 또한 인라인 포트 튜플을 중복 하드코딩하고 _build_corrupted_frame이 22종 카탈로그만
#   조회해 확장 8종·별칭 메타데이터를 유실하며 dissect_frame이 별칭 문자열로 정규 proto_id를 덮어썼다.
#   참고: 소프트웨어 아키텍처 The Hard Parts(Connascence of Position & Meaning), 리팩터링 2판
#   (Decompose Conditional), RFC 5905(NTP v4), RFC 7143(iSCSI BHS), ISO/IEC 25010:2023.
# [동작] 입력: raw bytes, port_hint, proto_hint → 처리: (1) 강한 멀티바이트/ASCII 매직 →
#   (2) REGISTRY 파생 PORT_DEFAULT_PROTOCOL 명시 포트 매핑 → (3) port=0 엄격 구조 휴리스틱
#   (iSCSI RFC 7143 BHS / NTP / Memcached / Kafka) → (4) port=0 L2/무선 휴리스틱 → (5) 기본값
#   순 판정 후 REGISTRY.lookup() 기반 정규 spec.proto_id 디섹션 → 출력: DissectedFrame.
# [확인] kray_proto_dissector.py test(22/22 detect+dissect), test_property_and_regression.py,
#   test_advanced_quality.py(NTP 123/323/0, SMB/NFS/Kafka port=0, 별칭/손상 프레임 회귀) 통과.
# [한계] 포트 힌트가 없고 프로토콜 매직이 없는 비정형 텍스트는 관례적 기본값 'http1'으로 분류한다.

"""Priority-ordered protocol auto-detector and canonical-ID master frame dissector."""

from __future__ import annotations

import struct

from kray.proto.catalog import PORT_DEFAULT_PROTOCOL, REGISTRY
from kray.proto.models import DissectedFrame, ProtocolSpec

__all__ = [
    "PORT_DEFAULT_PROTOCOL",
    "detect_protocol",
    "dissect_frame",
]

_HTTP1_PREFIXES = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"HTTP/",
)
_FTP_PREFIXES = (b"USER ", b"PASS ", b"220 ", b"QUIT", b"PASV", b"EPSV", b"RETR ", b"STOR ")
_RESP_PREFIXES = (b"*", b"$", b"+", b"-", b":")
_ISCSI_OPCODES = frozenset((0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x20, 0x21, 0x23, 0x25))


def _is_smb_magic(data: bytes) -> bool:
    if data.startswith(b"\xfeSMB"):
        return True
    return len(data) >= 8 and data[0] == 0x00 and data[4:8] == b"\xfeSMB"


def _is_nfs_sunrpc_magic(data: bytes) -> bool:
    if len(data) >= 24 and struct.unpack("!I", data[12:16])[0] == 100003:
        return True
    return len(data) >= 28 and bool(data[0] & 0x80) and struct.unpack("!I", data[16:20])[0] == 100003


def _is_tls_record_header(data: bytes) -> bool:
    return len(data) >= 5 and data[0] in (20, 21, 22, 23) and data[1] == 3 and data[2] in (1, 2, 3, 4)


def _is_pg_startup_header(data: bytes) -> bool:
    if len(data) < 8:
        return False
    pkt_len, code = struct.unpack("!II", data[:8])
    if code == 0x00030000 and 8 <= pkt_len <= len(data):
        return True
    if code == 80877103 and pkt_len == 8:
        return True
    return code == 80877102 and len(data) >= 16


def _is_postgres_signature(data: bytes) -> bool:
    if _is_pg_startup_header(data):
        return True
    if len(data) < 5 or data[0] not in b"QPBESXCDRZ":
        return False
    msg_len = struct.unpack("!I", data[1:5])[0]
    if msg_len == len(data) - 1:
        return True
    return 4 <= msg_len < len(data) - 1 and data[1 + msg_len] in b"QPBESXCDRZ"


def _is_mqtt_magic(data: bytes) -> bool:
    if len(data) < 2 or (data[0] >> 4) not in (1, 2, 3, 4, 8, 12):
        return False
    return b"MQTT" in data[:12] or data[1] == len(data) - 2


def _is_websocket_frame_header(data: bytes) -> bool:
    return (
        len(data) >= 2
        and (data[0] & 0x70) == 0
        and (data[0] & 0x0F) in (1, 2, 8, 9, 10)
        and bool(data[1] & 0x80)
    )


def _detect_strong_ascii_magic(data: bytes) -> str | None:
    if data.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
        return "http2"
    if data.startswith(_HTTP1_PREFIXES):
        return "http1"
    if data.startswith(b"SSH-"):
        return "ssh"
    if data.startswith(_FTP_PREFIXES):
        return "ftp"
    if data.startswith(_RESP_PREFIXES) and b"\r\n" in data:
        return "redis"
    if data.startswith(b"\x55\x4e\x49\x58"):
        return "unix"
    return None


def _detect_strong_binary_magic(data: bytes) -> str | None:
    """Detect high-specificity multi-byte wire signatures that override port defaults."""  # ---- 1
    if _is_smb_magic(data):
        return "smb"
    if _is_nfs_sunrpc_magic(data):
        return "nfs"
    if len(data) >= 4 and struct.unpack("!H", data[:2])[0] == 0x8100:
        return "vlan"
    if len(data) >= 8 and data[:4] == b"\x00\x01\x08\x00":
        return "arp"
    if _is_tls_record_header(data):
        return "tls"
    if _is_postgres_signature(data):
        return "postgres"
    if _is_mqtt_magic(data):
        return "mqtt"
    return None


def _is_iscsi_bhs_payload(data: bytes) -> bool:
    """Validate RFC 7143 iSCSI 48-byte BHS invariants so NTP v4 (0x23 0x00) never collides."""  # ---- 2
    if len(data) < 48 or (data[0] & 0x80) != 0:
        return False
    if (data[0] & 0x3F) not in _ISCSI_OPCODES:
        return False
    if (data[1] & 0x80) == 0 or data[2:4] != b"\x00\x00":
        return False
    total_ahs_bytes = data[4] * 4
    data_seg_len = int.from_bytes(data[5:8], "big")
    return 48 + total_ahs_bytes + data_seg_len <= len(data)


def _is_ntp_payload(data: bytes) -> bool:
    if len(data) != 48:
        return False
    version = (data[0] >> 3) & 0x07
    mode = data[0] & 0x07
    return version in (3, 4) and 1 <= mode <= 6 and data[1] <= 16


def _is_memcached_binary_payload(data: bytes) -> bool:
    if len(data) < 24 or data[0] not in (0x80, 0x81):
        return False
    key_len = struct.unpack("!H", data[2:4])[0]
    extras_len = data[4]
    total_body = struct.unpack("!I", data[8:12])[0]
    return total_body == len(data) - 24 and key_len + extras_len <= total_body


def _is_kafka_binary_payload(data: bytes) -> bool:
    if len(data) < 12:
        return False
    msg_size = struct.unpack("!I", data[:4])[0]
    if msg_size != len(data) - 4:
        return False
    api_key, api_ver, _corr_id, client_len = struct.unpack("!hhih", data[4:14]) if len(data) >= 14 else (-1, -1, 0, -2)
    return 0 <= api_key <= 74 and 0 <= api_ver <= 20 and client_len >= -1 and (8 + max(0, client_len) <= msg_size)


def _detect_portless_structured_binary(data: bytes) -> str | None:
    if _is_iscsi_bhs_payload(data):
        return "iscsi"
    if _is_ntp_payload(data):
        return "ntp"
    if _is_memcached_binary_payload(data):
        return "memcached"
    if _is_kafka_binary_payload(data):
        return "kafka"
    return None


def _is_valid_wifi_subtype(frame_type_code: int, subtype: int) -> bool:
    if frame_type_code == 0:
        return subtype <= 13
    if frame_type_code == 1:
        return subtype >= 7
    if frame_type_code == 2:
        return subtype <= 12
    return False


def _is_plausible_wifi_80211(data: bytes) -> bool:
    """Validate 802.11 FC version/type/subtype & duration to curb random-byte false positives (EC-02)."""
    if len(data) < 24 or (data[0] & 0x03) != 0:
        return False
    frame_control, duration_us = struct.unpack("<HH", data[:4])
    frame_type_code = (frame_control >> 2) & 0x03
    subtype = (frame_control >> 4) & 0x0F
    if not _is_valid_wifi_subtype(frame_type_code, subtype) or (duration_us & 0x8000) != 0:
        return False
    addr1, addr2 = data[4:10], data[10:16]
    return addr1 != addr2 and addr1 != b"\x00" * 6 and addr2 != b"\x00" * 6


def _detect_weak_link_or_wireless(data: bytes, port_hint: int) -> str | None:
    if port_hint != 0:
        return None
    if len(data) >= 8 and data[0] in (0, 3, 8, 11) and data[1] <= 15:
        return "icmp"
    if len(data) >= 9 and data[0] in (1, 2, 3, 4) and data[1:3] != b"\x00\x00":
        handle = struct.unpack("<H", data[1:3])[0] & 0x0FFF
        if 0 < handle < 0x0EFF:
            return "bluetooth"
    return "wifi" if _is_plausible_wifi_80211(data) else None


_WEBSOCKET_UPGRADE_PROTOCOLS = frozenset({"http1", "http2", "tls", "websocket"})


def _is_websocket_port_upgrade(data: bytes, port_hint: int) -> bool:
    if port_hint <= 0:
        return False
    port_default_protocol = PORT_DEFAULT_PROTOCOL.get(port_hint)
    if port_default_protocol is not None and port_default_protocol not in _WEBSOCKET_UPGRADE_PROTOCOLS:
        return False
    return _is_websocket_frame_header(data)


def detect_protocol(data: bytes, port_hint: int = 0) -> str:
    """Detect protocol ID: strong magic -> WS upgrade -> REGISTRY port hint -> structured binary -> L2 heuristics."""
    if not data:
        return PORT_DEFAULT_PROTOCOL.get(port_hint, "http1")
    for detector in (_detect_strong_ascii_magic, _detect_strong_binary_magic):
        matched = detector(data)
        if matched is not None:
            return matched
    if _is_websocket_port_upgrade(data, port_hint):
        return "websocket"
    if port_hint > 0 and port_hint in PORT_DEFAULT_PROTOCOL:
        return PORT_DEFAULT_PROTOCOL[port_hint]
    structured = _detect_portless_structured_binary(data)
    if structured is not None:
        return structured
    if port_hint == 0 and _is_websocket_frame_header(data):
        return "websocket"
    weak_l2 = _detect_weak_link_or_wireless(data, port_hint)
    if weak_l2 is not None:
        return weak_l2
    return PORT_DEFAULT_PROTOCOL.get(port_hint, "http1")


def dissect_frame(data: bytes, port_hint: int = 0, proto_hint: str = "") -> DissectedFrame:
    """Dissect raw wire bytes across all registered protocols with canonical spec.proto_id."""  # ---- 3
    if not data:
        frame = DissectedFrame(proto_hint or "raw", "Raw Payload", "L2-L7", "Empty Packet (0 bytes)")
        frame.raw_data = b""
        frame.add_field("Frame Status", "EMPTY_PAYLOAD", "", "Zero-length packet or socket buffer")
        frame.add_field("Payload Length", 0, "0x0", "0 bytes")
        return frame

    requested_id = proto_hint.lower() if proto_hint else detect_protocol(data, port_hint)
    spec = REGISTRY.lookup(requested_id)
    if spec is None:
        return _build_unsupported_frame(requested_id, data)

    try:
        frame = spec.dissect_handler(data)
    except (ValueError, struct.error, IndexError, KeyError, UnicodeError, TypeError, ArithmeticError) as exc:
        return _build_corrupted_frame(spec, data, exc)

    frame.proto_id = spec.proto_id
    if not frame.fields:
        frame.summary = f"[TRUNCATED_FRAME: {frame.proto_name}] ({len(data)} bytes)"
        frame.add_field(
            "Frame Status",
            "TRUNCATED_FRAME",
            description=f"Payload size ({len(data)} bytes) is smaller than required minimum protocol header",
        )
        frame.add_field(
            "Payload Length", len(data), hex_repr=f"0x{len(data):x}", description="Incomplete wire payload received"
        )
    return frame


def _build_unsupported_frame(protocol_id: str, data: bytes) -> DissectedFrame:
    frame = DissectedFrame(
        protocol_id,
        f"Unsupported Protocol ({protocol_id})",
        "L2-L7",
        f"[UNSUPPORTED_PROTOCOL: {protocol_id}] ({len(data)} bytes)",
    )
    frame.raw_data = data
    frame.add_field("Frame Status", "UNSUPPORTED_PROTOCOL", description=f"Unknown protocol hint '{protocol_id}'")
    frame.add_field("Payload Length", len(data), hex_repr=f"0x{len(data):x}")
    return frame


def _build_corrupted_frame(spec: ProtocolSpec, data: bytes, exc: Exception) -> DissectedFrame:
    frame = DissectedFrame(
        spec.proto_id,
        spec.name,
        spec.osi,
        f"[CORRUPTED_FRAME: {type(exc).__name__}: {exc}]",
    )
    frame.raw_data = data
    frame.add_field(
        "Parsing Error", f"{type(exc).__name__}: {exc}", description="Parser exception during frame dissection"
    )
    frame.add_field("Payload Length", len(data), hex_repr=f"0x{len(data):x}")
    frame.add_field("Frame Status", "MALFORMED_OR_TRUNCATED")
    return frame


# ======== 노트 ========
# 1 강한 매직 시그니처 → 명시적 REGISTRY 포트 → 약한 휴리스틱 계층화
#   설명: port_hint=0에서 SMB(\xfeSMB)·NFS(SunRPC 100003)·Kafka가 ICMP/Wi-Fi에 선점되거나,
#   port_hint=123/323 NTP 패킷이 iSCSI 휴리스틱에 덮어써지던 위치 결합도(Connascence of Position)를 해소한다.
#   관련: kray/proto/catalog.py, kray/proto/dissectors_l7_storage.py, test_advanced_quality.py
#   개념: 소프트웨어 아키텍처 The Hard Parts(Connascence of Position), 리팩터링 2판(Decompose Conditional)
# 2 RFC 7143 iSCSI BHS 불변식 검증
#   설명: iSCSI BHS의 bit 7==0, Final bit, reserved bytes[2:4]==0x0000, AHS+DataSegmentLength 경계를
#   검증해 RFC 5905 NTP v4(0x23 0x00 0x04 0xec)와의 바이트 충돌을 차단한다.
#   관련: kray/proto/dissectors_l7_storage.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 7143 §10.2.1, RFC 5905 §7.3
# 3 정규 proto_id 및 전체 레지스트리 손상 메타데이터 보존
#   설명: dissect_frame이 별칭 문자열 대신 spec.proto_id를 기록하고, _build_corrupted_frame이
#   22종 카탈로그 대신 REGISTRY.lookup()의 ProtocolSpec을 사용해 확장 8종·28개 별칭의 OSI 계층을 정확히 보고한다.
#   관련: kray/proto/catalog.py, kray/proto/models.py, test_advanced_quality.py
#   개념: 클린 소프트웨어(OCP/DRY), 오브젝트(다형적 레지스트리)
