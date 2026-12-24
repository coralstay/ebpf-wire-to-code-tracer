# ---
# title: kray.proto.dissectors_l7_data
# description: DNS·Redis RESP2/3 L7 디섹터 및 DB·브로커 디섹터 통합 파사드
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-23'
# ---
# [왜] 기존 dissectors_l7_data.py(681줄)에서 MySQL·PostgreSQL·Kafka·MQTT를
#   dissectors_l7_db_mq.py로 분리하고 DNS·Redis 파서에 집중하면서 기존 공개 심볼 계약을 유지한다.
# [동작] 입력: L7 원시 바이트열 → 처리: RFC 1035 DNS 압축 포인터 순환 방어 및 RESP2/3
#   바이트 안전 디코딩 수행, DB·브로커 디섹터 재노출 → 출력: DissectedFrame.
# [확인] test_property_and_regression.py(PBT-06~07, REG-01) 및 test_advanced_quality.py 통과.
# [한계] Redis 중첩 배열은 DoS 방어를 위해 최대 깊이 4·최대 원소 64개로 제한해 표시한다.

"""Pure L7 DNS and Redis RESP2/3 dissectors, plus re-exports for DB/MQ dissectors."""

from __future__ import annotations

import struct

from kray.proto.dissectors_l7_db_mq import (
    dissect_kafka,
    dissect_mqtt,
    dissect_mysql,
    dissect_postgres,
)
from kray.proto.models import REDACTED_VALUE, DissectedFrame, escape_control_chars

__all__ = [
    "dissect_dns",
    "dissect_kafka",
    "dissect_mqtt",
    "dissect_mysql",
    "dissect_postgres",
    "dissect_redis",
]

_DNS_MAX_NAME_LEN = 255
_RESP_MAX_DIGITS = 18
_RESP_MAX_ELEMENTS = 64
_RESP_MAX_DEPTH = 4

_RESP_TYPE_MAP: dict[int, str] = {
    ord("+"): "Simple String",
    ord("-"): "Error",
    ord(":"): "Integer",
    ord("$"): "Bulk String",
    ord("*"): "Array",
    ord("_"): "Null (RESP3)",
    ord("#"): "Boolean (RESP3)",
    ord(","): "Double (RESP3)",
    ord("("): "Big Number (RESP3)",
    ord("!"): "Blob Error (RESP3)",
    ord("="): "Verbatim String (RESP3)",
    ord("%"): "Map (RESP3)",
    ord("~"): "Set (RESP3)",
    ord(">"): "Push (RESP3)",
}


def _resolve_dns_pointer(
    data: bytes, offset: int, label_length: int, visited_offsets: set[int]
) -> tuple[int | None, bool]:
    if offset + 1 >= len(data):
        return None, False
    pointer_target = ((label_length & 0x3F) << 8) | data[offset + 1]
    if pointer_target >= len(data) or pointer_target in visited_offsets:
        return None, True
    return pointer_target, False


def _decode_dns_label_text(data: bytes, offset: int, label_length: int) -> tuple[str, int] | None:
    if (label_length & 0xC0) != 0:
        return None
    label_start = offset + 1
    label_end = label_start + label_length
    if label_end > len(data):
        return None
    return data[label_start:label_end].decode("latin1", errors="replace"), label_end


def _decode_dns_name(data: bytes, start_offset: int) -> tuple[list[str], int, bool]:
    """Decode RFC 1035 §4.1.4 QNAME with compression pointer loop guard (EC-07)."""  # ---- 1
    labels: list[str] = []
    visited_offsets: set[int] = set()
    offset = start_offset
    end_offset = start_offset
    jumped = False
    total_chars = 0

    while offset < len(data):
        if offset in visited_offsets:
            return labels, end_offset, True
        visited_offsets.add(offset)
        label_length = data[offset]
        if label_length == 0:
            return labels, (end_offset if jumped else offset + 1), False
        if (label_length & 0xC0) == 0xC0:
            if not jumped and offset + 1 < len(data):
                end_offset, jumped = offset + 2, True
            pointer_target, loop_detected = _resolve_dns_pointer(data, offset, label_length, visited_offsets)
            if pointer_target is None:
                return labels, end_offset, loop_detected
            offset = pointer_target
            continue
        decoded_label = _decode_dns_label_text(data, offset, label_length)
        if decoded_label is None:
            break
        label_text, offset = decoded_label
        total_chars += len(label_text) + 1
        if total_chars > _DNS_MAX_NAME_LEN:
            break
        labels.append(label_text)
        if not jumped:
            end_offset = offset
    return labels, end_offset, False


def dissect_dns(data: bytes) -> DissectedFrame:
    """Dissect RFC 1035 DNS packet with compression pointer cycle protection."""
    frame = DissectedFrame("dns", "DNS (Domain Name System)", "L7 (Application)", "DNS Packet")
    frame.raw_data = data
    if len(data) < 12:
        return frame

    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    qr_flag = (flags >> 15) & 1
    rcode = flags & 0x0F
    qr_name = "Response" if qr_flag else "Query"
    rcodes = {0: "NoError", 1: "FormErr", 2: "ServFail", 3: "NXDomain", 5: "Refused"}
    rcode_name = rcodes.get(rcode, str(rcode))

    frame.summary = f"DNS {qr_name}: id=0x{tx_id:04x} (Q={qdcount}, A={ancount}, RCODE={rcode_name})"
    frame.add_field("Transaction ID", f"0x{tx_id:04x}", data[0:2].hex())
    frame.add_field("Flags", f"0x{flags:04x} [{qr_name}, RCODE={rcode_name}]", data[2:4].hex())
    frame.add_field("Questions (QDCOUNT)", qdcount, data[4:6].hex())
    frame.add_field("Answers (ANCOUNT)", ancount, data[6:8].hex())
    frame.add_field("Authority RRs (NSCOUNT)", nscount, data[8:10].hex())
    frame.add_field("Additional RRs (ARCOUNT)", arcount, data[10:12].hex())

    labels, next_offset, loop_detected = _decode_dns_name(data, 12)
    if loop_detected:
        frame.add_field(
            "Compression Warning", "POINTER_LOOP_DETECTED", description="RFC 1035 §4.1.4 cycle blocked"
        )
    if labels:
        qname = ".".join(labels)
        qtype = (
            struct.unpack("!H", data[next_offset : next_offset + 2])[0]
            if next_offset + 2 <= len(data)
            else 1
        )
        qtypes = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 12: "PTR"}
        qtype_name = qtypes.get(qtype, f"TYPE{qtype}")
        frame.add_field("Query QNAME", qname)
        frame.add_field("Query QTYPE", f"{qtype_name} ({qtype})")
        frame.summary = f"DNS {qr_name}: {qname} ({qtype_name})"
    return frame


def _parse_resp_line_int(raw_line: bytes) -> int | None:
    if not raw_line or len(raw_line) > _RESP_MAX_DIGITS:
        return None
    try:
        return int(raw_line.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None


def _parse_resp_bulk_string(
    data: bytes, header_body: bytes, next_offset: int
) -> tuple[str, int] | None:
    byte_len = _parse_resp_line_int(header_body)
    if byte_len is None:
        return None
    if byte_len < 0:
        return "NULL", next_offset
    end_offset = min(len(data), next_offset + byte_len)
    payload_text = data[next_offset:end_offset].decode("latin1", errors="replace")
    consumed = end_offset + 2 if data[end_offset : end_offset + 2] == b"\r\n" else end_offset
    return payload_text, consumed


def _parse_resp_collection(
    data: bytes, prefix: int, header_body: bytes, next_offset: int, depth: int
) -> tuple[str, int] | None:
    count = _parse_resp_line_int(header_body)
    if count is None:
        return None
    if count < 0:
        return "NULL_ARRAY", next_offset
    item_target = count * 2 if prefix == ord("%") else count
    return _parse_resp_aggregate(data, next_offset, min(item_target, _RESP_MAX_ELEMENTS), depth)


def _parse_resp_value(data: bytes, offset: int, depth: int = 0) -> tuple[str, int] | None:
    """Byte-offset streaming RESP2/RESP3 parser preserving embedded CRLF bytes (EC-04)."""  # ---- 2
    if offset >= len(data) or depth > _RESP_MAX_DEPTH:
        return None
    crlf_offset = data.find(b"\r\n", offset)
    if crlf_offset < 0:
        return None
    prefix = data[offset]
    header_body = data[offset + 1 : crlf_offset]
    next_offset = crlf_offset + 2

    if prefix in (ord("$"), ord("!"), ord("=")):
        return _parse_resp_bulk_string(data, header_body, next_offset)
    if prefix in (ord("*"), ord("~"), ord(">"), ord("%")):
        return _parse_resp_collection(data, prefix, header_body, next_offset, depth)
    if prefix == ord("_"):
        return "NULL", next_offset
    return header_body.decode("latin1", errors="replace"), next_offset


def _parse_resp_aggregate(
    data: bytes, start_offset: int, item_count: int, depth: int
) -> tuple[str, int]:
    items: list[str] = []
    cursor = start_offset
    for _ in range(item_count):
        parsed = _parse_resp_value(data, cursor, depth + 1)
        if parsed is None:
            break
        decoded_value, cursor = parsed
        items.append(decoded_value)
    return " ".join(items), cursor


def _redact_redis_hello_tokens(frame: DissectedFrame, tokens: list[str]) -> str:
    out = list(tokens)
    idx = 1
    while idx < len(out):
        if out[idx].upper() == "AUTH" and idx + 2 < len(out):
            for secret_idx in (idx + 1, idx + 2):
                frame.redact_secret_bytes(out[secret_idx].encode("latin1", errors="ignore"))
                out[secret_idx] = REDACTED_VALUE
            idx += 3
            continue
        idx += 1
    return " ".join(out)


def _redact_redis_acl_tokens(frame: DissectedFrame, tokens: list[str]) -> str:
    out = list(tokens)
    for idx in range(3, len(out)):
        tok = out[idx]
        if tok.startswith((">", "<", "#", "!")):
            if len(tok) > 1:
                frame.redact_secret_bytes(tok[1:].encode("latin1", errors="ignore"))
            out[idx] = f"{tok[0]}{REDACTED_VALUE}"
    return " ".join(out)


def _redact_redis_config_tokens(frame: DissectedFrame, tokens: list[str]) -> str | None:
    if (
        len(tokens) >= 4
        and tokens[1].upper() == "SET"
        and tokens[2].lower() in ("requirepass", "masterauth")
    ):
        for secret_tok in tokens[3:]:
            frame.redact_secret_bytes(secret_tok.encode("latin1", errors="ignore"))
        return " ".join([*tokens[:3], *([REDACTED_VALUE] * (len(tokens) - 3))])
    return None


def _redact_redis_command_tokens(frame: DissectedFrame, raw_command: str) -> str:
    tokens = raw_command.split()
    if not tokens:
        return raw_command
    cmd = tokens[0].upper()
    if cmd == "AUTH" and len(tokens) >= 2:
        for secret_tok in tokens[1:]:
            frame.redact_secret_bytes(secret_tok.encode("latin1", errors="ignore"))
        return " ".join(["AUTH", *([REDACTED_VALUE] * (len(tokens) - 1))])
    if cmd == "HELLO":
        return _redact_redis_hello_tokens(frame, tokens)
    if cmd == "CONFIG":
        redacted_cfg = _redact_redis_config_tokens(frame, tokens)
        if redacted_cfg is not None:
            return redacted_cfg
    if cmd == "ACL" and len(tokens) >= 4 and tokens[1].upper() == "SETUSER":
        return _redact_redis_acl_tokens(frame, tokens)
    return raw_command


def dissect_redis(data: bytes) -> DissectedFrame:
    """Dissect binary-safe Redis RESP2/RESP3 frames with AUTH redaction & control escaping."""
    frame = DissectedFrame("redis", "Redis (RESP 2/3)", "L7 (Application)", "Redis Command/Reply")
    frame.raw_data = data
    if not data:
        return frame

    first_byte = data[0]
    prefix_char = chr(first_byte) if 32 <= first_byte <= 126 else f"0x{first_byte:02x}"
    type_name = _RESP_TYPE_MAP.get(first_byte, "Inline Command")
    frame.add_field("RESP Type", f"{type_name} ('{prefix_char}')", data[:1].hex())

    if first_byte in (ord("*"), ord("~"), ord(">"), ord("%")):
        _dissect_redis_array(frame, data)
    elif first_byte in (ord("$"), ord("!"), ord("=")):
        parsed = _parse_resp_value(data, 0)
        if parsed is not None:
            decoded_value = escape_control_chars(parsed[0])
            frame.summary = f"Redis {type_name}: {decoded_value}"
            frame.add_field("Content", decoded_value)
        else:
            clean = escape_control_chars(data.decode("latin1", errors="replace").replace("\r\n", " ").strip())
            frame.summary = f"Redis: {clean}"
            frame.add_field("Content", clean)
    else:
        parsed = _parse_resp_value(data, 0)
        raw_clean = (
            parsed[0]
            if parsed is not None
            else data.decode("latin1", errors="replace").replace("\r\n", " ").strip()
        )
        redacted = escape_control_chars(_redact_redis_command_tokens(frame, raw_clean))
        frame.summary = f"Redis: {redacted}"
        frame.add_field("Content", redacted)
    return frame


def _dissect_redis_array(frame: DissectedFrame, data: bytes) -> None:
    crlf_offset = data.find(b"\r\n")
    elem_count = _parse_resp_line_int(data[1:crlf_offset]) if crlf_offset > 0 else None
    if elem_count is None:
        clean = escape_control_chars(data.decode("latin1", errors="replace").strip())
        frame.summary = f"Redis: {clean[:80]}"
        frame.add_field("Array Status", "MALFORMED_COUNT")
        return
    frame.add_field("Array Count", elem_count)
    if elem_count < 0:
        frame.summary = "Redis Command: NULL"
        frame.add_field("Parsed Command", "NULL")
        return
    parsed = _parse_resp_value(data, 0)
    if parsed is not None and parsed[0]:
        redacted_cmd = escape_control_chars(_redact_redis_command_tokens(frame, parsed[0]))
        frame.summary = f"Redis Command: {redacted_cmd}"
        frame.add_field("Parsed Command", redacted_cmd)


# ======== 노트 ========
# 1 DNS 압축 포인터 순환 방어
#   설명: 0xC0 압축 포인터를 해석하면서 visited_offsets로 자기참조 무한 루프를 차단하고 정확한 QTYPE 오프셋을 계산한다(EC-07).
#   관련: kray/proto/catalog.py, test_advanced_quality.py
#   개념: RFC 1035 §2.3.4·§4.1.4
# 2 바이너리 안전 Redis RESP2/RESP3 파서
#   설명: 선언된 바이트 길이만큼 정확히 소비해 CRLF 스머글링을 차단하고 DB/MQ 디섹터는 dissectors_l7_db_mq.py에서 재노출한다.
#   관련: kray/proto/dissectors_l7_db_mq.py, test_advanced_quality.py
#   개념: Redis RESP2/RESP3 Spec, Code Complete 2 Ch.8
