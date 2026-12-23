# ---
# title: kray.proto.dissectors_l7_data
# description: 데이터·메시징·DNS L7 프로토콜 디섹터(DNS, Redis RESP2/3, MySQL, PostgreSQL, Kafka, MQTT)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Phase 1A 감사에서 Redis RESP \r\n 스머글링·Null/RESP3 누락(EC-04), PostgreSQL
#   SSLRequest/CancelRequest·파이프라이닝 경계 혼입(EC-05), DNS 압축 포인터 순환 미방어(EC-07),
#   MQTT 2~4B 가변 길이 및 QoS Packet ID 누락(EC-08)이 적발되었다. RFC 1035(DNS), Redis RESP2/3
#   스펙, MySQL 4.1+ 와이어 프로토콜, PostgreSQL Wire Protocol 3.0, Apache Kafka Binary Protocol,
#   OASIS MQTT v3.1.1/v5.0 및 Code Complete 2(Ch.8 방어적 프로그래밍)에 따라 보강한다.
# [동작] 입력: L7 원시 바이트열 → 처리: RFC 1035 DNS 압축 포인터 방문 집합 추적, RESP2/3 바이트
#   소비, PostgreSQL msg_len 경계 슬라이싱, OASIS MQTT Variable Byte Integer 디코딩 → 출력: DissectedFrame.
# [확인] test_property_and_regression.py(PBT-06~07, REG-01) 및 test_advanced_quality.py(EC-04/05/07/08, MR-02) 통과.
# [한계] Redis 중첩 배열은 DoS 방어를 위해 최대 깊이 4·최대 원소 64개로 제한해 표시한다.

"""Pure L7 data, messaging, and DNS protocol dissectors (DNS, Redis, MySQL, Postgres, Kafka, MQTT)."""

from __future__ import annotations

import struct

from kray.proto.models import REDACTED_VALUE, DissectedFrame, escape_control_chars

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
    data: bytes,
    offset: int,
    label_length: int,
    visited_offsets: set[int],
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
    data: bytes,
    header_body: bytes,
    next_offset: int,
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
    data: bytes,
    prefix: int,
    header_body: bytes,
    next_offset: int,
    depth: int,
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
    data: bytes,
    start_offset: int,
    item_count: int,
    depth: int,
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


def dissect_mysql(data: bytes) -> DissectedFrame:
    """Dissect MySQL / MariaDB client-server binary protocol packet."""
    frame = DissectedFrame("mysql", "MySQL / MariaDB", "L7 (Application)", "MySQL Packet")
    frame.raw_data = data
    if len(data) < 4:
        return frame

    packet_len = data[0] | (data[1] << 8) | (data[2] << 16)
    seq_id = data[3]
    frame.add_field("Packet Length", f"{packet_len} bytes", data[:3].hex())
    frame.add_field("Sequence ID", seq_id, data[3:4].hex())
    if len(data) < 5:
        return frame

    command_code = data[4]
    command_map = {
        0x00: "OK_Packet",
        0x01: "COM_QUIT",
        0x02: "COM_INIT_DB",
        0x03: "COM_QUERY",
        0x04: "COM_FIELD_LIST",
        0x0E: "COM_PING",
        0xFE: "EOF_Packet",
        0xFF: "ERR_Packet",
    }
    command_name = command_map.get(command_code, f"Command(0x{command_code:02x})")
    frame.add_field("Command / Type", f"{command_name} (0x{command_code:02x})", data[4:5].hex())

    if command_code == 0x03 and len(data) > 5:
        query_end = min(len(data), 4 + packet_len) if packet_len >= 1 else len(data)
        query_str = data[5:query_end].decode("latin1", errors="replace")
        frame.summary = f"MySQL Query: {query_str[:60]}"
        frame.add_field("SQL Statement", query_str)
    elif command_code == 0x00:
        frame.summary = "MySQL Response: OK_Packet"
    elif command_code == 0xFF and len(data) >= 7:
        err_code = struct.unpack("<H", data[5:7])[0]
        frame.summary = f"MySQL Response: ERR_Packet ({err_code})"
        frame.add_field("Error Code", err_code, data[5:7].hex())
    else:
        frame.summary = f"MySQL: {command_name}"
    return frame


def _count_pipelined_pg_messages(data: bytes, first_end: int) -> int:
    count = 1
    cursor = first_end
    while cursor + 5 <= len(data):
        next_len = struct.unpack("!I", data[cursor + 1 : cursor + 5])[0]
        if next_len < 4 or cursor + 1 + next_len > len(data):
            break
        count += 1
        cursor += 1 + next_len
    return count


def _dissect_postgres_startup_packet(frame: DissectedFrame, data: bytes) -> bool:
    if len(data) < 8:
        return False
    packet_length, magic_code = struct.unpack("!II", data[:8])
    if magic_code == 0x00030000:
        frame.summary = "Postgres: StartupMessage (v3.0)"
        frame.add_field("Packet Length", packet_length, data[:4].hex())
        frame.add_field("Protocol Version", "3.0 (0x00030000)", data[4:8].hex())
        return True
    if magic_code == 80877103 and packet_length == 8:
        frame.summary = "Postgres: SSLRequest (v3.0)"
        frame.add_field("Packet Length", packet_length, data[:4].hex())
        frame.add_field("Request Code", "SSLRequest (80877103)", data[4:8].hex())
        return True
    if magic_code == 80877102 and len(data) >= 16:
        backend_pid, _secret_key = struct.unpack("!II", data[8:16])
        frame.redact_raw_slice(12, 16)
        frame.summary = f"Postgres: CancelRequest (PID={backend_pid})"
        frame.add_field("Packet Length", packet_length, data[:4].hex())
        frame.add_field("Request Code", "CancelRequest (80877102)", data[4:8].hex())
        frame.add_field("Backend PID", backend_pid, data[8:12].hex())
        frame.add_field("Secret Key", REDACTED_VALUE, "", "Redacted 32-bit cancel secret")
        return True
    return False


def dissect_postgres(data: bytes) -> DissectedFrame:
    """Dissect PostgreSQL Wire Protocol 3.0 including SSLRequest, CancelRequest & pipelining (EC-05)."""  # ---- 3
    frame = DissectedFrame("postgres", "PostgreSQL", "L7 (Application)", "PostgreSQL Message")
    frame.raw_data = data
    if _dissect_postgres_startup_packet(frame, data) or len(data) < 5:
        return frame
    msg_type = chr(data[0]) if 32 <= data[0] <= 126 else f"0x{data[0]:02x}"
    msg_len = struct.unpack("!I", data[1:5])[0]
    type_names = {
        "Q": "Simple Query",
        "P": "Parse",
        "B": "Bind",
        "E": "Execute",
        "S": "Sync",
        "X": "Terminate",
        "C": "CommandComplete",
        "D": "DataRow",
        "R": "Authentication",
        "Z": "ReadyForQuery",
        "p": "PasswordMessage",
    }
    type_label = type_names.get(msg_type, f"Message({msg_type})")
    frame.add_field("Message Type", f"'{msg_type}' ({type_label})", data[:1].hex())
    frame.add_field("Length", f"{msg_len} bytes", data[1:5].hex())
    if msg_len < 4:
        frame.summary = f"[MALFORMED_FRAME: Postgres {type_label} msg_len={msg_len} < 4]"
        frame.add_field("Frame Status", "MALFORMED_LENGTH", description="PostgreSQL msg_len must be >= 4")
        return frame

    msg_end = min(len(data), 1 + msg_len)
    frame.summary = f"Postgres: {type_label} (Len: {msg_len})"
    if msg_type == "p" and msg_end > 5:
        frame.redact_raw_slice(5, msg_end)
        frame.summary = "Postgres: PasswordMessage [REDACTED]"
        frame.add_field("Credentials", REDACTED_VALUE, "", "Redacted PostgreSQL PasswordMessage payload")
    elif msg_type == "Q" and msg_end > 5:
        query_str = data[5:msg_end].rstrip(b"\x00").decode("latin1", errors="replace")
        frame.summary = f"Postgres Query: {query_str[:60]}"
        frame.add_field("SQL Query", query_str)
    if msg_end < len(data):
        pipelined_count = _count_pipelined_pg_messages(data, msg_end)
        if pipelined_count > 1:
            frame.add_field("Pipelined Messages", pipelined_count)
    return frame


def dissect_kafka(data: bytes) -> DissectedFrame:
    """Dissect Apache Kafka binary request/response wire frame."""
    frame = DissectedFrame("kafka", "Apache Kafka", "L7 (Application)", "Kafka Message")
    frame.raw_data = data
    if len(data) < 8:
        return frame

    msg_size = struct.unpack("!I", data[:4])[0]
    api_key, api_ver = struct.unpack("!hh", data[4:8])
    api_map = {
        0: "Produce",
        1: "Fetch",
        2: "ListOffsets",
        3: "Metadata",
        8: "OffsetCommit",
        9: "OffsetFetch",
        10: "FindCoordinator",
        11: "JoinGroup",
        14: "SyncGroup",
        18: "ApiVersions",
    }
    api_name = api_map.get(api_key, f"API_{api_key}")
    frame.summary = f"Kafka Request: {api_name} (v{api_ver})"
    frame.add_field("Message Size", f"{msg_size} bytes", data[:4].hex())
    frame.add_field("API Key", f"{api_name} ({api_key})", data[4:6].hex())
    frame.add_field("API Version", api_ver, data[6:8].hex())

    if len(data) >= 12:
        correlation_id = struct.unpack("!i", data[8:12])[0]
        frame.add_field("Correlation ID", correlation_id, data[8:12].hex())
        frame.summary = f"Kafka Request: {api_name} (v{api_ver}, CorrID: {correlation_id})"
    if len(data) >= 14:
        client_id_len = struct.unpack("!h", data[12:14])[0]
        if client_id_len > 0 and len(data) >= 14 + client_id_len:
            client_id = data[14 : 14 + client_id_len].decode("utf-8", errors="replace")
            frame.add_field("Client ID", client_id)
    return frame


def _decode_mqtt_varint(data: bytes, start_offset: int) -> tuple[int, int] | None:
    """Decode OASIS MQTT v3.1.1/v5.0 Variable Byte Integer (1..4 bytes, EC-08)."""  # ---- 4
    multiplier = 1
    value = 0
    cursor = start_offset
    for _ in range(4):
        if cursor >= len(data):
            return None
        encoded_byte = data[cursor]
        cursor += 1
        value += (encoded_byte & 0x7F) * multiplier
        if (encoded_byte & 0x80) == 0:
            return value, cursor
        multiplier *= 128
    return None


def _skip_mqtt_utf8_field(data: bytes, cursor: int, limit: int) -> tuple[int, int, int] | None:
    if cursor + 2 > limit:
        return None
    field_len = (data[cursor] << 8) | data[cursor + 1]
    start = cursor + 2
    end = start + field_len
    if end > limit:
        return None
    return start, end, end


def _advance_mqtt_v5_props(data: bytes, cursor: int, limit: int, proto_level: int) -> int | None:
    if proto_level < 5:
        return cursor
    prop_varint = _decode_mqtt_varint(data, cursor)
    if prop_varint is None:
        return None
    next_cursor = prop_varint[1] + prop_varint[0]
    return next_cursor if next_cursor <= limit else None


def _advance_mqtt_will_fields(
    data: bytes, cursor: int, limit: int, proto_level: int, connect_flags: int
) -> int | None:
    if not (connect_flags & 0x04):
        return cursor
    next_cursor = _advance_mqtt_v5_props(data, cursor, limit, proto_level)
    if next_cursor is None:
        return None
    for _ in range(2):  # Will Topic + Will Payload
        span = _skip_mqtt_utf8_field(data, next_cursor, limit)
        if span is None:
            return None
        next_cursor = span[2]
    return next_cursor


def _redact_mqtt_connect_credentials(
    frame: DissectedFrame,
    data: bytes,
    body_offset: int,
    remaining_length: int,
) -> None:
    limit = min(len(data), body_offset + remaining_length)
    proto_span = _skip_mqtt_utf8_field(data, body_offset, limit)
    if proto_span is None:
        return
    frame.add_field("Protocol Name", data[proto_span[0] : proto_span[1]].decode("latin1", errors="replace"))
    cursor = proto_span[2]
    if cursor + 4 > limit:
        return
    proto_level, connect_flags = data[cursor], data[cursor + 1]
    cursor = _advance_mqtt_v5_props(data, cursor + 4, limit, proto_level)
    if cursor is None:
        return
    client_span = _skip_mqtt_utf8_field(data, cursor, limit)
    if client_span is None:
        return
    cursor = _advance_mqtt_will_fields(data, client_span[2], limit, proto_level, connect_flags)
    if cursor is None:
        return
    if connect_flags & 0x80:  # Username Flag
        user_span = _skip_mqtt_utf8_field(data, cursor, limit)
        if user_span is None:
            return
        cursor = user_span[2]
    if connect_flags & 0x40:  # Password Flag
        pw_span = _skip_mqtt_utf8_field(data, cursor, limit)
        if pw_span is not None:
            frame.redact_raw_slice(pw_span[0], pw_span[1])
            frame.add_field("Password", REDACTED_VALUE, "", "Redacted MQTT CONNECT password")


def dissect_mqtt(data: bytes) -> DissectedFrame:
    """Dissect OASIS MQTT v3.1.1/5.0 packet with multi-byte Remaining Length and QoS ID (EC-08)."""
    frame = DissectedFrame("mqtt", "MQTT", "L7 (Application)", "MQTT Packet")
    frame.raw_data = data
    if len(data) < 2:
        return frame

    first_header_byte = data[0]
    packet_type = (first_header_byte >> 4) & 0x0F
    flags = first_header_byte & 0x0F
    qos_level = (flags >> 1) & 3
    packet_types = {
        1: "CONNECT",
        2: "CONNACK",
        3: "PUBLISH",
        4: "PUBACK",
        5: "PUBREC",
        6: "PUBREL",
        7: "PUBCOMP",
        8: "SUBSCRIBE",
        9: "SUBACK",
        10: "UNSUBSCRIBE",
        11: "UNSUBACK",
        12: "PINGREQ",
        13: "PINGRESP",
        14: "DISCONNECT",
    }
    packet_name = packet_types.get(packet_type, f"Type({packet_type})")
    frame.summary = f"MQTT: {packet_name}"
    frame.add_field("Packet Type", f"{packet_name} ({packet_type})", f"0x{first_header_byte:02x}")
    frame.add_field("Flags", f"0x{flags:01x} [QoS: {qos_level}]", f"0x{flags:02x}")

    varint_decoded = _decode_mqtt_varint(data, 1)
    if varint_decoded is None:
        frame.add_field("Remaining Length", "MALFORMED_VARINT", data[1:5].hex())
        return frame
    remaining_length, body_offset = varint_decoded
    frame.add_field(
        "Remaining Length", f"{remaining_length} bytes", data[1:body_offset].hex()
    )

    if packet_type == 3 and len(data) >= body_offset + 2:
        topic_name_length = (data[body_offset] << 8) | data[body_offset + 1]
        topic_start = body_offset + 2
        topic_end = topic_start + topic_name_length
        if len(data) >= topic_end:
            topic = data[topic_start:topic_end].decode("utf-8", errors="replace")
            payload_start = topic_end
            if qos_level > 0 and len(data) >= payload_start + 2:
                packet_id = struct.unpack("!H", data[payload_start : payload_start + 2])[0]
                frame.add_field("Packet Identifier", packet_id, data[payload_start : payload_start + 2].hex())
                payload_start += 2
            payload = data[payload_start : body_offset + remaining_length]
            frame.summary = f"MQTT PUBLISH: '{topic}' ({len(payload)} bytes)"
            frame.add_field("Topic", topic)
            frame.add_field("Payload", payload[:48].decode("utf-8", errors="replace"))
    elif packet_type == 1 and len(data) >= body_offset + 2:
        frame.summary = "MQTT: CONNECT"
        _redact_mqtt_connect_credentials(frame, data, body_offset, remaining_length)
    return frame


# ======== 노트 ========
# 1 DNS 압축 포인터 순환 방어
#   설명: 0xC0 압축 포인터를 해석하면서 visited_offsets로 자기참조 무한 루프를 차단하고 정확한 QTYPE 오프셋을 계산한다(EC-07).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 1035 §2.3.4·§4.1.4
# 2 바이너리 안전 Redis RESP2/RESP3 파서
#   설명: text.split("\r\n") 대신 선언된 바이트 길이만큼 정확히 소비해 CRLF 스머글링을 차단하고 Null/RESP3를 지원한다(EC-04).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: Redis RESP2/RESP3 Spec, Code Complete 2 Ch.8
# 3 PostgreSQL SSLRequest/CancelRequest 및 파이프라이닝 경계 분리
#   설명: 8바이트 SSLRequest·16바이트 CancelRequest를 선행 판별하고 msg_len 경계로만 SQL을 슬라이싱한다(EC-05).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: PostgreSQL Wire Protocol 3.0
# 4 MQTT Variable Byte Integer 및 QoS Packet ID
#   설명: 1~4바이트 가변 정수를 정확히 디코딩하고 QoS>0에서 2바이트 Packet Identifier를 분리한다(EC-08).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: OASIS MQTT v5.0 Spec §1.5.5·§3.3.2
