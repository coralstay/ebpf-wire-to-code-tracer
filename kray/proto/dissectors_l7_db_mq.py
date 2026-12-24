# ---
# title: kray.proto.dissectors_l7_db_mq
# description: 데이터베이스·메시지 브로커 L7 프로토콜 디섹터(MySQL, PostgreSQL, Kafka, MQTT)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] dissectors_l7_data.py(681줄)에서 DB·브로커 디섹터(MySQL, PostgreSQL, Kafka, MQTT)를
#   분리해 DNS·Redis와 DB·브로커 파서의 책임을 나누고 각 모듈을 380줄 이하로 유지한다.
# [동작] 입력: L7 원시 바이트열 → 처리: MySQL 4.1+ 패킷, PostgreSQL 3.0(SSLRequest/CancelRequest/
#   파이프라이닝·비밀번호 마스킹), Kafka 바이너리, MQTT v3.1.1/5.0 가변 정수·CONNECT 자격증명 마스킹 → 출력: DissectedFrame.
# [확인] test_unit_abi_proto_symbolicator.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] 암호화된 TLS 터널 내부 DB/브로커 프레임은 평문 페이로드 확보 시점에만 해석한다.

"""Pure L7 database and message-broker protocol dissectors (MySQL, Postgres, Kafka, MQTT)."""

from __future__ import annotations

import struct

from kray.proto.models import REDACTED_VALUE, DissectedFrame

__all__ = ["dissect_kafka", "dissect_mqtt", "dissect_mysql", "dissect_postgres"]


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
    """Dissect PostgreSQL Wire Protocol 3.0 including SSLRequest, CancelRequest & pipelining."""  # ---- 1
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
    """Decode OASIS MQTT v3.1.1/v5.0 Variable Byte Integer (1..4 bytes)."""  # ---- 2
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
    for _ in range(2):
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
    if connect_flags & 0x80:
        user_span = _skip_mqtt_utf8_field(data, cursor, limit)
        if user_span is None:
            return
        cursor = user_span[2]
    if connect_flags & 0x40:
        pw_span = _skip_mqtt_utf8_field(data, cursor, limit)
        if pw_span is not None:
            frame.redact_raw_slice(pw_span[0], pw_span[1])
            frame.add_field("Password", REDACTED_VALUE, "", "Redacted MQTT CONNECT password")


def dissect_mqtt(data: bytes) -> DissectedFrame:
    """Dissect OASIS MQTT v3.1.1/5.0 packet with multi-byte Remaining Length and QoS ID."""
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
    frame.add_field("Remaining Length", f"{remaining_length} bytes", data[1:body_offset].hex())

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
# 1 PostgreSQL SSLRequest/CancelRequest 및 파이프라이닝 경계 분리
#   설명: 8바이트 SSLRequest·16바이트 CancelRequest를 선행 판별하고 msg_len 경계로만 SQL을 슬라이싱한다(EC-05).
#   관련: kray/proto/dissectors_l7_data.py, test_advanced_quality.py
#   개념: PostgreSQL Wire Protocol 3.0
# 2 MQTT Variable Byte Integer 및 QoS Packet ID
#   설명: 1~4바이트 가변 정수를 정확히 디코딩하고 QoS>0에서 2바이트 Packet Identifier를 분리한다(EC-08).
#   관련: kray/proto/dissectors_l7_data.py, test_advanced_quality.py
#   개념: OASIS MQTT v5.0 Spec §1.5.5·§3.3.2
