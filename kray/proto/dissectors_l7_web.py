# ---
# title: kray.proto.dissectors_l7_web
# description: 웹·보안 L6/L7 프로토콜 디섹터(HTTP/1.1, HTTP/2+gRPC, TLS 1.2/1.3, WebSocket)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Phase 1A 감사에서 HTTP/2 프레임별 플래그·PADDED 오프셋·Protobuf LEB128 누락(EC-01),
#   TLS ClientHello htype==1 미검사 및 암호 스위트/버전 하드코딩(EC-03), WebSocket 절단 길이·
#   마스크 키 오독 및 hex 슬라이스 잘림(EC-06)이 적발되었다. 또한 HTTP/1.1 민감 헤더·쿼리·본문
#   자격증명 평문 노출(CWE-532), 제어문자/ANSI 주입(CWE-117), 본문 내 \r\n 유무에 따른 혼합 LF/CRLF
#   분할 불일치(CWE-444, RFC 9112 §2.2)를 기본 마스킹·제어문자 이스케이프·일관 행 분할로 해소한다.
#   참고: OWASP ASVS v5.0, MITRE CWE-117/CWE-150/CWE-444/CWE-532, RFC 9112/9113/8446/6066/6455, 굳코드 배드코드.
# [동작] 입력: L6/L7 원시 페이로드 bytes → 처리: 엄격한 길이·타입·행종결자·비밀 마스킹·제어문자 이스케이프 후
#   구조화된 필드 추출 → 출력: DissectedFrame.
# [확인] test_unit_abi_proto_symbolicator.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] HPACK 허프만 디코딩 및 TLS 1.3 암호화 레코드 복호화는 수행하지 않는다.

"""Pure L6/L7 web and transport-security dissectors (HTTP/1.1, HTTP/2/gRPC, TLS, WebSocket)."""

from __future__ import annotations

import struct

from kray.proto.models import (
    REDACTED_VALUE,
    DissectedFrame,
    escape_control_chars,
    redact_query_string,
    redact_sensitive_body,
)

_SENSITIVE_HTTP_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "api-key",
        "x-csrf-token",
        "x-xsrf-token",
        "x-access-token",
        "x-session-id",
        "x-kray-play-token",
    }
)

_HTTP2_FRAME_TYPES: dict[int, str] = {
    0: "DATA",
    1: "HEADERS",
    2: "PRIORITY",
    3: "RST_STREAM",
    4: "SETTINGS",
    5: "PUSH_PROMISE",
    6: "PING",
    7: "GOAWAY",
    8: "WINDOW_UPDATE",
    9: "CONTINUATION",
}

_HTTP2_ALLOWED_FLAGS: dict[int, tuple[tuple[int, str], ...]] = {
    0: ((0x01, "END_STREAM"), (0x08, "PADDED")),
    1: ((0x01, "END_STREAM"), (0x04, "END_HEADERS"), (0x08, "PADDED"), (0x20, "PRIORITY")),
    4: ((0x01, "ACK"),),
    5: ((0x04, "END_HEADERS"), (0x08, "PADDED")),
    6: ((0x01, "ACK"),),
    9: ((0x04, "END_HEADERS"),),
}

_TLS_VERSION_NAMES: dict[int, str] = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

_TLS_CIPHER_SUITES: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
}

_MAX_TLS_RECORD_BYTES = 16384


def _split_http1_lines_strict(text: str) -> tuple[list[str], bool]:
    """Split HTTP/1.1 lines consistently across CRLF/LF and flag bare LF/CR in headers (RFC 9112 §2.2)."""
    lines: list[str] = []
    discrepancy = False
    in_body = False
    cursor = 0
    length = len(text)
    while cursor < length:
        nl = text.find("\n", cursor)
        if nl == -1:
            tail = text[cursor:]
            if not in_body and "\r" in tail:
                discrepancy = True
            lines.append(tail)
            break
        if nl > cursor and text[nl - 1] == "\r":
            line = text[cursor : nl - 1]
        else:
            line = text[cursor:nl]
            if not in_body:
                discrepancy = True
        if not in_body and "\r" in line:
            discrepancy = True
        lines.append(line)
        if not line:
            in_body = True
        cursor = nl + 1
    return lines, discrepancy


def _dissect_http1_response_line(frame: DissectedFrame, first_line: str, parts: list[str]) -> None:
    safe_first = escape_control_chars(first_line)
    frame.summary = f"HTTP Response: {safe_first}"
    version = escape_control_chars(parts[0]) if parts else "HTTP/1.1"
    status_code = escape_control_chars(parts[1]) if len(parts) > 1 else "200"
    reason_phrase = escape_control_chars(parts[2]) if len(parts) > 2 else "OK"
    frame.add_field("Version", version, first_line[:8].encode("latin1").hex())
    frame.add_field("Status Code", status_code, parts[1].encode("latin1").hex() if len(parts) > 1 else "")
    frame.add_field(
        "Status Reason", reason_phrase, parts[2].encode("latin1").hex() if len(parts) > 2 else ""
    )


def _dissect_http1_request_line(frame: DissectedFrame, first_line: str, parts: list[str]) -> None:
    method_raw = parts[0] if parts else "GET"
    uri_raw = parts[1] if len(parts) > 1 else "/"
    ver_raw = parts[2] if len(parts) > 2 else "HTTP/1.1"
    redacted_uri, uri_secrets = redact_query_string(uri_raw)
    for secret in uri_secrets:
        frame.redact_secret_bytes(secret)
    safe_method = escape_control_chars(method_raw)
    safe_uri = escape_control_chars(redacted_uri)
    safe_ver = escape_control_chars(ver_raw)
    safe_summary_line = (
        f"{safe_method} {safe_uri} {safe_ver}"
        if len(parts) > 2
        else (f"{safe_method} {safe_uri}" if len(parts) > 1 else escape_control_chars(first_line))
    )
    frame.summary = f"HTTP Request: {safe_summary_line}"
    frame.add_field("Method", safe_method, method_raw.encode("latin1").hex() if parts else "")
    uri_hex = "" if uri_secrets else (uri_raw.encode("latin1").hex() if len(parts) > 1 else "")
    frame.add_field("Request URI", safe_uri, uri_hex)
    frame.add_field(
        "Protocol Version", safe_ver, ver_raw.encode("latin1").hex() if len(parts) > 2 else ""
    )


def dissect_http1(data: bytes) -> DissectedFrame:
    """Dissect RFC 9112 HTTP/1.1 request or response frame with redaction and line-ending audit."""
    frame = DissectedFrame("http1", "HTTP/1.1", "L7 (Application)", "HTTP Request/Response")
    frame.raw_data = data
    text = data.decode("latin1", errors="replace")
    lines, has_line_discrepancy = _split_http1_lines_strict(text)
    first_line = lines[0] if lines else ""
    parts = first_line.split(" ", 2)

    if first_line.startswith("HTTP/"):
        _dissect_http1_response_line(frame, first_line, parts)
    else:
        _dissect_http1_request_line(frame, first_line, parts)

    if has_line_discrepancy:
        frame.add_field(
            "Line-Ending Discrepancy",
            "BARE_LF_OR_CR_DETECTED",
            description="RFC 9112 §2.2 requires CRLF delimiters",
        )
    _extract_http1_headers_and_body(frame, lines[1:])
    return frame


def _extract_http1_headers_and_body(frame: DissectedFrame, remaining_lines: list[str]) -> None:
    in_body = False
    body_lines: list[str] = []
    for line in remaining_lines:
        if in_body:
            body_lines.append(line)
            continue
        if not line:
            in_body = True
            continue
        if ":" in line:
            raw_name, raw_value = line.split(":", 1)
            clean_name = escape_control_chars(raw_name.strip())
            stripped_val = raw_value.strip()
            if raw_name.strip().lower() in _SENSITIVE_HTTP_HEADERS:
                frame.redact_secret_bytes(stripped_val.encode("latin1", errors="ignore"))
                frame.add_field(f"Header [{clean_name}]", REDACTED_VALUE)
            else:
                frame.add_field(f"Header [{clean_name}]", escape_control_chars(stripped_val))
    body_text = "\n".join(body_lines).strip()
    if body_text:
        redacted_body, body_secrets = redact_sensitive_body(body_text)
        for secret in body_secrets:
            frame.redact_secret_bytes(secret)
        safe_body = escape_control_chars(redacted_body)
        preview = safe_body[:120] + ("..." if len(safe_body) > 120 else "")
        frame.add_field("Payload Body", preview, description=f"{len(body_text)} chars")


def _decode_leb128_varint(buffer: bytes, offset: int) -> tuple[int, int] | None:
    """Decode an unsigned Protobuf LEB128 varint (up to 10 bytes)."""
    value = 0
    shift = 0
    cursor = offset
    while cursor < len(buffer) and shift < 70:
        encoded_byte = buffer[cursor]
        cursor += 1
        value |= (encoded_byte & 0x7F) << shift
        if (encoded_byte & 0x80) == 0:
            return value, cursor
        shift += 7
    return None


def _decode_protobuf_field(frame: DissectedFrame, protobuf_bytes: bytes) -> None:
    """Decode first Protobuf wire field supporting wire types 0/1/2/5 and LEB128 (EC-01)."""  # ---- 1
    tag_result = _decode_leb128_varint(protobuf_bytes, 0)
    if tag_result is None:
        return
    tag_number, cursor = tag_result
    field_number = tag_number >> 3
    wire_type = tag_number & 0x07

    if wire_type == 0:
        varint_decoded = _decode_leb128_varint(protobuf_bytes, cursor)
        if varint_decoded is not None:
            frame.add_field(
                "Protobuf Wire Field",
                f"field #{field_number} (wire_type=0 VARINT): {varint_decoded[0]}",
                protobuf_bytes[: varint_decoded[1]].hex(),
            )
    elif wire_type == 2:
        length_decoded = _decode_leb128_varint(protobuf_bytes, cursor)
        if length_decoded is not None:
            protobuf_field_len, str_start = length_decoded
            protobuf_field_value = protobuf_bytes[
                str_start : str_start + protobuf_field_len
            ].decode("utf-8", errors="replace")
            frame.add_field(
                "Protobuf Wire Field",
                f"field #{field_number} (wire_type=2 LEN): '{protobuf_field_value}'",
                protobuf_bytes.hex(),
            )
    elif wire_type == 1 and cursor + 8 <= len(protobuf_bytes):
        value_64bit = struct.unpack("<Q", protobuf_bytes[cursor : cursor + 8])[0]
        frame.add_field(
            "Protobuf Wire Field",
            f"field #{field_number} (wire_type=1 I64): 0x{value_64bit:016x}",
            protobuf_bytes[: cursor + 8].hex(),
        )
    elif wire_type == 5 and cursor + 4 <= len(protobuf_bytes):
        value_32bit = struct.unpack("<I", protobuf_bytes[cursor : cursor + 4])[0]
        frame.add_field(
            "Protobuf Wire Field",
            f"field #{field_number} (wire_type=5 I32): 0x{value_32bit:08x}",
            protobuf_bytes[: cursor + 4].hex(),
        )


def _decode_http2_flags(frame_type_code: int, flags: int) -> str:
    allowed = _HTTP2_ALLOWED_FLAGS.get(frame_type_code, ())
    names = [label for bit, label in allowed if flags & bit]
    return "|".join(names) if names else f"0x{flags:02x}"


def _dissect_grpc_data_frame(frame: DissectedFrame, data: bytes, next_offset: int) -> None:
    """Dissect trailing gRPC DATA frame with RFC 9113 §6.1 PADDED handling (EC-01)."""
    if len(data) < next_offset + 9:
        return
    data_frame_header = data[next_offset : next_offset + 9]
    data_payload_length = (
        (data_frame_header[0] << 16) | (data_frame_header[1] << 8) | data_frame_header[2]
    )
    data_frame_type = data_frame_header[3]
    data_flags = data_frame_header[4]
    data_stream_id = struct.unpack("!I", data_frame_header[5:9])[0] & 0x7FFFFFFF
    if data_frame_type != 0:
        return

    raw_slice = data[next_offset + 9 : next_offset + 9 + data_payload_length]
    if data_flags & 0x08:
        if not raw_slice or raw_slice[0] >= data_payload_length:
            frame.add_field(
                "gRPC DATA Frame",
                f"Stream={data_stream_id}, PADDED_ERROR (pad_len >= payload_len)",
                data_frame_header.hex(),
            )
            return
        pad_length = raw_slice[0]
        unpadded_end = max(1, len(raw_slice) - pad_length)
        grpc_frame_payload = raw_slice[1:unpadded_end]
        frame.add_field("DATA Pad Length", f"{pad_length} bytes", raw_slice[0:1].hex())
    else:
        grpc_frame_payload = raw_slice

    if len(grpc_frame_payload) < 5:
        return
    compressed_flag = grpc_frame_payload[0]
    message_length = struct.unpack("!I", grpc_frame_payload[1:5])[0]
    protobuf_bytes = grpc_frame_payload[5 : 5 + message_length]
    frame.summary = (
        f"gRPC / HTTP/2 DATA: Stream={data_stream_id}, "
        f"gRPC MsgLen={message_length}B (Compressed={compressed_flag})"
    )
    frame.add_field(
        "gRPC DATA Frame",
        f"Stream={data_stream_id}, Len={data_payload_length}B",
        data_frame_header.hex(),
    )
    frame.add_field(
        "gRPC Compressed-Flag",
        compressed_flag,
        grpc_frame_payload[0:1].hex(),
        "Uncompressed" if compressed_flag == 0 else "Compressed",
    )
    frame.add_field("gRPC Message-Length", f"{message_length} bytes", grpc_frame_payload[1:5].hex())
    if protobuf_bytes:
        _decode_protobuf_field(frame, protobuf_bytes)


def dissect_http2(data: bytes) -> DissectedFrame:
    """Dissect RFC 9113 HTTP/2 binary frame and optional trailing gRPC DATA frame."""
    frame = DissectedFrame("http2", "HTTP/2 & gRPC", "L7 (Application)", "HTTP/2 Binary Frame")
    frame.raw_data = data
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    offset = 0
    if data.startswith(preface):
        frame.add_field(
            "Connection Preface",
            "PRI * HTTP/2.0",
            preface.hex(),
            "Client Connection Preface (24 bytes)",
        )
        offset = len(preface)

    if len(data) < offset + 9:
        return frame

    frame_header_bytes = data[offset : offset + 9]
    payload_length = (
        (frame_header_bytes[0] << 16) | (frame_header_bytes[1] << 8) | frame_header_bytes[2]
    )
    frame_type_code = frame_header_bytes[3]
    flags = frame_header_bytes[4]
    stream_id = struct.unpack("!I", frame_header_bytes[5:9])[0] & 0x7FFFFFFF
    type_name = _HTTP2_FRAME_TYPES.get(frame_type_code, f"UNKNOWN({frame_type_code})")
    flags_desc = _decode_http2_flags(frame_type_code, flags)

    frame.summary = f"HTTP/2 Frame: {type_name} (Stream: {stream_id}, Len: {payload_length})"
    frame.add_field("Payload Length", payload_length, frame_header_bytes[:3].hex(), f"{payload_length} bytes")
    frame.add_field("Frame Type", f"{type_name} (0x{frame_type_code:02x})", frame_header_bytes[3:4].hex())
    frame.add_field("Flags", f"0x{flags:02x} [{flags_desc}]", frame_header_bytes[4:5].hex())
    frame.add_field("Stream ID", stream_id, frame_header_bytes[5:9].hex(), "31-bit stream identifier")

    payload = data[offset + 9 : offset + 9 + payload_length]
    if payload:
        frame.add_field("Frame Payload", payload[:48].hex(), description=f"{len(payload)} bytes")
    _dissect_grpc_data_frame(frame, data, offset + 9 + payload_length)
    return frame


def _format_tls_cipher_suites(cipher_bytes: bytes) -> str:
    if len(cipher_bytes) % 2 != 0:
        return f"0x{cipher_bytes.hex()} (INVALID_ODD_LENGTH)"
    names: list[str] = []
    for offset in range(0, min(len(cipher_bytes), 16), 2):
        code = struct.unpack("!H", cipher_bytes[offset : offset + 2])[0]
        names.append(_TLS_CIPHER_SUITES.get(code, f"0x{code:04x}"))
    suffix = " / ".join(names) if names else "none"
    return f"0x{cipher_bytes.hex()} ({suffix})"


def _dissect_tls_extensions(frame: DissectedFrame, data: bytes, extensions_offset: int) -> None:
    if len(data) < extensions_offset + 2:
        return
    ext_total = struct.unpack("!H", data[extensions_offset : extensions_offset + 2])[0]
    cursor = extensions_offset + 2
    extensions_end = min(len(data), cursor + ext_total)
    while cursor + 4 <= extensions_end:
        extension_type, extension_length = struct.unpack("!HH", data[cursor : cursor + 4])
        extension_payload = data[cursor + 4 : min(extensions_end, cursor + 4 + extension_length)]
        if extension_type == 0x0000 and len(extension_payload) >= 5:
            name_type = extension_payload[2]
            sni_len = struct.unpack("!H", extension_payload[3:5])[0]
            if name_type == 0x00:
                clamped_sni = extension_payload[5 : min(len(extension_payload), 5 + sni_len)]
                sni_host = escape_control_chars(clamped_sni.decode("utf-8", errors="replace"))
                frame.add_field(
                    "Extension [server_name SNI]",
                    sni_host,
                    extension_payload.hex(),
                    "RFC 6066 Type 0x0000",
                )
        elif extension_type == 0x002B and len(extension_payload) >= 3:
            supported_tls_version = struct.unpack("!H", extension_payload[1:3])[0]
            ver_label = _TLS_VERSION_NAMES.get(
                supported_tls_version, f"0x{supported_tls_version:04x}"
            )
            frame.add_field(
                "Extension [supported_versions]",
                f"0x{supported_tls_version:04x} ({ver_label})",
                extension_payload.hex(),
                "RFC 8446 Type 0x002b",
            )
        cursor += 4 + extension_length


def _dissect_tls_client_hello(frame: DissectedFrame, data: bytes) -> None:
    """Parse RFC 8446 §4.1.2 ClientHello body strictly guarded by handshake_type == 1 (EC-03)."""  # ---- 2
    if len(data) < 48:
        return
    client_legacy_version = struct.unpack("!H", data[9:11])[0]
    legacy_label = _TLS_VERSION_NAMES.get(client_legacy_version, "Legacy")
    frame.add_field(
        "Client Version",
        f"0x{client_legacy_version:04x} ({legacy_label} Legacy)",
        data[9:11].hex(),
    )
    session_id_len = data[43]
    cipher_suites_offset = 44 + session_id_len
    if len(data) < cipher_suites_offset + 2:
        return
    cipher_suites_len = struct.unpack("!H", data[cipher_suites_offset : cipher_suites_offset + 2])[0]
    cipher_end = min(len(data), cipher_suites_offset + 2 + cipher_suites_len)
    cipher_bytes = data[cipher_suites_offset + 2 : cipher_end]
    frame.add_field("Cipher Suites", _format_tls_cipher_suites(cipher_bytes), cipher_bytes.hex())
    if cipher_suites_len % 2 != 0:
        return
    compression_offset = cipher_suites_offset + 2 + cipher_suites_len
    if len(data) < compression_offset + 1:
        return
    compression_len = data[compression_offset]
    extensions_offset = compression_offset + 1 + compression_len
    _dissect_tls_extensions(frame, data, extensions_offset)


def dissect_tls(data: bytes) -> DissectedFrame:
    """Dissect RFC 8446 / RFC 5246 TLS record layer and guarded ClientHello handshake."""
    frame = DissectedFrame(
        "tls", "HTTPS / TLS Record Layer", "L6/L7 (Presentation/Session)", "TLS Record"
    )
    frame.raw_data = data
    if len(data) < 5:
        return frame

    tls_content_type = data[0]
    record_version = (data[1] << 8) | data[2]
    record_length = struct.unpack("!H", data[3:5])[0]
    content_type_map = {
        20: "ChangeCipherSpec",
        21: "Alert",
        22: "Handshake",
        23: "ApplicationData",
    }
    content_type_name = content_type_map.get(tls_content_type, f"Unknown({tls_content_type})")
    record_version_map = {
        0x0300: "SSL 3.0",
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1",
        0x0303: "TLS 1.2 / TLS 1.3",
        0x0304: "TLS 1.3",
    }
    version_name = record_version_map.get(record_version, f"0x{record_version:04x}")

    frame.summary = f"TLS Record: {content_type_name} ({version_name}, Len: {record_length})"
    frame.add_field(
        "Content Type",
        f"0x{tls_content_type:02x} {content_type_name} ({tls_content_type})",
        data[0:1].hex(),
    )
    frame.add_field("Legacy Version", version_name, data[1:3].hex())
    frame.add_field("Length", f"{record_length} bytes", data[3:5].hex())
    if record_length > _MAX_TLS_RECORD_BYTES:
        frame.add_field(
            "Record Warning",
            f"Record length {record_length}B exceeds RFC 8446 §5.1 max {_MAX_TLS_RECORD_BYTES}B",
        )

    if tls_content_type == 22 and len(data) >= 9:
        handshake_type = data[5]
        handshake_length = (data[6] << 16) | (data[7] << 8) | data[8]
        handshake_type_map = {
            1: "ClientHello",
            2: "ServerHello",
            11: "Certificate",
            16: "ClientKeyExchange",
        }
        handshake_type_name = handshake_type_map.get(handshake_type, f"Type({handshake_type})")
        frame.add_field(
            "Handshake Type", f"{handshake_type_name} ({handshake_type})", data[5:6].hex()
        )
        frame.add_field("Handshake Length", f"{handshake_length} bytes", data[6:9].hex())
        if handshake_type == 1:
            _dissect_tls_client_hello(frame, data)
        frame.summary = f"TLS Handshake: {handshake_type_name} ({version_name})"
    return frame


def dissect_websocket(data: bytes) -> DissectedFrame:
    """Dissect RFC 6455 WebSocket frame with strict truncation & 64-bit MSB checks (EC-06)."""  # ---- 3
    frame = DissectedFrame("websocket", "WebSocket", "L7 (Application)", "WebSocket Frame")
    frame.raw_data = data
    if len(data) < 2:
        return frame

    first_header_byte = data[0]
    second_header_byte = data[1]
    fin_flag = (first_header_byte >> 7) & 1
    reserved_bits = (first_header_byte >> 4) & 7
    opcode = first_header_byte & 0x0F
    mask_flag = (second_header_byte >> 7) & 1
    base_len = second_header_byte & 0x7F
    opcodes = {0: "Continuation", 1: "Text", 2: "Binary", 8: "Close", 9: "Ping", 10: "Pong"}
    op_name = opcodes.get(opcode, f"Reserved({opcode})")

    frame.add_field(
        "FIN", fin_flag, f"0x{first_header_byte:02x}", "Final fragment" if fin_flag else "More fragments"
    )
    if reserved_bits:
        frame.add_field("RSV Bits", f"0x{reserved_bits:x}", f"0x{first_header_byte:02x}")
    frame.add_field("Opcode", f"{op_name} (0x{opcode:x})", f"0x{opcode:02x}")
    frame.add_field(
        "Mask Bit",
        mask_flag,
        f"0x{second_header_byte:02x}",
        "Payload is masked by client" if mask_flag else "Unmasked",
    )

    parsed_len = _decode_websocket_length(frame, data, base_len, op_name, fin_flag, mask_flag)
    if parsed_len is None:
        return frame
    actual_len, offset = parsed_len
    frame.summary = f"WebSocket: {op_name} (FIN={fin_flag}, Mask={mask_flag}, Len={actual_len})"
    frame.add_field("Payload Length", f"{actual_len} bytes")
    _decode_websocket_payload(frame, data, offset, actual_len, masked=bool(mask_flag))
    return frame


def _decode_websocket_length(
    frame: DissectedFrame,
    data: bytes,
    base_len: int,
    op_name: str,
    fin_flag: int,
    mask_flag: int,
) -> tuple[int, int] | None:
    if base_len < 126:
        return base_len, 2
    if base_len == 126:
        if len(data) < 4:
            frame.summary = f"[TRUNCATED_FRAME: WebSocket {op_name}] (FIN={fin_flag}, Mask={mask_flag})"
            frame.add_field("Frame Status", "TRUNCATED_FRAME", description="Missing 16-bit extended length")
            return None
        return struct.unpack("!H", data[2:4])[0], 4
    if len(data) < 10:
        frame.summary = f"[TRUNCATED_FRAME: WebSocket {op_name}] (FIN={fin_flag}, Mask={mask_flag})"
        frame.add_field("Frame Status", "TRUNCATED_FRAME", description="Missing 64-bit extended length")
        return None
    extended_length_64bit = struct.unpack("!Q", data[2:10])[0]
    if extended_length_64bit & (1 << 63):
        frame.summary = f"[MALFORMED_FRAME: WebSocket {op_name}] (64-bit length MSB set)"
        frame.add_field("Frame Status", "MALFORMED_LENGTH", description="RFC 6455 §5.2 requires MSB=0")
        return None
    return extended_length_64bit, 10


def _decode_websocket_payload(
    frame: DissectedFrame,
    data: bytes,
    offset: int,
    actual_len: int,
    *,
    masked: bool,
) -> None:
    mask_key: bytes | None = None
    if masked:
        if len(data) < offset + 4:
            frame.summary = f"[TRUNCATED_FRAME: {frame.summary}] (missing masking key)"
            frame.add_field("Frame Status", "TRUNCATED_FRAME", description="Incomplete 4-byte masking key")
            return
        mask_key = data[offset : offset + 4]
        frame.add_field("Masking Key", mask_key.hex(), mask_key.hex())
        offset += 4

    raw_payload = data[offset : offset + actual_len]
    if not raw_payload:
        return
    if mask_key is not None:
        unmasked = bytes(
            payload_byte ^ mask_key[byte_index % 4]
            for byte_index, payload_byte in enumerate(raw_payload)
        )
        frame.add_field(
            "Decoded Payload",
            escape_control_chars(unmasked[:64].decode("utf-8", errors="replace")),
            description=f"{len(unmasked)} bytes",
        )
    else:
        frame.add_field(
            "Payload",
            escape_control_chars(raw_payload[:64].decode("utf-8", errors="replace")),
            description=f"{len(raw_payload)} bytes",
        )


# ======== 노트 ========
# 1 Protobuf LEB128 및 wire_type 분기 디코딩
#   설명: 기존 1바이트 문자열 가정(pb_bytes[1])을 제거하고 LEB128 varint와 wire_type 0/1/2/5를 지원한다(EC-01).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 9113, Protocol Buffers Encoding Spec
# 2 TLS ClientHello 타입 가드 및 동적 조회
#   설명: handshake_type==1 검사 없이 ServerHello를 오독하던 EC-03과 하드코딩 암호스위트/버전을 해소한다.
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 8446 §4.1.2·§5.1, RFC 6066 §3
# 3 WebSocket 절단·MSB·hex 출력 수정
#   설명: 확장 길이/마스크 키 절단 시 헤더를 페이로드로 오독하던 문제와 f"0x{b0:02x}"[:3] 잘림을 수정한다(EC-06).
#   관련: kray/proto/catalog.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 6455 §5.2, 굳코드 배드코드
