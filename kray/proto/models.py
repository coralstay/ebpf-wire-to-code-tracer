# ---
# title: kray.proto.models
# description: 프로토콜 디섹터 핵심 값 객체(DissectedField, DissectedFrame, ProtocolSpec SSOT) 및 Hex 덤프 포매터
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 ProtocolSpec은 주석에서 sample_builder 결합을 표방하면서도 필드가 누락되어
#   sample_builder/catalog/detector/formatter 5개 테이블에 프로토콜 메타데이터가 분산(Shotgun Surgery)
#   되어 있었다. 또한 평문 자격증명(HTTP Authorization/Cookie/쿼리/본문, FTP PASS, Redis AUTH,
#   Postgres CancelRequest 비밀키) 노출(CWE-532)과 터미널 ANSI/OSC 제어문자 주입(CWE-117/CWE-150)을
#   모델 계층의 순수 정제·마스킹 SSOT로 기본 차단한다.
#   참고: OWASP ASVS v5.0, MITRE CWE-532/CWE-117/CWE-150, RFC 9112/RFC 3629, 실용주의 프로그래머,
#   리팩터링 2판(Shotgun Surgery 제거), 클린 소프트웨어(OCP/DRY), 오브젝트(다형적 레지스트리).
# [동작] 입력: 파싱된 필드/프레임 메타데이터 및 원시 바이트열 → 처리: 직렬화 가능한
#   DissectedField/DissectedFrame·완전한 ProtocolSpec 구축, C0/C1 제어문자 이스케이프,
#   민감 비밀값·hexdump 바이트 기본 마스킹 → 출력: 안전한 dict/str.
# [확인] test_unit_abi_proto_symbolicator.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] 256바이트 초과 프레임은 기본 format_hexdump 출력에서 요약 절단된다.

"""Core value objects, secret-redaction helpers, and hex-dump formatter for protocol dissectors."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

__all__ = [
    "REDACTED_VALUE",
    "DissectedField",
    "DissectedFrame",
    "ProtocolSpec",
    "escape_control_chars",
    "format_hexdump",
    "redact_query_string",
    "redact_sensitive_body",
]

REDACTED_VALUE = "[REDACTED]"
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "access_token",
        "auth",
        "auth_token",
        "authorization",
        "client_secret",
        "credential",
        "jwt",
        "key",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "secret",
        "session",
        "session_id",
        "token",
    }
)
_BODY_SECRET_RE = re.compile(
    r"""(?i)("?(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|token|private_?key|client_?secret|session_?id)"?\s*[:=]\s*)(?:"([^"]*)"|'([^']*)'|([^\s,&}\]]+))"""
)


def _escape_char(ch: str) -> str:
    code = ord(ch)
    if code == 0x0D:
        return "\\r"
    if code == 0x0A:
        return "\\n"
    if code == 0x09:
        return "\\t"
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return f"\\x{code:02x}"
    return ch


def escape_control_chars(value: Any) -> str:
    """Escape C0 (<0x20) and C1 (0x7f-0x9f) control characters to block terminal injection."""
    text = str(value)
    if all(0x20 <= ord(ch) <= 0x7E or ord(ch) >= 0xA0 for ch in text):
        return text
    return "".join(_escape_char(ch) for ch in text)


def redact_query_string(uri: str) -> tuple[str, list[bytes]]:
    """Redact sensitive query parameter values in an HTTP URI and return raw secret bytes."""
    if "?" not in uri:
        return uri, []
    base, query = uri.split("?", 1)
    redacted_parts: list[str] = []
    secrets_found: list[bytes] = []
    for pair in query.split("&"):
        if "=" not in pair:
            redacted_parts.append(pair)
            continue
        key, val = pair.split("=", 1)
        if key.strip().lower() in _SENSITIVE_QUERY_KEYS and val:
            secrets_found.append(val.encode("latin1", errors="ignore"))
            redacted_parts.append(f"{key}={REDACTED_VALUE}")
        else:
            redacted_parts.append(pair)
    return f"{base}?{'&'.join(redacted_parts)}", secrets_found


def redact_sensitive_body(body_text: str) -> tuple[str, list[bytes]]:
    """Redact sensitive key/value or JSON credential fields from payload body previews."""
    secrets_found: list[bytes] = []

    def _replace(match: re.Match[str]) -> str:
        prefix = match.group(1)
        dq, sq, bare = match.group(2), match.group(3), match.group(4)
        secret_val = dq if dq is not None else (sq if sq is not None else (bare or ""))
        if secret_val:
            secrets_found.append(secret_val.encode("latin1", errors="ignore"))
        if dq is not None:
            return f'{prefix}"{REDACTED_VALUE}"'
        if sq is not None:
            return f"{prefix}'{REDACTED_VALUE}'"
        return f"{prefix}{REDACTED_VALUE}"

    return _BODY_SECRET_RE.sub(_replace, body_text), secrets_found


class DissectedField:
    """A single decoded protocol header or payload field."""

    def __init__(self, name: str, value: Any, hex_repr: str = "", description: str = "") -> None:
        """Initialize a decoded protocol field with value, hex bytes, and optional description."""
        self.name = name
        self.value = value
        self.hex_repr = hex_repr
        self.description = description

    def to_dict(self) -> dict[str, Any]:
        """Serialize this field into a JSON-compatible dictionary with control-char escaping."""
        return {
            "name": escape_control_chars(self.name),
            "value": escape_control_chars(self.value),
            "hex": self.hex_repr,
            "desc": escape_control_chars(self.description),
        }


class DissectedFrame:
    """Complete dissected representation of a raw network wire frame."""

    def __init__(self, proto_id: str, proto_name: str, osi_layer: str, summary: str) -> None:
        """Initialize an empty dissected frame container for the given protocol metadata."""
        self.proto_id = proto_id
        self.proto_name = proto_name
        self.osi_layer = osi_layer
        self.summary = summary
        self.fields: list[DissectedField] = []
        self.payload_bytes: bytes = b""
        self.raw_data: bytes = b""
        self._redacted_raw: bytearray | None = None

    def add_field(self, name: str, value: Any, hex_repr: str = "", description: str = "") -> None:
        """Append a decoded DissectedField entry to this frame."""
        self.fields.append(DissectedField(name, value, hex_repr, description))

    def redact_raw_slice(self, start: int, end: int) -> None:
        """Mask a raw byte span for safe hexdump/to_dict serialization without altering length."""
        if not self.raw_data or start >= end:
            return
        if self._redacted_raw is None:
            self._redacted_raw = bytearray(self.raw_data)
        lo = max(0, start)
        hi = min(len(self._redacted_raw), end)
        for idx in range(lo, hi):
            self._redacted_raw[idx] = ord("*")

    def redact_secret_bytes(self, secret: bytes) -> None:
        """Mask all occurrences of secret bytes in display_raw_data() for safe hexdump output."""
        if not secret or not self.raw_data:
            return
        if self._redacted_raw is None:
            self._redacted_raw = bytearray(self.raw_data)
        mask = b"*" * len(secret)
        self._redacted_raw = bytearray(bytes(self._redacted_raw).replace(secret, mask))

    def display_raw_data(self) -> bytes:
        """Return redacted raw frame bytes when secrets were detected, otherwise raw_data."""
        return bytes(self._redacted_raw) if self._redacted_raw is not None else self.raw_data

    def to_dict(self) -> dict[str, Any]:
        """Serialize this dissected frame, its fields, and its redacted hex dump to a dictionary."""
        return {
            "protocol_id": self.proto_id,
            "protocol_name": self.proto_name,
            "osi_layer": self.osi_layer,
            "summary": escape_control_chars(self.summary),
            "byte_count": len(self.raw_data),
            "fields": [field.to_dict() for field in self.fields],
            "hexdump": format_hexdump(self.display_raw_data()),
        }


@dataclass(frozen=True)
class ProtocolSpec:
    """Unified immutable SSOT record binding metadata, dissector, sample builder, and port category."""  # ---- 1

    proto_id: str
    name: str
    osi: str
    default_ports: tuple[int, ...]
    transport: str
    description: str
    dissect_handler: Callable[[bytes], DissectedFrame]
    sample_builder: Callable[[], bytes]
    aliases: tuple[str, ...] = ()
    in_core_catalog: bool = True
    port_category: str = ""
    port_osi_label: str = ""
    port_summary: str = ""
    port_default_priority: int = 10


def format_hexdump(data: bytes, max_bytes: int = 256) -> str:
    """Format raw binary bytes into a canonical side-by-side hex and ASCII dump."""
    if not data:
        return "    <empty data frame>"
    truncated = len(data) > max_bytes
    display_data = data[:max_bytes] if truncated else data
    lines: list[str] = []

    for offset in range(0, len(display_data), 16):
        chunk = display_data[offset : offset + 16]
        hex_bytes = " ".join(f"{byte_val:02x}" for byte_val in chunk)
        if len(chunk) < 16:
            hex_bytes = hex_bytes.ljust(16 * 3 - 1)
        ascii_repr = "".join(chr(byte_val) if 32 <= byte_val <= 126 else "." for byte_val in chunk)
        lines.append(f"    {offset:04x}  {hex_bytes[:23]}  {hex_bytes[23:]:<24}  |{ascii_repr}|")

    if truncated:
        lines.append(
            f"    ... [truncated {len(data) - max_bytes} bytes; total {len(data)} bytes]"
        )
    return "\n".join(lines)


# ======== 노트 ========
# 1 단일 프로토콜 레지스트리 SSOT 명세
#   설명: 메타데이터·디섹터·샘플 빌더·포트 분류·별칭을 하나의 불변 ProtocolSpec에 통합해 5중 테이블 분열(Shotgun Surgery)을 해소한다.
#   관련: kray/proto/catalog.py, kray/proto/detector.py, test_advanced_quality.py
#   개념: 클린 소프트웨어(OCP/DRY), 오브젝트(다형적 레지스트리), 리팩터링 2판
