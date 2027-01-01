# ---
# title: kray.cli.trace_args
# description: krayctl trace 및 remote_target.py 공통 CLI 인자 파서(Value Object·EC-29/30 검증)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] host_ops와 remote_target의 중복 파싱을 불변 Value Object(TraceCliOptions,
#   OffsetResolutionPolicy)로 통합하고, 중첩 3-튜플 offset_ctx 및 5원소 위치 튜플의
#   Connascence of Position, _consume_remote_token의 고순환복잡도(CC=16)를 해소한다.
#   참고: POSIX.1-2024 XBD §12.2 Guideline 10, 소프트웨어 아키텍처 The Hard Parts,
#   리팩터링 2판(Introduce Parameter Object·Decompose Conditional), 실용주의 프로그래머(DRY),
#   RFC 3986 §3.2.1, OWASP ASVS v5.0 V12, CWE-918/CWE-113, 굳코드 배드코드.
# [동작] 입력: CLI 토큰 리스트 및 선택적 OffsetResolutionPolicy → 처리: 값 필수·빈 '='·
#   포트 검증, POSIX '--' 종료 구분자 적용 및 URL 보존 → 출력: TraceCliOptions(또는 호환 튜플).
# [확인] test_property_and_regression.py(PBT-11), test_all_command_scenarios.py,
#   test_advanced_quality.py(PW-02, Round2) 및 arch-fitness.py --strict 검증.
# [한계] 데몬 전용 알 수 없는 플래그는 C getopt_long의 EX_USAGE(64) 검증을 위해 통과시킨다.

"""Unified CLI argument parser for krayctl trace and remote_target trace actions."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

__all__ = [
    "DEFAULT_TRACE_URL",
    "OffsetResolutionPolicy",
    "TraceCliOptions",
    "build_probe_url",
    "has_help_flag",
    "parse_remote_trace_args",
    "parse_remote_trace_options",
    "parse_trace_cli_args",
    "parse_trace_cli_options",
    "validate_probe_target_path",
]

DEFAULT_TRACE_URL = "/compute?input=live_kray_eval"
_ALLOWED_PROBE_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_PASSTHROUGH_VALUE_OPTIONS = frozenset(
    {
        "-t", "--pid",
        "-i", "--iface",
        "-b", "--binary",
        "-s", "--symbol",
        "-o", "--offset",
        "-m", "--min-latency-us",
        "-d", "--duration",
        "-c", "--max-events",
        "--ringbuf-mb",
        "--instance",
        "--metrics-file",
        "--profile",
    }
)
_EQUALS_DAEMON_FLAGS: tuple[tuple[str, str], ...] = (
    ("--layer=", "-L"),
    ("--ringbuf-mb=", "--ringbuf-mb"),
    ("--binary=", "-b"),
    ("--profile=", "--profile"),
)


@dataclass(frozen=True)
class TraceCliOptions:
    """Immutable value object holding normalized trace CLI options."""

    daemon_args: tuple[str, ...]
    custom_url: str = DEFAULT_TRACE_URL
    json_mode: bool = False
    no_autostart: bool = False
    proto_filter: str = "all"


@dataclass(frozen=True)
class OffsetResolutionPolicy:
    """Typed value object encapsulating ELF symbol-to-offset resolution policy."""  # ---- 1

    resolve_offset: bool = True
    target_binary: str | None = None
    target_symbol: str | None = None
    resolver: Callable[[str, str, str], str] | None = None

    def resolve(self, raw_offset: str) -> str:
        """Resolve raw_offset against target_binary/target_symbol when enabled."""
        if (
            self.resolve_offset
            and self.target_binary is not None
            and self.target_symbol is not None
            and self.resolver is not None
        ):
            return self.resolver(self.target_binary, self.target_symbol, raw_offset)
        return raw_offset


def _reject_unsafe_url_chars(raw: str, *, field_name: str) -> None:
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"{field_name} must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise ValueError(f"{field_name} contains forbidden control or whitespace characters")


def _validate_loopback_http_url(full_url: str) -> str:
    parsed = urlsplit(full_url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported probe URL scheme: {parsed.scheme!r}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("Userinfo ('@') is forbidden in probe URL authority")
    hostname = (parsed.hostname or "").lower()
    if hostname not in _ALLOWED_PROBE_HOSTS:
        raise ValueError(f"Non-loopback probe host forbidden (SSRF guard): {hostname!r}")
    return full_url


def build_probe_url(host_url: str, custom_url: str) -> str:
    """Build a loopback-confined RFC 3986 HTTP probe URL rejecting SSRF/CRLF/userinfo."""
    _reject_unsafe_url_chars(host_url, field_name="host_url")
    _reject_unsafe_url_chars(custom_url, field_name="custom_url")
    if "://" in custom_url:
        return _validate_loopback_http_url(custom_url)
    if custom_url.startswith(("//", "@")):
        raise ValueError(f"Ambiguous authority prefix forbidden in probe URL: {custom_url!r}")
    if urlsplit(custom_url).scheme:
        raise ValueError(f"Disallowed scheme in probe URL: {custom_url!r}")
    path = custom_url if custom_url.startswith("/") else f"/{custom_url}"
    return _validate_loopback_http_url(f"http://{host_url}{path}")


def validate_probe_target_path(custom_url: str) -> str:
    """Validate custom_url and return a normalized '/path[?query]' HTTP request target."""
    probe_url = build_probe_url("127.0.0.1:8080", custom_url)
    parsed = urlsplit(probe_url)
    path = parsed.path if parsed.path.startswith("/") else f"/{parsed.path}"
    return f"{path}?{parsed.query}" if parsed.query else path


def has_help_flag(args: list[str]) -> bool:
    """Return True if -h or --help appears before an end-of-options '--' marker."""  # ---- 2
    for token in args:
        if token == "--":
            return False
        if token in ("-h", "--help"):
            return True
    return False


def _validate_port_token(raw_port: str) -> str:
    stripped = raw_port.strip()
    if not stripped.isdigit():
        raise ValueError(f"Invalid port value: {raw_port!r}")
    port_val = int(stripped)
    if port_val < 0 or port_val > 65535:
        raise ValueError(f"Port out of range 0..65535: {port_val}")
    return str(port_val)


def _require_option_value(args: list[str], token_index: int, option_token: str) -> str:
    if token_index + 1 >= len(args):
        raise ValueError(f"Missing argument value for option '{option_token}'")  # ---- 3
    return args[token_index + 1]


def _require_equals_value(token: str) -> str:
    opt_name, value = token.split("=", 1)
    if not value:
        raise ValueError(f"Empty argument value for option '{opt_name}'")
    return value


def _is_url_positional(token: str) -> bool:
    return token.startswith(("http://", "https://", "/"))


def _consume_shared_daemon_option(args: list[str], token_index: int, daemon_args: list[str]) -> int:
    """Consume shared daemon value options (two-token or --opt=val); return token step or 0."""
    token = args[token_index]
    if token in ("-L", "--layer"):
        daemon_args.extend(["-L", _require_option_value(args, token_index, token)])
        return 2
    if token in ("-p", "--port"):
        daemon_args.extend(["-p", _validate_port_token(_require_option_value(args, token_index, token))])
        return 2
    if token.startswith("--port="):
        daemon_args.extend(["-p", _validate_port_token(_require_equals_value(token))])
        return 1
    if token in _PASSTHROUGH_VALUE_OPTIONS:
        daemon_args.extend([token, _require_option_value(args, token_index, token)])
        return 2
    for prefix, canonical_flag in _EQUALS_DAEMON_FLAGS:
        if token.startswith(prefix):
            daemon_args.extend([canonical_flag, _require_equals_value(token)])
            return 1
    return 0


def parse_trace_cli_options(args: list[str]) -> TraceCliOptions:
    """Parse host-side krayctl trace arguments into TraceCliOptions."""
    daemon_args: list[str] = []
    state: dict[str, object] = {
        "custom_url": DEFAULT_TRACE_URL,
        "json_mode": False,
        "no_autostart": False,
        "proto_filter": "all",
    }
    token_index = 0
    end_of_opts = False

    while token_index < len(args):
        token = args[token_index]
        if not end_of_opts and token == "--":
            end_of_opts = True
            daemon_args.append(token)
            token_index += 1
            continue
        if end_of_opts:
            if _is_url_positional(token):
                state["custom_url"] = token
            else:
                daemon_args.append(token)
            token_index += 1
            continue
        token_index += _consume_host_token(args, token_index, daemon_args, state)

    return TraceCliOptions(
        daemon_args=tuple(daemon_args),
        custom_url=str(state["custom_url"]),
        json_mode=bool(state["json_mode"]),
        no_autostart=bool(state["no_autostart"]),
        proto_filter=str(state["proto_filter"]),
    )


def _consume_host_token(
    args: list[str],
    token_index: int,
    daemon_args: list[str],
    state: dict[str, object],
) -> int:
    shared_step = _consume_shared_daemon_option(args, token_index, daemon_args)
    if shared_step:
        return shared_step
    token = args[token_index]
    if token in ("-j", "--json"):
        daemon_args.append(token)
        state["json_mode"] = True
        return 1
    if token == "--no-autostart":
        daemon_args.append(token)
        state["no_autostart"] = True
        return 1
    if token == "--proto":
        proto_val = _require_option_value(args, token_index, token).lower()
        daemon_args.extend(["--proto", proto_val])
        state["proto_filter"] = proto_val
        return 2
    if token.startswith("--proto="):
        proto_val = _require_equals_value(token).lower()
        daemon_args.extend(["--proto", proto_val])
        state["proto_filter"] = proto_val
        return 1
    if token in ("-u", "--url", "--custom-url"):
        state["custom_url"] = _require_option_value(args, token_index, token)
        return 2
    if token.startswith(("--url=", "--custom-url=")):
        state["custom_url"] = _require_equals_value(token)
        return 1
    if _is_url_positional(token):
        state["custom_url"] = token
        return 1
    daemon_args.append(token)
    return 1


def parse_trace_cli_args(args: list[str]) -> tuple[list[str], str, bool]:
    """Parse krayctl trace CLI options into (daemon_args, custom_url, json_mode)."""
    parsed = parse_trace_cli_options(args)
    return list(parsed.daemon_args), parsed.custom_url, parsed.json_mode


def _build_offset_policy(
    args: list[str],
    resolve_offset: bool,
    offset_resolver: Callable[[str, str, str], str] | None,
) -> OffsetResolutionPolicy:
    if not resolve_offset:
        return OffsetResolutionPolicy(resolve_offset=False)
    for token in args:
        if token == "--":
            break
        cleaned = token.split("=", 1)[1] if token.startswith("--binary=") else token
        if cleaned in ("./mock_server", "mock_server"):
            return OffsetResolutionPolicy(True, "./mock_server", "execute_storage_query", offset_resolver)
        if cleaned in ("./libcrypto_mock.so", "libcrypto_mock.so"):
            return OffsetResolutionPolicy(True, "./libcrypto_mock.so", "verify_request_token", offset_resolver)
    return OffsetResolutionPolicy(resolve_offset=True, resolver=offset_resolver)


def _consume_remote_meta_option(args: list[str], token_index: int, state: dict[str, object]) -> int:
    token = args[token_index]
    if token == "--no-autostart":
        state["no_autostart"] = True
        return 1
    if token == "--proto":
        state["proto_filter"] = _require_option_value(args, token_index, token).lower()
        return 2
    if token.startswith("--proto="):
        state["proto_filter"] = _require_equals_value(token).lower()
        return 1
    if token in ("--custom-url", "-u", "--url"):
        state["custom_url"] = _require_option_value(args, token_index, token)
        return 2
    if token.startswith(("--url=", "--custom-url=")):
        state["custom_url"] = _require_equals_value(token)
        return 1
    return 0


def _consume_remote_offset_option(
    args: list[str],
    token_index: int,
    daemon_args: list[str],
    offset_policy: OffsetResolutionPolicy,
) -> int:
    token = args[token_index]
    if token.startswith("--offset="):
        resolved = offset_policy.resolve(_require_equals_value(token))
        daemon_args.extend(["-o", resolved])
        return 1
    if token in ("-o", "--offset"):
        resolved = offset_policy.resolve(_require_option_value(args, token_index, token))
        daemon_args.extend([token, resolved])
        return 2
    return 0


def _consume_remote_token(
    args: list[str],
    token_index: int,
    daemon_args: list[str],
    state: dict[str, object],
    offset_policy: OffsetResolutionPolicy,
) -> int:
    meta_step = _consume_remote_meta_option(args, token_index, state)
    if meta_step:
        return meta_step
    offset_step = _consume_remote_offset_option(args, token_index, daemon_args, offset_policy)
    if offset_step:
        return offset_step
    shared_step = _consume_shared_daemon_option(args, token_index, daemon_args)
    if shared_step:
        return shared_step
    token = args[token_index]
    if token in ("-j", "--json"):
        state["json_mode"] = True
    daemon_args.append(token)
    return 1


def parse_remote_trace_options(
    args: list[str],
    resolve_offset: bool = True,
    offset_resolver: Callable[[str, str, str], str] | None = None,
) -> TraceCliOptions:
    """Parse remote_trace CLI tokens into an immutable TraceCliOptions value object."""
    daemon_args: list[str] = []
    state: dict[str, object] = {
        "custom_url": DEFAULT_TRACE_URL,
        "json_mode": False,
        "no_autostart": False,
        "proto_filter": "all",
    }
    offset_policy = _build_offset_policy(args, resolve_offset, offset_resolver)
    token_index = 0
    end_of_opts = False
    while token_index < len(args):
        token = args[token_index]
        if not end_of_opts and token == "--":
            end_of_opts = True
            daemon_args.append(token)
            token_index += 1
            continue
        if end_of_opts:
            daemon_args.append(token)
            token_index += 1
            continue
        token_index += _consume_remote_token(args, token_index, daemon_args, state, offset_policy)
    return TraceCliOptions(
        daemon_args=tuple(daemon_args),
        custom_url=str(state["custom_url"]),
        json_mode=bool(state["json_mode"]),
        no_autostart=bool(state["no_autostart"]),
        proto_filter=str(state["proto_filter"]),
    )


def parse_remote_trace_args(
    args: list[str],
    resolve_offset: bool = True,
    offset_resolver: Callable[[str, str, str], str] | None = None,
) -> tuple[list[str], str, bool, bool, str]:
    """Legacy 5-tuple adapter over parse_remote_trace_options()."""
    parsed = parse_remote_trace_options(args, resolve_offset=resolve_offset, offset_resolver=offset_resolver)
    return (
        list(parsed.daemon_args),
        parsed.custom_url,
        parsed.json_mode,
        parsed.no_autostart,
        parsed.proto_filter,
    )


# ======== 노트 ========
# 1 OffsetResolutionPolicy 및 TraceCliOptions 값 객체
#   설명: 중첩 3-튜플과 5원소 위치 튜플을 불변 dataclass로 치환해 Connascence of Position을 Connascence of Name으로 낮춘다.
#   개념: 소프트웨어 아키텍처 The Hard Parts · 리팩터링 2판(Introduce Parameter Object)
# 2 POSIX '--' 옵션 종료 구분자 준수
#   설명: '--' 뒤에 등장하는 토큰은 호스트·원격 파서 모두 옵션으로 해석하지 않고 위치 인자/피연산자로 그대로 전달한다.
#   개념: POSIX.1-2024 Utility Syntax Guidelines Guideline 10 · cross-repo EC-15
# 3 값 필수 옵션의 누락 및 빈 '=' 값 탐지
#   설명: 호스트와 원격 파서가 공통 검증 헬퍼를 공유해 '-L' 값 누락이나 '--layer=' 빈 값을 ValueError로 즉시 거부한다.
#   개념: 굳코드 배드코드(빠른 실패) · 실용주의 프로그래머(DRY) · EC-29
