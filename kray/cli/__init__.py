# ---
# title: kray.cli
# description: L3 CLI 인자 파싱 및 원격 게스트 실행 오퍼레이션 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 순수 인자 파서 trace_args 단독 임포트 시 remote_trace_ops/remote_verify_ops의 subprocess·
#   socket 모듈이 전이 로드되지 않도록 PEP 562 지연 파사드를 적용한다.
#   참고: PEP 562, 리팩터링 2판 Extract Module, 소프트웨어 아키텍처 The Hard Parts.
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__ 지연 로드 → 출력: __all__.
# [확인] test_property_and_regression.py 및 test_all_command_scenarios.py로 검증.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 파사드이다.

"""L3 CLI parsing and remote guest execution operations subpackage (PEP 562 lazy facade)."""

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "kray.cli.remote_trace_ops",
        ("check_udp_listener", "clamp_future_mtimes", "remote_trace", "resolve_elf_hex_offset"),
    ),
    ("kray.cli.remote_verify_ops", ("remote_verify_batch", "remote_verify_claims")),
    (
        "kray.cli.trace_args",
        (
            "DEFAULT_TRACE_URL",
            "OffsetResolutionPolicy",
            "TraceCliOptions",
            "build_probe_url",
            "has_help_flag",
            "parse_remote_trace_args",
            "parse_remote_trace_options",
            "parse_trace_cli_args",
            "parse_trace_cli_options",
        ),
    ),
)

_EXPORTS: dict[str, tuple[str, str]] = {
    attr_name: (module_name, attr_name)
    for module_name, attr_names in _MODULE_EXPORTS
    for attr_name in attr_names
}

__all__ = [
    "DEFAULT_TRACE_URL",
    "OffsetResolutionPolicy",
    "TraceCliOptions",
    "build_probe_url",
    "check_udp_listener",
    "clamp_future_mtimes",
    "has_help_flag",
    "parse_remote_trace_args",
    "parse_remote_trace_options",
    "parse_trace_cli_args",
    "parse_trace_cli_options",
    "remote_trace",
    "remote_verify_batch",
    "remote_verify_claims",
    "resolve_elf_hex_offset",
]


def __getattr__(name: str) -> Any:
    """Lazily import and cache CLI subpackage symbols on first access."""
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public CLI subpackage attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__))
