# ---
# title: kray.gateway
# description: L3 MCP·REST·TUI 게이트웨이 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 외부 프로토콜 어댑터(MCP, REST, TUI)와 공유 상태 저장소를 PEP 562 지연 파사드로 노출해
#   불필요한 http.server·렌더러 전이 로딩을 차단한다(PEP 562, 클린아키텍처 Inbound Adapter).
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__ 지연 로드 → 출력: __all__.
# [확인] test_verification_suite.py(TEST-10/11) 및 test_advanced_quality.py로 검증.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 파사드이다.

"""L3 inbound protocol gateway subpackage (PEP 562 lazy facade)."""

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("kray.gateway.mcp_server", ("MCP_TOOL_DEFINITIONS", "GatewayConfig", "MCPGatewayServer")),
    (
        "kray.gateway.rest_server",
        (
            "MAX_HTTP_BODY_BYTES",
            "RestRequestProcessor",
            "start_background_rest_server",
            "wait_for_server_shutdown",
        ),
    ),
    (
        "kray.gateway.state_store",
        ("ALLOWED_CAPTURE_MODES", "RuntimeStateStore", "parse_strict_int", "validate_capture_mode"),
    ),
    ("kray.gateway.tui", ("run_interactive_tui",)),
)

_EXPORTS: dict[str, tuple[str, str]] = {
    attr_name: (module_name, attr_name)
    for module_name, attr_names in _MODULE_EXPORTS
    for attr_name in attr_names
}

__all__ = [
    "ALLOWED_CAPTURE_MODES",
    "MAX_HTTP_BODY_BYTES",
    "MCP_TOOL_DEFINITIONS",
    "GatewayConfig",
    "MCPGatewayServer",
    "RestRequestProcessor",
    "RuntimeStateStore",
    "parse_strict_int",
    "run_interactive_tui",
    "start_background_rest_server",
    "validate_capture_mode",
    "wait_for_server_shutdown",
]


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
