# ---
# title: kray.render
# description: L2 시각화 및 텍스트 내보내기 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Graphviz DOT/SVG, 웹 대시보드 HTML, 텍스트 렌더러를 PEP 562 지연 파사드로 묶어
#   순수 텍스트 렌더러 단독 임포트 시 subprocess/캐시 모듈 전이 로딩을 차단한다.
#   참고: PEP 562, 리팩터링 2판 Split Phase, 클린 소프트웨어 CCP.
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__ 지연 로드 → 출력: __all__.
# [확인] test_verification_suite.py 및 test_advanced_quality.py로 검증.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 파사드이다.

"""L2 visualization and diagnostic text rendering subpackage (PEP 562 lazy facade)."""

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("kray.render.dashboard_html", ("render_interactive_dashboard_html",)),
    (
        "kray.render.graphviz_renderer",
        (
            "SVG_CACHE",
            "escape_graphviz_label",
            "lookup_cached_svg_for_dot",
            "render_graphviz_dot_and_svg",
            "render_svg_async_or_cached",
            "sanitize_graphviz_id",
        ),
    ),
    (
        "kray.render.text_exporters",
        ("print_seven_layer_matrix", "render_flamegraph_folded", "render_mermaid_sequence"),
    ),
)

_EXPORTS: dict[str, tuple[str, str]] = {
    attr_name: (module_name, attr_name)
    for module_name, attr_names in _MODULE_EXPORTS
    for attr_name in attr_names
}

__all__ = [
    "SVG_CACHE",
    "escape_graphviz_label",
    "lookup_cached_svg_for_dot",
    "print_seven_layer_matrix",
    "render_flamegraph_folded",
    "render_graphviz_dot_and_svg",
    "render_interactive_dashboard_html",
    "render_mermaid_sequence",
    "render_svg_async_or_cached",
    "sanitize_graphviz_id",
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
