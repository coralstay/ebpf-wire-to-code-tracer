# ---
# title: kray.correlator
# description: 64B KrayEvent 요청 상관기·스레드 토폴로지·시뮬레이터 상관 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] L1 순수 상관 도메인을 PEP 562 지연 파사드로 노출해 request_correlator 단독 임포트 시
#   불필요한 전이 로딩을 방지한다(PEP 562, 만들면서 배우는 클린아키텍처, 클린 소프트웨어 ADP).
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__로 하위 모듈 지연 임포트 → 출력: __all__.
# [확인] test_property_and_regression.py 및 test_advanced_quality.py 통과.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 파사드이다.

"""L1 request correlation subpackage (PEP 562 lazy facade)."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "RequestCorrelator": ("kray.correlator.request_correlator", "RequestCorrelator"),
    "ThreadTopology": ("kray.correlator.sim_correlator", "ThreadTopology"),
    "correlate_and_symbolicate_sim_events": (
        "kray.correlator.sim_correlator",
        "correlate_and_symbolicate_sim_events",
    ),
    "resolve_thread_topology": ("kray.correlator.sim_correlator", "resolve_thread_topology"),
}

__all__ = [
    "RequestCorrelator",
    "ThreadTopology",
    "correlate_and_symbolicate_sim_events",
    "resolve_thread_topology",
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
