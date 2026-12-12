# ---
# title: kray.sla
# description: SLA 벤치마크 순수 통계·C 템플릿·커널 어댑터·필러·렌더러 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 eager 배럴 __init__.py는 순수 수학 모듈 kray.sla.openloop_stats만 임포트해도
#   bpf_introspect/pillars/runner/transport 등 17개 kray.* 모듈과 금지 I/O 모듈(argparse,
#   socket, subprocess, tempfile, threading)을 즉시 로드했고, 비공개 _compute_prog_deltas를
#   공개 __all__에 노출했다.
#   참고: PEP 562, 만들면서 배우는 클린아키텍처(Hexagonal Pure Domain Isolation),
#   소프트웨어 아키텍처 The Hard Parts, 클린 소프트웨어(ADP/SDP).
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__로 요청된 하위 모듈만 지연 로드 →
#   출력: 순수 도메인 격리를 유지하는 공개 API 및 __dir__().
# [확인] test_property_and_regression.py 및 test_advanced_quality.py(런타임 sys.modules 격리) 통과.
# [한계] 실행 로직 없는 순수 PEP 562 지연 재노출 모듈이다.

"""SLA profiling and Open-Loop Zero-Drop benchmark package (PEP 562 lazy facade)."""

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("kray.sla.kernel_introspect", ("PINNED_CFG_PATH", "SysctlGuard")),
    ("kray.sla.c_templates", ("FAST_HTTP_SERVER_C", "OPENLOOP_GEN_C")),
    (
        "kray.sla.openloop_stats",
        (
            "OpenLoopGenResult",
            "SlaReport",
            "SweepTierResult",
            "compute_percentile_ms",
            "compute_prog_deltas",
            "parse_positive_int_list",
            "select_sla_tiers",
            "summarize_ababab_rounds",
            "summarize_openloop_latencies_ns",
        ),
    ),
    (
        "kray.sla.pillars",
        (
            "OpenLoopSlaConfig",
            "run_pillar1_bpf_profiling",
            "run_pillar2_kretprobe_nmissed_audit",
            "run_pillar3_openloop_sla",
        ),
    ),
    (
        "kray.sla.runner",
        (
            "REMOTE_DIR",
            "TARGET_HOST",
            "main",
            "parse_args",
            "run_benchmark_local",
            "run_benchmark_remote",
        ),
    ),
    (
        "kray.sla.scorecard_renderer",
        (
            "CANONICAL_REPO_ROOT",
            "DEFAULT_JSON_REL",
            "DEFAULT_MD_REL",
            "render_markdown_scorecard",
        ),
    ),
)

_EXPORTS: dict[str, tuple[str, str]] = {
    attr_name: (module_name, attr_name)
    for module_name, attr_names in _MODULE_EXPORTS
    for attr_name in attr_names
}
_PRIVATE_COMPAT_EXPORTS: dict[str, tuple[str, str]] = {
    "_compute_prog_deltas": ("kray.sla.openloop_stats", "compute_prog_deltas"),
}

__all__ = [
    "CANONICAL_REPO_ROOT",
    "DEFAULT_JSON_REL",
    "DEFAULT_MD_REL",
    "FAST_HTTP_SERVER_C",
    "OPENLOOP_GEN_C",
    "PINNED_CFG_PATH",
    "REMOTE_DIR",
    "TARGET_HOST",
    "OpenLoopGenResult",
    "OpenLoopSlaConfig",
    "SlaReport",
    "SweepTierResult",
    "SysctlGuard",
    "compute_percentile_ms",
    "compute_prog_deltas",
    "main",
    "parse_args",
    "parse_positive_int_list",
    "render_markdown_scorecard",
    "run_benchmark_local",
    "run_benchmark_remote",
    "run_pillar1_bpf_profiling",
    "run_pillar2_kretprobe_nmissed_audit",
    "run_pillar3_openloop_sla",
    "select_sla_tiers",
    "summarize_ababab_rounds",
    "summarize_openloop_latencies_ns",
]


def __getattr__(name: str) -> Any:
    """Lazily import and cache SLA subpackage symbols on first access."""
    target = _EXPORTS.get(name) or _PRIVATE_COMPAT_EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public SLA subpackage attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__))
