# ---
# title: kray.runtime
# description: L2 Wire-to-Code 실행 런타임 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] C 하네스 브리지·포트 탐색·진단 비교·라이브 캡처·파이프라인을 PEP 562 지연 파사드로
#   재노출해 c_harness_bridge 등 단일 모듈 임포트 시 전체 런타임 전이 로딩을 차단한다.
#   참고: PEP 562, 소프트웨어 아키텍처 The Hard Parts, 리팩터링 2판 Extract Module.
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__ 지연 로드 → 출력: __all__.
# [확인] test_verification_suite.py 및 test_advanced_quality.py로 검증.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 파사드이다.

"""L2 tracing runtime subpackage (PEP 562 lazy facade)."""

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "kray.runtime.bpf_map_ops",
        (
            "PINNED_RUNTIME_CONFIG_MAP",
            "clear_pinned_runtime_config_map",
            "has_live_pinned_kray_map",
            "sync_linux_pinned_bpf_map",
            "wait_for_pinned_runtime_config_map",
        ),
    ),
    (
        "kray.runtime.c_harness_bridge",
        ("C_HARNESS_LOCK", "get_c_harness_lib", "reset_cached_harness_lib"),
    ),
    ("kray.runtime.comparison", ("compare_diagnoses", "validate_comparison_path")),
    (
        "kray.runtime.layer_metrics",
        (
            "DiagnosisContext",
            "HopSpec",
            "LayerMetrics",
            "aggregate_layer_metrics",
        ),
    ),
    (
        "kray.runtime.diagnostics_builder",
        ("build_diagnosis_bundle",),
    ),
    (
        "kray.runtime.live_capture",
        (
            "CaptureConfig",
            "build_observed_network_summary",
            "execute_wire_to_code_capture",
            "parse_live_jsonl_events",
            "run_c_harness_wire_to_code_pipeline",
        ),
    ),
    (
        "kray.runtime.pipeline",
        ("PipelineConfig", "execute_tracer_pipeline", "run_tracer_pipeline"),
    ),
    (
        "kray.runtime.port_discovery",
        ("classify_port_range", "discover_ports_and_protocols", "parse_port_spec"),
    ),
)

_EXPORTS: dict[str, tuple[str, str]] = {
    attr_name: (module_name, attr_name)
    for module_name, attr_names in _MODULE_EXPORTS
    for attr_name in attr_names
}

__all__ = [
    "C_HARNESS_LOCK",
    "PINNED_RUNTIME_CONFIG_MAP",
    "CaptureConfig",
    "DiagnosisContext",
    "HopSpec",
    "LayerMetrics",
    "PipelineConfig",
    "aggregate_layer_metrics",
    "build_diagnosis_bundle",
    "build_observed_network_summary",
    "classify_port_range",
    "clear_pinned_runtime_config_map",
    "compare_diagnoses",
    "discover_ports_and_protocols",
    "execute_tracer_pipeline",
    "execute_wire_to_code_capture",
    "get_c_harness_lib",
    "has_live_pinned_kray_map",
    "parse_live_jsonl_events",
    "parse_port_spec",
    "reset_cached_harness_lib",
    "run_c_harness_wire_to_code_pipeline",
    "run_tracer_pipeline",
    "sync_linux_pinned_bpf_map",
    "validate_comparison_path",
    "wait_for_pinned_runtime_config_map",
]


def __getattr__(name: str) -> Any:
    """Lazily import and cache runtime subpackage symbols on first access."""
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public runtime subpackage attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__))
