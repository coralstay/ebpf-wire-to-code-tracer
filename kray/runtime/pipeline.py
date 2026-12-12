# ---
# title: kray.runtime.pipeline
# description: 4단계(Capture → Aggregate → Diagnose → Emit) Wire-to-Code 트레이스 파이프라인 실행기
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 pipeline.py는 (1) total_imports=16으로 FF-06 상한(15)을 위반하고 graphviz_renderer의
#   svg_{svg_key[:32]}.svg·CACHE_LOCK·SVG_CACHE 내부를 중복 구현했으며, (2) 타입 안전한
#   PipelineConfig를 12키 untyped dict로 강등했고, (3) run_tracer_pipeline이 config와 충돌하는
#   인자·미지원 **options를 검증 없이 침묵 무시했다.
#   참고: Neal Ford Fitness Functions(FF-02/06), 리팩터링 2판(Introduce Parameter Object, Hide Delegate),
#   오브젝트(방어적 계약·빠른 실패), OWASP ASVS v5.0 V5.3, CWE-59/CWE-367/CWE-732, 데이터 중심 어플리케이션 설계.
# [동작] 입력: PipelineConfig 또는 호환 키워드 인자 → 처리: 충돌/미지원 인자 즉시 TypeError 검증,
#   캡처·DiagnosisContext 기반 진단 조립·render_svg_async_or_cached 단일 위임 → 출력: diagnosis dict.
# [확인] test_verification_suite.py(TEST-04..12), test_advanced_quality.py(계약/FF-06), arch-fitness.py 통과.
# [한계] 비동기 SVG 렌더링 완료는 호출자가 전달한 on_async_render_start 이벤트로 동기화한다.

"""4-stage Wire-to-Code tracing pipeline orchestrator with strict config contracts."""

from __future__ import annotations

import json
import resource
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kray.render.graphviz_renderer import render_svg_async_or_cached
from kray.runtime.bpf_map_ops import resolve_uprobe_offset_and_lib
from kray.runtime.diagnostics_builder import DiagnosisContext, build_diagnosis_bundle
from kray.runtime.live_capture import CaptureConfig, execute_wire_to_code_capture
from kray.symbolicator.symbolicator import BinarySymbolicator
from kray.transport import atomic_write_text

__all__ = [
    "PipelineConfig",
    "execute_tracer_pipeline",
    "run_tracer_pipeline",
]

_UNSET: Any = object()
_ALLOWED_PIPELINE_KWARGS = frozenset(
    {
        "html_out_path",
        "focus_symbol",
        "uprobe_offset",
        "simulate_drops",
        "fast_mode",
        "net_layer",
        "proto",
        "mode",
        "pid",
        "iface",
        "defer_uncached_svg",
        "on_async_render_start",
        "on_svg_ready",
    }
)


@dataclass(frozen=True)
class PipelineConfig:
    """Parameter object replacing the 18-parameter run_tracer_pipeline signature."""  # ---- 1

    binary_path: str | None = None
    lib_path: str | None = None
    port: int = 8080
    out_prefix: str = "trace_output"
    ai_report_path: str = "ai_diagnosis.json"
    html_out_path: str | None = None
    focus_symbol: str | None = None
    uprobe_offset: str | None = None
    simulate_drops: int = 0
    fast_mode: bool = False
    net_layer: str = "all"
    proto: str = "all"
    mode: str = "simulate"
    pid: int = 0
    iface: str = "lo"
    defer_uncached_svg: bool = False
    on_async_render_start: Callable[[threading.Event], None] | None = None
    on_svg_ready: Callable[[str], None] | None = None


def _raise_nofile_soft_limit() -> None:
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (65536, 65536))
    except (OSError, ValueError):
        pass


def _emit_artifacts(diagnosis: dict[str, Any], config: PipelineConfig) -> None:
    report_path = Path(config.ai_report_path)
    payload = json.dumps(diagnosis, indent=2, allow_nan=False)
    if not atomic_write_text(report_path, payload, mode=0o600):
        raise OSError(f"Atomic write refused or failed for diagnosis artifact: {report_path}")
    render_svg_async_or_cached(
        diagnosis,
        config.out_prefix,
        html_out_path=config.html_out_path,
        defer_uncached_svg=config.defer_uncached_svg,
        on_async_render_start=config.on_async_render_start,
        on_svg_ready=config.on_svg_ready,
    )


def execute_tracer_pipeline(config: PipelineConfig) -> dict[str, Any]:
    """Run the 4-stage Capture -> Aggregate -> Diagnose -> Emit trace pipeline."""
    _raise_nofile_soft_limit()
    effective_lib, parsed_mod_hint, _ = resolve_uprobe_offset_and_lib(
        config.binary_path,
        config.lib_path,
        config.uprobe_offset,
    )
    symbolicator = BinarySymbolicator(binary_path=config.binary_path, lib_path=effective_lib)
    effective_iface = config.iface or "lo"
    effective_mode = config.mode if config.mode in ("live", "simulate") else "simulate"

    capture_result = execute_wire_to_code_capture(
        CaptureConfig(
            binary_path=config.binary_path,
            lib_path=effective_lib,
            port=config.port,
            fast_mode=config.fast_mode,
            pid=config.pid,
            iface=effective_iface,
            mode=effective_mode,
            focus_symbol=config.focus_symbol,
            uprobe_offset=config.uprobe_offset,
            proto=config.proto,
            net_layer=config.net_layer,
            symbolicator=symbolicator,
        )
    )
    diag_context = DiagnosisContext(
        binary_path=config.binary_path,
        parsed_offset_module_hint=parsed_mod_hint,
        port=config.port,
        pid=config.pid,
        effective_iface=effective_iface,
        effective_mode=effective_mode,
        focus_symbol=config.focus_symbol,
        uprobe_offset=config.uprobe_offset,
        simulate_drops=config.simulate_drops,
        fast_mode=config.fast_mode,
        net_layer=config.net_layer,
        proto=config.proto,
    )
    diagnosis = build_diagnosis_bundle(capture_result, symbolicator, diag_context)
    _emit_artifacts(diagnosis, config)
    return diagnosis


def run_tracer_pipeline(
    binary_path: Any = _UNSET,
    lib_path: Any = _UNSET,
    port: Any = _UNSET,
    out_prefix: Any = _UNSET,
    ai_report_path: Any = _UNSET,
    *,
    config: PipelineConfig | None = None,
    **options: Any,
) -> dict[str, Any]:
    """Backward-compatible facade rejecting conflicting config+options eagerly."""  # ---- 2
    unknown = set(options) - _ALLOWED_PIPELINE_KWARGS
    if unknown:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    explicit_args = [
        arg_name
        for arg_name, arg_val in (
            ("binary_path", binary_path),
            ("lib_path", lib_path),
            ("port", port),
            ("out_prefix", out_prefix),
            ("ai_report_path", ai_report_path),
        )
        if arg_val is not _UNSET
    ]
    if config is not None:
        if explicit_args or options:
            conflicting = sorted([*explicit_args, *options.keys()])
            raise TypeError(
                f"Cannot pass both 'config' and individual option(s): {', '.join(conflicting)}"
            )
        return execute_tracer_pipeline(config)
    return execute_tracer_pipeline(
        PipelineConfig(
            binary_path=None if binary_path is _UNSET else binary_path,
            lib_path=None if lib_path is _UNSET else lib_path,
            port=8080 if port is _UNSET else port,
            out_prefix="trace_output" if out_prefix is _UNSET else out_prefix,
            ai_report_path="ai_diagnosis.json" if ai_report_path is _UNSET else ai_report_path,
            **options,
        )
    )


# ======== 노트 ========
# 1 Parameter Object 도입 및 SVG 캐시 캡슐화
#   설명: 18개 개별 파라미터를 PipelineConfig로 묶고 비동기 SVG 렌더링과 캐시 쓰기를 graphviz_renderer로 위임해 transport.cache_store 직접 의존 4건을 제거한다.
#   개념: 리팩터링 2판 Introduce Parameter Object · Hide Delegate · FF-06
# 2 config + **options 충돌 인자 즉시 거부
#   설명: config 전달 시 개별 위치/키워드 인자나 미지원 kwargs가 함께 들어오면 침묵 무시하지 않고 즉시 TypeError를 발생시킨다.
#   개념: 오브젝트(방어적 계약·빠른 실패)
