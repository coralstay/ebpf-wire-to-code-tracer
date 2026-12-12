# ---
# title: kray.gateway.tui
# description: 인터랙티브 터미널 TUI 진단 메뉴 디스패처(디스패치 테이블 기반 FF-03 준수)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 10분기 elif 체인(_dispatch_tui_command, CC=13)을 명령 핸들러 디스패치 맵으로
#   치환해 FF-03 순환복잡도(CC<=12)와 3단 중첩 피트니스 규칙을 준수하고, _tui_export_html의
#   OSError 무음 삼킴 및 거짓 성공 출력 결함을 방지한다.
#   참고: 실용주의 프로그래머(Dead Programs Tell No Lies), clig.dev(Errors on stderr),
#   리팩터링 2판(Replace Conditional with Polymorphism / Dispatch Map), Code Complete 2.
# [동작] 입력: diagnosis 딕셔너리, html_out_path → 처리: stdin 한 줄씩 읽어 디스패치 맵으로
#   1..7/m/f/q 명령 실행 → 출력: 터미널 진단 출력 및 선택적 HTML 내보내기.
# [확인] test_verification_suite.py(TEST-10, ADV-TEST-11) 및 arch-fitness.py --strict 검증.
# [한계] 비대화형 파이프 입력이 EOF에 도달하면 즉시 정상 종료한다.

"""Interactive terminal UI menu for inspecting 7-layer Wire-to-Code diagnoses."""

from __future__ import annotations

import json
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kray.render.dashboard_html import render_interactive_dashboard_html
from kray.render.graphviz_renderer import render_graphviz_dot_and_svg
from kray.render.text_exporters import (
    print_seven_layer_matrix,
    render_flamegraph_folded,
    render_mermaid_sequence,
)
from kray.runtime.comparison import compare_diagnoses
from kray.runtime.pipeline import PipelineConfig, execute_tracer_pipeline

__all__ = ["run_interactive_tui"]


def _tui_summary(diagnosis: dict[str, Any], _html_out_path: str) -> None:
    print(
        f"Trace {diagnosis['req_id']} Total RTT: {diagnosis['total_rtt_ms']:.3f} ms | "
        f"Primary Suspect: {diagnosis['bottleneck_summary']['primary_suspect']}"
    )


def _tui_code_and_asm(diagnosis: dict[str, Any], _html_out_path: str) -> None:
    print(json.dumps(diagnosis["source_code_evidence"], indent=2))
    print(json.dumps(diagnosis["stripped_assembly_evidence"], indent=2))


def _tui_matrix(diagnosis: dict[str, Any], _html_out_path: str) -> None:
    print_seven_layer_matrix(diagnosis)


def _tui_zoom_probe(diagnosis: dict[str, Any], _html_out_path: str) -> None:
    bottleneck = diagnosis["bottleneck_summary"]
    print(f"[Zoom-In Probe] Active Focus Target: {bottleneck['primary_suspect']} ({bottleneck['duration_ms']:.3f} ms)")


def _tui_patch_compare(diagnosis: dict[str, Any], _html_out_path: str = "") -> None:
    base_rtt = float(diagnosis.get("total_rtt_ms", 0.0))
    if str(diagnosis.get("mode", "simulate")) == "live":
        print(
            f"[Before vs After Patch Compare] Measured RTT: {base_rtt:.3f} ms "
            "(run --fast-mode and --compare <baseline.json> <patched.json> to compare real live baselines)"
        )
        return
    with tempfile.TemporaryDirectory() as tmp_dir:
        base_path = Path(tmp_dir) / "base.json"
        patch_path = Path(tmp_dir) / "patched.json"
        base_path.write_text(json.dumps(diagnosis), encoding="utf-8")
        execute_tracer_pipeline(
            PipelineConfig(
                port=8080,
                out_prefix=str(Path(tmp_dir) / "trace_patched"),
                ai_report_path=str(patch_path),
                fast_mode=True,
                mode="simulate",
            )
        )
        comparison = compare_diagnoses(str(base_path), str(patch_path))
    status = "BOTTLENECK RESOLVED" if comparison.get("bottleneck_resolved") else "UNCHANGED"
    print(
        f"[Before vs After Patch Compare] Baseline RTT: {comparison['baseline_rtt_ms']:.3f} ms -> "
        f"Patched RTT: {comparison['patched_rtt_ms']:.3f} ms ({comparison['rtt_reduction_pct']:.2f}% Reduction | {status})"
    )


def _tui_overflow_banner(diagnosis: dict[str, Any], _html_out_path: str) -> None:
    active_drops = int(diagnosis.get("drop_count", 0))
    if active_drops > 0:
        print(f"[RingBuf Overflow Simulation] subgraph cluster_alert_overflow active (Observed Drops: {active_drops})")
    else:
        print(
            "[RingBuf Overflow Simulation] RingBuf Status: HEALTHY "
            "(Observed Drops: 0; pass --simulate-drops N to test banner)"
        )


def _tui_export_html(diagnosis: dict[str, Any], html_out_path: str) -> None:
    try:
        _, svg_path = render_graphviz_dot_and_svg(diagnosis, str(Path(html_out_path).with_suffix("")))
        render_interactive_dashboard_html(diagnosis, svg_path.read_text(encoding="utf-8"), Path(html_out_path))
    except OSError as exc:
        sys.stderr.write(f"[-] Failed to export Web Dashboard to {html_out_path}: {exc}\n")
        return
    print(f"[Web Dashboard Exported] {html_out_path}")


def _tui_mermaid(diagnosis: dict[str, Any], _html_out_path: str) -> None:
    print(render_mermaid_sequence(diagnosis))


def _tui_flamegraph(diagnosis: dict[str, Any], _html_out_path: str) -> None:
    print(render_flamegraph_folded(diagnosis))


_TUI_COMMAND_HANDLERS: dict[str, Callable[[dict[str, Any], str], None]] = {
    "1": _tui_summary,
    "2": _tui_code_and_asm,
    "3": _tui_matrix,
    "4": _tui_zoom_probe,
    "5": _tui_patch_compare,
    "6": _tui_overflow_banner,
    "7": _tui_export_html,
    "m": _tui_mermaid,
    "f": _tui_flamegraph,
}  # ---- 1


def _dispatch_tui_command(command: str, diagnosis: dict[str, Any], html_out_path: str) -> bool:
    if command == "q":
        return False
    handler = _TUI_COMMAND_HANDLERS.get(command)
    if handler is not None:
        handler(diagnosis, html_out_path)
    elif command:
        print(f"[TUI Notice] Unknown option '{command}' — valid keys: 1..7, m, f, q")
    return True


def run_interactive_tui(diag: dict[str, Any], html_out_path: str = "trace_dashboard.html") -> None:
    """Run the interactive stdin command menu for a completed diagnosis."""
    prompt = (
        "\n[eBPF-WireToCode-Tracer TUI] "
        "[1] Full Trace [2] Code/ASM [3] 7-Layer Matrix [4] Zoom-In Probe "
        "[5] Patch Compare [6] Overflow Banner [7] Export HTML [q] Quit: "
    )
    while True:
        print(prompt, end="", flush=True)
        choice = sys.stdin.readline()
        if not choice:
            break
        if not _dispatch_tui_command(choice.strip().lower(), diag, html_out_path):
            break


# ======== 노트 ========
# 1 디스패치 테이블 기반 TUI 명령 라우팅
#   설명: 10분기 elif 체인을 정적 dict[str, Callable] 맵으로 대체해 순환복잡도(FF-03)를 4로 낮추고 새 메뉴 항목 추가 시 개방-폐쇄 원칙(OCP)을 만족한다.
#   개념: 리팩터링 2판(Replace Conditional with Dispatch Map) · 클린 소프트웨어(OCP)
