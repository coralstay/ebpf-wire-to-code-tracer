# ---
# title: kray.render.text_exporters
# description: Mermaid 시퀀스·FlameGraph 접힌 스택·7-Layer 터미널 매트릭스 텍스트 렌더러
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 텍스트 기반 진단 내보내기 함수를 L2 렌더링 계층으로 응집시키고, 동적 루트 모듈 프레임
#   및 명확한 변수명(duration_microseconds, net_layer_diagnostics)을 적용한다
#   (리팩터링 2판 Extract Module, 읽기 쉬운 코드 2장 이름에 정보 담기, Brendan Gregg FlameGraph).
# [동작] 입력: diagnosis 딕셔너리 → 처리: Mermaid / FlameGraph 문자열 포맷 또는 7-Layer 요약 출력 →
#   출력: 텍스트 문자열 또는 stdout 출력.
# [확인] test_verification_suite.py(ADV-TEST-11) 및 test_advanced_quality.py로 검증.
# [한계] 7-Layer 매트릭스 출력은 표준 출력(stdout)에 고정 폭 표로 기록한다.

"""Text exporters for Mermaid sequence, Brendan Gregg FlameGraph, and 7-layer matrix."""

from __future__ import annotations

import re
from typing import Any

from kray.abi.constants import (
    LAYER_EGRESS_NIC,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_EXIT,
    LAYER_USER_FUNC,
)

__all__ = [
    "print_seven_layer_matrix",
    "render_flamegraph_folded",
    "render_mermaid_sequence",
]

_MERMAID_ARROWS: dict[int, str] = {
    LAYER_INGRESS_NIC: "NIC->>KNET",
    LAYER_KERNEL_NET: "KNET->>GATE",
    LAYER_USER_ENTRY: "GATE->>APP",
    LAYER_USER_FUNC: "APP->>APP",
    LAYER_USER_EXIT: "APP->>KNET",
    LAYER_EGRESS_NIC: "KNET->>NIC",
}


def render_mermaid_sequence(diag: dict[str, Any]) -> str:
    """Render a valid Mermaid sequenceDiagram from a 7-layer diagnosis."""
    lines = [
        "sequenceDiagram",
        "    participant NIC as L2_NIC_XDP",
        "    participant KNET as L3_L4_Kernel_Stack",
        "    participant GATE as L5_L6_PreCompute_Gate",
        "    participant APP as L7_User_App_ALU",
    ]
    for hop in diag.get("hop_timeline", []):
        layer_type = int(hop.get("layer_type", 0))
        arrow = _MERMAID_ARROWS.get(layer_type)
        if arrow is None:
            continue
        sanitized_symbol = re.sub(r"[;<>\r\n]+", "_", str(hop.get("symbol_or_probe", "unknown")))
        duration_ms = float(hop.get("duration_ms", 0.0))
        lines.append(f"    {arrow}: {sanitized_symbol} ({duration_ms:.3f} ms)")
    return "\n".join(lines)


def _derive_app_root_frame(hop: dict[str, Any]) -> str:
    module_name = str(hop.get("module", "") or "").strip()
    if not module_name or module_name == "mock_server" or module_name.endswith(".so"):
        return "mock_server_main"
    return re.sub(r"[\s;]+", "_", module_name) + "_main"


def render_flamegraph_folded(diag: dict[str, Any]) -> str:
    """Render Brendan Gregg Folded Stack format (stack_a;stack_b microsecond_samples)."""  # ---- 1
    folded_lines: list[str] = []
    for hop in diag.get("hop_timeline", []):
        symbol = re.sub(r"[\s;]+", "_", str(hop.get("symbol_or_probe", "unknown")))
        duration_microseconds = max(1, round(float(hop.get("duration_ms", 0.001)) * 1000))
        if int(hop.get("layer_type", 0)) == LAYER_USER_FUNC:
            tid_val = int(hop.get("tid", 10420))
            thread_frame = (
                f"worker_tid_{tid_val}"
                if int(hop.get("parent_tid", 0)) != 0
                else f"acceptor_tid_{tid_val}"
            )
            root_frame = _derive_app_root_frame(hop)
            folded_lines.append(f"{root_frame};{thread_frame};{symbol} {duration_microseconds}")
        else:
            osi_frame = re.sub(r"[\s;]+", "_", str(hop.get("osi_layer", "KERNEL")))
            folded_lines.append(f"{osi_frame};{symbol} {duration_microseconds}")
    return "\n".join(folded_lines)


def print_seven_layer_matrix(diag: dict[str, Any]) -> None:
    """Print the 7-layer Wire-to-PreCompute-to-ALU diagnostic matrix to stdout."""
    net_layer_diagnostics = diag["network_layer_diagnostics"]
    layers = net_layer_diagnostics["layers"]
    drop_count = int(diag.get("drop_count", 0))
    requested_layer = str(net_layer_diagnostics.get("requested_layer_filter", "all")).upper()
    requested_proto = str(net_layer_diagnostics.get("requested_proto_filter", "all")).upper()
    print("================================================================================")
    print(f"eBPF 7-Layer Wire-to-PreCompute-to-ALU Matrix | Kernel: {net_layer_diagnostics['target_kernel']}")
    print(
        f"Scope Filter: Layer={requested_layer} | Proto={requested_proto} | "
        f"RingBuf Drops={drop_count} | Primary: {diag['bottleneck_summary']['primary_suspect']}"
    )
    if drop_count > 0:
        print(f"[!] WARNING: BPF RING BUFFER OVERFLOW DETECTED (Dropped Events: {drop_count})")
    print("================================================================================")
    for layer_key, layer_metrics in layers.items():
        if requested_layer != "ALL" and layer_key.upper() != requested_layer:
            continue
        print(
            f"[{layer_key:7s}] {layer_metrics['osi_layer']:28s} | "
            f"Total: {layer_metrics['total_ms']:7.3f} ms "
            f"({layer_metrics['pct_of_rtt']:5.2f}%) | Status: {layer_metrics['status']}"
        )
    print("--------------------------------------------------------------------------------")
    print(
        f"Pre-Compute Gate Total: {net_layer_diagnostics['pre_compute_total_ms']:.3f} ms | "
        f"L7 On-CPU ALU: {layers['L7']['pure_on_cpu_compute_ms']:.3f} ms | "
        f"L7 Off-CPU/BlockIO Wait: {layers['L7']['off_cpu_io_wait_ms']:.3f} ms"
    )
    print("================================================================================")


# ======== 노트 ========
# 1 FlameGraph Folded Stack 형식
#   설명: Brendan Gregg FlameGraph 도구(flamegraph.pl)의 세미콜론 구분 호출 스택과 정수 마이크로초 가중치 규격을 따른다.
#   개념: Systems Performance 2nd Ed.(Brendan Gregg) · https://github.com/brendangregg/FlameGraph
