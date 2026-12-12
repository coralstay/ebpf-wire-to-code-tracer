# ---
# title: kray.render.graphviz_renderer
# description: 4-Tier Graphviz DOT/SVG 토폴로지 렌더러(자체 SVG_CACHE·동기/비동기 캡슐화·라벨 이스케이프)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존에는 SVG_CACHE와 CACHE_LOCK이 L0 transport.cache_store에 누출되어 있었고,
#   kray.runtime.pipeline이 svg_{svg_key[:32]}.svg 파일명 규약과 비동기 캐시 쓰기를 중복
#   구현해 추상화 경계를 침범했다. SVG 캐시 소유권과 동기/비동기 렌더링을 graphviz_renderer
#   단일 모듈로 캡슐화한다(리팩터링 2판 Extract Function, 클린 소프트웨어 SRP/DIP).
#   참고: Graphviz DOT Language Spec, OWASP ASVS v5.0 V5.3, CWE-59/CWE-400/CWE-732, Neal Ford Fitness Functions.
# [동작] 입력: diagnosis 딕셔너리, 출력 접두사, 동기/비동기 옵션 → 처리: 4-Tier DOT 생성,
#   자체 BoundedLruCache(SVG_CACHE)+0o700 디스크 캐시 조회, 동기 또는 백그라운드 `dot -Tsvg`
#   렌더링 및 콜백 알림 → 출력: (.dot, .svg) 경로 쌍 또는 SVG 텍스트.
# [확인] test_verification_suite.py(TEST-04..07) 및 test_advanced_quality.py로 검증.
# [한계] 시스템에 Graphviz `dot`이 없으면 결정론적 폴백 SVG를 생성한다.

"""4-Tier Graphviz DOT and SVG topology renderer owning SVG_CACHE and async rendering."""

from __future__ import annotations

import hashlib
import html as html_lib
import re
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kray.abi.constants import (
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_FUNC,
)
from kray.render.dashboard_html import render_interactive_dashboard_html
from kray.symbolicator.toolchain import resolve_fast_tool
from kray.transport.cache_store import (
    BoundedLruCache,
    atomic_write_text,
    compute_file_fingerprint,
    get_disk_cache_dir,
    read_safe_cache_text,
    read_safe_text_file,
)

__all__ = [
    "SVG_CACHE",
    "escape_graphviz_label",
    "lookup_cached_svg_for_dot",
    "render_graphviz_dot_and_svg",
    "render_svg_async_or_cached",
    "sanitize_graphviz_id",
]

SVG_CACHE: BoundedLruCache[str, str] = BoundedLruCache(max_entries=128)


def sanitize_graphviz_id(raw_name: str) -> str:
    """Sanitize module/symbol names so '.' or '-' never break Graphviz subgraph IDs."""
    sanitized = re.sub(r"[^a-zA-Z0-9_]", "_", raw_name)
    return sanitized or "module"


def escape_graphviz_label(text: str) -> str:
    """Escape Graphviz DOT double-quoted label metacharacters and control newlines."""  # ---- 1
    escaped = str(text).replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\r", "\\r").replace("\n", "\\n")
    return escaped.replace("<", "\\<").replace(">", "\\>")


def _heatmap_style(pct_of_rtt: float) -> tuple[str, str, str]:
    if pct_of_rtt > 35.0:
        return ("#e74c3c", "#fdedec", "2.8")
    if pct_of_rtt >= 10.0:
        return ("#f39c12", "#fef9e7", "2.0")
    return ("#2ecc71", "#eafaf1", "1.5")


def _build_overflow_cluster(drop_count: int) -> list[str]:
    if drop_count <= 0:
        return []
    return [
        "    subgraph cluster_alert_overflow {",
        '        style="rounded,filled";',
        '        fillcolor="#ffebee";',
        '        color="#c0392b";',
        "        penwidth=3;",
        f'        label="⚠️ WARNING: BPF RING BUFFER OVERFLOW DETECTED (Dropped Events: {drop_count})";',
        '        fontcolor="#c0392b";',
        "        fontsize=12;",
        (
            f'        alert_node [label="BPF RingBuf Overflow: {drop_count} events dropped\\n'
            'Increase ringbuf pages or enable --focus-symbol", fillcolor="#ffebee", '
            'color="#c0392b", fontcolor="#c0392b", penwidth=2.5];'
        ),
        "    }",
    ]


def _detect_app_module_names(hops: list[dict[str, Any]]) -> tuple[str, str]:
    main_module = "mock_server"
    lib_module = "libcrypto_mock.so"
    found_main = False
    found_lib = False
    for hop in hops:
        if int(hop.get("layer_type", 0)) != LAYER_USER_FUNC:
            continue
        mod = str(hop.get("module", "") or "").strip()
        if not mod or mod.startswith("kernel:"):
            continue
        is_shared = mod.endswith(".so") or ".so." in mod or bool(hop.get("stripped", False))
        if is_shared and not found_lib:
            lib_module = mod
            found_lib = True
        elif not is_shared and not found_main:
            main_module = mod
            found_main = True
    return main_module, lib_module


def _format_hop_node(hop: dict[str, Any]) -> tuple[str, str]:
    graphviz_node_id = f"hop_{hop['hop_index']}"
    pct = float(hop["pct_of_rtt"])
    border_color, fill_color, border_pen_width = _heatmap_style(pct)
    is_stripped = bool(hop.get("stripped", False)) or ("+0x" in str(hop["symbol_or_probe"]))
    badge = "\\n[STRIPPED ELF OFFSET]" if is_stripped else ""
    if is_stripped:
        border_color = "#8e44ad"
    safe_sym = escape_graphviz_label(str(hop["symbol_or_probe"]))
    safe_mod = escape_graphviz_label(str(hop["module"]))
    safe_osi = escape_graphviz_label(str(hop["osi_layer"]))
    label = (
        f"[{safe_osi}] {safe_sym}{badge}\\n"
        f"Module: {safe_mod} | TID: {hop['tid']}\\n"
        f"Duration: {hop['duration_ms']:.3f} ms ({pct:.1f}% of RTT)"
    )
    node_stmt = (
        f'            {graphviz_node_id} [label="{label}", color="{border_color}", '
        f'fillcolor="{fill_color}", penwidth={border_pen_width}];'
    )
    return graphviz_node_id, node_stmt


def _classify_nodes(
    hops: list[dict[str, Any]],
    lib_module: str,
) -> tuple[dict[str, list[str]], list[tuple[str, dict[str, Any]]]]:
    tier_nodes: dict[str, list[str]] = {
        "ingress": [],
        "kernel": [],
        "app_main": [],
        "app_lib": [],
        "egress": [],
    }
    node_entries: list[tuple[str, dict[str, Any]]] = []
    for hop in hops:
        if hop.get("is_return"):
            continue
        graphviz_node_id, node_stmt = _format_hop_node(hop)
        node_entries.append((graphviz_node_id, hop))
        ltype = int(hop["layer_type"])
        if ltype == LAYER_INGRESS_NIC:
            tier_nodes["ingress"].append(node_stmt)
        elif ltype in (LAYER_KERNEL_NET, LAYER_USER_ENTRY):
            tier_nodes["kernel"].append(node_stmt)
        elif ltype == LAYER_USER_FUNC:
            mod_name = str(hop.get("module", ""))
            is_lib_hop = (lib_module in mod_name) or bool(hop.get("stripped", False))
            tier_nodes["app_lib" if is_lib_hop else "app_main"].append(node_stmt)
        else:
            tier_nodes["egress"].append(node_stmt)
    return tier_nodes, node_entries


def _build_dot_edges(node_entries: list[tuple[str, dict[str, Any]]]) -> list[str]:
    edge_lines: list[str] = []
    for edge_index in range(len(node_entries) - 1):
        src_id, src_hop = node_entries[edge_index]
        dst_id, dst_hop = node_entries[edge_index + 1]
        if dst_hop.get("parent_tid", 0) != 0 and dst_hop["tid"] != src_hop["tid"]:
            edge_lines.append(
                f'    {src_id} -> {dst_id} [color="#2980b9", style="dashed,bold", penwidth=2.4, '
                f'label="Thread Handoff (TID {src_hop["tid"]} -> TID {dst_hop["tid"]}) | '
                f'+{dst_hop["duration_ms"]:.3f} ms"];'
            )
        else:
            edge_color, _, edge_w = _heatmap_style(float(dst_hop["pct_of_rtt"]))
            edge_lines.append(
                f'    {src_id} -> {dst_id} [color="{edge_color}", penwidth={edge_w}, '
                f'label="+{dst_hop["duration_ms"]:.3f} ms"];'
            )
    return edge_lines


def _compose_dot_source(diag: dict[str, Any]) -> str:
    drop_count = int(diag.get("drop_count", 0))
    hops = diag.get("hop_timeline", [])
    main_module, lib_module = _detect_app_module_names(hops)
    tier_nodes, node_entries = _classify_nodes(hops, lib_module)
    sanitized_main = sanitize_graphviz_id(main_module)
    sanitized_lib = sanitize_graphviz_id(lib_module)
    safe_main_lbl = escape_graphviz_label(main_module)
    safe_lib_lbl = escape_graphviz_label(lib_module)
    lines: list[str] = [
        "digraph eBPF_WireToCode_Topology {",
        "    rankdir=TB;",
        "    compound=true;",
        '    fontname="Inter,Helvetica,Arial,sans-serif";',
        (
            '    node [shape=box, style="rounded,filled", '
            'fontname="Inter,Helvetica,Arial,sans-serif", fontsize=10, margin="0.18,0.10"];'
        ),
        '    edge [fontname="Inter,Helvetica,Arial,sans-serif", fontsize=9];',
        *_build_overflow_cluster(drop_count),
        "    subgraph cluster_tier_ingress {",
        '        label="[TIER 1: INGRESS WIRE (OSI L2 NIC / XDP)]";',
        '        style="rounded,filled"; fillcolor="#f8f9fa"; color="#34495e";',
        *tier_nodes["ingress"],
        "    }",
        "    subgraph cluster_tier_kernel {",
        '        label="[TIER 2: LINUX KERNEL NETWORK, MEMORY & PRE-COMPUTE SCHEDULER STACK (L3 -> L4 -> Socket -> L5 -> L6)]";',
        '        style="rounded,filled"; fillcolor="#f4f6f7"; color="#2c3e50";',
        *tier_nodes["kernel"],
        "    }",
        "    subgraph cluster_tier_app {",
        '        label="[TIER 3: USER-SPACE APPLICATION & WORKER THREAD POOL (OSI L7 ALU)]";',
        '        style="rounded,filled"; fillcolor="#fdfefe"; color="#1f618d";',
        f"        subgraph cluster_mod_{sanitized_main} {{",
        f'            label="Module: {safe_main_lbl}";',
        '            style="rounded,dashed"; color="#5d6d7e";',
        *tier_nodes["app_main"],
        "        }",
        f"        subgraph cluster_mod_{sanitized_lib} {{",
        f'            label="Module: {safe_lib_lbl} (Stripped)";',
        '            style="rounded,dashed"; color="#8e44ad";',
        *tier_nodes["app_lib"],
        "        }",
        "    }",
        "    subgraph cluster_tier_egress {",
        '        label="[TIER 4: EGRESS WIRE (Socket -> L4/L3 IP -> L2 NIC Qdisc/TX)]";',
        '        style="rounded,filled"; fillcolor="#f8f9fa"; color="#34495e";',
        *tier_nodes["egress"],
        "    }",
        *_build_dot_edges(node_entries),
        "}",
    ]
    return "\n".join(lines) + "\n"


def _store_rendered_svg(svg_key: str, rendered_svg: str) -> None:
    SVG_CACHE.put(svg_key, rendered_svg)
    cache_dir = get_disk_cache_dir()
    if cache_dir is not None:
        atomic_write_text(cache_dir / f"svg_{svg_key[:32]}.svg", rendered_svg)


def lookup_cached_svg_for_dot(dot_text: str) -> tuple[str | None, str | None, str | None]:
    """Return (dot_bin_if_present, svg_cache_key, cached_svg_text_or_None)."""
    dot_bin = resolve_fast_tool("dot") or "/opt/homebrew/bin/dot"
    dot_sig = compute_file_fingerprint(Path(dot_bin))
    if dot_sig is None:
        return None, None, None
    svg_key = hashlib.sha256(
        f"{dot_sig[0]}:{dot_sig[1]}:{dot_sig[2]}\n{dot_text}".encode()
    ).hexdigest()
    cached = SVG_CACHE.get(svg_key)
    if cached is not None:
        return dot_bin, svg_key, cached
    cache_dir = get_disk_cache_dir()
    if cache_dir is not None:
        disk_svg = read_safe_cache_text(cache_dir / f"svg_{svg_key[:32]}.svg")
        if disk_svg is not None:
            SVG_CACHE.put(svg_key, disk_svg)
            return dot_bin, svg_key, disk_svg
    return dot_bin, svg_key, None


def _build_fallback_svg(diag: dict[str, Any], drop_count: int) -> str:
    safe_req_id = html_lib.escape(str(diag.get("req_id", "unknown")))  # ---- 2
    overflow_svg = (
        '<text x="20" y="30" fill="#c0392b" font-weight="bold">'
        f"WARNING: BPF RING BUFFER OVERFLOW DETECTED (Dropped Events: {drop_count})</text>"
        if drop_count > 0
        else ""
    )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="960" height="480" viewBox="0 0 960 480">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>{overflow_svg}'
        '<text x="20" y="70" font-family="monospace" font-size="14">'
        f"eBPF-WireToCode-Tracer 4-Tier Topology ({safe_req_id})</text>"
        "</svg>\n"
    )


def _write_artifact_private(dest: Path, content: str) -> None:
    if not atomic_write_text(dest, content, mode=0o600):
        raise OSError(f"Atomic write refused or failed for render artifact: {dest}")


def render_graphviz_dot_and_svg(
    diag: dict[str, Any],
    out_prefix: str,
    dot_only: bool = False,
) -> tuple[Path, Path]:
    """Render 4-tier Graphviz .dot and compiled .svg artifacts with symlink-safe 0o600 writes."""
    dot_path = Path(f"{out_prefix}.dot")
    svg_path = Path(f"{out_prefix}.svg")
    drop_count = int(diag.get("drop_count", 0))
    dot_text = _compose_dot_source(diag)
    _write_artifact_private(dot_path, dot_text)
    if dot_only:
        return dot_path, svg_path

    dot_bin, svg_key, cached_svg = lookup_cached_svg_for_dot(dot_text)
    if cached_svg is not None:
        _write_artifact_private(svg_path, cached_svg)
        return dot_path, svg_path
    if dot_bin is not None and svg_key is not None:
        try:
            rendered = subprocess.check_output(
                [dot_bin, "-Tsvg"],
                input=dot_text,
                text=True,
                timeout=15.0,
            )
            _store_rendered_svg(svg_key, rendered)
            _write_artifact_private(svg_path, rendered)
            return dot_path, svg_path
        except (OSError, subprocess.SubprocessError):
            pass

    _write_artifact_private(svg_path, _build_fallback_svg(diag, drop_count))
    return dot_path, svg_path


def _spawn_async_svg_worker(
    diagnosis: dict[str, Any],
    dot_text: str,
    svg_path: Path,
    dot_target: tuple[str, str],
    html_out_path: str | None,
    callbacks: tuple[Callable[[threading.Event], None] | None, Callable[[str], None] | None],
) -> None:
    dot_bin, svg_key = dot_target
    on_async_render_start, on_svg_ready = callbacks
    done_event = threading.Event()
    if on_async_render_start is not None:
        on_async_render_start(done_event)
    diag_snapshot = dict(diagnosis)
    html_target = Path(html_out_path) if html_out_path else None

    def _worker() -> None:
        try:
            rendered = subprocess.check_output(
                [dot_bin, "-Tsvg"],
                input=dot_text,
                text=True,
                timeout=15.0,
            )
            _store_rendered_svg(svg_key, rendered)
            if svg_path.parent.exists():
                atomic_write_text(svg_path, rendered, mode=0o600)
            if on_svg_ready is not None:
                on_svg_ready(rendered)
            if html_target is not None and html_target.parent.exists():
                render_interactive_dashboard_html(diag_snapshot, rendered, html_target)
        except (OSError, subprocess.SubprocessError):
            pass
        finally:
            done_event.set()

    threading.Thread(target=_worker, daemon=True).start()


def render_svg_async_or_cached(
    diagnosis: dict[str, Any],
    out_prefix: str,
    *,
    html_out_path: str | None = None,
    defer_uncached_svg: bool = False,
    on_async_render_start: Callable[[threading.Event], None] | None = None,
    on_svg_ready: Callable[[str], None] | None = None,
) -> None:
    """Encapsulate sync/async DOT->SVG caching and HTML dashboard emission."""  # ---- 3
    if defer_uncached_svg:
        dot_path, svg_path = render_graphviz_dot_and_svg(diagnosis, out_prefix, dot_only=True)
        dot_text = read_safe_text_file(dot_path) or ""
        dot_bin, svg_key, cached_svg = lookup_cached_svg_for_dot(dot_text)
        if cached_svg is not None:
            _write_artifact_private(svg_path, cached_svg)
            if on_svg_ready is not None:
                on_svg_ready(cached_svg)
            if html_out_path:
                render_interactive_dashboard_html(diagnosis, cached_svg, Path(html_out_path))
            return
        if dot_bin is not None and svg_key is not None:
            _spawn_async_svg_worker(
                diagnosis,
                dot_text,
                svg_path,
                (dot_bin, svg_key),
                html_out_path,
                (on_async_render_start, on_svg_ready),
            )
            return

    _, svg_path = render_graphviz_dot_and_svg(diagnosis, out_prefix)
    svg_text = read_safe_text_file(svg_path) or ""
    if on_svg_ready is not None and svg_text:
        on_svg_ready(svg_text)
    if html_out_path:
        render_interactive_dashboard_html(diagnosis, svg_text, Path(html_out_path))


# ======== 노트 ========
# 1 Graphviz DOT 라벨 이스케이프
#   설명: 심볼명이나 모듈명에 개행(\r, \n)이나 꺾쇠(<, >)가 포함되면 DOT 구문이 깨지거나 속성 주입이 발생할 수 있다.
#   개념: Graphviz DOT Language Spec(https://graphviz.org/doc/info/lang.html) · EC-19
# 2 폴백 SVG XML 이스케이프
#   설명: Graphviz dot 부재 시 생성하는 폴백 SVG에 req_id를 원문 그대로 넣으면 XML 파싱 오류나 XSS가 발생할 수 있어 html.escape로 방어한다.
#   개념: OWASP XSS Prevention Cheat Sheet · EC-19
# 3 비동기 SVG 렌더링 및 캐시 규약 캡슐화
#   설명: pipeline.py가 svg_{svg_key[:32]}.svg 디스크 캐시와 SVG_CACHE 내부에 직접 결합하던 누출을 단일 공개 함수로 봉인한다.
#   개념: 클린 소프트웨어(SRP/DIP), 리팩터링 2판(Hide Delegate)
