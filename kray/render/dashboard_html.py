# ---
# title: kray.render.dashboard_html
# description: 인터랙티브 7-Layer 웹 대시보드 HTML 생성기(EC-19 허구 비교 수치 제거·XSS 방어)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] tracer_agent.py의 HTML 렌더링을 독립 모듈로 분리하고, 비교 데이터가 없을 때 하드코딩된
#   허구 수치(24.85/3.42/86.2)를 출력하던 결함(EC-19)을 명시적 미비교 상태로 대체한다
#   (리팩터링 2판 Extract Module, OWASP XSS Prevention, RFC 8259 JSON).
# [동작] 입력: diagnosis, SVG 문자열, 출력 경로, 선택적 comparison → 처리: 안전한 JSON 직렬화
#   (allow_nan=False, </ 이스케이프) 및 HTML 템플릿 조립 → 출력: HTML 파일 경로.
# [확인] test_verification_suite.py(TEST-10) 및 test_advanced_quality.py로 검증.
# [한계] 인라인 SVG는 신뢰된 로컬 렌더러 출력을 가정한다.

"""Interactive 7-layer web dashboard HTML renderer."""

from __future__ import annotations

import html as html_lib
import json
from pathlib import Path
from typing import Any

from kray.transport.cache_store import atomic_write_text

__all__ = ["render_interactive_dashboard_html"]

_NOT_COMPARED_PAYLOAD: dict[str, Any] = {
    "status": "not_compared",
    "baseline_rtt_ms": None,
    "patched_rtt_ms": None,
    "rtt_reduction_pct": None,
    "bottleneck_resolved": None,
}  # ---- 1

_DASHBOARD_STYLE = """    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
    header { background: #1e293b; padding: 14px 24px; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
    .pill-bar { display: flex; gap: 8px; flex-wrap: wrap; padding: 10px 24px; background: #162032; border-bottom: 1px solid #334155; }
    .pill { background: #334155; color: #f8fafc; border: 1px solid #475569; border-radius: 999px; padding: 5px 14px; cursor: pointer; font-size: 12px; }
    .pill.active { background: #2563eb; border-color: #60a5fa; }
    .main-grid { display: grid; grid-template-columns: 1.6fr 1fr; gap: 16px; padding: 16px 24px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; overflow: auto; }
    .svg-canvas { background: #ffffff; border-radius: 8px; padding: 12px; overflow: auto; max-height: 540px; }
    pre { background: #0b1120; color: #cbd5e1; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; line-height: 1.45; }
    .tabs { display: flex; gap: 10px; padding: 0 24px; }
    .tab-panel { margin: 12px 24px 24px; }
    .badge-bottleneck { background: #dc2626; color: #fff; padding: 2px 8px; border-radius: 4px; font-weight: bold; }
    .badge-pass { background: #16a34a; color: #fff; padding: 2px 8px; border-radius: 4px; font-weight: bold; }"""

_DASHBOARD_CONTROLS = """    <div class="hot-reload-bar" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <label style="font-size:12px;">PID: <input id="cfg-pid" type="number" value="0" style="width:68px;background:#0f172a;color:#f8fafc;border:1px solid #475569;border-radius:4px;padding:3px 6px;" /></label>
      <label style="font-size:12px;">Port: <input id="cfg-port" type="number" value="8080" style="width:68px;background:#0f172a;color:#f8fafc;border:1px solid #475569;border-radius:4px;padding:3px 6px;" /></label>
      <label style="font-size:12px;">Iface: <input id="cfg-iface" type="text" value="lo" style="width:54px;background:#0f172a;color:#f8fafc;border:1px solid #475569;border-radius:4px;padding:3px 6px;" /></label>
      <button class="pill active" onclick="applyHotReloadConfig()">0ms Hot-Reload (PUT /api/v1/config)</button>
      <input id="zoom-symbol" type="text" placeholder="--focus-symbol regex" style="width:130px;background:#0f172a;color:#f8fafc;border:1px solid #475569;border-radius:4px;padding:3px 6px;font-size:12px;" />
      <input id="zoom-offset" type="text" placeholder="--uprobe-offset mod:0x..." style="width:150px;background:#0f172a;color:#f8fafc;border:1px solid #475569;border-radius:4px;padding:3px 6px;font-size:12px;" />
      <button class="pill" onclick="applyZoomInProbe()">Apply Zoom-In Probe</button>
      <button class="pill active" onclick="triggerTraceAction('baseline')">Run Baseline Trace</button>
      <button class="pill" onclick="triggerTraceAction('fast')">Run Optimized (--fast-mode) Trace</button>
      <button class="pill" onclick="triggerTraceAction('overflow')">Simulate RingBuf Overflow (128 Drops)</button>
      <label style="font-size:12px;">Token: <input id="kray-api-token" type="password" autocomplete="off" placeholder="Bearer token" style="width:120px;background:#0f172a;color:#f8fafc;border:1px solid #475569;border-radius:4px;padding:3px 6px;font-size:12px;" /></label>
      <span id="dashboard-status" style="font-size:12px;color:#93c5fd;"></span>
    </div>"""

_DASHBOARD_PILLS = """  <div class="pill-bar" id="layer-filter-pills">
    <button class="pill active" data-layer="all" onclick="filterLayer('all')">All Layers</button>
    <button class="pill" data-layer="L2" onclick="filterLayer('L2')">L2: NIC / XDP</button>
    <button class="pill" data-layer="L3" onclick="filterLayer('L3')">L3: IP Routing</button>
    <button class="pill" data-layer="L4" onclick="filterLayer('L4')">L4: TCP Transport</button>
    <button class="pill" data-layer="SOCKET" onclick="filterLayer('SOCKET')">Socket Queue</button>
    <button class="pill" data-layer="SYSCALL" onclick="filterLayer('SYSCALL')">L5: Syscall / Mem / Block I/O</button>
    <button class="pill" data-layer="SCHED" onclick="filterLayer('SCHED')">L6: Pre-Compute Sched Gate</button>
    <button class="pill" data-layer="L7" onclick="filterLayer('L7')">L7: App ALU</button>
  </div>"""

_DASHBOARD_SCRIPT_TAIL = """    let SELECTED_HOP_SYMBOL = DIAGNOSIS_DATA.bottleneck_summary.primary_suspect;
    let HOP_BY_NODE_ID = new Map();

    function setDashboardStatus(message) {
      const el = document.getElementById("dashboard-status");
      if (el) el.textContent = message;
    }

    function apiHeaders() {
      const hdrs = { "Content-Type": "application/json" };
      const tokenInput = document.getElementById("kray-api-token");
      const tokenVal = tokenInput ? tokenInput.value.trim() : "";
      if (tokenVal) {
        hdrs["Authorization"] = "Bearer " + tokenVal;
      }
      return hdrs;
    }

    function hopMatchesLayer(hop, layer) {
      if (!layer || layer === "all") return true;
      const osi = String(hop.osi_layer || "").toUpperCase();
      const probe = String(hop.symbol_or_probe || "").toUpperCase();
      const target = String(layer).toUpperCase();
      if (target === "SOCKET") return osi.includes("SOCKET") || probe.includes("SOCKET") || probe.includes("RECV") || probe.includes("SEND");
      if (target === "SYSCALL") return osi.includes("L5") || osi.includes("SYSCALL") || probe.includes("COPY") || probe.includes("FAULT");
      if (target === "SCHED") return osi.includes("L6") || osi.includes("SCHED") || probe.includes("FUTEX") || probe.includes("SCHED");
      return osi.includes(target);
    }

    function filterLayer(layer) {
      const pills = document.querySelectorAll("#layer-filter-pills .pill");
      pills.forEach((btn) => {
        btn.classList.toggle("active", btn.getAttribute("data-layer") === layer);
      });
      const matchedHops = [];
      const svgNodes = document.querySelectorAll("#topology-svg g.node");
      svgNodes.forEach((nodeEl) => {
        const titleEl = nodeEl.querySelector("title");
        const nodeId = titleEl && titleEl.textContent ? titleEl.textContent.trim() : "";
        const hop = HOP_BY_NODE_ID.get(nodeId);
        if (!hop) return;
        const matched = hopMatchesLayer(hop, layer);
        nodeEl.style.opacity = matched ? "1" : "0.18";
        if (matched) matchedHops.push(hop);
      });
      const kernelView = document.getElementById("kernel-packet-view");
      if (kernelView) {
        kernelView.textContent = JSON.stringify(
          layer === "all" ? DIAGNOSIS_DATA.network_layer_diagnostics.layers : matchedHops,
          null,
          2
        );
      }
      setDashboardStatus("Layer filter: " + layer + " (" + matchedHops.length + " hops)");
    }

    async function applyHotReloadConfig() {
      const payload = {
        pid: parseInt(document.getElementById("cfg-pid").value || "0", 10),
        port: parseInt(document.getElementById("cfg-port").value || "8080", 10),
        iface: document.getElementById("cfg-iface").value || "lo",
        capture_enabled: true
      };
      if (window.location.protocol === "file:") {
        setDashboardStatus("Offline static HTML (start 'kray agent --ui web' for live PUT /api/v1/config)");
        return;
      }
      try {
        const resp = await fetch("/api/v1/config", {
          method: "PUT",
          headers: apiHeaders(),
          body: JSON.stringify(payload)
        });
        const body = await resp.json();
        setDashboardStatus(resp.ok ? ("Config epoch " + body.config_epoch + " applied") : ("Config error: " + (body.error || resp.status)));
      } catch (err) {
        setDashboardStatus("Config request failed: " + err);
      }
    }

    function inspectHop(hopObj) {
      if (!hopObj) return;
      SELECTED_HOP_SYMBOL = hopObj.symbol_or_probe;
      const kernelView = document.getElementById("kernel-packet-view");
      if (kernelView) {
        kernelView.textContent = JSON.stringify(hopObj, null, 2);
      }
    }

    function zoomInSelectedNode() {
      const symInput = document.getElementById("zoom-symbol");
      if (symInput) symInput.value = SELECTED_HOP_SYMBOL;
    }

    async function applyZoomInProbe() {
      const symVal = (document.getElementById("zoom-symbol") || {}).value || SELECTED_HOP_SYMBOL;
      const offVal = (document.getElementById("zoom-offset") || {}).value || "";
      if (window.location.protocol === "file:") {
        setDashboardStatus("Offline static HTML (start 'kray agent --ui web' for live Zoom-In Probe)");
        return;
      }
      const payload = {};
      if (symVal) payload.focus_symbol = symVal;
      if (offVal) payload.uprobe_offset = offVal;
      try {
        const resp = await fetch("/api/v1/traces", {
          method: "POST",
          headers: apiHeaders(),
          body: JSON.stringify(payload)
        });
        const body = await resp.json();
        setDashboardStatus(resp.ok ? ("Zoom-In trace captured (req=" + body.req_id + ")") : ("Zoom-In error: " + (body.error || resp.status)));
      } catch (err) {
        setDashboardStatus("Zoom-In request failed: " + err);
      }
    }

    async function triggerTraceAction(kind) {
      if (window.location.protocol === "file:") {
        setDashboardStatus("Offline static HTML (start 'kray agent --ui web' to trigger traces)");
        return;
      }
      const payload = kind === "overflow"
        ? { mode: "baseline", simulate_drops: 128 }
        : { mode: kind === "fast" ? "fast" : "baseline" };
      try {
        const resp = await fetch("/api/v1/traces", {
          method: "POST",
          headers: apiHeaders(),
          body: JSON.stringify(payload)
        });
        const body = await resp.json();
        setDashboardStatus(resp.ok ? ("Trace '" + kind + "' RTT=" + body.total_rtt_ms + " ms") : ("Trace error: " + (body.error || resp.status)));
      } catch (err) {
        setDashboardStatus("Trace request failed: " + err);
      }
    }

    document.addEventListener("DOMContentLoaded", () => {
      const hopByNodeId = new Map(
        (DIAGNOSIS_DATA.hop_timeline || []).map((hop) => ["hop_" + hop.hop_index, hop])
      );
      HOP_BY_NODE_ID = hopByNodeId;
      const svgNodes = document.querySelectorAll("#topology-svg g.node");
      svgNodes.forEach((nodeEl) => {
        const titleEl = nodeEl.querySelector("title");
        const nodeId = titleEl && titleEl.textContent ? titleEl.textContent.trim() : "";
        const hop = hopByNodeId.get(nodeId);
        if (!hop) return;
        nodeEl.style.cursor = "pointer";
        nodeEl.addEventListener("click", () => {
          inspectHop(hop);
        });
      });
    });"""


def _safe_json_for_script(payload: Any) -> str:
    """Serialize JSON safely for inline <script> blocks per WHATWG HTML §13.1.2.6."""
    return (
        json.dumps(payload, indent=2, allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _render_captured_packets_html(diag: dict[str, Any]) -> str:
    packets_payload = diag.get("captured_packets", [])
    if not packets_payload:
        return html_lib.escape(
            "No live packet samples captured (pass -P / --packets to capture Ingress/Egress wire & L7 previews)."
        )
    return html_lib.escape(json.dumps(packets_payload, indent=2))


def render_interactive_dashboard_html(
    diag: dict[str, Any],
    svg_content: str,
    html_out_path: Path,
    comparison: dict[str, Any] | None = None,
) -> Path:
    """Render self-contained interactive 7-layer HTML dashboard."""
    diag_json_str = _safe_json_for_script(diag)
    comp_payload = comparison if comparison is not None else dict(_NOT_COMPARED_PAYLOAD)
    comp_json_str = _safe_json_for_script(comp_payload)
    nld = diag["network_layer_diagnostics"]
    bn = diag["bottleneck_summary"]
    target_kernel = html_lib.escape(str(nld["target_kernel"]))
    req_id = html_lib.escape(str(diag["req_id"]))
    suspect = html_lib.escape(str(bn["primary_suspect"]))
    src_html = html_lib.escape(json.dumps(diag["source_code_evidence"], indent=2))
    asm_html = html_lib.escape(json.dumps(diag["stripped_assembly_evidence"], indent=2))
    layers_html = html_lib.escape(json.dumps(nld["layers"], indent=2))
    timeline_html = html_lib.escape(json.dumps(diag["hop_timeline"], indent=2))
    nld_html = html_lib.escape(json.dumps(nld, indent=2))
    comp_html = html_lib.escape(comp_json_str)
    packets_html = _render_captured_packets_html(diag)

    html_doc = (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n  <meta charset="UTF-8" />\n'
        "  <title>eBPF-WireToCode-Tracer — 7-Layer Wire-to-PreCompute-to-ALU Dashboard</title>\n"
        f"  <style>\n{_DASHBOARD_STYLE}\n  </style>\n</head>\n<body>\n  <header>\n"
        f"    <div>\n      <strong>eBPF-WireToCode-Tracer</strong> | Target Kernel: <code>{target_kernel}</code>\n"
        f"      | Request ID: <code>{req_id}</code> | Total RTT: <strong>{diag['total_rtt_ms']:.3f} ms</strong>\n"
        f"    </div>\n{_DASHBOARD_CONTROLS}\n  </header>\n\n{_DASHBOARD_PILLS}\n\n"
        '  <div class="main-grid">\n    <div class="card">\n'
        "      <h3>4-Tier Interactive Architecture Canvas (Click any node to inspect)</h3>\n"
        f'      <div class="svg-canvas" id="topology-svg">{svg_content}</div>\n    </div>\n'
        '    <div class="card">\n'
        "      <h3>Deep-Dive Node Inspector: DWARF C++ Source, Stripped Disassembly & Kernel Hooks</h3>\n"
        f'      <p>Primary Bottleneck Suspect: <span class="badge-bottleneck">{suspect}</span>\n'
        f"         ({bn['duration_ms']:.3f} ms / {bn['pct_of_rtt']:.1f}% of RTT)\n"
        '         <button class="pill active" id="btn-zoom-node" onclick="zoomInSelectedNode()">'
        "Zoom-In Probe This Function/Offset</button>\n      </p>\n"
        "      <h4>1. DWARF C++ Source Evidence (<code>mock_server.cpp</code>)</h4>\n"
        f'      <pre id="cpp-source-view">{src_html}</pre>\n'
        "      <h4>2. Stripped Shared Library Disassembly (<code>libcrypto_mock.so+0x...</code>)</h4>\n"
        f'      <pre id="asm-source-view">{asm_html}</pre>\n'
        "      <h4>3. Kernel Hook & Packet Header Telemetry (L2..L6 Pre-Compute Gate)</h4>\n"
        f'      <pre id="kernel-packet-view">{layers_html}</pre>\n    </div>\n  </div>\n\n'
        '  <div class="tab-panel card">\n'
        "    <h3>Tab 1: 6-Layer Chronological Waterfall & Thread Handoff Timeline</h3>\n"
        f"    <pre>{timeline_html}</pre>\n"
        "    <h3>Tab 2: 7-Layer Pre-Compute & I/O Matrix "
        "(L2 -> L3 -> L4 -> Socket -> Syscall/MM/BlockIO -> L6 Sched Gate -> L7 ALU)</h3>\n"
        f"    <pre>{nld_html}</pre>\n"
        "    <h3>Tab 3: Before vs After Patch Comparison (--compare)</h3>\n"
        f"    <pre>{comp_html}</pre>\n"
        "    <h3>Tab 4: Live Captured Wire &amp; L7 Packets (Ingress / Egress, Credential-Redacted)</h3>\n"
        f'    <pre id="captured-packets-view">{packets_html}</pre>\n  </div>\n\n  <script>\n'
        f"    const DIAGNOSIS_DATA = {diag_json_str};\n"
        f"{_DASHBOARD_SCRIPT_TAIL}\n  </script>\n</body>\n</html>\n"
    )
    if not atomic_write_text(html_out_path, html_doc, mode=0o600):
        raise OSError(f"Atomic write refused or failed for dashboard HTML: {html_out_path}")
    return html_out_path


# ======== 노트 ========
# 1 허구 기본 비교 수치 제거
#   설명: comparison 인자가 None일 때 가짜 24.85/3.42/86.2 수치를 렌더링하지 않고 status="not_compared"와 null 필드로 정직하게 표시한다.
#   개념: 데이터 중심 어플리케이션 설계(신뢰성) · EC-19
