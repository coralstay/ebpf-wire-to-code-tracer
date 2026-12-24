# ---
# title: playground.web_ui
# description: Zero-Dependency 인터랙티브 1,000시나리오 로컬 웹 플레이그라운드 HTTP 서버 및 UI 렌더러
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 1,000개 시나리오를 계층별(L2~L7·Always-On·Proto·CLI)로 탐색하고 예상 입력·예상 출력·
#   실제 실행 결과를 한 화면에서 바로 비교할 수 있는 무의존성 로컬 웹 플레이그라운드를 제공한다.
#   외부 프론트엔드 빌드나 네트워크 CDN 없이 Python 3.9+ 표준 라이브러리만으로 즉시 구동되며,
#   127.0.0.1 루프백 바인딩·임시 CSRF 토큰·보안 헤더·카탈로그 ID 화이트리스트로 안전성을 확보한다
#   (OWASP ASVS v5.0 V3/V4/V13, dev-toolchain decision-26).
# [동작] 입력: host(127.0.0.1), port, default_live_host → 처리: ThreadingHTTPServer가
#   GET /, /api/meta, /api/scenarios, /api/scenario/<id>, POST /api/run 요청을 처리하고
#   playground.runner.run_scenario를 안전 호출 → 출력: 인터랙티브 HTML/JSON 응답.
# [확인] test_cli_installable.py(실제 HTTP GET/POST 실행·CSRF 차단·보안 헤더 테스트),
#   ruff check 및 source-header lint로 검증.
# [한계] 로컬 루프백(127.0.0.1) 학습·실습 전용 서버이며, 원격 공개 노출 용도로 설계하지 않았다.

"""Zero-dependency interactive local web UI server for the 1,000-scenario kray playground."""

from __future__ import annotations

import hmac
import html as html_lib
import json
import secrets
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse, urlsplit

from playground.catalog_1000 import (
    PLAYGROUND_TRACKS,
    get_catalog,
    get_scenario,
    get_track_counts,
    search_catalog,
)
from playground.runner import run_scenario

__all__ = [
    "PlaygroundHTTPServer",
    "create_playground_server",
    "handle_playground_request",
    "render_playground_html",
    "serve_playground_ui",
]

_MAX_BODY_BYTES = 65_536
_MAX_BATCH_RUN = 10
_MAX_CONCURRENT_REQUESTS = 32
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Cache-Control", "no-store"),
    (
        "Content-Security-Policy",
        (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none'; base-uri 'none'"
        ),
    ),
)

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>kray Playground — 1,000-Scenario 7-Layer eBPF Lab</title>
<style>
  :root {
    --bg: #0b1120; --panel: #111827; --card: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --accent2: #818cf8;
    --pass: #22c55e; --fail: #ef4444; --warn: #f59e0b;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
  header { background: var(--panel); border-bottom: 1px solid var(--border); padding: 12px 20px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand h1 { margin: 0; font-size: 17px; letter-spacing: -0.2px; }
  .chip { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; background: #1e293b; border: 1px solid var(--border); color: var(--text); }
  .chip.pass { background: rgba(34,197,94,.16); border-color: rgba(34,197,94,.5); color: #86efac; }
  .chip.fail { background: rgba(239,68,68,.16); border-color: rgba(239,68,68,.5); color: #fca5a5; }
  .chip.sim { background: rgba(245,158,11,.15); border-color: rgba(245,158,11,.5); color: #fde68a; }
  .chip.live { background: rgba(56,189,248,.16); border-color: rgba(56,189,248,.5); color: #7dd3fc; }
  .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  select, input[type="text"] { background: #0f172a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; font-size: 13px; }
  button { background: #1e293b; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; font-size: 13px; font-weight: 600; cursor: pointer; }
  button:hover { border-color: var(--accent); }
  button.primary { background: #0284c7; border-color: #38bdf8; color: #fff; }
  button.primary:hover { background: #0369a1; }
  button.secondary { background: #4f46e5; border-color: #818cf8; color: #fff; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .tracks { display: flex; gap: 6px; overflow-x: auto; padding: 10px 20px; background: #0f172a; border-bottom: 1px solid var(--border); }
  .track-pill { white-space: nowrap; padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; background: var(--card); border: 1px solid var(--border); color: var(--muted); cursor: pointer; }
  .track-pill.active { background: #0284c7; border-color: #38bdf8; color: #fff; }
  .workspace { display: grid; grid-template-columns: 390px 1fr; height: calc(100vh - 108px); }
  @media (max-width: 960px) { .workspace { grid-template-columns: 1fr; height: auto; } }
  .left { border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0; background: var(--panel); }
  .filters { padding: 10px 12px; border-bottom: 1px solid var(--border); display: grid; gap: 8px; }
  .filter-row { display: flex; gap: 6px; }
  .filter-row > * { flex: 1; min-width: 0; }
  .list { overflow-y: auto; flex: 1; }
  .item { padding: 10px 12px; border-bottom: 1px solid rgba(51,65,85,.55); cursor: pointer; display: grid; gap: 4px; }
  .item:hover { background: rgba(56,189,248,.07); }
  .item.selected { background: rgba(2,132,199,.22); border-left: 3px solid var(--accent); }
  .item-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 11px; color: var(--muted); }
  .item-title { font-size: 13px; font-weight: 600; color: var(--text); line-height: 1.35; }
  .pager { padding: 8px 12px; border-top: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: var(--muted); }
  .right { overflow-y: auto; padding: 18px 22px; display: flex; flex-direction: column; gap: 14px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .card h2 { margin: 0 0 8px 0; font-size: 16px; }
  .card h3 { margin: 0 0 8px 0; font-size: 13px; color: var(--accent); text-transform: uppercase; letter-spacing: 0.4px; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 960px) { .grid2 { grid-template-columns: 1fr; } }
  pre { margin: 0; background: #090e1a; border: 1px solid #1e293b; color: #cbd5e1; padding: 10px 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; line-height: 1.45; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; max-height: 320px; }
  .cmd-box { display: flex; align-items: center; gap: 8px; background: #090e1a; border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .cmd-box code { flex: 1; overflow-x: auto; color: #7dd3fc; }
  .checks { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .meta-line { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .muted { color: var(--muted); font-size: 13px; line-height: 1.5; }
  .batch-log { display: grid; gap: 6px; margin-top: 8px; }
  .batch-row { display: flex; justify-content: space-between; align-items: center; background: #0f172a; padding: 6px 10px; border-radius: 6px; font-size: 12px; cursor: pointer; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>kray Playground — 1,000-Scenario eBPF Lab</h1>
    <span class="chip" id="stat-total">1,000 Scenarios</span>
    <span class="chip pass" id="stat-pass">PASS 0</span>
    <span class="chip fail" id="stat-fail">FAIL 0</span>
  </div>
  <div class="controls">
    <select id="target-mode" title="실행 대상 선택">
      <option value="offline">로컬 즉시 실행 (Proto/CLI 라이브 + L2~L7 시뮬)</option>
      <option value="remote">원격 Linux 실커널 SSH (--host)</option>
    </select>
    <input id="remote-host" type="text" value="__DEFAULT_HOST__" placeholder="ebpf-wire-to-code-tracer" style="width:180px;" />
    <button onclick="pickRandom()">🎲 랜덤 뽑기</button>
    <button class="secondary" id="btn-batch" onclick="runBatchSample()">⚡ 현재 트랙 10개 검증</button>
  </div>
</header>

<div class="tracks" id="track-bar"></div>

<div class="workspace">
  <aside class="left">
    <div class="filters">
      <input id="q-input" type="text" placeholder="검색: PLAY-0705, futex, HTTP/2, VLAN, .dynsym..." oninput="resetAndLoad()" />
      <div class="filter-row">
        <select id="cat-select" onchange="resetAndLoad()"><option value="all">모든 카테고리</option></select>
        <select id="mode-select" onchange="resetAndLoad()">
          <option value="all">모든 모드</option>
          <option value="proto_live">Proto 오프라인 즉시</option>
          <option value="cli_live">CLI 오프라인 즉시</option>
          <option value="sim_and_live">L2~L7 시뮬/실커널</option>
        </select>
      </div>
    </div>
    <div class="list" id="scenario-list"></div>
    <div class="pager">
      <button id="btn-prev" onclick="changePage(-1)">◀ 이전</button>
      <span id="page-info">0 / 0</span>
      <button id="btn-next" onclick="changePage(1)">다음 ▶</button>
    </div>
  </aside>

  <main class="right" id="detail-pane">
    <div class="card">
      <h2>왼쪽에서 시나리오를 선택하거나 🎲 랜덤 뽑기를 눌러보세요.</h2>
      <p class="muted">10개 트랙(L2 · L3 · L4 · L4.5 · L5 · L6 · L7 · Always-On · Proto 30종 · CLI) × 100개 = 총 1,000개 시나리오를 예상 입력·예상 출력·실제 실행 결과와 함께 확인할 수 있습니다.</p>
    </div>
  </main>
</div>

<script>
const CSRF_TOKEN = __CSRF_TOKEN_JSON__;
const state = {
  track: "all",
  offset: 0,
  limit: 50,
  total: 0,
  items: [],
  selected: null,
  results: {},
  passCount: 0,
  failCount: 0,
};

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function init() {
  const meta = await (await fetch("/api/meta")).json();
  const bar = document.getElementById("track-bar");
  const allBtn = document.createElement("button");
  allBtn.className = "track-pill active";
  allBtn.dataset.track = "all";
  allBtn.textContent = `All (${meta.total})`;
  allBtn.onclick = () => selectTrack("all");
  bar.appendChild(allBtn);

  for (const t of meta.tracks) {
    const btn = document.createElement("button");
    btn.className = "track-pill";
    btn.dataset.track = t.key;
    btn.textContent = `${t.key} (${meta.track_counts[t.key] || 0})`;
    btn.title = `${t.label} — ${t.description}`;
    btn.onclick = () => selectTrack(t.key);
    bar.appendChild(btn);
  }
  await loadList(true);
}

function selectTrack(trackKey) {
  state.track = trackKey;
  state.offset = 0;
  document.getElementById("cat-select").value = "all";
  for (const el of document.querySelectorAll(".track-pill")) {
    el.classList.toggle("active", el.dataset.track === trackKey);
  }
  loadList(true);
}

function resetAndLoad() {
  state.offset = 0;
  loadList(false);
}

function changePage(dir) {
  const next = state.offset + dir * state.limit;
  if (next < 0 || next >= state.total) return;
  state.offset = next;
  loadList(false);
}

async function loadList(refreshCats) {
  const q = encodeURIComponent(document.getElementById("q-input").value.trim());
  const cat = encodeURIComponent(document.getElementById("cat-select").value);
  const mode = encodeURIComponent(document.getElementById("mode-select").value);
  const url = `/api/scenarios?track=${encodeURIComponent(state.track)}&q=${q}&category=${cat}&mode=${mode}&offset=${state.offset}&limit=${state.limit}`;
  const data = await (await fetch(url)).json();
  state.items = data.items;
  state.total = data.total;

  if (refreshCats) {
    const sel = document.getElementById("cat-select");
    const prev = sel.value;
    sel.innerHTML = '<option value="all">모든 카테고리 (' + data.categories.length + ')</option>';
    for (const c of data.categories) {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      sel.appendChild(opt);
    }
    if (data.categories.includes(prev)) sel.value = prev;
  }

  renderList();
  if (!state.selected && state.items.length > 0) {
    selectScenario(state.items[0].scenario_id);
  }
}

function renderList() {
  const listEl = document.getElementById("scenario-list");
  listEl.innerHTML = "";
  for (const item of state.items) {
    const div = document.createElement("div");
    div.className = "item" + (state.selected && state.selected.scenario_id === item.scenario_id ? " selected" : "");
    div.onclick = () => selectScenario(item.scenario_id);
    const res = state.results[item.scenario_id];
    const resTag = res ? (res.passed ? '<span class="chip pass">PASS</span>' : '<span class="chip fail">FAIL</span>') : '';
    const modeTag = item.exec_mode === "sim_and_live" ? "시뮬/실커널" : "즉시실행";
    div.innerHTML = `
      <div class="item-top">
        <span><b>${esc(item.scenario_id)}</b> · ${esc(item.track)} · ${modeTag}</span>
        ${resTag}
      </div>
      <div class="item-title">${esc(item.title)}</div>
    `;
    listEl.appendChild(div);
  }
  const lo = state.total === 0 ? 0 : state.offset + 1;
  const hi = Math.min(state.total, state.offset + state.items.length);
  document.getElementById("page-info").textContent = `${lo}-${hi} / ${state.total}`;
  document.getElementById("btn-prev").disabled = state.offset === 0;
  document.getElementById("btn-next").disabled = state.offset + state.limit >= state.total;
}

async function selectScenario(sid) {
  const data = await (await fetch(`/api/scenario/${encodeURIComponent(sid)}`)).json();
  state.selected = data;
  renderList();
  renderDetail();
}

async function pickRandom() {
  const num = Math.floor(Math.random() * 1000) + 1;
  const sid = "PLAY-" + String(num).padStart(4, "0");
  await selectScenario(sid);
}

function copyCmd() {
  if (!state.selected) return;
  navigator.clipboard.writeText(state.selected.command).catch(() => {});
}

function currentLiveHost() {
  const mode = document.getElementById("target-mode").value;
  if (mode !== "remote") return null;
  return document.getElementById("remote-host").value.trim() || "ebpf-wire-to-code-tracer";
}

function recordResult(res) {
  const prev = state.results[res.scenario_id];
  if (prev) {
    if (prev.passed) state.passCount--; else state.failCount--;
  }
  state.results[res.scenario_id] = res;
  if (res.passed) state.passCount++; else state.failCount++;
  document.getElementById("stat-pass").textContent = `PASS ${state.passCount}`;
  document.getElementById("stat-fail").textContent = `FAIL ${state.failCount}`;
}

async function runCurrent() {
  if (!state.selected) return;
  const btn = document.getElementById("btn-run-one");
  if (btn) { btn.disabled = true; btn.textContent = "실행 중..."; }
  try {
    const resp = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Kray-Play-Token": CSRF_TOKEN },
      body: JSON.stringify({ scenario_id: state.selected.scenario_id, live_host: currentLiveHost() }),
    });
    const res = await resp.json();
    if (res.scenario_id) recordResult(res);
    renderList();
    renderDetail();
  } finally {
    const b2 = document.getElementById("btn-run-one");
    if (b2) { b2.disabled = false; b2.textContent = "▶ 지금 실행 (Run)"; }
  }
}

async function runBatchSample() {
  if (state.items.length === 0) return;
  const btn = document.getElementById("btn-batch");
  btn.disabled = true;
  btn.textContent = "10개 검증 중...";
  const picks = state.items.slice(0, 10).map(x => x.scenario_id);
  try {
    const resp = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Kray-Play-Token": CSRF_TOKEN },
      body: JSON.stringify({ scenario_ids: picks, live_host: currentLiveHost() }),
    });
    const data = await resp.json();
    const rows = data.results || [];
    for (const r of rows) recordResult(r);
    renderList();
    renderDetail(rows);
  } finally {
    btn.disabled = false;
    btn.textContent = "⚡ 현재 트랙 10개 검증";
  }
}

function renderDetail(batchRows) {
  const pane = document.getElementById("detail-pane");
  const sc = state.selected;
  if (!sc) return;
  const res = state.results[sc.scenario_id];

  let resultHtml = '<p class="muted">아직 실행하지 않았습니다. <b>▶ 지금 실행</b> 버튼을 누르면 실제 kray 엔진으로 예상 출력을 검증합니다.</p>';
  if (res) {
    const badgeCls = res.passed ? "pass" : "fail";
    const modeCls = res.execution_badge === "OFFLINE_SIM" ? "sim" : "live";
    const checksHtml = (res.checks || []).map(c =>
      `<span class="chip ${c.ok ? "pass" : "fail"}">${c.ok ? "✓" : "✗"} ${esc(c.check)}</span>`
    ).join("");
    resultHtml = `
      <div class="meta-line">
        <span class="chip ${badgeCls}">${res.passed ? "PASS" : "FAIL"} (exit ${res.exit_code})</span>
        <span class="chip ${modeCls}">${esc(res.execution_badge)}</span>
        <span class="chip">${res.elapsed_ms} ms</span>
      </div>
      <div class="checks">${checksHtml}</div>
      <h3>실제 표준출력 (Actual stdout)</h3>
      <pre>${esc(res.stdout || "(empty)")}</pre>
      ${res.stderr ? `<h3 style="margin-top:10px;">표준오류 (stderr)</h3><pre>${esc(res.stderr)}</pre>` : ""}
    `;
  }

  let batchHtml = "";
  if (batchRows && batchRows.length > 0) {
    const passedN = batchRows.filter(x => x.passed).length;
    batchHtml = `
      <div class="card">
        <h3>⚡ 배치 실행 결과 (${passedN}/${batchRows.length} PASS)</h3>
        <div class="batch-log">
          ${batchRows.map(r => `
            <div class="batch-row" data-scenario-id="${esc(r.scenario_id)}">
              <span><b>${esc(r.scenario_id)}</b> · ${esc(r.execution_badge)} · ${r.elapsed_ms}ms</span>
              <span class="chip ${r.passed ? "pass" : "fail"}">${r.passed ? "PASS" : "FAIL"}</span>
            </div>
          `).join("")}
        </div>
      </div>
    `;
  }

  pane.innerHTML = `
    <div class="card">
      <div class="meta-line">
        <span class="chip live">${esc(sc.scenario_id)}</span>
        <span class="chip">${esc(sc.track_name)}</span>
        <span class="chip">${esc(sc.category)}</span>
        <span class="chip">Hook: ${esc(sc.kernel_hook)}</span>
      </div>
      <h2>${esc(sc.title)}</h2>
      <p class="muted"><b>동작 원리:</b> ${esc(sc.concept)}</p>
      <p class="muted"><b>실무 학습 포인트:</b> ${esc(sc.learning_point)}</p>
      <div class="cmd-box" style="margin-top:10px;">
        <code>${esc(sc.command)}</code>
        <button onclick="copyCmd()">복사</button>
        <button class="primary" id="btn-run-one" onclick="runCurrent()">▶ 지금 실행 (Run)</button>
      </div>
    </div>

    <div class="grid2">
      <div class="card">
        <h3>예상 입력 (Expected Input)</h3>
        <pre>${esc(JSON.stringify(sc.expected_input, null, 2))}</pre>
      </div>
      <div class="card">
        <h3>예상 출력 (Expected Output)</h3>
        <pre>${esc(JSON.stringify(sc.expected_output, null, 2))}</pre>
      </div>
    </div>

    <div class="card">
      <h3>실제 실행 검증 결과 (Live / Simulated Execution)</h3>
      ${resultHtml}
    </div>
    ${batchHtml}
  `;
  for (const rowEl of pane.querySelectorAll(".batch-row[data-scenario-id]")) {
    rowEl.addEventListener("click", () => {
      const sid = rowEl.getAttribute("data-scenario-id");
      if (sid) selectScenario(sid);
    });
  }
}

init();
</script>
</body>
</html>
"""


def _safe_js_json_literal(value: str) -> str:
    return (
        json.dumps(str(value), ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_playground_html(csrf_token: str, default_host: str = "ebpf-wire-to-code-tracer") -> str:
    """Render the self-contained interactive playground HTML page with strict HTML/JS escaping."""
    escaped_host = html_lib.escape(str(default_host), quote=True)
    safe_token_literal = _safe_js_json_literal(csrf_token)
    return (
        _HTML_TEMPLATE.replace("__CSRF_TOKEN_JSON__", safe_token_literal).replace(
            "__DEFAULT_HOST__", escaped_host
        )
    )


def _is_valid_loopback_host(raw_host: str, bound_port: int | None) -> bool:
    if not raw_host or any(ch.isspace() or ch in "@/?#\\" for ch in raw_host):
        return False
    try:
        parsed = urlsplit(f"http://{raw_host}")
        port = parsed.port
    except ValueError:
        return False
    if (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return False
    if bound_port is None:
        return True
    effective_port = 80 if port is None else port
    return effective_port == bound_port


def _is_valid_loopback_origin(raw_origin: str, bound_port: int | None) -> bool:
    try:
        parsed = urlsplit(raw_origin)
        port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username is not None:
        return False
    if bound_port is None:
        return True
    default_port = 443 if scheme == "https" else 80
    return (default_port if port is None else port) == bound_port


def _validate_playground_headers(
    method: str,
    headers: dict[str, str],
    *,
    bound_port: int | None,
    require_host: bool,
) -> tuple[int, str, bytes] | None:
    norm = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    raw_host = norm.get("host", "")
    if (raw_host or require_host) and not _is_valid_loopback_host(raw_host, bound_port):
        return _json_response(421, {"error": "Invalid or missing loopback Host header"})
    raw_origin = norm.get("origin", "")
    if raw_origin and not _is_valid_loopback_origin(raw_origin, bound_port):
        return _json_response(403, {"error": "Cross-origin request forbidden"})
    fetch_site = norm.get("sec-fetch-site", "").lower()
    if fetch_site and fetch_site not in ("same-origin", "none"):
        return _json_response(403, {"error": "Cross-site Sec-Fetch-Site request forbidden"})
    if method == "POST":
        media_type = norm.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            return _json_response(415, {"error": "Content-Type must be application/json"})
    return None


class PlaygroundHTTPServer(ThreadingHTTPServer):
    """Hardened loopback HTTP server carrying per-process CSRF token, concurrency cap, and default SSH host."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], default_host: str = "ebpf-wire-to-code-tracer") -> None:
        self.csrf_token = secrets.token_hex(24)  # ---- 1
        self.default_host = default_host
        self._concurrency_gate = threading.BoundedSemaphore(_MAX_CONCURRENT_REQUESTS)
        self.index_html_bytes = render_playground_html(self.csrf_token, default_host).encode("utf-8")
        super().__init__(server_address, _PlaygroundHandler)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        acquired = self._concurrency_gate.acquire(timeout=2.0)
        if not acquired:
            self.shutdown_request(request)
            return
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_gate.release()


def _json_response(status: int, payload: Any) -> tuple[int, str, bytes]:
    return status, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _parse_query_int(raw_val: str, default: int) -> int:
    token = raw_val.strip()
    if not token:
        return default
    if not (token.isascii() and token.isdigit()):
        raise ValueError(f"Expected non-negative integer, got {raw_val!r}")
    return int(token)


def _handle_playground_scenarios_query(raw_query: str) -> tuple[int, str, bytes]:
    qs = parse_qs(raw_query)
    track = qs.get("track", ["all"])[0]
    q = qs.get("q", [""])[0]
    cat = qs.get("category", ["all"])[0]
    mode = qs.get("mode", ["all"])[0]
    try:
        offset = max(0, _parse_query_int(qs.get("offset", ["0"])[0], 0))
        limit = min(200, max(1, _parse_query_int(qs.get("limit", ["50"])[0], 50)))
    except ValueError as exc:
        return _json_response(400, {"error": f"Invalid pagination parameter: {exc}"})

    all_in_track = search_catalog(track=track, exec_mode=mode)
    categories = sorted({item.category for item in all_in_track})
    matched = search_catalog(track=track, query=q, category=cat, exec_mode=mode)
    page = matched[offset : offset + limit]
    return _json_response(
        200,
        {
            "total": len(matched),
            "offset": offset,
            "limit": limit,
            "categories": categories,
            "items": [
                {
                    "scenario_id": sc.scenario_id,
                    "number": sc.number,
                    "track": sc.track,
                    "category": sc.category,
                    "title": sc.title,
                    "exec_mode": sc.exec_mode,
                }
                for sc in page
            ],
        },
    )


def _handle_playground_get(
    path: str,
    raw_query: str,
    *,
    index_html_bytes: bytes,
    default_host: str,
) -> tuple[int, str, bytes]:
    if path in ("/", "/index.html"):
        return 200, "text/html; charset=utf-8", index_html_bytes
    if path == "/api/meta":
        return _json_response(
            200,
            {
                "total": len(get_catalog()),
                "platform": sys.platform,
                "default_live_host": default_host,
                "track_counts": get_track_counts(),
                "tracks": [
                    {"key": k, "label": label, "description": desc}
                    for k, label, desc in PLAYGROUND_TRACKS
                ],
            },
        )
    if path == "/api/scenarios":
        return _handle_playground_scenarios_query(raw_query)
    if path.startswith("/api/scenario/"):
        sid = path[len("/api/scenario/") :]
        sc = get_scenario(sid)
        if sc is None:
            return _json_response(404, {"error": f"Scenario not found: {sid}"})
        return _json_response(200, sc.to_dict())
    return _json_response(404, {"error": "Not Found"})


def _parse_playground_run_payload(
    headers: dict[str, str], body: bytes, csrf_token: str
) -> tuple[dict[str, object] | None, tuple[int, str, bytes] | None]:
    norm_headers = {k.lower(): v for k, v in headers.items()}
    token = norm_headers.get("x-kray-play-token", "")
    if not hmac.compare_digest(token, csrf_token):  # ---- 2
        return None, _json_response(403, {"error": "Missing or invalid X-Kray-Play-Token"})
    if not body or len(body) > _MAX_BODY_BYTES:
        return None, _json_response(400, {"error": "Request body size out of bounds"})
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, _json_response(400, {"error": "Invalid JSON body"})
    if not isinstance(payload, dict):
        return None, _json_response(400, {"error": "JSON body must be an object"})
    return payload, None


def _is_valid_scenario_id_entry(item: object) -> bool:
    return not isinstance(item, bool) and isinstance(item, (str, int))


def _execute_playground_post_payload(payload: dict[str, object]) -> tuple[int, str, bytes]:
    live_host = payload.get("live_host")
    if live_host is not None and not isinstance(live_host, str):
        return _json_response(400, {"error": "live_host must be a string or null"})
    try:
        if "scenario_ids" in payload:
            raw_ids = payload["scenario_ids"]
            if not isinstance(raw_ids, list):
                return _json_response(400, {"error": "scenario_ids must be a list"})
            bounded_ids = raw_ids[:_MAX_BATCH_RUN]
            if not all(_is_valid_scenario_id_entry(item) for item in bounded_ids):
                return _json_response(400, {"error": "scenario_ids entries must be strings or integers"})
            results = [run_scenario(str(sid), live_host=live_host).to_dict() for sid in bounded_ids]
            return _json_response(200, {"results": results})
        raw_sid = payload.get("scenario_id")
        if raw_sid is None or not _is_valid_scenario_id_entry(raw_sid):
            return _json_response(400, {"error": "scenario_id must be a string or integer"})
        result = run_scenario(str(raw_sid), live_host=live_host)
        return _json_response(200, result.to_dict())
    except ValueError as exc:
        return _json_response(400, {"error": str(exc)})


def _handle_playground_post(
    path: str,
    headers: dict[str, str],
    body: bytes,
    *,
    csrf_token: str,
) -> tuple[int, str, bytes]:
    if path != "/api/run":
        return _json_response(404, {"error": "Not Found"})
    payload, parse_err = _parse_playground_run_payload(headers, body, csrf_token)
    if parse_err is not None or payload is None:
        return parse_err or _json_response(400, {"error": "Invalid request"})
    return _execute_playground_post_payload(payload)


def handle_playground_request(
    method: str,
    raw_path: str,
    headers: dict[str, str],
    body: bytes,
    *,
    csrf_token: str,
    index_html_bytes: bytes,
    default_host: str = "ebpf-wire-to-code-tracer",
    bound_port: int | None = None,
    require_host: bool = False,
) -> tuple[int, str, bytes]:
    """Pure in-process HTTP request processor (Functional Core) for the playground web UI."""
    parsed = urlparse(raw_path)
    upper_method = method.upper()

    header_err = _validate_playground_headers(
        upper_method, headers, bound_port=bound_port, require_host=require_host
    )
    if header_err is not None:
        return header_err

    if upper_method == "GET":
        return _handle_playground_get(
            parsed.path,
            parsed.query,
            index_html_bytes=index_html_bytes,
            default_host=default_host,
        )
    if upper_method == "POST":
        return _handle_playground_post(parsed.path, headers, body, csrf_token=csrf_token)
    return _json_response(405, {"error": "Method Not Allowed"})


class _PlaygroundHandler(BaseHTTPRequestHandler):
    """Imperative HTTP adapter delegating to handle_playground_request."""

    server: PlaygroundHTTPServer
    timeout = 10.0

    def log_message(self, format: str, *args: object) -> None:
        return  # Keep terminal clean unless verbose logging is explicitly desired

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        status, ctype, payload = handle_playground_request(
            "GET",
            self.path,
            dict(self.headers.items()),
            b"",
            csrf_token=self.server.csrf_token,
            index_html_bytes=self.server.index_html_bytes,
            default_host=self.server.default_host,
            bound_port=int(self.server.server_address[1]),
            require_host=True,
        )
        self._send_bytes(status, ctype, payload)

    def do_POST(self) -> None:
        if self.headers.get("Transfer-Encoding"):
            status, ctype, payload = _json_response(411, {"error": "Transfer-Encoding is not supported"})
            self._send_bytes(status, ctype, payload)
            return
        raw_len = (self.headers.get("Content-Length") or "").strip()
        if not (raw_len.isascii() and raw_len.isdigit()):
            status, ctype, payload = _json_response(400, {"error": "Invalid Content-Length header"})
            self._send_bytes(status, ctype, payload)
            return
        length = int(raw_len)
        if length <= 0 or length > _MAX_BODY_BYTES:
            status, ctype, payload = _json_response(400, {"error": "Request body size out of bounds"})
            self._send_bytes(status, ctype, payload)
            return
        body = self.rfile.read(length)
        status, ctype, payload = handle_playground_request(
            "POST",
            self.path,
            dict(self.headers.items()),
            body,
            csrf_token=self.server.csrf_token,
            index_html_bytes=self.server.index_html_bytes,
            default_host=self.server.default_host,
            bound_port=int(self.server.server_address[1]),
            require_host=True,
        )
        self._send_bytes(status, ctype, payload)


def create_playground_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    default_host: str = "ebpf-wire-to-code-tracer",
) -> PlaygroundHTTPServer:
    """Create a configured loopback PlaygroundHTTPServer instance."""
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Playground UI is strictly loopback-only (127.0.0.1 / localhost / ::1)")
    return PlaygroundHTTPServer((host, port), default_host=default_host)


def serve_playground_ui(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    default_host: str = "ebpf-wire-to-code-tracer",
    open_browser: bool = True,
) -> int:
    """Start the interactive local web playground and block until Ctrl-C."""
    server = create_playground_server(host, port, default_host=default_host)
    bound_host, bound_port = server.server_address[:2]
    url = f"http://{bound_host}:{bound_port}/"
    print(f"[kray playground] Serving 1,000 scenarios at {url}")
    print("[kray playground] Press Ctrl-C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[kray playground] Stopped cleanly.")
    finally:
        server.server_close()
    return 0


# ======== 노트 ========
# 1 세션별 192비트 CSRF 토큰
#   설명: 프로세스 기동마다 192비트 난수 CSRF 토큰을 생성해 외부 사이트의 크로스-오리진 POST 실행을 차단한다.
# 2 상수 시간 토큰 검증
#   설명: 상수 시간 비교(hmac.compare_digest)로 토큰 검증을 수행한다.
