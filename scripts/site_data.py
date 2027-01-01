#!/usr/bin/env python3
# ---
# title: scripts.site_data
# description: kray GitHub Pages 정적 쇼케이스 데이터 조립 · 경로 살균 · GIF89a 블록 검증 · OWASP ASVS 정적 보안 감사 순수 코어
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] GitHub Pages 정적 쇼케이스(docs/index.html · data.json · data.js)의 데이터 조립과
#   보안·무결성 감사를 명령줄 입출력에서 분리해(Functional Core, Imperative Shell),
#   문서-코드 카운트 드리프트·로컬 홈 경로 유출·손상된 GIF·OWASP ASVS 정적 웹 보안 우회를 결정론적으로 차단한다.
# [동작] 입력: 저장소 코드·프로토콜 레지스트리·100대 랩·리뉴얼 학습 문서·실측 샘플 JSON·docs/ 자산 →
#   처리: 코드에서 BPF 프로그램/맵/프로토콜/랩/원전 수량 직접 집계, /Users·/home 경로 살균,
#   엄격 CSP·allowlist 하이퍼링크·CSS 이스케이프 해제·JS 싱크 차단·GIF89a 구조·DOM ID 배선 감사 →
#   출력: 결정론적 쇼케이스 데이터 사전 및 검증 Finding 목록.
# [확인] python3 -B scripts/build_site.py --check --strict --json, tests/test_showcase_site.py, ruff check, source-header lint.
# [한계] 정적 소스·DOM 배선·GIF89a 구조 및 데이터 정합성을 검증하며 브라우저 픽셀 레이아웃 감사는 별도 HTTP 스모크로 수행한다.

"""Pure functional core for kray GitHub Pages showcase dataset assembly and static security auditing."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Mapping, Sequence
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from showcase_scenarios import (
    BLOB_BASE,
    KERNEL_LAYER_CARDS,
    PAGES_URL,
    REFERENCE_PILLARS,
    REPO_URL,
    SCENARIO_DEFINITIONS,
)

SCHEMA_VERSION = 1
MAX_GIF_BYTES = 4 * 1024 * 1024
MIN_GIF_BYTES = 1024
DATA_JS_PREFIX = '"use strict";\nwindow.KRAY_SHOWCASE_DATA = '
ALLOWED_EXTERNAL_LINK_PREFIX = f"{REPO_URL}/"

_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9][A-Za-z0-9._-]*")
_SECRET_LEAK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|\bghp_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bsk-[A-Za-z0-9]{20,}\b"
)
_CTRL_WS_RE = re.compile(r"[\x00-\x20]+")
_EXTERNAL_URL_RE = re.compile(r"^(?:https?:)?//", re.IGNORECASE)
_ANY_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_BS_NL_RE = re.compile(r"\\\r?\n")
_CSS_HEX_ESC_RE = re.compile(r"\\([0-9a-fA-F]{1,6})\s?")
_CSS_SIMPLE_ESC_RE = re.compile(r"\\([^0-9a-fA-F\r\n])")
_CSS_CALL_RE = re.compile(r"\b(?:url|image-set)\s*\(([^)]*)\)", re.IGNORECASE)
_CSS_IMPORT_RE = re.compile(r"@import\s+(?:url\(\s*)?([^;)\n]+)", re.IGNORECASE)
_CSS_TOKEN_RE = re.compile(r"""["']([^"']*)["']|([^\s,"'()]+)""")
_UNSAFE_JS_RE = re.compile(
    r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.writeln?|createContextualFragment|"
    r"setHTMLUnsafe|parseHTMLUnsafe|eval|DOMParser|srcdoc|Function|Reflect|"
    r"XMLHttpRequest|sendBeacon|WebSocket|EventSource)\b"
    r"|\.constructor\b"
    r"|\[\s*['\"`][^'\"`]*['\"`]\s*\+\s*['\"`][^'\"`]*['\"`]\s*\]"
    r"|\b(?:setTimeout|setInterval)\s*\(\s*['\"`]"
    r"|\blocation(?:\.(?:href|assign|replace))?\s*(?:=|\()"
    r"|\.setAttribute\s*\(\s*['\"`]\s*(?i:on[a-z]+|style|srcdoc)['\"`]"
    r"|\bimport\s*(?:\(|[\w*{])"
)
_JS_FETCH_RE = re.compile(r"\bfetch\b")
_JS_ALLOWED_FETCH_RE = re.compile(r"""fetch\s*\(\s*(?:"\./data\.json"|'\./data\.json')\s*\)""")
_JS_DOM_ID_RE = re.compile(
    r"""(?:document\.getElementById\(\s*["']([a-z][a-z0-9-]+)["']\s*\)"""
    r"""|\bsetText\(\s*["']([a-z][a-z0-9-]+)["']\s*,"""
    r"""|querySelector(?:All)?\(\s*["']#([a-z][a-z0-9-]+)\b"""
    r"""|\[\s*["']([a-z]+-[a-z0-9-]+)["']\s*,)"""
)
_BPF_PROG_RE = re.compile(
    r"^\s*(?:SEC\s*\(\s*\"(?!\.maps|license)[^\"]+\"\s*\)|TRACEPOINT_PROBE\s*\(|"
    r"KPROBE\s*\(|KRETPROBE\s*\(|RAW_TRACEPOINT_PROBE\s*\()",
    re.MULTILINE,
)
_BPF_MAP_RE = re.compile(
    r"^\s*BPF_(?:HASH|LRU_HASH|PERCPU_ARRAY|ARRAY|RINGBUF_OUTPUT|PERCPU_HASH|STACK_TRACE)\s*\(",
    re.MULTILINE,
)
_REQUIRED_CSP: dict[str, tuple[str, ...]] = {
    "default-src": ("'self'",),
    "connect-src": ("'self'",),
    "img-src": ("'self'",),
    "style-src": ("'self'",),
    "script-src": ("'self'",),
    "object-src": ("'none'",),
    "frame-src": ("'none'",),
    "media-src": ("'none'",),
    "worker-src": ("'none'",),
    "manifest-src": ("'none'",),
    "base-uri": ("'none'",),
    "form-action": ("'none'",),
}
_ALLOWED_CSP_TOKENS: frozenset[str] = frozenset({"'self'", "'none'"})
_RESOURCE_URL_ATTRS: frozenset[str] = frozenset({
    "src",
    "action",
    "formaction",
    "poster",
    "data",
    "ping",
    "xlink:href",
    "background",
})
_EXPECTED_DATASET_KEYS: frozenset[str] = frozenset({
    "schema_version",
    "tool_version",
    "license",
    "repo_url",
    "pages_url",
    "counts",
    "metrics",
    "verify_100_summary",
    "scenarios",
    "kernel_layers",
    "protocols",
    "labs",
    "learning_docs",
    "reference_pillars",
})
_UNSAFE_SVG_RE = re.compile(
    r"<\s*(?:script|foreignobject)\b"
    r"|\bon[a-z]+\s*="
    r"|\bjavascript\s*:"
    r"|\bdata\s*:"
    r"|\b(?:xlink:)?(?:href|src)\s*=\s*['\"]?\s*(?:https?:)?//"
    r"|\burl\s*\(",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"\[((?:[^\[\]]|\[[^\]]*\])+)\]\([^)]+\)")
_RAW_MD_META_RE = re.compile(r"`|\*\*|\]\(")
_TRACKED_STATIC_TEXT_IDS: frozenset[str] = frozenset({
    "hero-version",
    "learning-version",
    "pillars-version",
    "limits-version",
    "nav-scenarios",
    "nav-learning",
    "proto-core-count",
    "proto-total-count",
    "labs-total-count",
    "kpi-bpf-mods",
    "kpi-bpf-maps",
    "kpi-refs",
})
_HTML_VOID_TAGS: frozenset[str] = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img",
    "input", "link", "meta", "param", "source", "track", "wbr",
})
_PILLAR_SUBDIRS: tuple[str, ...] = (
    "specifications",
    "kernel_architecture",
    "ebpf_internals",
    "runtime_abi",
    "audit_and_verification",
)
_VERIFY_PASS_RE = re.compile(r"^\[PASS #(\d{3})/100\]\s+\[([^\]]+)\]\s+(.+?)\s+->\s+\(([^)]+)\)$")
_TIER_LABELS: dict[str, str] = {
    "live_ebpf_trace": "실커널 eBPF 추적 (mock_server)",
    "live_bpf_selftest": "실커널 BPF 셀프테스트 (test_progs)",
    "live_agent": "실커널 Agent 라이브",
    "live_host_checks": "실커널 호스트·실증 점검",
    "offline_proto": "오프라인 와이어 해부",
}


def sanitize_public_text(raw_text: str) -> str:
    """Replace local user home paths (/Users/<name> or /home/<name>) with ~."""
    return _HOME_PATH_RE.sub("~", raw_text)


def sanitize_public_value(value: Any) -> Any:
    """Recursively sanitize strings inside JSON-compatible structures."""
    if isinstance(value, str):
        return sanitize_public_text(value)
    if isinstance(value, list):
        return [sanitize_public_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): sanitize_public_value(entry) for key, entry in value.items()}
    return value


def _normalize_uri(raw_value: str) -> str:
    return _CTRL_WS_RE.sub("", raw_value).replace("\\", "/")


def _decode_css_hex(match: re.Match[str]) -> str:
    cp = int(match.group(1), 16)
    return chr(cp) if 0 < cp <= 0x10FFFF else ""


def _has_unsafe_css_resource(css_text: str) -> bool:
    no_comments = _CSS_COMMENT_RE.sub("", css_text)
    joined = _CSS_BS_NL_RE.sub("", no_comments)
    decoded = _CSS_SIMPLE_ESC_RE.sub(r"\1", _CSS_HEX_ESC_RE.sub(_decode_css_hex, joined))
    candidates = [m.group(1) for m in _CSS_CALL_RE.finditer(decoded)]
    candidates.extend(m.group(1) for m in _CSS_IMPORT_RE.finditer(decoded))
    for raw_arg in candidates:
        for tok_m in _CSS_TOKEN_RE.finditer(raw_arg):
            token = tok_m.group(1) if tok_m.group(1) is not None else tok_m.group(2)
            norm = _normalize_uri(token or "")
            if norm and (_EXTERNAL_URL_RE.match(norm) or _ANY_SCHEME_RE.match(norm)):
                return True
    return False


def _strip_inline_markdown(raw_text: str) -> str:
    """Convert inline Markdown links, bold, italic, and inline code spans to clean display text."""
    text = _MD_LINK_RE.sub(r"\1", raw_text)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
    text = re.sub(r"\*(?!\s)([^*]+?)(?<!\s)\*", r"\1", text)
    return text.strip()


def _has_unsafe_svg(svg_text: str) -> bool:
    return bool(_UNSAFE_SVG_RE.search(svg_text))


def _has_unsafe_js_sink(script_text: str) -> bool:
    if _UNSAFE_JS_RE.search(script_text):
        return True
    for tok_m in _JS_FETCH_RE.finditer(script_text):
        if _JS_ALLOWED_FETCH_RE.match(script_text, tok_m.start()) is None:
            return True
    return False


class _StaticHtmlAuditor(HTMLParser):
    """Audit docs/index.html for strict CSP, resource isolation, safe links, sinks, and DOM IDs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.csp_contents: list[str] = []
        self.external_resources: list[str] = []
        self.unsafe_links: list[str] = []
        self.inline_handlers: list[str] = []
        self.unsafe_attributes: list[str] = []
        self.duplicate_attributes: list[str] = []
        self.forbidden_tags: list[str] = []
        self.script_srcs: list[str] = []
        self.element_ids: set[str] = set()
        self.internal_anchors: list[str] = []
        self.id_texts: dict[str, str] = {}
        self.inline_scripts = 0
        self.inline_styles = 0
        self._in_script = False
        self._script_has_src = False
        self._in_head = False
        self._inert_depth = 0
        self._capture_id_stack: list[str] = []

    def _check_resource_url(self, tag: str, attr: str, raw: str) -> None:
        norm = _normalize_uri(raw)
        if not norm or norm.startswith("#"):
            return
        if _EXTERNAL_URL_RE.match(norm) or _ANY_SCHEME_RE.match(norm):
            self.external_resources.append(f"<{tag} {attr}={norm}>")

    def _check_anchor_href(self, first_attrs: Mapping[str, str]) -> None:
        raw_href = first_attrs.get("href", "")
        norm = _normalize_uri(raw_href)
        if not norm:
            return
        if norm.startswith("#"):
            if len(norm) > 1:
                self.internal_anchors.append(norm[1:])
            return
        parts = urlsplit(norm)
        canon_path = posixpath.normpath(parts.path or "/")
        in_repo = (
            parts.scheme.lower() == "https"
            and parts.netloc.lower() == "github.com"
            and (
                canon_path == "/coralstay/ebpf-wire-to-code-tracer"
                or canon_path.startswith("/coralstay/ebpf-wire-to-code-tracer/")
            )
        )
        if in_repo:
            rel_tokens = set(first_attrs.get("rel", "").lower().split())
            if not {"noopener", "noreferrer"}.issubset(rel_tokens):
                self.unsafe_links.append(f"<a href={norm}> missing rel='noopener noreferrer'")
            return
        self.unsafe_links.append(f"<a href={norm}> outside allowlisted repo prefix")

    def _inspect_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> dict[str, str]:
        first: dict[str, str] = {}
        for raw_name, raw_val in attrs:
            name = raw_name.lower()
            val = raw_val or ""
            if name in first:
                self.duplicate_attributes.append(f"<{tag} {name}>")
            else:
                first[name] = val
            if name.startswith("on"):
                self.inline_handlers.append(f"<{tag} {name}>")
            if name in ("srcdoc", "style"):
                self.unsafe_attributes.append(f"<{tag} {name}>")
            if name in _RESOURCE_URL_ATTRS or (name == "href" and tag != "a"):
                self._check_resource_url(tag, name, val)
            elif name == "srcset":
                for entry in val.split(","):
                    parts = entry.strip().split()
                    if parts:
                        self._check_resource_url(tag, "srcset", parts[0])
        return first

    def _record_element_id_capture(self, low: str, first: dict[str, str]) -> None:
        elem_id = first.get("id", "").strip()
        if elem_id:
            self.element_ids.add(elem_id)
        if low in _HTML_VOID_TAGS:
            return
        if elem_id and elem_id in _TRACKED_STATIC_TEXT_IDS:
            self._capture_id_stack.append(elem_id)
            self.id_texts.setdefault(elem_id, "")
        else:
            self._capture_id_stack.append("")

    def _handle_meta_starttag(self, first: dict[str, str]) -> None:
        equiv = first.get("http-equiv", "").strip().lower()
        if equiv == "content-security-policy" and self._in_head and self._inert_depth == 0:
            self.csp_contents.append(first.get("content", ""))
        elif equiv == "refresh":
            self.unsafe_attributes.append("<meta http-equiv=refresh>")

    def _handle_special_starttag(self, low: str, first: dict[str, str]) -> None:
        if low == "a":
            self._check_anchor_href(first)
        elif low == "meta":
            self._handle_meta_starttag(first)
        elif low == "script":
            self._in_script = True
            self._script_has_src = "src" in first
            if self._script_has_src:
                self.script_srcs.append(first["src"].strip())
        elif low == "style":
            self.inline_styles += 1

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low = tag.lower()
        if low == "head":
            self._in_head = True
        elif low in ("template", "noscript", "svg"):
            self._inert_depth += 1
        elif low in ("base", "form"):
            self.forbidden_tags.append(f"<{low}>")
        first = self._inspect_attrs(low, attrs)
        self._record_element_id_capture(low, first)
        self._handle_special_starttag(low, first)

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._script_has_src and data.strip():
            self.inline_scripts += 1
        if self._capture_id_stack and self._capture_id_stack[-1]:
            cur_id = self._capture_id_stack[-1]
            self.id_texts[cur_id] = self.id_texts.get(cur_id, "") + data

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low not in _HTML_VOID_TAGS and self._capture_id_stack:
            self._capture_id_stack.pop()
        if low == "script":
            self._in_script = False
            self._script_has_src = False
        elif low == "head":
            self._in_head = False
        elif low in ("template", "noscript", "svg") and self._inert_depth > 0:
            self._inert_depth -= 1


def collect_codebase_counts(repo_root: Path) -> tuple[dict[str, int], dict[str, int]]:
    """Compute exact BPF program, BPF map, and external ref counts directly from repository sources."""
    progs_dir = repo_root / "progs"
    per_module: dict[str, int] = {}
    for bpf_file in sorted(progs_dir.glob("*.bpf.c")):
        per_module[f"progs/{bpf_file.name}"] = len(_BPF_PROG_RE.findall(bpf_file.read_text(encoding="utf-8")))
    maps_path = progs_dir / "kray_maps.h"
    bpf_maps = len(_BPF_MAP_RE.findall(maps_path.read_text(encoding="utf-8"))) if maps_path.is_file() else 0
    ref_tsv = repo_root / "ref" / "sources.tsv"
    ref_count = 0
    if ref_tsv.is_file():
        rows = [line for line in ref_tsv.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
        ref_count = max(0, len(rows) - 1)
    counts = {
        "bpf_modules": len(per_module),
        "bpf_programs": sum(per_module.values()),
        "bpf_maps": bpf_maps,
        "ref_sources": ref_count,
    }
    return counts, per_module


def _classify_lab_tier(entry: Mapping[str, Any]) -> str:
    kind = str(entry.get("kind", ""))
    if kind in ("trace", "proto_trace"):
        return "live_ebpf_trace"
    if kind == "selftest":
        return "live_bpf_selftest"
    if kind == "proto":
        return "offline_proto"
    if kind == "agent" and "--discover-ports" not in entry.get("agent_args", []):
        return "live_agent"
    return "live_host_checks"


def parse_verify_100_log(
    log_text: str,
    labs_catalog: Sequence[Mapping[str, Any]],
    *,
    host: str = "ebpf-wire-to-code-tracer",
    kernel: str = "5.14.0-687.10.1.el9_8.0.1.aarch64",
) -> dict[str, Any]:
    """Parse real `kray verify all-100 --live` output into a sanitized machine-readable report."""
    tier_by_id = {int(entry["id"]): _classify_lab_tier(entry) for entry in labs_catalog}
    results: dict[int, dict[str, Any]] = {}
    for raw_line in sanitize_public_text(log_text).splitlines():
        match = _VERIFY_PASS_RE.match(raw_line.strip())
        if not match:
            continue
        sid = int(match.group(1))
        tier = tier_by_id.get(sid, "live_host_checks")
        results[sid] = {
            "id": sid,
            "layer": match.group(2).strip(),
            "tier": tier,
            "tier_label": _TIER_LABELS.get(tier, tier),
            "status": "PASS",
            "evidence": match.group(4).strip(),
        }
    breakdown = {key: 0 for key in _TIER_LABELS}
    for entry in results.values():
        breakdown[entry["tier"]] = breakdown.get(entry["tier"], 0) + 1
    ordered = [results[sid] for sid in sorted(results)]
    return {
        "schema_version": SCHEMA_VERSION,
        "host": host,
        "os": "Rocky Linux 9.8 (Blue Onyx)",
        "kernel": kernel,
        "total": len(labs_catalog),
        "passed": len(ordered),
        "breakdown": breakdown,
        "results": ordered,
    }


def _load_verify_100_report(repo_root: Path) -> tuple[dict[str, Any], dict[int, dict[str, Any]]]:
    report_path = repo_root / "docs" / "assets" / "verify_100_live_report.json"
    if not report_path.is_file():
        return {"host": "ebpf-wire-to-code-tracer", "kernel": "5.14.0-687.10.1.el9_8.0.1.aarch64", "total": 100, "passed": 0, "breakdown": {}}, {}
    loaded = sanitize_public_value(json.loads(report_path.read_text(encoding="utf-8")))
    by_id = {int(item["id"]): item for item in loaded.get("results", []) if isinstance(item, dict) and "id" in item}
    summary = {
        "host": str(loaded.get("host", "ebpf-wire-to-code-tracer")),
        "os": str(loaded.get("os", "Rocky Linux 9.8 (Blue Onyx)")),
        "kernel": str(loaded.get("kernel", "5.14.0-687.10.1.el9_8.0.1.aarch64")),
        "total": int(loaded.get("total", 100)),
        "passed": int(loaded.get("passed", len(by_id))),
        "breakdown": dict(loaded.get("breakdown", {})),
    }
    return summary, by_id


def _classify_learning_stage(stem: str, order: int) -> tuple[str, str]:
    if "_build_" in stem or order >= 7:
        return "build", "Stage 3 · 제작하기"
    if "_use_" in stem or order >= 4:
        return "use", "Stage 2 · 사용하기"
    return "theory", "Stage 1 · 이론"


def _load_learning_chapters(repo_root: Path) -> list[dict[str, Any]]:
    learning_dir = repo_root / "docs" / "learning"
    chapters: list[dict[str, Any]] = []
    if not learning_dir.is_dir():
        return chapters
    for md_path in sorted(learning_dir.glob("[0-9][0-9]_*.md")):
        raw_text = sanitize_public_text(md_path.read_text(encoding="utf-8")).strip()
        lines = raw_text.splitlines()
        title = md_path.stem
        summary = ""
        headings: list[str] = []
        for line in lines:
            if line.startswith("# ") and title == md_path.stem:
                title = _strip_inline_markdown(line[2:].strip())
            elif line.startswith("> ") and not summary:
                summary = _strip_inline_markdown(line[2:].strip())
            elif line.startswith("## "):
                headings.append(_strip_inline_markdown(line[3:].strip()))
        rel_path = f"docs/learning/{md_path.name}"
        order = int(md_path.name[:2])
        stage, stage_label = _classify_learning_stage(md_path.stem, order)
        chapters.append({
            "id": md_path.stem,
            "order": order,
            "part": stage,
            "part_label": stage_label,
            "title": title,
            "summary": summary,
            "headings": headings,
            "path": rel_path,
            "github_url": f"{BLOB_BASE}/{rel_path}",
            "markdown": raw_text,
        })
    return chapters


def _extract_on_mode_bpf_cpus(p3: Mapping[str, Any]) -> list[float]:
    cpus: list[float] = []
    for row in p3.get("ababab_rounds", []):
        if isinstance(row, dict) and row.get("mode") == "ON" and "bpf_cpu_pct_all_cores" in row:
            cpus.append(float(row["bpf_cpu_pct_all_cores"]))
    return cpus


def _apply_sla_report_overrides(metrics: dict[str, Any], raw: Mapping[str, Any]) -> None:
    p1 = raw.get("pillar1_bpf_profiling", {})
    if isinstance(p1, dict):
        if "total_bpf_memlock_mib" in p1:
            metrics["memlock_mib"] = round(float(p1["total_bpf_memlock_mib"]), 2)
        if "map_count" in p1:
            metrics["memlock_baseline_maps"] = int(p1["map_count"])
    p3 = raw.get("pillar3_openloop_sla", {})
    if not isinstance(p3, dict):
        return
    on_cpus = _extract_on_mode_bpf_cpus(p3)
    if on_cpus:
        metrics["bpf_cpu_1000rps_pct"] = round(sum(on_cpus) / len(on_cpus), 3)
    summary = p3.get("ababab_summary", {})
    deltas = summary.get("deltas", {}) if isinstance(summary, dict) else {}
    if not isinstance(deltas, dict):
        return
    for src_key, dst_key in (
        ("service_p999_ms", "service_p999_overhead_pct"),
        ("service_p95_ms", "service_p95_overhead_pct"),
    ):
        entry = deltas.get(src_key)
        if isinstance(entry, dict) and "delta_median_pct" in entry:
            metrics[dst_key] = round(float(entry["delta_median_pct"]), 2)


def _load_sla_metrics(repo_root: Path) -> dict[str, Any]:
    sla_path = repo_root / "docs" / "audit_and_verification" / "bpf_sla_benchmark_report.json"
    metrics: dict[str, Any] = {
        "local_vm": "ebpf-wire-to-code-tracer (Rocky Linux 9.8 · 5.14.0-687.10.1.el9_8.0.1.aarch64)",
        "verified_runtimes": [
            "Node.js v24.22.1",
            "OpenJDK 25.0.5 LTS (JVM)",
            "Python 3.9.25",
            "Native C (gcc 11.5.0)",
        ],
        "unverified_environments": [
            "Ubuntu 22.04/24.04 · Debian 12 · AL2023 실커널 부팅 교차 검증 (로컬 VM 미보유 · T2-03)",
            "오프라인 멀티 BTF CO-RE 재배치 매트릭스 (bpftool gen min_core_btf · T2-00)",
            "Python 3.12+ -X perf 실커널 스택 심볼 (T3-04 · Rocky 9.8 Python 3.9.25로 건너뜀)",
            "Java perf-map-agent 실커널 JIT 심볼 추출 (T3-06 심볼 · 호스트 미설치)",
            "외부 k3s 멀티티어 서비스(DRAFT-4) 직접 부착 및 물리 NIC XDP_DRV 다중 코어 부하",
            "macOS 로컬 커널 직접 적재 (원격 SSH 제어와 오프라인 해부만 지원)",
        ],
        "bpf_cpu_1000rps_pct": 1.435,
        "service_p95_overhead_pct": 16.11,
        "service_p999_overhead_pct": -22.01,
        "memlock_mib": 25.99,
        "memlock_baseline_maps": 29,
        "kretprobe_nmissed": 0,
        "always_on_suppression_pct": 95.49,
        "always_on_condition": "250 fast + 5 slow(50ms), -m 25000 (net RingBuf -95.18%)",
        "ringbuf_default_mib": 4,
        "non_mock_e2e_gates": "6/6 PASS (mini loopback servers)",
    }
    if sla_path.is_file():
        raw = json.loads(sla_path.read_text(encoding="utf-8"))
        _apply_sla_report_overrides(metrics, raw)
    return metrics


def _strip_yaml_frontmatter(raw_text: str) -> str:
    if not raw_text.startswith("---\n"):
        return raw_text
    closing_index = raw_text.find("\n---\n", 4)
    if closing_index == -1:
        return raw_text
    return raw_text[closing_index + 5 :].lstrip()


def _build_reference_pillar(repo_root: Path, pillar: Mapping[str, Any]) -> dict[str, Any]:
    entry = {k: v for k, v in pillar.items() if k != "embed_markdown"}
    entry["github_url"] = f"{BLOB_BASE}/{pillar['path']}"
    if pillar.get("embed_markdown"):
        source_path = repo_root / str(pillar["path"])
        if source_path.is_file():
            raw_markdown = sanitize_public_text(source_path.read_text(encoding="utf-8"))
            entry["markdown"] = _strip_yaml_frontmatter(raw_markdown).strip()
    return entry


def build_showcase_dataset(
    repo_root: Path,
    *,
    tool_version: str,
    protocol_specs: Sequence[Any],
    labs_catalog: Sequence[Mapping[str, Any]],
    captured_outputs: Mapping[str, str],
) -> dict[str, Any]:
    """Assemble deterministic, sanitized showcase data.json payload directly from repository SSOTs."""
    code_counts, per_module = collect_codebase_counts(repo_root)
    chapters = _load_learning_chapters(repo_root)
    verify_summary, verify_by_id = _load_verify_100_report(repo_root)
    protocols = [
        {
            "id": str(spec.proto_id),
            "name": str(spec.name),
            "osi": str(spec.osi),
            "ports": list(spec.default_ports),
            "transport": str(spec.transport),
            "tier": "core" if spec.in_core_catalog else "extended",
            "summary": sanitize_public_text(str(spec.description)),
            "inspect_cmd": f"kray proto inspect {spec.proto_id}",
        }
        for spec in protocol_specs
    ]
    labs = []
    for entry in labs_catalog:
        sid = int(entry["id"])
        tier = _classify_lab_tier(entry)
        live_row = verify_by_id.get(sid, {})
        labs.append({
            "id": sid,
            "domain": str(entry.get("domain", "")),
            "layer": str(entry.get("layer", "")),
            "tier": tier,
            "tier_label": _TIER_LABELS.get(tier, tier),
            "title": str(entry.get("title", "")),
            "symptom": str(entry.get("symptom", "")),
            "command": f"kray verify {sid}",
            "live_command": f"kray --host ebpf-wire-to-code-tracer verify {sid} --live",
            "live_status": str(live_row.get("status", "PENDING")),
            "live_evidence": str(live_row.get("evidence", "")),
        })
    layers = [
        {
            **card,
            "program_count": per_module.get(card["source_path"], 0),
            "github_url": f"{BLOB_BASE}/{card['source_path']}",
        }
        for card in KERNEL_LAYER_CARDS
    ]
    scenarios = [
        {
            **definition,
            "tape_url": f"{BLOB_BASE}/{definition['tape_path']}",
            "sample_output": sanitize_public_text(str(captured_outputs.get(definition["id"], ""))).rstrip(),
        }
        for definition in SCENARIO_DEFINITIONS
    ]
    pillars = [_build_reference_pillar(repo_root, pillar) for pillar in REFERENCE_PILLARS]
    counts = {
        **code_counts,
        "core_protocols": sum(1 for item in protocols if item["tier"] == "core"),
        "catalog_protocols": len(protocols),
        "labs_total": len(labs),
        "labs_passed": verify_summary["passed"],
        "scenarios": len(scenarios),
        "learning_chapters": len(chapters),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "tool_version": str(tool_version),
        "license": "GPL-2.0-only",
        "repo_url": REPO_URL,
        "pages_url": PAGES_URL,
        "counts": counts,
        "metrics": _load_sla_metrics(repo_root),
        "verify_100_summary": verify_summary,
        "scenarios": scenarios,
        "kernel_layers": layers,
        "protocols": protocols,
        "labs": labs,
        "learning_docs": chapters,
        "reference_pillars": pillars,
    }


def _skip_gif_sub_blocks(raw_bytes: bytes, offset: int) -> int | None:
    total = len(raw_bytes)
    while offset < total:
        size = raw_bytes[offset]
        offset += 1
        if size == 0:
            return offset
        offset += size
        if offset > total:
            return None
    return None


def _parse_gif_image_block(raw_bytes: bytes, offset: int) -> int | None:
    total = len(raw_bytes)
    if offset + 9 >= total:
        return None
    packed = raw_bytes[offset + 8]
    offset += 9
    if packed & 0x80:
        offset += 3 * (1 << ((packed & 0x07) + 1))
    if offset >= total or not (2 <= raw_bytes[offset] <= 12):
        return None
    return _skip_gif_sub_blocks(raw_bytes, offset + 1)


def _advance_gif_block(raw_bytes: bytes, marker: int, offset: int) -> tuple[int | None, int]:
    if marker == 0x21:
        next_off = _skip_gif_sub_blocks(raw_bytes, offset + 1) if offset < len(raw_bytes) else None
        return next_off, 0
    if marker == 0x2C:
        return _parse_gif_image_block(raw_bytes, offset), 1
    return None, 0


def has_valid_gif_structure(raw_bytes: bytes) -> bool:
    """Validate GIF87a/89a binary block stream with >=1 intact frame and exact 0x3B EOF trailer."""
    if len(raw_bytes) < 14 or not raw_bytes.startswith((b"GIF89a", b"GIF87a")):
        return False
    width = int.from_bytes(raw_bytes[6:8], "little")
    height = int.from_bytes(raw_bytes[8:10], "little")
    if width <= 0 or height <= 0:
        return False
    packed = raw_bytes[10]
    offset = 13 + (3 * (1 << ((packed & 0x07) + 1)) if (packed & 0x80) else 0)
    total = len(raw_bytes)
    frames = 0
    while offset < total:
        marker = raw_bytes[offset]
        offset += 1
        if marker == 0x3B:
            return frames >= 1 and offset == total
        next_off, added_frames = _advance_gif_block(raw_bytes, marker, offset)
        if next_off is None:
            return False
        frames += added_frames
        offset = next_off
    return False


def _parse_csp_directives(
    csp_header: str, index_path: Path, findings: list[dict[str, str]]
) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for seg in csp_header.split(";"):
        toks = seg.strip().split()
        if not toks:
            continue
        name = toks[0].lower()
        if name in directives:
            findings.append({"code": "WEAK_CSP", "path": str(index_path), "message": f"Duplicate CSP directive: {name}"})
        else:
            directives[name] = [t.lower() for t in toks[1:]]
    return directives


def _validate_csp(csp_contents: Sequence[str], index_path: Path) -> list[dict[str, str]]:
    if not csp_contents:
        return [{"code": "MISSING_CSP", "path": str(index_path), "message": "Missing CSP meta tag inside <head>"}]
    findings: list[dict[str, str]] = []
    if len(csp_contents) != 1 or "," in csp_contents[0]:
        findings.append({"code": "WEAK_CSP", "path": str(index_path), "message": "Expected single comma-free CSP meta tag"})
    directives = _parse_csp_directives(csp_contents[0], index_path, findings)
    for req_dir, req_vals in _REQUIRED_CSP.items():
        if directives.get(req_dir) != list(req_vals):
            findings.append({"code": "WEAK_CSP", "path": str(index_path), "message": f"CSP '{req_dir}' must equal {list(req_vals)}"})
    for dname, dvals in directives.items():
        if not dvals or any(t not in _ALLOWED_CSP_TOKENS for t in dvals):
            findings.append({"code": "WEAK_CSP", "path": str(index_path), "message": f"CSP '{dname}' has disallowed token: {dvals}"})
    return findings


def _check_static_site_files(docs_dir: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if not (docs_dir / ".nojekyll").is_file():
        findings.append({"code": "MISSING_NOJEKYLL", "path": str(docs_dir / ".nojekyll"), "message": "docs/.nojekyll is missing"})
    favicon_path = docs_dir / "favicon.svg"
    if not favicon_path.is_file():
        findings.append({"code": "MISSING_FAVICON", "path": str(favicon_path), "message": "docs/favicon.svg is missing"})
    elif _has_unsafe_svg(favicon_path.read_text(encoding="utf-8")):
        findings.append({"code": "UNSAFE_FAVICON_SVG", "path": str(favicon_path), "message": "Unsafe script/handler/external ref in docs/favicon.svg"})
    styles_path = docs_dir / "styles.css"
    if styles_path.is_file() and _has_unsafe_css_resource(styles_path.read_text(encoding="utf-8")):
        findings.append({"code": "EXTERNAL_CSS_RESOURCE", "path": str(styles_path), "message": "External CSS resource detected"})
    return findings


def _check_html_parser_findings(parser: _StaticHtmlAuditor, index_path: Path) -> list[dict[str, str]]:
    findings = _validate_csp(parser.csp_contents, index_path)
    for anchor_id in sorted(set(parser.internal_anchors) - parser.element_ids):
        findings.append({"code": "BROKEN_INTERNAL_ANCHOR", "path": str(index_path), "message": f"Broken internal anchor '#{anchor_id}'"})
    checks = (
        (bool(parser.duplicate_attributes), "DUPLICATE_HTML_ATTRIBUTE", f"Duplicate attr: {parser.duplicate_attributes[:1]}"),
        (bool(parser.forbidden_tags), "UNSAFE_HTML_SINK", f"Forbidden tag: {parser.forbidden_tags[:1]}"),
        (bool(parser.external_resources), "EXTERNAL_RESOURCE", f"External resource: {parser.external_resources[:1]}"),
        (bool(parser.unsafe_links), "UNSAFE_EXTERNAL_LINK", f"Unsafe anchor link: {parser.unsafe_links[:1]}"),
        (bool(parser.inline_handlers), "INLINE_HANDLER", f"Inline handler: {parser.inline_handlers[:1]}"),
        (bool(parser.inline_scripts), "INLINE_SCRIPT", "Inline <script> block detected"),
        (bool(parser.inline_styles), "INLINE_STYLE", "Inline <style> block detected"),
        (bool(parser.unsafe_attributes), "UNSAFE_HTML_SINK", f"Unsafe attrs: {parser.unsafe_attributes[:1]}"),
    )
    findings.extend({"code": c, "path": str(index_path), "message": m} for hit, c, m in checks if hit)
    return findings


def _check_js_and_dom_ids(
    docs_dir: Path, index_path: Path, parser: _StaticHtmlAuditor
) -> list[dict[str, str]]:
    script_path = docs_dir / "app.js"
    if not script_path.is_file():
        return [{"code": "MISSING_SCRIPT", "path": str(script_path), "message": "docs/app.js is missing"}]
    findings: list[dict[str, str]] = []
    script_text = script_path.read_text(encoding="utf-8")
    if _has_unsafe_js_sink(script_text):
        findings.append({"code": "UNSAFE_DOM_SINK", "path": str(script_path), "message": "Unsafe DOM/eval/network sink in docs/app.js"})
    for req_src in ("data.js", "app.js"):
        if req_src not in parser.script_srcs:
            findings.append({"code": "MISSING_SCRIPT_TAG", "path": str(index_path), "message": f"Missing <script src='{req_src}'>"})
    ref_ids = {next(g for g in m.groups() if g) for m in _JS_DOM_ID_RE.finditer(script_text)}
    for missing_id in sorted(ref_ids - parser.element_ids):
        findings.append({"code": "MISSING_DOM_ID", "path": str(index_path), "message": f"DOM id '{missing_id}' missing from index.html"})
    return findings


def _check_static_web_security(docs_dir: Path) -> list[dict[str, str]]:
    findings = _check_static_site_files(docs_dir)
    index_path = docs_dir / "index.html"
    if not index_path.is_file():
        return findings + [{"code": "MISSING_INDEX", "path": str(index_path), "message": "docs/index.html is missing"}]
    parser = _StaticHtmlAuditor()
    parser.feed(index_path.read_text(encoding="utf-8"))
    findings.extend(_check_html_parser_findings(parser, index_path))
    findings.extend(_check_js_and_dom_ids(docs_dir, index_path, parser))
    return findings


def _check_gifs_and_tapes(docs_dir: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    repo_root = docs_dir.parent
    for sc in SCENARIO_DEFINITIONS:
        gif_file = docs_dir / sc["gif_path"]
        if not gif_file.is_file():
            findings.append({"code": "MISSING_GIF", "path": str(gif_file), "message": f"Missing GIF: {sc['gif_path']}"})
        else:
            raw = gif_file.read_bytes()
            if not has_valid_gif_structure(raw):
                findings.append({"code": "INVALID_GIF_HEADER", "path": str(gif_file), "message": f"Invalid GIF stream: {sc['gif_path']}"})
            if not (MIN_GIF_BYTES <= len(raw) <= MAX_GIF_BYTES):
                findings.append({"code": "GIF_SIZE_OUT_OF_RANGE", "path": str(gif_file), "message": f"GIF size {len(raw)}B out of bounds"})
        tape_file = repo_root / sc["tape_path"]
        if not tape_file.is_file() or tape_file.stat().st_size == 0:
            findings.append({"code": "MISSING_TAPE", "path": str(tape_file), "message": f"Missing tape: {sc['tape_path']}"})
    return findings


def _check_static_html_fallbacks(docs_dir: Path, expected_dataset: Mapping[str, Any]) -> list[dict[str, str]]:
    index_path = docs_dir / "index.html"
    if not index_path.is_file():
        return []
    parser = _StaticHtmlAuditor()
    parser.feed(index_path.read_text(encoding="utf-8"))
    counts = expected_dataset.get("counts", {})
    version = str(expected_dataset.get("tool_version", ""))
    expected_texts = {
        "hero-version": version,
        "learning-version": version,
        "pillars-version": version,
        "limits-version": version,
        "nav-scenarios": str(counts.get("scenarios", "")),
        "nav-learning": str(counts.get("learning_chapters", "")),
        "proto-core-count": str(counts.get("core_protocols", "")),
        "proto-total-count": str(counts.get("catalog_protocols", "")),
        "labs-total-count": str(counts.get("labs_total", "")),
        "kpi-bpf-mods": str(counts.get("bpf_modules", "")),
        "kpi-bpf-maps": str(counts.get("bpf_maps", "")),
        "kpi-refs": str(counts.get("ref_sources", "")),
    }
    findings: list[dict[str, str]] = []
    for elem_id, exp_val in expected_texts.items():
        actual = parser.id_texts.get(elem_id, "").strip()
        if actual != exp_val:
            findings.append({
                "code": "STATIC_HTML_DRIFT",
                "path": str(index_path),
                "message": f"Static fallback '#{elem_id}' is '{actual}', expected '{exp_val}'",
            })
    return findings


def _collect_dir_files_by_suffix(directory: Path, suffixes: tuple[str, ...]) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.rglob("*") if p.is_file() and p.suffix in suffixes)


def _collect_privacy_scan_targets(docs_dir: Path, strict: bool) -> list[Path]:
    repo_root = docs_dir.parent
    targets = [docs_dir / n for n in ("index.html", "app.js", "styles.css", "data.json", "data.js")]
    if not strict:
        return targets
    targets.extend(sorted((repo_root / "tapes").glob("*.tape")))
    targets.extend(sorted((docs_dir / "learning").glob("*.md")))
    for subdir in _PILLAR_SUBDIRS:
        targets.extend(_collect_dir_files_by_suffix(docs_dir / subdir, (".md", ".json")))
    targets.extend(_collect_dir_files_by_suffix(docs_dir / "samples", (".html", ".json", ".dot", ".svg", ".md")))
    targets.extend(_collect_dir_files_by_suffix(docs_dir / "experiment_archives", (".md", ".json", ".jsonl")))
    targets.extend([
        docs_dir / "COMPLETE_LEARNING_REFERENCE.md",
        docs_dir / "assets" / "captured-samples.json",
        docs_dir / "assets" / "verify_100_live_report.json",
        docs_dir / "README.md",
        repo_root / "README.md",
    ])
    return targets


def _check_privacy_leaks(docs_dir: Path, strict: bool) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for fpath in _collect_privacy_scan_targets(docs_dir, strict):
        if not fpath.is_file():
            continue
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        if _HOME_PATH_RE.search(text):
            findings.append({"code": "LOCAL_HOME_PATH_LEAK", "path": str(fpath), "message": f"Local home path leaked in {fpath.name}"})
        if fpath.suffix != ".jsonl" and _SECRET_LEAK_RE.search(text):
            findings.append({"code": "SECRET_LEAK", "path": str(fpath), "message": f"Potential secret leaked in {fpath.name}"})
    return findings


def _check_data_js_parity(data_js: Path, dataset: Mapping[str, Any]) -> list[dict[str, str]]:
    if not data_js.is_file():
        return [{"code": "MISSING_DATA_JS", "path": str(data_js), "message": "docs/data.js is missing"}]
    raw = data_js.read_text(encoding="utf-8")
    if "</" in raw or "<!--" in raw or "\u2028" in raw or "\u2029" in raw:
        return [{"code": "UNSAFE_DATA_JS_BREAKOUT", "path": str(data_js), "message": "Unescaped script breakout in docs/data.js"}]
    if not raw.startswith(DATA_JS_PREFIX) or not raw.rstrip().endswith(";"):
        return [{"code": "INVALID_DATA_JS", "path": str(data_js), "message": "Invalid docs/data.js wrapper"}]
    embedded = raw[len(DATA_JS_PREFIX) :].rstrip()[:-1].replace("<\\/", "</").replace("<\\!--", "<!--")
    try:
        parsed = json.loads(embedded)
    except json.JSONDecodeError as exc:
        return [{"code": "INVALID_DATA_JS", "path": str(data_js), "message": f"Invalid embedded JSON: {exc.msg}"}]
    if parsed != dataset:
        return [{"code": "DATA_JS_DRIFT", "path": str(data_js), "message": "docs/data.js does not match docs/data.json"}]
    return []


def _check_learning_docs_strict(
    repo_root: Path, loaded: Mapping[str, Any], data_json: Path
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for ch in loaded.get("learning_docs", []):
        chapter_id = ch.get("id")
        for field_name in ("title", "summary"):
            if _RAW_MD_META_RE.search(str(ch.get(field_name, ""))):
                findings.append({
                    "code": "RAW_MARKDOWN_CARD_METADATA",
                    "path": str(data_json),
                    "message": f"Raw Markdown token in learning_docs[{chapter_id}].{field_name}",
                })
        for heading in ch.get("headings", []):
            if _RAW_MD_META_RE.search(str(heading)):
                findings.append({
                    "code": "RAW_MARKDOWN_CARD_METADATA",
                    "path": str(data_json),
                    "message": f"Raw Markdown token in learning_docs[{chapter_id}].headings: {heading}",
                })
        rel_p = str(ch.get("path", ""))
        if not (repo_root / rel_p).is_file():
            findings.append({"code": "MISSING_REFERENCED_PATH", "path": str(repo_root / rel_p), "message": f"Missing chapter: {rel_p}"})
    return findings


def _check_referenced_entries_exist(
    repo_root: Path, entries: Sequence[Mapping[str, Any]], key: str, label: str
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for entry in entries:
        rel_path = str(entry.get(key, ""))
        if not (repo_root / rel_path).is_file():
            findings.append({
                "code": "MISSING_REFERENCED_PATH",
                "path": str(repo_root / rel_path),
                "message": f"Missing {label}: {rel_path}",
            })
    return findings


def _check_strict_content_gates(repo_root: Path, loaded: Mapping[str, Any], data_json: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for sc in loaded.get("scenarios", []):
        if not str(sc.get("sample_output", "")).strip():
            findings.append({"code": "EMPTY_SAMPLE_OUTPUT", "path": str(data_json), "message": f"Scenario '{sc.get('id')}' has empty sample_output"})
    v100 = loaded.get("verify_100_summary", {})
    total = int(v100.get("total", 0))
    passed = int(v100.get("passed", 0))
    bd_sum = sum(int(v) for v in dict(v100.get("breakdown", {})).values())
    if total != 100 or passed != total or bd_sum != total:
        findings.append({
            "code": "INCOMPLETE_VERIFY_100",
            "path": str(data_json),
            "message": f"verify_100_summary incomplete: passed={passed}, total={total}, breakdown_sum={bd_sum}",
        })
    findings.extend(_check_learning_docs_strict(repo_root, loaded, data_json))
    findings.extend(_check_referenced_entries_exist(repo_root, loaded.get("kernel_layers", []), "source_path", "layer source"))
    findings.extend(_check_referenced_entries_exist(repo_root, loaded.get("reference_pillars", []), "path", "pillar doc"))
    return findings


def verify_site_artifacts(
    repo_root: Path,
    *,
    expected_dataset: Mapping[str, Any],
    strict: bool = False,
) -> list[dict[str, str]]:
    """Verify static web security, GIF89a integrity, privacy sanitization, and data.json/data.js SSOT parity."""
    docs_dir = repo_root / "docs"
    findings = _check_static_web_security(docs_dir)
    findings.extend(_check_static_html_fallbacks(docs_dir, expected_dataset))
    findings.extend(_check_gifs_and_tapes(docs_dir))
    findings.extend(_check_privacy_leaks(docs_dir, strict=strict))
    data_json = docs_dir / "data.json"
    if not data_json.is_file():
        return findings + [{"code": "MISSING_DATA_JSON", "path": str(data_json), "message": "docs/data.json is missing"}]
    try:
        loaded = json.loads(data_json.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return findings + [{"code": "INVALID_DATA_JSON", "path": str(data_json), "message": f"Malformed JSON: {exc.msg}"}]
    if not isinstance(loaded, dict) or set(loaded.keys()) != _EXPECTED_DATASET_KEYS:
        findings.append({"code": "DATASET_SCHEMA_DRIFT", "path": str(data_json), "message": "docs/data.json schema keys drifted"})
        return findings
    findings.extend(_check_data_js_parity(docs_dir / "data.js", loaded))
    for key in (
        "tool_version",
        "license",
        "counts",
        "metrics",
        "verify_100_summary",
        "scenarios",
        "kernel_layers",
        "protocols",
        "labs",
        "learning_docs",
        "reference_pillars",
    ):
        if loaded.get(key) != expected_dataset.get(key):
            findings.append({"code": "DATASET_DRIFT", "path": str(data_json), "message": f"docs/data.json '{key}' drifted from repo SSOT"})
    if strict:
        findings.extend(_check_strict_content_gates(repo_root, loaded, data_json))
    return findings
