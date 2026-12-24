#!/usr/bin/env python3
# ---
# title: tests.test_showcase_site
# description: kray GitHub Pages 정적 쇼케이스(docs/ · scripts/build_site.py · scripts/site_data.py) 보안·무결성·정본 동기화 단위 테스트
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] cli-showcase 스타일로 구축한 kray GitHub Pages 정적 사이트와 리뉴얼 학습 문서가
#   OWASP ASVS 정적 웹 보안(엄격 CSP · innerHTML 0건 · 외부 자원 0건 · allowlist 링크),
#   GIF89a 구조 무결성, 로컬 홈 경로 비유출, 코드 정본 수량 동기화를 지속적으로 만족하는지 자동 검증한다.
# [동작] 입력: scripts/site_data.py 순수 코어 함수 및 scripts/build_site.py --check --strict --json CLI →
#   처리: 경로 살균, CSS/JS/HTML 보안 회피 변이 차단, GIF89a 정상/변조 판별, 실저장소 엄격 감사 통과 검증 →
#   출력: unittest PASS/FAIL 판정.
# [확인] python3 -B -m unittest tests.test_showcase_site -v, ruff check, source-header lint.
# [한계] 실제 원격 ebpf-wire-to-code-tracer 가상 머신 SSH 녹화는 실행하지 않고 생성된 docs/ 자산과 scripts/site_data.py 계약을 오프라인으로 검증한다.

"""Unit and strict static security tests for the kray GitHub Pages showcase."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
for _p in (str(ROOT_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from build_site import _render_data_js
from site_data import (
    _has_unsafe_css_resource,
    _has_unsafe_js_sink,
    _has_unsafe_svg,
    _StaticHtmlAuditor,
    _strip_inline_markdown,
    collect_codebase_counts,
    has_valid_gif_structure,
    sanitize_public_text,
)


class TestShowcaseSite(unittest.TestCase):
    """Verify static showcase security guards, GIF89a validation, and strict build parity."""

    def test_sanitize_public_text_strips_home_paths(self) -> None:
        raw = "daemon=/home/rocky/.local/bin/kray-daemon local=/Users/alice/githubs/kray"
        sanitized = sanitize_public_text(raw)
        self.assertNotIn("/home/rocky", sanitized)
        self.assertNotIn("/Users/alice", sanitized)
        self.assertIn("~/.local/bin/kray-daemon", sanitized)
        self.assertIn("~/githubs/kray", sanitized)

    def test_unsafe_js_and_css_detectors_block_sinks(self) -> None:
        self.assertTrue(_has_unsafe_js_sink("node.innerHTML = data;"))
        self.assertTrue(_has_unsafe_js_sink("fetch('https://evil.example/x.json')"))
        self.assertFalse(_has_unsafe_js_sink('fetch("./data.json")'))
        self.assertTrue(_has_unsafe_css_resource("body { background: url('https://cdn.example/a.png'); }"))
        self.assertTrue(_has_unsafe_css_resource("@import url('http://cdn.example/font.css');"))
        self.assertFalse(_has_unsafe_css_resource("body { color: var(--ink); }"))
        self.assertTrue(_has_unsafe_svg('<svg><script>alert(1)</script></svg>'))
        self.assertTrue(_has_unsafe_svg('<svg onload="x()"></svg>'))
        self.assertFalse(_has_unsafe_svg('<svg viewBox="0 0 64 64"><rect width="64" height="64"/></svg>'))

    def test_strip_inline_markdown_and_anchor_auditor_and_data_js_escaping(self) -> None:
        cleaned = _strip_inline_markdown("1. Always-On ([`progs/kray_always_on.h`](../../progs/kray_always_on.h)) **bold** *italic*")
        self.assertEqual(cleaned, "1. Always-On (progs/kray_always_on.h) bold italic")
        auditor = _StaticHtmlAuditor()
        auditor.feed('<main id="top"><a href="#top">ok</a><a href="#missing">bad</a><span id="hero-version">2.0.4</span></main>')
        self.assertEqual(set(auditor.internal_anchors) - auditor.element_ids, {"missing"})
        self.assertEqual(auditor.id_texts.get("hero-version"), "2.0.4")
        rendered = _render_data_js({"v": "</script><!--\u2028\u2029"})
        self.assertNotIn("</", rendered)
        self.assertNotIn("<!--", rendered)
        self.assertNotIn("\u2028", rendered)
        self.assertNotIn("\u2029", rendered)

    def test_gif_structure_validator_accepts_minimal_and_rejects_truncated(self) -> None:
        minimal_gif = (
            b"GIF89a"
            b"\x01\x00\x01\x00\x80\x00\x00"
            b"\x00\x00\x00\xff\xff\xff"
            b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00"
            b"\x02\x02\x44\x01\x00"
            b"\x3b"
        )
        self.assertTrue(has_valid_gif_structure(minimal_gif))
        self.assertFalse(has_valid_gif_structure(minimal_gif[:-1]))
        self.assertFalse(has_valid_gif_structure(b"PNG-NOT-GIF"))

    def test_codebase_counts_match_expected_ground_truth(self) -> None:
        counts, per_mod = collect_codebase_counts(ROOT_DIR)
        self.assertEqual(counts["bpf_modules"], 6)
        self.assertEqual(counts["bpf_programs"], 54)
        self.assertEqual(counts["bpf_maps"], 28)
        self.assertGreaterEqual(counts["ref_sources"], 110)
        self.assertEqual(sum(per_mod.values()), 54)

    def test_build_site_check_strict_json_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "build_site.py"), "--check", "--strict", "--json"],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"build_site --check --strict failed:\n{proc.stdout}\n{proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["summary"]["findings"], 0)
        self.assertEqual(payload["items"], [])
        self.assertEqual(payload["summary"]["counts"]["learning_chapters"], 9)
        self.assertEqual(payload["summary"]["counts"]["scenarios"], 8)
        self.assertEqual(payload["summary"]["counts"]["labs_passed"], 100)


if __name__ == "__main__":
    unittest.main()
