#!/usr/bin/env python3
# ---
# title: scripts.build_site
# description: kray GitHub Pages 정적 쇼케이스(docs/data.json · data.js) 결정론적 생성·실측 샘플 캡처·엄격 검증 CLI
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] GitHub Pages 정적 쇼케이스의 데이터를 코드 단일 정본(progs/ · kray/proto/catalog.py · kray/catalog_100.py ·
#   docs/learning/ · ref/sources.tsv)에서 자동 파생하고, --check --strict --json 게이트로 드리프트·경로 유출·
#   GIF89a 손상·OWASP ASVS 정적 웹 보안 결함을 자동 차단한다.
# [동작] 입력: --dry-run | --capture-samples [--host ebpf-vm] | --check [--strict] [--json] →
#   처리: site_data 순수 코어로 데이터 조립 및 원자적 기록(docs/data.json, docs/data.js) 또는 엄격 감사 수행 →
#   출력: 텍스트/표준 JSON 보고서 및 결정론적 종료 코드(0 PASS, 1 FAIL).
# [확인] python3 -B scripts/build_site.py --check --strict --json, tests/test_showcase_site.py, ruff check, source-header lint.
# [한계] --capture-samples의 실커널 시나리오(01~04)는 SSH로 연결된 원격 리눅스 호스트(--host ebpf-vm)가 필요하다.

"""Deterministic builder and strict security verifier for the kray GitHub Pages showcase."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
for _path in (str(ROOT_DIR), str(SCRIPTS_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from site_data import (
    DATA_JS_PREFIX,
    SCHEMA_VERSION,
    build_showcase_dataset,
    sanitize_public_text,
    verify_site_artifacts,
)

from kray import VERSION
from kray.catalog_100 import SCENARIOS_100
from kray.proto.catalog import REGISTRY

SAMPLES_PATH = ROOT_DIR / "docs" / "assets" / "captured-samples.json"


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _run_shell_capture(cmd: str, *, timeout: float = 35.0, env: dict[str, str] | None = None) -> str:
    merged_env = {**os.environ, "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1", **(env or {})}
    proc = subprocess.run(
        ["zsh", "-c", cmd],
        cwd=str(ROOT_DIR),
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    combined = (proc.stdout or "")
    if not combined.strip() and proc.stderr:
        combined = proc.stderr
    return sanitize_public_text(combined).strip()


def _capture_live_samples(host: str) -> dict[str, str]:
    """Capture real, non-mock CLI and live-kernel outputs for all 6 showcase scenarios."""
    samples: dict[str, str] = {}
    samples["01-doctor-and-version"] = _run_shell_capture(
        f"kray --version && echo '' && kray doctor --host {host}"
    )

    _run_shell_capture(f"python3 scripts/showcase_workload.py start-node --host {host} --port 18211")
    try:
        samples["02-always-on-node-keepalive"] = _run_shell_capture(
            f"kray --host {host} trace --always-on -p 18211 -m 10000 -d 4 2>&1",
            timeout=55.0,
        )
    finally:
        _run_shell_capture(f"python3 scripts/showcase_workload.py stop-node --host {host} --port 18211")

    _run_shell_capture(f"python3 scripts/showcase_workload.py start-c --host {host} --port 18212", timeout=45.0)
    try:
        samples["03-native-c-uprobe-json"] = _run_shell_capture(
            f"kray --host {host} trace -p 18212 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 "
            "| jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) "
            "| {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}' | head -n 12",
            timeout=55.0,
        )
    finally:
        _run_shell_capture(f"python3 scripts/showcase_workload.py stop-c --host {host} --port 18212")

    with tempfile.TemporaryDirectory(prefix="kray_site_agent_") as tmp_dir:
        _run_shell_capture(f"python3 scripts/showcase_workload.py start-py --host {host} --port 18213")
        try:
            ai_json = Path(tmp_dir) / "ai.json"
            dash_html = Path(tmp_dir) / "dash.html"
            out_pref = Path(tmp_dir) / "trace"
            samples["04-agent-live-diagnosis"] = _run_shell_capture(
                f"KRAY_HOST={host} kray agent --mode live --port 18213 --iface lo "
                f"--out {out_pref} --ai-report {ai_json} --html-out {dash_html} >/dev/null && "
                f"jq '{{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}}' {ai_json}",
                timeout=55.0,
            )
        finally:
            _run_shell_capture(f"python3 scripts/showcase_workload.py stop-py --host {host} --port 18213")

    samples["05-proto-dissector-pipe"] = _run_shell_capture(
        "kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}' "
        "&& echo '' && kray proto inspect http2 | head -n 16"
    )
    samples["06-cli-guardrails-and-labs"] = _run_shell_capture(
        "(kray trace -p 8080 --proto tcp 2>&1; echo \"exit_code=$?\") && echo '' && kray verify 1 | head -n 16"
    )
    return samples


def _load_existing_samples() -> dict[str, str]:
    if not SAMPLES_PATH.is_file():
        return {}
    loaded = json.loads(SAMPLES_PATH.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return {}
    return {str(k): sanitize_public_text(str(v)) for k, v in loaded.items()}


def _render_data_js(dataset: dict[str, Any]) -> str:
    encoded = json.dumps(dataset, ensure_ascii=False, indent=2).replace("</", "<\\/")
    return f"{DATA_JS_PREFIX}{encoded};\n"


def _emit_report(as_json: bool, command: str, verdict: str, summary: dict[str, Any], items: list[dict[str, Any]]) -> None:
    if as_json:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "tool": "kray-showcase-builder",
            "command": command,
            "verdict": verdict,
            "summary": summary,
            "items": items,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    print(f"[{verdict}] build_site.py {command}: {json.dumps(summary, ensure_ascii=False)}")
    for item in items:
        print(f"  - {item.get('code', 'INFO')}: {item.get('message', '')} ({item.get('path', '')})")


def main(argv: Sequence[str] | None = None) -> int:
    """Build or verify docs/data.json and docs/data.js for kray GitHub Pages."""
    parser = argparse.ArgumentParser(description="Build or strictly verify the kray GitHub Pages showcase.")
    parser.add_argument("--dry-run", action="store_true", help="Compute dataset in memory without writing files")
    parser.add_argument("--capture-samples", action="store_true", help="Capture live sanitized CLI/kernel samples before building")
    parser.add_argument("--host", default="ebpf-vm", help="Remote Linux host for --capture-samples (default: ebpf-vm)")
    parser.add_argument("--check", action="store_true", help="Verify docs/ security, GIFs, privacy, and SSOT parity")
    parser.add_argument("--strict", action="store_true", help="Enable strict leak and non-empty sample checks")
    parser.add_argument("--json", action="store_true", help="Emit canonical 6-key JSON envelope on stdout")
    args = parser.parse_args(argv)

    captured = _capture_live_samples(args.host) if args.capture_samples else _load_existing_samples()
    if args.capture_samples and not args.dry_run:
        _atomic_write_text(SAMPLES_PATH, json.dumps(captured, ensure_ascii=False, indent=2) + "\n")

    dataset = build_showcase_dataset(
        ROOT_DIR,
        tool_version=VERSION,
        protocol_specs=REGISTRY.all_specs(),
        labs_catalog=SCENARIOS_100,
        captured_outputs=captured,
    )

    if args.check:
        findings = verify_site_artifacts(ROOT_DIR, expected_dataset=dataset, strict=args.strict)
        verdict = "PASS" if not findings else "FAIL"
        _emit_report(args.json, "check", verdict, {"findings": len(findings), "counts": dataset["counts"]}, findings)
        return 0 if not findings else 1

    if not args.dry_run:
        _atomic_write_text(ROOT_DIR / "docs" / "data.json", json.dumps(dataset, ensure_ascii=False, indent=2) + "\n")
        _atomic_write_text(ROOT_DIR / "docs" / "data.js", _render_data_js(dataset))

    _emit_report(
        args.json,
        "dry-run" if args.dry_run else "build",
        "PASS",
        {"written": not args.dry_run, "counts": dataset["counts"]},
        [],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
