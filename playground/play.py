#!/usr/bin/env python3
# ---
# title: playground.play
# description: 1,000시나리오 eBPF 장난감놀이 통합 진입점 CLI (ui | list | show | run | search | stats | verify-all)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 1,000개 시나리오를 웹 UI(ui)와 터미널 CLI(list/show/run/search/stats/verify-all) 양쪽에서
#   외부 의존성 0으로 즉시 실행·탐색·검증할 수 있는 단일 진입점을 제공한다(dev-toolchain decision-26).
# [동작] 입력: 서브커맨드 및 필터 옵션 → 처리: catalog_1000 조회, runner 실행, 또는 web_ui 서버 기동 →
#   출력: 시나리오 표·상세 예상 입출력·실제 실행 결과(PASS/FAIL)·종료 코드(0=성공, 1=실패).
# [확인] python3 playground/play.py stats/list/show/run/search/verify-all, test_cli_installable.py,
#   ruff check 및 source-header lint로 검증.
# [한계] ui 서브커맨드는 로컬 루프백(127.0.0.1) 전용이며, 원격 실커널 모드는 --host SSH 설정이 필요하다.

"""Command-line entry point for the 1,000-scenario interactive kray playground."""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections.abc import Sequence
from pathlib import Path

sys.dont_write_bytecode = True  # ---- 1

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from playground.catalog_1000 import (
    PLAYGROUND_TRACKS,
    get_catalog,
    get_scenario,
    get_track_counts,
    search_catalog,
)
from playground.runner import run_scenario
from playground.web_ui import serve_playground_ui


def cmd_stats(_args: argparse.Namespace) -> int:
    counts = get_track_counts()
    total = len(get_catalog())
    print(f"kray Playground Catalog: {total} scenarios across {len(PLAYGROUND_TRACKS)} tracks")
    for key, label, desc in PLAYGROUND_TRACKS:
        print(f"  {key:10s} ({counts.get(key, 0):3d})  {label} — {desc}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    items = search_catalog(track=args.track, query=args.query, exec_mode=args.mode)
    sliced = items[: args.limit]
    for sc in sliced:
        print(f"{sc.scenario_id} [{sc.track:9s}] ({sc.exec_mode:12s}) {sc.title}")
    print(f"Showing {len(sliced)} of {len(items)} matching scenarios.")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    token = args.id
    if token.lower() == "random":
        token = f"PLAY-{random.randint(1, 1000):04d}"
    sc = get_scenario(token)
    if sc is None:
        print(f"Unknown scenario: {token}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(sc.to_dict(), indent=2, ensure_ascii=False))
        return 0
    print(f"=== {sc.scenario_id} [{sc.track_name}] ===")
    print(f"Title          : {sc.title}")
    print(f"Category       : {sc.category}")
    print(f"Kernel/Module  : {sc.kernel_hook}")
    print(f"Exec Mode      : {sc.exec_mode}")
    print(f"Concept        : {sc.concept}")
    print(f"Learning Point : {sc.learning_point}")
    print(f"Command        : {sc.command}")
    print("Expected Input :", json.dumps(sc.expected_input, ensure_ascii=False))
    print("Expected Output:", json.dumps(sc.expected_output, ensure_ascii=False))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    token = args.id
    if token.lower() == "random":
        token = f"PLAY-{random.randint(1, 1000):04d}"
    result = run_scenario(token, live_host=args.host, timeout=args.timeout)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return 0 if result.passed else 1
    status = "PASS" if result.passed else "FAIL"
    print(f"[{status}] {result.scenario_id} ({result.execution_badge}, {result.elapsed_ms} ms, exit={result.exit_code})")
    print(f"Command: {result.command_executed}")
    for chk in result.checks:
        mark = "OK" if chk["ok"] else "NG"
        print(f"  [{mark}] {chk['check']}")
    if result.stdout:
        print("--- stdout ---")
        print(result.stdout[:2400])
    if result.stderr:
        print("--- stderr ---")
        print(result.stderr[:1200])
    return 0 if result.passed else 1


def cmd_search(args: argparse.Namespace) -> int:
    items = search_catalog(track=args.track, query=args.query)
    for sc in items[: args.limit]:
        print(f"{sc.scenario_id} [{sc.track:9s}] {sc.title}  |  {sc.command}")
    print(f"Matched {len(items)} scenarios (showing {min(len(items), args.limit)}).")
    return 0


def cmd_verify_all(args: argparse.Namespace) -> int:
    items = search_catalog(track=args.track)
    if args.sample > 0:
        step = max(1, len(items) // args.sample)
        items = items[::step][: args.sample]
    passed = 0
    failed_ids: list[str] = []
    for sc in items:
        res = run_scenario(sc.scenario_id, live_host=args.host, timeout=args.timeout)
        if res.passed:
            passed += 1
        else:
            failed_ids.append(sc.scenario_id)
            print(f"  [FAIL] {sc.scenario_id} ({sc.title}): {[c for c in res.checks if not c['ok']]}", file=sys.stderr)
    print(f"[playground] Verified {passed}/{len(items)} scenarios PASS ({len(failed_ids)} failed).")
    return 0 if not failed_ids else 1


def cmd_ui(args: argparse.Namespace) -> int:
    return serve_playground_ui(
        host=args.bind,
        port=args.port,
        default_host=args.default_host,
        open_browser=not args.no_open,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="play.py",
        description="kray Playground — 1,000-Scenario Interactive 7-Layer eBPF Lab",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ui = sub.add_parser("ui", help="Launch zero-dependency interactive local web playground")
    p_ui.add_argument("--bind", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8765, help="Port number (default: 8765)")
    p_ui.add_argument("--default-host", default="ebpf-wire-to-code-tracer", help="Default remote SSH host in UI")
    p_ui.add_argument("--no-open", action="store_true", help="Do not auto-open web browser")
    p_ui.set_defaults(func=cmd_ui)

    p_stats = sub.add_parser("stats", help="Show track summary across all 1,000 scenarios")
    p_stats.set_defaults(func=cmd_stats)

    p_list = sub.add_parser("list", help="List scenarios by track or mode")
    p_list.add_argument("--track", default="all", help="Track filter (L2, L3, L4, L4.5, L5, L6, L7, Always-On, Proto, CLI)")
    p_list.add_argument("--mode", default="all", help="Exec mode filter (proto_live | cli_live | sim_and_live)")
    p_list.add_argument("-q", "--query", default="", help="Optional keyword filter")
    p_list.add_argument("--limit", type=int, default=30, help="Max rows to display")
    p_list.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="Show full expected input/output card for one scenario (or 'random')")
    p_show.add_argument("id", help="Scenario ID (e.g. PLAY-0001, 705, or random)")
    p_show.add_argument("--json", action="store_true", help="Emit JSON")
    p_show.set_defaults(func=cmd_show)

    p_run = sub.add_parser("run", help="Run one scenario (or 'random') and verify actual vs expected output")
    p_run.add_argument("id", help="Scenario ID (e.g. PLAY-0801, 901, or random)")
    p_run.add_argument("--host", default=None, help="Optional remote Linux SSH host (e.g. ebpf-wire-to-code-tracer) for live kernel mode")
    p_run.add_argument("--timeout", type=float, default=20.0, help="Command timeout seconds")
    p_run.add_argument("--json", action="store_true", help="Emit structured JSON result")
    p_run.set_defaults(func=cmd_run)

    p_search = sub.add_parser("search", help="Search across all 1,000 scenarios")
    p_search.add_argument("query", help="Search keyword")
    p_search.add_argument("--track", default="all", help="Optional track filter")
    p_search.add_argument("--limit", type=int, default=30, help="Max rows to display")
    p_search.set_defaults(func=cmd_search)

    p_ver = sub.add_parser("verify-all", help="Batch-execute scenarios and assert PASS/FAIL")
    p_ver.add_argument("--track", default="all", help="Track filter (default: all)")
    p_ver.add_argument("--sample", type=int, default=0, help="Run evenly spaced N sample scenarios (0=all in track)")
    p_ver.add_argument("--host", default=None, help="Optional remote Linux SSH host")
    p_ver.add_argument("--timeout", type=float, default=20.0, help="Per-scenario timeout seconds")
    p_ver.set_defaults(func=cmd_verify_all)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

# ======== 노트 ========
# 1 바이트코드 기록 비활성화
#   설명: sudo/비권한 혼용 실행 시 root 소유 __pycache__ 생성을 방지하기 위해 바이트코드 기록을 비활성화한다.
