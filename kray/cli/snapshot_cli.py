# ---
# title: kray.cli.snapshot_cli
# description: DRAFT-4 정적 JSON 스냅샷(R_net·R_tail·R_verdict·L2..L7 분위수) 명령줄 진입점
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] 상주 시계열 브로커 없이 tracer_daemon JSONL 출력 파일이나 표준 입력에서 DRAFT-4
#   3대 지표(R_net·R_tail·R_verdict)와 비침습 타겟 부착 프로파일을 단일 JSON 스냅샷으로
#   출력할 수 있는 명령줄 셸을 제공한다. 참고: backlog/drafts/draft-4, POSIX.1-2024, BSD <sysexits.h>.
# [동작] 입력: kray snapshot CLI 인자(--input, --profile, --tau5-us, --tau6-us, --out, --list-profiles)
#   -> 처리: 파일/stdin 읽기 후 slo_snapshot 순수 코어 호출 및 원자적 JSON 출력 -> 출력: EX_OK 또는 EX_USAGE.
# [확인] tests/test_phase1_mn_and_stack.py 및 scripts/verify_draft4_snapshot.py 검증.
# [한계] 실시간 커널 부착 실행은 `kray trace -j`와 파이프 연결하거나 별도 검증 스크립트로 수행한다.

"""CLI imperative shell for `kray snapshot` (DRAFT-4 R_net/R_tail/R_verdict JSON output)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from kray import EX_OK, EX_OSERR, EX_USAGE
from kray.runtime.slo_snapshot import (
    DEFAULT_TAU5_DWELL_NS,
    DEFAULT_TAU6_RUNQ_NS,
    TARGET_PROFILES,
    build_slo_snapshot_from_jsonl,
)

__all__ = ["run_snapshot_cli"]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kray snapshot",
        description=(
            "Compute DRAFT-4 R_net, R_tail, R_verdict and L2..L7 p50/p95/p99 JSON snapshot "
            "from tracer_daemon JSONL output without a persistent time-series broker."
        ),
    )
    parser.add_argument(
        "--input",
        default="-",
        help="Input JSONL file path from tracer_daemon -j (default: '-' for stdin)",
    )
    parser.add_argument(
        "--profile",
        default="spring-postgres",
        choices=sorted(TARGET_PROFILES.keys()),
        help="Non-invasive target attachment profile (default: spring-postgres)",
    )
    parser.add_argument(
        "--tau5-us",
        type=int,
        default=DEFAULT_TAU5_DWELL_NS // 1000,
        help="L5 socket dwell tail threshold in microseconds (default: 5000)",
    )
    parser.add_argument(
        "--tau6-us",
        type=int,
        default=DEFAULT_TAU6_RUNQ_NS // 1000,
        help="L6 scheduler runq tail threshold in microseconds (default: 2000)",
    )
    parser.add_argument(
        "--host-label",
        default="local",
        help="Host label recorded inside the output snapshot JSON",
    )
    parser.add_argument(
        "--out",
        default="",
        help="Optional output JSON file path (writes to stdout when omitted)",
    )
    parser.add_argument(
        "--list-profiles",
        action="store_true",
        help="Print available non-invasive target attachment profiles as JSON and exit",
    )
    return parser


def _read_input_jsonl(input_spec: str) -> str:
    if input_spec == "-":
        return sys.stdin.read()
    return Path(input_spec).read_text(encoding="utf-8", errors="replace")


def run_snapshot_cli(argv: list[str]) -> int:
    """Execute `kray snapshot` subcommand and return BSD sysexits status code."""
    parser = _build_parser()
    try:
        parsed = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EX_USAGE
        return EX_OK if code == 0 else EX_USAGE

    if parsed.list_profiles:
        payload = {name: profile.to_dict() for name, profile in sorted(TARGET_PROFILES.items())}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return EX_OK

    if parsed.tau5_us < 0 or parsed.tau6_us < 0:
        sys.stderr.write("Error: --tau5-us and --tau6-us must be non-negative integers\n")
        return EX_USAGE

    try:
        raw_jsonl = _read_input_jsonl(parsed.input)
    except OSError as exc:
        sys.stderr.write(f"Error: failed to read input {parsed.input!r}: {exc}\n")
        return EX_OSERR

    snapshot = build_slo_snapshot_from_jsonl(
        raw_jsonl,
        profile_name=parsed.profile,
        tau5_dwell_ns=parsed.tau5_us * 1000,
        tau6_runq_ns=parsed.tau6_us * 1000,
        host_label=parsed.host_label,
    )
    rendered = json.dumps(snapshot, indent=2, ensure_ascii=False)
    if parsed.out:
        out_path = Path(parsed.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return EX_OK
