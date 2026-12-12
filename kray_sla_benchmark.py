#!/usr/bin/env python3
# ---
# title: kray_sla_benchmark
# description: Linux 표준 BPF 프로파일링 및 Open-Loop Zero-Drop SLA 벤치마크 하위 호환 PEP 562 파사드·CLI
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 파사드는 PEP 562 __dir__() 누락, 부작용 속성 SSH_CONTROL_OPTS의 __all__ 포함으로
#   `from kray_sla_benchmark import *` 시 디스크에 kray-ssh/를 생성하는 결함, 그리고 비공개
#   _compute_prog_deltas의 __all__ 노출이 있었다.
#   참고: PEP 562, 만들면서 배우는 클린아키텍처, 리팩터링 2판, clig.dev(Robustness/--help), RFC 5481/8239/8259.
# [동작] 입력: 모듈 import 또는 CLI 인자 → 처리: kray.sla 공개 심볼 재노출, PEP 562 __getattr__+
#   __dir__로 SSH_CONTROL_OPTS 지연 제공(와일드카드 __all__ 배제) 및 main 위임 → 출력: 호환 API 및 리포트.
# [확인] test_property_and_regression.py(PBT-08~10, REG-02) 및 test_advanced_quality.py(PEP 562/import *) 통과.
# [한계] 실제 통계·벤치마크·렌더러 구현은 kray/sla/ 모듈들에 위치하며 본 파일은 얇은 파사드다.

"""Backward-compatible facade & CLI entrypoint for kray.sla benchmark suite."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from kray.abi.constants import ROOT_DIR
from kray.sla import (
    CANONICAL_REPO_ROOT,
    DEFAULT_JSON_REL,
    DEFAULT_MD_REL,
    FAST_HTTP_SERVER_C,
    OPENLOOP_GEN_C,
    PINNED_CFG_PATH,
    REMOTE_DIR,
    TARGET_HOST,
    OpenLoopGenResult,
    OpenLoopSlaConfig,
    SlaReport,
    SweepTierResult,
    SysctlGuard,
    compute_percentile_ms,
    compute_prog_deltas,
    main,
    parse_args,
    parse_positive_int_list,
    render_markdown_scorecard,
    run_benchmark_local,
    run_benchmark_remote,
    run_pillar1_bpf_profiling,
    run_pillar2_kretprobe_nmissed_audit,
    run_pillar3_openloop_sla,
    select_sla_tiers,
    summarize_ababab_rounds,
    summarize_openloop_latencies_ns,
)
from kray.transport.ssh_transport import build_ssh_control_opts

SSH_CONTROL_OPTS: list[str]
_LAZY_SIDE_EFFECT_ATTRS = ("SSH_CONTROL_OPTS",)


def __getattr__(name: str) -> Any:
    """Lazily expose SSH_CONTROL_OPTS and private compat alias without import side effects."""
    if name == "SSH_CONTROL_OPTS":
        return build_ssh_control_opts()
    if name == "_compute_prog_deltas":
        return compute_prog_deltas
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public and lazy PEP 562 attributes consistently per PEP 562."""
    return sorted(set(globals()) | set(__all__) | set(_LAZY_SIDE_EFFECT_ATTRS))


__all__ = [
    "CANONICAL_REPO_ROOT",
    "DEFAULT_JSON_REL",
    "DEFAULT_MD_REL",
    "FAST_HTTP_SERVER_C",
    "OPENLOOP_GEN_C",
    "PINNED_CFG_PATH",
    "REMOTE_DIR",
    "ROOT_DIR",
    "TARGET_HOST",
    "OpenLoopGenResult",
    "OpenLoopSlaConfig",
    "SlaReport",
    "SweepTierResult",
    "SysctlGuard",
    "compute_percentile_ms",
    "compute_prog_deltas",
    "main",
    "parse_args",
    "parse_positive_int_list",
    "render_markdown_scorecard",
    "run_benchmark_local",
    "run_benchmark_remote",
    "run_pillar1_bpf_profiling",
    "run_pillar2_kretprobe_nmissed_audit",
    "run_pillar3_openloop_sla",
    "select_sla_tiers",
    "summarize_ababab_rounds",
    "summarize_openloop_latencies_ns",
]

if __name__ == "__main__":
    sys.exit(main())
