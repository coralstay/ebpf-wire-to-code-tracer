# ---
# title: kray
# description: eBPF Wire-to-Code Tracer 루트 패키지 상수·원격 환경 설정 SSOT 및 PEP 562 지연 색상 정책
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 kray/__init__.py가 최상위에서 kray.transport.cli_policy와 kray.abi.constants를
#   즉시 임포트해 순수 도메인 모듈(kray.abi.constants, kray.sla.openloop_stats, kray.proto.models)
#   임포트 시에도 I/O 어댑터와 subprocess/tempfile/threading/9개 전역 LRU 캐시가 전이 로드되는
#   Hexagonal 순수 도메인 격리 파괴(전이 Ce=10..20)가 발생했다.
#   참고: 만들면서 배우는 클린아키텍처(Pure Domain Isolation), 소프트웨어 아키텍처 The Hard Parts,
#   PEP 562, no-color.org, clig.dev, BSD <sysexits.h>.
# [동작] 입력: 환경변수(KRAY_HOST/VM_HOST, KRAY_DIR/VM_DIR) 또는 속성 조회 → 처리: 순수
#   stdlib로 호스트/경로/종료코드 상수만 즉시 노출하고 VERSION·색상 팔레트는 PEP 562 __getattr__로
#   지연 해석 → 출력: I/O 격리된 루트 패키지 인터페이스.
# [확인] test_all_command_scenarios.py 및 test_advanced_quality.py(런타임 sys.modules 격리 테스트) 통과.
# [한계] 동적 스트림 교체 시에는 ColorPolicy.palette_for(stream) 직접 호출을 권장한다.

"""kray — Modular Python Control Plane for eBPF Wire-to-Code Tracer."""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from typing import Any


def resolve_target_host() -> str:
    """Return configured remote Linux target host honoring KRAY_HOST then VM_HOST."""
    return os.getenv("KRAY_HOST", os.getenv("VM_HOST", "ebpf-wire-to-code-tracer"))


def resolve_remote_dir() -> str:
    """Return configured remote workspace directory honoring KRAY_DIR then VM_DIR."""
    return os.getenv("KRAY_DIR", os.getenv("VM_DIR", "ebpf-wire-to-code-tracer"))


TARGET_HOST = resolve_target_host()
REMOTE_DIR = resolve_remote_dir()
LOCAL_DIR = Path(__file__).resolve().parent.parent

# Standardized Exit Status Codes (BSD <sysexits.h> & POSIX)
EX_OK = 0
EX_CLI_USAGE_ERROR = 2
EX_CLI_INVALID_CMD = EX_CLI_USAGE_ERROR  # backward-compatible alias
EX_USAGE = 64
EX_DATAERR = 65
EX_UNAVAILABLE = 69
EX_SOFTWARE = 70
EX_OSERR = 71
EX_NOPERM = 77

_STDOUT_COLOR_FIELDS: dict[str, str] = {
    "RED": "red",
    "GREEN": "green",
    "BLUE": "blue",
    "CYAN": "cyan",
    "YELLOW": "yellow",
    "BOLD": "bold",
    "ANSI_RESET": "reset",
    "NC": "reset",
}
_STDERR_COLOR_FIELDS: dict[str, str] = {
    "ERR_RED": "red",
    "ERR_CYAN": "cyan",
    "ERR_BOLD": "bold",
    "ERR_RESET": "reset",
}
_LAZY_EXPORTS = (
    "VERSION",
    "STDOUT_PALETTE",
    "STDERR_PALETTE",
    "USE_COLOR",
    *_STDOUT_COLOR_FIELDS.keys(),
    *_STDERR_COLOR_FIELDS.keys(),
)

__all__ = [
    "ANSI_RESET",
    "BLUE",
    "BOLD",
    "CYAN",
    "ERR_BOLD",
    "ERR_CYAN",
    "ERR_RED",
    "ERR_RESET",
    "EX_CLI_INVALID_CMD",
    "EX_CLI_USAGE_ERROR",
    "EX_DATAERR",
    "EX_NOPERM",
    "EX_OK",
    "EX_OSERR",
    "EX_SOFTWARE",
    "EX_UNAVAILABLE",
    "EX_USAGE",
    "GREEN",
    "LOCAL_DIR",
    "NC",
    "RED",
    "REMOTE_DIR",
    "STDERR_PALETTE",
    "STDOUT_PALETTE",
    "TARGET_HOST",
    "USE_COLOR",
    "VERSION",
    "YELLOW",
    "resolve_remote_dir",
    "resolve_target_host",
]


def __getattr__(name: str) -> Any:
    """Lazily resolve VERSION and per-stream ANSI palettes without eager adapter imports."""  # ---- 1
    if name == "VERSION":
        constants_mod = importlib.import_module("kray.abi.constants")
        return constants_mod.VERSION
    if name in ("STDOUT_PALETTE", "STDERR_PALETTE", "USE_COLOR") or name in _STDOUT_COLOR_FIELDS or name in _STDERR_COLOR_FIELDS:
        policy_cls = importlib.import_module("kray.transport.cli_policy").ColorPolicy
        if name == "USE_COLOR":
            return policy_cls.should_color(sys.stdout)
        if name == "STDOUT_PALETTE":
            return policy_cls.palette_for(sys.stdout)
        if name == "STDERR_PALETTE":
            return policy_cls.palette_for(sys.stderr)
        if name in _STDOUT_COLOR_FIELDS:
            return getattr(policy_cls.palette_for(sys.stdout), _STDOUT_COLOR_FIELDS[name])
        return getattr(policy_cls.palette_for(sys.stderr), _STDERR_COLOR_FIELDS[name])
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


# ======== 노트 ========
# 1 PEP 562 지연 색상·버전 해석
#   설명: 순수 도메인 하위 모듈 임포트 시 kray.transport 어댑터가 전이 로드되지 않도록 색상 팔레트와 VERSION을 지연 조회한다.
#   개념: PEP 562, 만들면서 배우는 클린아키텍처(Hexagonal Pure Domain Isolation)
