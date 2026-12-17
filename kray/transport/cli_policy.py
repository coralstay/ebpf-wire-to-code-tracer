# ---
# title: kray.transport.cli_policy
# description: 횡단 CLI 표준 커널(NO_COLOR·TERM=dumb·독립 스트림 색상·XDG·SIGPIPE·POSIX '--')
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 횡단 CLI 감사(EC-04, EC-12, EC-17)에서 SIGPIPE BrokenPipeError 누출, SystemExit(0)
#   파이프 플러시 누락(exit 120), TERM=dumb·파이프 stderr ANSI 누출, Python 3.14 argparse
#   색상 드리프트, XDG 상대경로·비0700 런타임 디렉터리 미검증이 확인되었다.
#   ReDoS 정규식 검증은 kray.transport.safe_regex로 분리하고, 0o700 검증은 cache_store SSOT를 재사용한다.
#   참고: no-color.org, clig.dev, Freedesktop XDG BaseDir Spec, POSIX.1-2024 Ch.12,
#   Python 3 Docs signal(Note on SIGPIPE), Code Complete 2 Ch.8, 클린 소프트웨어(SRP),
#   OWASP ASVS v5.0 V5.2.5, CWE-59/CWE-367/CWE-22, 굳코드 배드코드.
# [동작] 입력: 환경변수·스트림·CLI main 콜백 → 처리: ColorPolicy 독립 스트림·argparse 색상
#   판정, XdgResolver 절대경로·공용 0o700 소유자 검증, SIGPIPE/SystemExit/SIGTERM 안전 래핑 →
#   출력: 정책 결과 및 POSIX 종료 코드.
# [확인] test_advanced_quality.py(Pairwise, Fault SIGPIPE/SystemExit/SIGTERM, Metamorphic NO_COLOR) 통과.
# [한계] SIGTERM 핸들러 등록은 메인 스레드에서만 수행하며 워커 스레드에서는 안전하게 생략한다.

"""Cross-repo CLI runtime policy kernel (ColorPolicy, POSIX '--', XDG, SIGPIPE)."""

from __future__ import annotations

import os
import signal
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from kray.transport.cache_store import is_verified_private_dir

if TYPE_CHECKING:
    import argparse

__all__ = [
    "AnsiPalette",
    "ColorPolicy",
    "XdgResolver",
    "parse_args_posix",
    "run_with_clean_sigpipe",
]


@dataclass(frozen=True)
class AnsiPalette:
    """Immutable ANSI escape palette bound to a single output stream."""

    red: str = ""
    green: str = ""
    blue: str = ""
    cyan: str = ""
    yellow: str = ""
    bold: str = ""
    reset: str = ""


_PLAIN_PALETTE = AnsiPalette()
_COLOR_PALETTE = AnsiPalette(
    red="\033[0;31m",
    green="\033[0;32m",
    blue="\033[0;34m",
    cyan="\033[0;36m",
    yellow="\033[1;33m",
    bold="\033[1m",
    reset="\033[0m",
)


class ColorPolicy:
    """Evaluates ANSI color eligibility per stream per no-color.org & clig.dev."""  # ---- 1

    @staticmethod
    def should_color(stream: TextIO | None) -> bool:
        """Return True iff ANSI colors are allowed for this specific stream."""
        if os.environ.get("NO_COLOR"):
            return False
        if os.environ.get("TERM") == "dumb":
            return False
        if os.environ.get("FORCE_COLOR"):
            return True
        if stream is None:
            return False
        try:
            return bool(stream.isatty())
        except (AttributeError, ValueError, OSError):
            return False

    @classmethod
    def palette_for(cls, stream: TextIO | None) -> AnsiPalette:
        """Return ANSI palette for stdout or stderr independently."""
        return _COLOR_PALETTE if cls.should_color(stream) else _PLAIN_PALETTE

    @classmethod
    def argparse_color_kwargs(cls, stream: TextIO | None = None) -> dict[str, Any]:
        """Return ArgumentParser color kwargs aligned with ColorPolicy on Python 3.14+."""
        if sys.version_info < (3, 14):
            return {}
        target_stream = sys.stdout if stream is None else stream
        return {"color": cls.should_color(target_stream)}


def parse_args_posix(
    parser: argparse.ArgumentParser,
    argv: list[str] | None = None,
) -> argparse.Namespace:
    """Parse argv with argparse while honoring a lone POSIX '--' end-of-options marker."""
    parsed, extras = parser.parse_known_args(argv)
    if extras and extras != ["--"]:
        parser.error(f"unrecognized arguments: {' '.join(extras)}")
    return parsed


class XdgResolver:
    """Resolves Freedesktop XDG Base Directory paths, rejecting relative paths."""  # ---- 2

    @staticmethod
    def resolve(env_var: str, default_relative: str) -> Path:
        """Return validated absolute XDG path or fall back to Path.home()/default_relative."""
        raw_value = os.environ.get(env_var, "")
        if raw_value and "\x00" not in raw_value and os.path.isabs(raw_value):
            return Path(raw_value)
        return Path.home() / default_relative

    @staticmethod
    def resolve_runtime_dir() -> Path | None:
        """Return $XDG_RUNTIME_DIR iff absolute, non-symlink dir, owner==euid, and mode 0o700."""
        raw_value = os.environ.get("XDG_RUNTIME_DIR", "")
        if not raw_value or "\x00" in raw_value or not os.path.isabs(raw_value):
            return None
        candidate = Path(raw_value)
        return candidate if is_verified_private_dir(candidate) else None


def _normalize_system_exit(exc: SystemExit) -> int:
    code = exc.code
    if code is None:
        return 0
    if isinstance(code, int):
        return int(code)
    sys.stderr.write(f"{code}\n")
    return 1


def _flush_stdout_safely() -> bool:
    try:
        sys.stdout.flush()
    except BrokenPipeError:
        _silence_stdout_fd()
        return False
    return True


def _install_sigterm_handler() -> Any:
    if threading.current_thread() is not threading.main_thread():
        return None

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        raise SystemExit(143)

    return signal.signal(signal.SIGTERM, _handle_sigterm)


def run_with_clean_sigpipe(main_callable: Callable[[], int]) -> int:
    """Execute CLI entrypoint with SIGPIPE=141 suppression, SystemExit flush, and SIGTERM=143."""  # ---- 3
    prev_sigterm = _install_sigterm_handler()
    try:
        exit_code = int(main_callable())
        if not _flush_stdout_safely() and exit_code == 0:
            return 141
        return exit_code
    except SystemExit as exc:
        exit_code = _normalize_system_exit(exc)
        if not _flush_stdout_safely() and exit_code == 0:
            return 141
        return exit_code
    except BrokenPipeError:
        _silence_stdout_fd()
        return 141
    except KeyboardInterrupt:
        return 130
    finally:
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)


def _silence_stdout_fd() -> None:
    try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_fd, sys.stdout.fileno())
        finally:
            os.close(devnull_fd)
    except (OSError, AttributeError, ValueError):
        pass


# ======== 노트 ========
# 1 스트림별 색상 판정 정책
#   설명: NO_COLOR 비공백만 차단(NO_COLOR="" 유지), TERM=dumb 차단, stdout/stderr 독립 isatty()를 적용한다.
#   관련: kray/cli/krayctl_main.py, kray/proto/formatter.py, test_advanced_quality.py
#   개념: no-color.org, clig.dev
# 2 XDG 절대경로 및 공용 0o700 검증
#   설명: XDG_* 환경변수는 비공백 절대경로일 때만 채택하고 런타임 디렉터리는 cache_store.is_verified_private_dir로 검증한다.
#   관련: kray/transport/cache_store.py, kray/transport/ssh_transport.py, test_advanced_quality.py
#   개념: Freedesktop XDG Base Directory Specification, DRY
# 3 SIGPIPE 안전 종료 래퍼
#   설명: BrokenPipeError 발생 시 stdout을 /dev/null로 전환해 stderr 트레이스백 0B로 종료한다.
#   관련: krayctl, kray/sla/runner.py, test_advanced_quality.py
#   개념: Python 3 Docs signal(Note on SIGPIPE), PEP 484
