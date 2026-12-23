# ---
# title: kray.symbolicator.toolchain
# description: ELF 매직 검증·네이티브 툴체인(readelf/nm/objdump/addr2line/dot) 조회 및 심볼리케이터 LRU 캐시
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 L0 kray.transport.cache_store에 ELF 매직 판별(is_elf_file), macOS 툴체인 탐색
#   (resolve_fast_tool), 그리고 9개 도메인 전용 전역 캐시·위치 튜플 타입이 혼재해 의존성
#   규칙(Dependency Rule)과 단일 책임 원칙(SRP)을 위반했고, resolve_fast_tool은 비원자
#   check-then-act 조회 결함을 안고 있었다.
#   참고: 만들면서 배우는 클린아키텍처(Dependency Rule), 클린 소프트웨어(SRP/SDP/DIP),
#   소프트웨어 아키텍처 The Hard Parts(Connascence of Position), 리팩터링 2판(Replace Array with Object).
# [동작] 입력: 바이너리 경로 또는 도구 이름 → 처리: ELF 매직 검증, 센티넬 기반 원자적 LRU
#   조회(TOOL_PATH_CACHE) 및 dataclass 기반 심볼 캐시 관리 → 출력: 도구 경로/불리언/캐시 객체.
# [확인] test_verification_suite.py, test_failure_conditions.py, test_advanced_quality.py 통과.
# [한계] macOS CommandLineTools 경로 우선 탐색은 darwin 플랫폼의 objdump/nm/addr2line에 적용된다.

"""Symbolicator toolchain lookup, ELF magic helper, and typed domain LRU caches."""

from __future__ import annotations

import os
import shutil
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kray.transport.cache_store import BoundedLruCache

__all__ = [
    "ELF_SEC_BASE_CACHE",
    "ELF_SYM_CACHE",
    "OBJDUMP_CACHE",
    "OBJDUMP_RANGE_CACHE",
    "REMOTE_OBJDUMP_CACHE",
    "SOURCE_EVIDENCE_CACHE",
    "STRIPPED_OFFSET_CACHE",
    "TOOL_PATH_CACHE",
    "ElfSymbolEntry",
    "ElfSymbolSnapshot",
    "ElfTextFunction",
    "RemoteElfInfo",
    "is_elf_file",
    "resolve_fast_tool",
]

_CACHE_MISS: Any = object()


@dataclass(frozen=True)
class ElfSymbolEntry:
    """Single resolved ELF address-to-symbol mapping replacing raw positional tuples."""

    address: int
    symbol: str


@dataclass(frozen=True)
class ElfTextFunction:
    """Single .text STT_FUNC metadata record replacing raw 3-tuples."""

    raw_name: str
    size: int
    demangled_name: str

    def as_legacy_tuple(self) -> tuple[str, int, str]:
        return (self.raw_name, self.size, self.demangled_name)


@dataclass(frozen=True)
class ElfSymbolSnapshot:
    """Cached local ELF symbol table and .text function list."""

    entries: tuple[ElfSymbolEntry, ...]
    text_functions: tuple[ElfTextFunction, ...]


@dataclass(frozen=True)
class RemoteElfInfo:
    """Cached remote VM ELF existence flag and parsed symbol snapshot."""

    exists: bool
    entries: tuple[ElfSymbolEntry, ...]
    text_functions: tuple[ElfTextFunction, ...]


TOOL_PATH_CACHE: BoundedLruCache[str, str | None] = BoundedLruCache(max_entries=64)
OBJDUMP_CACHE: BoundedLruCache[tuple[str, int, int], str] = BoundedLruCache(max_entries=128)
OBJDUMP_RANGE_CACHE: BoundedLruCache[tuple[str, int, int, int], list[str]] = BoundedLruCache(
    max_entries=256
)
REMOTE_OBJDUMP_CACHE: BoundedLruCache[tuple[str, int], list[str]] = BoundedLruCache(
    max_entries=256
)
ELF_SEC_BASE_CACHE: BoundedLruCache[tuple[str, int, int], int] = BoundedLruCache(max_entries=128)
ELF_SYM_CACHE: BoundedLruCache[tuple[str, int, int], ElfSymbolSnapshot] = BoundedLruCache(
    max_entries=128
)
SOURCE_EVIDENCE_CACHE: BoundedLruCache[tuple[Any, ...], dict[str, Any]] = BoundedLruCache(
    max_entries=512
)
STRIPPED_OFFSET_CACHE: BoundedLruCache[tuple[str, int, int], str] = BoundedLruCache(
    max_entries=128
)


def is_elf_file(path: Path) -> bool:
    """Return True if path is a regular file beginning with the 4-byte ELF magic header (\\x7fELF)."""
    fd: int | None = None
    try:
        open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(str(path), open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        return os.read(fd, 4) == b"\x7fELF"
    except OSError:
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def resolve_fast_tool(tool_name: str) -> str | None:
    """Locate native toolchain executable atomically using a sentinel-guarded LRU cache."""  # ---- 1
    cached = TOOL_PATH_CACHE.get(tool_name, _CACHE_MISS)
    if cached is not _CACHE_MISS:
        return cached
    chosen: str | None = None
    if sys.platform == "darwin" and tool_name in ("objdump", "nm", "addr2line"):
        clt_tool_path = Path(f"/Library/Developer/CommandLineTools/usr/bin/{tool_name}")
        if clt_tool_path.is_file() and os.access(str(clt_tool_path), os.X_OK):
            chosen = str(clt_tool_path)
    if chosen is None:
        chosen = shutil.which(tool_name)
    TOOL_PATH_CACHE.put(tool_name, chosen)
    return chosen


# ======== 노트 ========
# 1 센티넬 기반 원자적 LRU 캐시 조회
#   설명: 기존 `if tool_name in TOOL_PATH_CACHE: return TOOL_PATH_CACHE.get(tool_name)` 패턴은
#   동시 퇴출 시 None 오반환 레이스가 있어 `_CACHE_MISS` 센티넬 단일 조회로 원자화한다.
#   개념: 데이터 중심 어플리케이션 설계(동시성 안전), Effective Python
