# ---
# title: kray.symbolicator.perf_map
# description: Linux /tmp/perf-<pid>.map 안전 파서·컨테이너 NSpid 경로 해석·동적 핫리로드 심볼리케이터
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] Java(HotSpot JVM)·Python(CPython 3.12+)·Node.js(V8) JIT 및 인터프리터 꼬리 사용자 스택
#   주소를 추가 에이전트 없이 Linux 표준 /tmp/perf-<pid>.map으로 해석하되, 심볼릭 링크 공격(CWE-59),
#   제어 문자 주입(CWE-117), 동시 쓰기 불완전 줄, 컨테이너 PID 네임스페이스(NSpid), PID 재사용
#   오래된 맵 파일을 안전하게 방어한다. 참고: Linux tools/perf/Documentation/jit-interface.txt,
#   ADR-02 Phase 1, proc_pid_status(5).
# [동작] 입력: perf-map 파일 경로 또는 호스트 PID 및 사용자 공간 명령어 포인터(IP) -> 처리:
#   O_NOFOLLOW·S_ISREG·UID·크기 상한·mtime 검증, 불완전 말미 줄 제외 파싱, 정렬 이진 탐색 ->
#   출력: 정제된 심볼 문자열 또는 None.
# [확인] tests/test_phase1_mn_and_stack.py(T0-02..T0-05, T0-08, T0-09) 및 arch-fitness 검증.
# [한계] perf-map에 없는 네이티브 프레임은 /proc/<pid>/maps 및 ELF 심볼리케이터로 위임해야 한다.

"""Secure Linux /tmp/perf-<pid>.map parser, NSpid path resolver, and hot-reload cache."""

from __future__ import annotations

import bisect
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "PERF_MAP_MAX_ENTRIES",
    "PERF_MAP_MAX_FILE_BYTES",
    "PerfMapEntry",
    "PerfMapResolver",
    "load_perf_map_file",
    "lookup_perf_map_entries",
    "parse_nspid_from_status",
    "parse_perf_map_bytes",
    "resolve_perf_map_candidates",
    "sanitize_perf_symbol",
]

PERF_MAP_MAX_FILE_BYTES = 16 * 1024 * 1024
PERF_MAP_MAX_ENTRIES = 262_144
_UINT64_MAX = (1 << 64) - 1
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_OVERLAP_SCAN_WINDOW = 64


@dataclass(frozen=True)
class PerfMapEntry:
    """Single validated address range parsed from a Linux perf JIT symbol map."""

    start_addr: int
    end_addr: int
    symbol: str
    sequence: int


def sanitize_perf_symbol(raw_symbol: str) -> str:
    """Strip ANSI CSI/OSC escapes and C0/C1 control characters (CWE-117 guard)."""  # ---- 1
    without_ansi = _ANSI_ESCAPE_RE.sub("", raw_symbol)
    cleaned_chars = [
        char
        for char in without_ansi
        if not (ord(char) < 0x20 or ord(char) == 0x7F or 0x80 <= ord(char) <= 0x9F)
    ]
    return "".join(cleaned_chars).rstrip(" ")


def parse_nspid_from_status(status_text: str) -> int | None:
    """Extract the innermost namespace PID from Linux /proc/<pid>/status NSpid line."""
    for raw_line in status_text.splitlines():
        if not raw_line.startswith("NSpid:"):
            continue
        tokens = raw_line[len("NSpid:") :].split()
        parsed_pids: list[int] = []
        for token in tokens:
            if not token.isdigit():
                return None
            pid_val = int(token)
            if pid_val <= 0:
                return None
            parsed_pids.append(pid_val)
        return parsed_pids[-1] if parsed_pids else None
    return None


def resolve_perf_map_candidates(
    host_pid: int,
    *,
    status_text: str | None = None,
    proc_root: str = "/proc",
    tmp_root: str = "/tmp",
) -> tuple[str, ...]:
    """Return ordered perf-map path candidates prioritizing container rootfs when NSpid differs."""
    if host_pid <= 0:
        return ()
    effective_status = status_text
    if effective_status is None:
        status_file = Path(proc_root) / str(host_pid) / "status"
        try:
            effective_status = status_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            effective_status = ""

    ns_pid = parse_nspid_from_status(effective_status)
    host_candidate = f"{tmp_root.rstrip('/')}/perf-{host_pid}.map"
    if ns_pid is not None and ns_pid != host_pid:
        ns_candidate = f"{proc_root.rstrip('/')}/{host_pid}/root/tmp/perf-{ns_pid}.map"
        return (ns_candidate, host_candidate)
    return (host_candidate,)


def _parse_hex_u64(token: str) -> int | None:
    cleaned = token[2:] if token.startswith(("0x", "0X")) else token
    if not cleaned:
        return None
    try:
        value = int(cleaned, 16)
    except ValueError:
        return None
    if value < 0 or value > _UINT64_MAX:
        return None
    return value


def _parse_single_perf_line(raw_line: str, sequence: int) -> PerfMapEntry | None:
    stripped = raw_line.rstrip("\r ")
    parts = stripped.split(None, 2)
    if len(parts) < 3:
        return None
    start_addr = _parse_hex_u64(parts[0])
    size_bytes = _parse_hex_u64(parts[1])
    if start_addr is None or size_bytes is None or size_bytes == 0:
        return None
    if start_addr > _UINT64_MAX - size_bytes:
        return None
    symbol = sanitize_perf_symbol(parts[2].lstrip(" \t"))
    if not symbol:
        return None
    return PerfMapEntry(
        start_addr=start_addr,
        end_addr=start_addr + size_bytes,
        symbol=symbol,
        sequence=sequence,
    )


def parse_perf_map_bytes(
    raw_bytes: bytes,
    *,
    max_entries: int = PERF_MAP_MAX_ENTRIES,
) -> list[PerfMapEntry]:
    """Parse complete newline-terminated perf-map lines, ignoring partial trailing writes."""  # ---- 2
    entries: list[PerfMapEntry] = []
    sequence = 1
    offset = 0
    total_len = len(raw_bytes)
    while offset < total_len and len(entries) < max_entries:
        newline_idx = raw_bytes.find(b"\n", offset)
        if newline_idx == -1:
            break
        line_text = raw_bytes[offset:newline_idx].decode("utf-8", errors="replace")
        offset = newline_idx + 1
        parsed = _parse_single_perf_line(line_text, sequence)
        if parsed is not None:
            entries.append(parsed)
            sequence += 1
    entries.sort(key=lambda item: (item.start_addr, -item.sequence))
    return entries


def _open_and_validate_perf_file(
    path: Path,
    *,
    expected_uid: int | None,
    proc_start_ns: int,
    max_bytes: int,
) -> tuple[int, os.stat_result] | None:
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        file_descriptor = os.open(str(path), open_flags)
    except OSError:
        return None
    try:
        file_stat = os.fstat(file_descriptor)
    except OSError:
        os.close(file_descriptor)
        return None

    is_regular = stat.S_ISREG(file_stat.st_mode)
    uid_allowed = expected_uid is None or file_stat.st_uid in (expected_uid, 0)
    size_allowed = 0 <= file_stat.st_size <= max_bytes
    mtime_fresh = proc_start_ns <= 0 or file_stat.st_mtime_ns >= proc_start_ns
    if not (is_regular and uid_allowed and size_allowed and mtime_fresh):
        os.close(file_descriptor)
        return None
    return file_descriptor, file_stat


def _read_all_fd(file_descriptor: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total_read = 0
    while total_read < max_bytes:
        chunk = os.read(file_descriptor, min(65536, max_bytes - total_read))
        if not chunk:
            break
        chunks.append(chunk)
        total_read += len(chunk)
    return b"".join(chunks)


def load_perf_map_file(
    path: str | Path,
    *,
    expected_uid: int | None = None,
    proc_start_ns: int = 0,
    max_bytes: int = PERF_MAP_MAX_FILE_BYTES,
    max_entries: int = PERF_MAP_MAX_ENTRIES,
) -> tuple[PerfMapEntry, ...]:
    """Safely open, validate, and parse a perf-<pid>.map file (rejecting symlinks/stale maps)."""
    opened = _open_and_validate_perf_file(
        Path(path),
        expected_uid=expected_uid,
        proc_start_ns=proc_start_ns,
        max_bytes=max_bytes,
    )
    if opened is None:
        return ()
    file_descriptor, _ = opened
    try:
        raw_bytes = _read_all_fd(file_descriptor, max_bytes)
    finally:
        os.close(file_descriptor)
    return tuple(parse_perf_map_bytes(raw_bytes, max_entries=max_entries))


def lookup_perf_map_entries(
    entries: Sequence[PerfMapEntry],
    instruction_pointer: int,
    *,
    starts: Sequence[int] | None = None,
) -> str | None:
    """Resolve instruction_pointer via binary search; latest overlapping entry wins."""
    if not entries:
        return None
    start_index = starts if starts is not None else [item.start_addr for item in entries]
    upper_idx = bisect.bisect_right(start_index, instruction_pointer)
    if upper_idx == 0:
        return None
    floor_idx = max(0, upper_idx - _OVERLAP_SCAN_WINDOW)
    best_entry: PerfMapEntry | None = None
    for idx in range(upper_idx - 1, floor_idx - 1, -1):
        candidate = entries[idx]
        if candidate.start_addr <= instruction_pointer < candidate.end_addr and (
            best_entry is None or candidate.sequence > best_entry.sequence
        ):
            best_entry = candidate
    return best_entry.symbol if best_entry is not None else None


class PerfMapResolver:
    """Hot-reloading perf-map symbol resolver caching (st_ino, st_size, st_mtime_ns)."""

    def __init__(
        self,
        *,
        max_bytes: int = PERF_MAP_MAX_FILE_BYTES,
        max_entries: int = PERF_MAP_MAX_ENTRIES,
    ) -> None:
        self._max_bytes = max_bytes
        self._max_entries = max_entries
        self._path: Path | None = None
        self._inode: int = -1
        self._size_bytes: int = -1
        self._mtime_ns: int = -1
        self._entries: tuple[PerfMapEntry, ...] = ()
        self._starts: tuple[int, ...] = ()

    @property
    def entry_count(self) -> int:
        """Return number of currently cached perf-map symbol entries."""
        return len(self._entries)

    def load(
        self,
        path: str | Path,
        *,
        expected_uid: int | None = None,
        proc_start_ns: int = 0,
    ) -> bool:
        """Load or hot-reload perf-map file if inode, size, or mtime changed."""
        target_path = Path(path)
        opened = _open_and_validate_perf_file(
            target_path,
            expected_uid=expected_uid,
            proc_start_ns=proc_start_ns,
            max_bytes=self._max_bytes,
        )
        if opened is None:
            return False
        file_descriptor, file_stat = opened
        try:
            cache_hit = (
                self._path == target_path
                and self._inode == file_stat.st_ino
                and self._size_bytes == file_stat.st_size
                and self._mtime_ns == file_stat.st_mtime_ns
            )
            if cache_hit:
                return True
            raw_bytes = _read_all_fd(file_descriptor, self._max_bytes)
        finally:
            os.close(file_descriptor)

        parsed = tuple(parse_perf_map_bytes(raw_bytes, max_entries=self._max_entries))
        self._path = target_path
        self._inode = file_stat.st_ino
        self._size_bytes = file_stat.st_size
        self._mtime_ns = file_stat.st_mtime_ns
        self._entries = parsed
        self._starts = tuple(entry.start_addr for entry in parsed)
        return True

    def reload_if_changed(
        self,
        *,
        expected_uid: int | None = None,
        proc_start_ns: int = 0,
    ) -> bool:
        """Re-check the bound perf-map path and refresh entries when modified."""
        if self._path is None:
            return False
        return self.load(self._path, expected_uid=expected_uid, proc_start_ns=proc_start_ns)

    def lookup_ip(self, instruction_pointer: int) -> str | None:
        """Resolve an instruction pointer against the currently cached perf-map entries."""
        return lookup_perf_map_entries(self._entries, instruction_pointer, starts=self._starts)


# ======== 노트 ========
# 1 CWE-117 로그/터미널 제어 문자 정제
#   설명: ANSI CSI/OSC 시퀀스와 C0/C1 제어 바이트를 제거해 악성 JIT 심볼의 터미널 인젝션을 차단한다.
#   개념: OWASP ASVS v5.0 · CWE-117 · ADR-02 T0-05
# 2 동시 JIT append 시 불완전 말미 줄 무시
#   설명: 개행(\n)으로 끝나지 않은 마지막 조각은 파싱하지 않아 쓰기 경합 중 인덱스 오염을 방지한다.
#   개념: Linux tools/perf/Documentation/jit-interface.txt · ADR-02 T0-08
