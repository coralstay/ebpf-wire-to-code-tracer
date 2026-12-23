# ---
# title: kray.transport.cache_store
# description: 범용 상한 LRU 인메모리 캐시·공용 0o700 소유자 검증 디렉터리·원자적 디스크 I/O 어댑터
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 cache_store.py에 9종 도메인 전역 캐시·ELF 매직 판별·objdump 탐색·중복 CACHE_LOCK이
#   혼재했고, 0o700 비심볼릭 디렉터리 검증 로직이 cli_policy/ssh_transport/cache_store/state_store에
#   복제되어 get_disk_cache_dir에서 chmod 후 lstat 재검증이 누락되는 드리프트가 발생했다.
#   또한 예측 가능한 임시 파일명, umask 0o022 노출(0o644/0o755), 조상 심볼릭 링크 탈출, 경로 기반
#   chmod/read_text의 CWE-367 TOCTOU 및 NUL 바이트 미처리 ValueError 크래시를 dirfd+O_NOFOLLOW+CSPRNG로
#   근본 차단한다.
#   참고: 만들면서 배우는 클린아키텍처(Dependency Rule), 클린 소프트웨어(SRP/SDP/DIP),
#   데이터 중심 어플리케이션 설계(원자 쓰기), OWASP ASVS v5.0 V5.2.5/V5.3.2,
#   CWE-22/CWE-59/CWE-367/CWE-377/CWE-732, 굳코드 배드코드, Code Complete 2(방어적 I/O).
# [동작] 입력: 캐시 키/값 또는 파일/디렉터리 경로 → 처리: 내부 RLock 보호 BoundedLruCache,
#   dirfd+O_NOFOLLOW 조상 검증 및 fchmod(0o700)/fstat 기반 ensure_private_dir/is_verified_private_dir,
#   CSPRNG+O_EXCL+O_NOFOLLOW+0o600+fsync+os.replace 원자 저장, O_NOFOLLOW+fstat+크기 상한 읽기 →
#   출력: 상한 내 캐시 결과·검증된 경로·파일 지문.
# [확인] test_unit_transport_and_sla.py, test_advanced_quality.py(ST-04/FI-04/CT-03/Round 5 보안 회귀) 통과.
# [한계] macOS는 os.replace의 dir_fd를 지원하지 않으므로 부모 inode(st_dev/st_ino) 일치 재검증 후 os.replace를 수행한다.

"""Generic bounded thread-safe LRU cache, private-dir verifier, and atomic disk I/O."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any, Generic, TypeVar, overload

__all__ = [
    "BoundedLruCache",
    "atomic_write_text",
    "cache_digest",
    "compute_file_fingerprint",
    "ensure_private_dir",
    "get_disk_cache_dir",
    "has_symlink_in_path",
    "is_verified_private_dir",
    "read_safe_cache_text",
    "read_safe_text_file",
]

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_MAX_CACHE_READ_BYTES = 8 * 1024 * 1024

KeyT = TypeVar("KeyT")
ValueT = TypeVar("ValueT")
DefaultT = TypeVar("DefaultT")


class BoundedLruCache(Generic[KeyT, ValueT]):
    """Thread-safe bounded LRU cache backed by OrderedDict (EC-21 memory cap)."""  # ---- 1

    def __init__(self, max_entries: int = 256) -> None:
        """Initialize an empty bounded LRU cache with at least one entry slot."""
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max_entries = int(max_entries)
        self._store: OrderedDict[KeyT, ValueT] = OrderedDict()
        self._lock = threading.RLock()

    @property
    def max_entries(self) -> int:
        """Return the configured maximum number of cached entries."""
        return self._max_entries

    @overload
    def get(self, key: KeyT) -> ValueT | None: ...

    @overload
    def get(self, key: KeyT, default: DefaultT) -> ValueT | DefaultT: ...

    def get(self, key: KeyT, default: DefaultT | None = None) -> ValueT | DefaultT | None:
        """Return the cached value for key and mark it recently used, or default if absent."""
        with self._lock:
            if key not in self._store:
                return default
            self._store.move_to_end(key)
            return self._store[key]

    def put(self, key: KeyT, value: ValueT) -> None:
        """Insert or update key and evict the least-recently-used entries beyond max_entries."""
        with self._lock:
            self._store[key] = value
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def clear(self) -> None:
        """Remove all cached entries under the internal lock."""
        with self._lock:
            self._store.clear()

    def __contains__(self, key: object) -> bool:
        """Return True when key is currently present in the cache."""
        with self._lock:
            return key in self._store

    def __len__(self) -> int:
        """Return the current number of cached entries."""
        with self._lock:
            return len(self._store)

    def __getitem__(self, key: KeyT) -> ValueT:
        """Return the cached value for key and promote it as most-recently used."""
        with self._lock:
            cached_value = self._store[key]
            self._store.move_to_end(key)
            return cached_value

    def __setitem__(self, key: KeyT, value: ValueT) -> None:
        """Store value under key using LRU eviction semantics."""
        self.put(key, value)


def _has_invalid_path_str(raw: str) -> bool:
    return not raw or "\x00" in raw


def _normalize_darwin_root_alias(parts: tuple[str, ...]) -> tuple[str, ...]:
    if sys.platform != "darwin" or len(parts) < 2 or parts[0] != "/" or parts[1] not in ("var", "tmp"):
        return parts
    root_alias = f"/{parts[1]}"
    try:
        alias_stat = os.lstat(root_alias)
        if (
            stat.S_ISLNK(alias_stat.st_mode)
            and alias_stat.st_uid == 0
            and os.readlink(root_alias) == f"private/{parts[1]}"
        ):
            return ("/", "private", *parts[1:])
    except OSError:
        return parts
    return parts


def _normalized_abs_path(path: Path) -> Path | None:
    raw = str(path)
    if _has_invalid_path_str(raw) or ".." in path.parts:
        return None
    abs_path = path if path.is_absolute() else (Path.cwd() / path)
    normalized = _normalize_darwin_root_alias(abs_path.parts)
    if ".." in normalized:
        return None
    return Path(*normalized)


def _verify_no_symlink_ancestors(norm_path: Path, *, allow_missing_tail: bool) -> bool:
    cur = Path("/")
    parts = norm_path.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            return allow_missing_tail
        if stat.S_ISLNK(st.st_mode):
            return False
        if idx + 1 < len(parts) and not stat.S_ISDIR(st.st_mode):
            return False
    return True


def _ensure_dir_segment(cur: Path, owner_uid: int) -> bool:
    try:
        st = os.lstat(str(cur))
        return not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode)
    except FileNotFoundError:
        pass
    try:
        os.mkdir(str(cur), 0o700)
    except FileExistsError:
        pass
    fd = os.open(str(cur), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner_uid:
            return False
        os.fchmod(fd, 0o700)
        return True
    finally:
        os.close(fd)


def _create_missing_private_dirs(norm_path: Path, owner_uid: int) -> bool:
    cur = Path("/")
    for part in norm_path.parts[1:]:
        cur = cur / part
        if not _ensure_dir_segment(cur, owner_uid):
            return False
    return True


_MAX_DISK_CACHE_FILES = 256
_MAX_DISK_CACHE_TOTAL_BYTES = 64 * 1024 * 1024


def _step_open_dir_chain(cur_fd: int | None, cur_path: Path, part: str) -> tuple[int | None, bool]:
    """Advance one segment with openat(O_DIRECTORY|O_NOFOLLOW), stepping past unreadable root dirs."""
    if cur_fd is not None:
        try:
            next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            return next_fd, True
        except PermissionError:
            os.close(cur_fd)
            cur_fd = None
    st = os.lstat(str(cur_path))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return None, False
    try:
        return os.open(str(cur_path), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW), True
    except PermissionError:
        return None, True


def _open_dir_chain_nofollow(norm_path: Path) -> int | None:
    """Walk each path segment with O_DIRECTORY | O_NOFOLLOW and verify leaf inode identity."""
    cur_fd: int | None = None
    try:
        cur_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY)
    except PermissionError:
        cur_fd = None
    except OSError:
        return None
    cur_path = Path("/")
    try:
        for part in norm_path.parts[1:]:
            cur_path = cur_path / part
            cur_fd, ok = _step_open_dir_chain(cur_fd, cur_path, part)
            if not ok:
                return None
        if cur_fd is None:
            return None
        if not _verify_no_symlink_ancestors(norm_path, allow_missing_tail=False):
            os.close(cur_fd)
            return None
        return cur_fd
    except (OSError, ValueError):
        if cur_fd is not None:
            os.close(cur_fd)
        return None


def _open_dir_nofollow(
    path: Path,
    *,
    create_missing: bool = False,
    owner_uid: int | None = None,
) -> tuple[int, Path] | None:
    norm_path = _normalized_abs_path(path)
    if norm_path is None:
        return None
    eff_uid = os.geteuid() if owner_uid is None else owner_uid
    try:
        if create_missing and not _create_missing_private_dirs(norm_path, eff_uid):
            return None
        dir_fd = _open_dir_chain_nofollow(norm_path)
        if dir_fd is None:
            return None
        return (dir_fd, norm_path)
    except (OSError, ValueError):
        return None


def has_symlink_in_path(path: Path) -> bool:
    """Return True if path or any existing ancestor is a symlink or contains NUL/'..'."""
    norm_path = _normalized_abs_path(path)
    if norm_path is None:
        return True
    try:
        return not _verify_no_symlink_ancestors(norm_path, allow_missing_tail=True)
    except (OSError, ValueError):
        return True


def is_verified_private_dir(path: Path, expected_uid: int | None = None) -> bool:
    """Return True iff path and all ancestors are non-symlink and leaf is uid-owned 0o700 dir."""  # ---- 2
    owner_uid = os.geteuid() if expected_uid is None else expected_uid
    opened = _open_dir_nofollow(path, create_missing=False)
    if opened is None:
        return False
    dir_fd, _ = opened
    try:
        stat_result = os.fstat(dir_fd)
        return (
            stat.S_ISDIR(stat_result.st_mode)
            and stat_result.st_uid == owner_uid
            and stat.S_IMODE(stat_result.st_mode) == 0o700
        )
    except OSError:
        return False
    finally:
        os.close(dir_fd)


def ensure_private_dir(path: Path, expected_uid: int | None = None) -> bool:
    """Create or tighten a 0o700 owner-verified non-symlink directory via dirfd+fchmod+fstat."""
    owner_uid = os.geteuid() if expected_uid is None else expected_uid
    opened = _open_dir_nofollow(path, create_missing=True, owner_uid=owner_uid)
    if opened is None:
        return False
    dir_fd, _ = opened
    try:
        stat_result = os.fstat(dir_fd)
        if not stat.S_ISDIR(stat_result.st_mode) or stat_result.st_uid != owner_uid:
            return False
        os.fchmod(dir_fd, 0o700)
        verified = os.fstat(dir_fd)
        return (
            stat.S_ISDIR(verified.st_mode)
            and verified.st_uid == owner_uid
            and stat.S_IMODE(verified.st_mode) == 0o700
        )
    except (OSError, ValueError):
        return False
    finally:
        os.close(dir_fd)


def get_disk_cache_dir(base_dir: Path | None = None) -> Path | None:
    """Return a 0o700 owner-verified non-symlink disk cache directory (CWE-367 / EC-21)."""
    root = base_dir if base_dir is not None else Path(tempfile.gettempdir())
    if _has_invalid_path_str(str(root)):
        return None
    cache_dir = root / f"kray_cache_uid{os.geteuid()}"
    return cache_dir if ensure_private_dir(cache_dir) else None


def _is_forbidden_dest_entry(parent_fd: int, name: str) -> bool:
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode)


def _write_temp_in_dirfd(parent_fd: int, tmp_name: str, text: str, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
    fd = os.open(tmp_name, flags, mode, dir_fd=parent_fd)
    try:
        os.fchmod(fd, mode)
    except OSError:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def _replace_in_dirfd(parent_fd: int, parent_path: Path, tmp_name: str, dest_name: str) -> None:
    if _is_forbidden_dest_entry(parent_fd, dest_name):
        raise OSError(f"Refusing to overwrite symlink or directory: {dest_name}")
    if os.replace in os.supports_dir_fd:
        os.replace(tmp_name, dest_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        return
    fd_stat = os.fstat(parent_fd)
    path_stat = os.stat(str(parent_path))
    if (path_stat.st_dev, path_stat.st_ino) != (fd_stat.st_dev, fd_stat.st_ino):
        raise OSError("Parent directory changed during atomic write")
    os.replace(str(parent_path / tmp_name), str(parent_path / dest_name))


def _unlink_in_dirfd(parent_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=parent_fd)
    except OSError:
        pass


def _collect_disk_cache_entries(cache_dir: Path) -> tuple[list[tuple[int, int, Path]], int]:
    entries: list[tuple[int, int, Path]] = []
    total_bytes = 0
    for child in cache_dir.iterdir():
        if child.name.startswith(".") or child.is_symlink():
            continue
        try:
            st = child.stat()
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            entries.append((int(st.st_mtime_ns), int(st.st_size), child))
            total_bytes += int(st.st_size)
    return entries, total_bytes


def _prune_disk_cache_dir(cache_dir: Path) -> None:
    """Enforce bounded file count and total byte budget inside kray_cache_uid* directories."""
    if not cache_dir.name.startswith("kray_cache_uid"):
        return
    try:
        entries, total_bytes = _collect_disk_cache_entries(cache_dir)
        if len(entries) <= _MAX_DISK_CACHE_FILES and total_bytes <= _MAX_DISK_CACHE_TOTAL_BYTES:
            return
        entries.sort(key=lambda item: item[0])
        remaining = len(entries)
        for _mtime, size, path in entries:
            if remaining <= _MAX_DISK_CACHE_FILES and total_bytes <= _MAX_DISK_CACHE_TOTAL_BYTES:
                break
            try:
                path.unlink()
                remaining -= 1
                total_bytes -= size
            except OSError:
                pass
    except OSError:
        pass


def atomic_write_text(
    dest: Path,
    text: str,
    *,
    mode: int = 0o600,
    max_bytes: int | None = None,
) -> bool:
    """Atomically write UTF-8 text via CSPRNG O_EXCL|O_NOFOLLOW temp (0o600) + fsync + replace."""
    if _has_invalid_path_str(str(dest)) or dest.name in ("", ".", ".."):
        return False
    if max_bytes is not None and len(text.encode("utf-8")) > max_bytes:
        return False
    opened = _open_dir_nofollow(dest.parent, create_missing=False)
    if opened is None:
        return False
    parent_fd, norm_parent = opened
    tmp_name = f".{dest.name}.{secrets.token_hex(12)}.tmp"
    try:
        if _is_forbidden_dest_entry(parent_fd, dest.name):
            return False
        _write_temp_in_dirfd(parent_fd, tmp_name, text, mode)
        _replace_in_dirfd(parent_fd, norm_parent, tmp_name, dest.name)
        _prune_disk_cache_dir(norm_parent)
        return True
    except (OSError, ValueError):
        _unlink_in_dirfd(parent_fd, tmp_name)
        return False
    finally:
        os.close(parent_fd)


def _unlink_quietly(path: Path) -> None:
    try:
        if not _has_invalid_path_str(str(path)) and path.exists():
            path.unlink()
    except (OSError, ValueError):
        pass


def read_safe_text_file(
    file_path: Path,
    *,
    max_bytes: int = _MAX_CACHE_READ_BYTES,
    check_owner: bool = False,
    errors: str = "strict",
) -> str | None:
    """Read a regular non-symlink file via dirfd + O_NOFOLLOW + fstat + byte cap."""
    if _has_invalid_path_str(str(file_path)) or file_path.name in ("", ".", ".."):
        return None
    opened = _open_dir_nofollow(file_path.parent, create_missing=False)
    if opened is None:
        return None
    parent_fd, _ = opened
    try:
        open_flags = os.O_RDONLY | _O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(file_path.name, open_flags, dir_fd=parent_fd)
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            if check_owner and st.st_uid != os.geteuid():
                return None
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return raw.decode("utf-8", errors=errors)
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    finally:
        os.close(parent_fd)


def read_safe_cache_text(cache_file: Path, *, max_bytes: int = _MAX_CACHE_READ_BYTES) -> str | None:
    """Read an owner-verified regular non-symlink disk cache file with size cap."""
    return read_safe_text_file(cache_file, max_bytes=max_bytes, check_owner=True, errors="strict")


def compute_file_fingerprint(path: Path) -> tuple[str, int, int] | None:
    """Compute (resolved_path, mtime_ns, size_bytes) fingerprint for cache invalidation."""  # ---- 3
    if _has_invalid_path_str(str(path)):
        return None
    try:
        stat_result = path.stat()
        return (str(path.resolve()), int(stat_result.st_mtime_ns), int(stat_result.st_size))
    except (OSError, ValueError):
        return None


def cache_digest(parts: tuple[Any, ...]) -> str:
    """Return a deterministic 32-hex SHA-256 cache key digest."""
    raw_bytes = json.dumps(list(parts), separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw_bytes).hexdigest()[:32]


# ======== 노트 ========
# 1 상한 LRU 인메모리 캐시
#   설명: 장기 가동 REST/MCP 서버의 무제한 메모리 누수(EC-21)를 막기 위해 내부 RLock 기반 Bounded LRU를 제공하고 PEP 484 @overload로 ValueT 타입 안전성을 보존한다.
#   관련: kray/symbolicator/toolchain.py, test_advanced_quality.py
#   개념: 데이터 중심 어플리케이션 설계(Bounded State), PEP 484
# 2 CWE-367 TOCTOU 방어 공용 0o700 디렉터리 검증 SSOT
#   설명: XdgResolver·ssh_transport·get_disk_cache_dir·state_store가 중복 구현하던 lstat/S_ISLNK/UID/0o700 검증을 단일 함수로 통합하고 chmod 이후 lstat 재검증을 강제한다.
#   관련: kray/transport/ssh_transport.py, kray/transport/cli_policy.py, test_advanced_quality.py
#   개념: CWE-367, 리팩터링 2판(Duplicated Code 제거)
# 3 파일 지문 함수
#   설명: (절대경로, mtime_ns, 크기) 튜플로 캐시 무효화 키를 생성한다.
#   관련: kray/symbolicator/elf_parser.py, kray/symbolicator/disassembler.py
#   개념: 읽기 쉬운 코드(Ch.3 오해 없는 이름)
