# ---
# title: kray.symbolicator.source_extractor
# description: C/C++ DWARF(nm+addr2line) 및 소스 파일 스캔 기반 코드 증거 추출기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 source_extractor.py는 L0 transport.cache_store의 도메인 캐시에 의존했고
#   extract_cpp_source_evidence(CC=19)가 FF-03 순환복잡도 상한(12)을 초과했다.
#   또한 신뢰할 수 없는 DWARF addr2line 경로를 루트·확장자·심볼릭링크·*.bak 검사 없이 읽어
#   임의 로컬 파일 노출(CWE-22/CWE-59) 및 비UTF-8 크래시가 발생했고, 미존재 심볼 쿼리마다
#   디스크 캐시 파일이 무제한 생성되었다(CWE-400).
#   참고: OWASP ASVS v5.0 V5.3, MITRE CWE-22/CWE-59/CWE-400, Neal Ford Fitness Functions(FF-03),
#   굳코드 배드코드, 리팩터링 2판, 만들면서 배우는 클린아키텍처.
# [동작] 입력: 바이너리 경로·심볼명·명시적 바이너리 여부 → 처리: 허용 루트·C/C++ 확장자·
#   *.bak/심볼릭링크 차단 및 O_NOFOLLOW+크기 상한+errors='replace' 안전 읽기, 미존재 폴백 쿼리의
#   디스크 캐시 쓰기 억제 → 출력: 파일·라인·스니펫 dict.
# [확인] test_unit_abi_proto_symbolicator.py, test_verification_suite.py, test_advanced_quality.py 통과.
# [한계] DWARF 디버그 심볼과 로컬 소스 파일이 모두 없는 경우 빈 스니펫(line=0)을 반환한다.

"""C/C++ source code evidence extractor using DWARF addr2line and direct source scanning."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from kray.abi.constants import ROOT_DIR
from kray.symbolicator.toolchain import (
    SOURCE_EVIDENCE_CACHE,
    is_elf_file,
    resolve_fast_tool,
)
from kray.transport.cache_store import (
    atomic_write_text,
    cache_digest,
    compute_file_fingerprint,
    get_disk_cache_dir,
    has_symlink_in_path,
    read_safe_cache_text,
    read_safe_text_file,
)

__all__ = ["extract_cpp_source_evidence"]

_ALLOWED_SOURCE_EXTS = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"})
_MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024


def _is_within_allowed_source_roots(resolved_path: Path, binary_path: Path) -> bool:
    allowed_roots = (ROOT_DIR.resolve(), binary_path.resolve().parent)
    for root in allowed_roots:
        try:
            resolved_path.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _is_allowed_source_file(candidate: Path, binary_path: Path) -> bool:
    raw = str(candidate)
    if not raw or "\x00" in raw or ".." in candidate.parts:
        return False
    lower_name = candidate.name.lower()
    if lower_name.endswith(".bak") or ".bak." in lower_name:
        return False
    if candidate.suffix.lower() not in _ALLOWED_SOURCE_EXTS:
        return False
    if has_symlink_in_path(candidate):
        return False
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    return _is_within_allowed_source_roots(resolved, binary_path) and resolved.is_file()


def _resolve_dwarf_location(binary_path: Path, symbol_name: str) -> tuple[Path | None, int | None]:
    nm_executable = resolve_fast_tool("nm")
    addr2line_executable = resolve_fast_tool("addr2line")
    if not is_elf_file(binary_path) or not nm_executable or not addr2line_executable:
        return None, None
    try:
        nm_output = subprocess.check_output(
            [nm_executable, "-C", "--", str(binary_path)],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=15.0,
        )
        sym_addr_hex = _find_nm_symbol_hex(nm_output, symbol_name)
        if not sym_addr_hex:
            return None, None
        addr2line_out = subprocess.check_output(
            [addr2line_executable, "-e", str(binary_path.resolve()), "--", sym_addr_hex],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=15.0,
        ).strip()
        if ":" in addr2line_out and not addr2line_out.startswith("??"):
            src_part, line_part = addr2line_out.rsplit(":", 1)
            line_digits = re.match(r"(\d+)", line_part)
            candidate_src = Path(src_part)
            if line_digits and _is_allowed_source_file(candidate_src, binary_path):
                return candidate_src, int(line_digits.group(1))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None, None


def _find_nm_symbol_hex(nm_output: str, symbol_name: str) -> str | None:
    for line in nm_output.splitlines():
        nm_symbol_match = re.match(r"^\s*([0-9a-fA-F]+)\s+[TtWw]\s+(.+)$", line)
        if not nm_symbol_match:
            continue
        func_base = nm_symbol_match.group(2).split("(")[0].split("[")[0].strip()
        if func_base == symbol_name or func_base.endswith(f"::{symbol_name}"):
            return "0x" + nm_symbol_match.group(1)
    return None


def _locate_symbol_in_source(lines: list[str], symbol_name: str) -> tuple[int, bool]:
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        if symbol_name in line and "(" in line and not stripped.endswith(";"):
            return line_no, True
    return 1, False


def _find_symbol_line_in_source(lines: list[str], symbol_name: str) -> int:
    return _locate_symbol_in_source(lines, symbol_name)[0]


def _read_cached_source_evidence(
    cache_key: tuple[Any, ...],
    cache_file: Path | None,
) -> dict[str, Any] | None:
    cached = SOURCE_EVIDENCE_CACHE.get(cache_key)
    if cached is not None or cache_file is None:
        return dict(cached) if cached is not None else None
    disk_raw = read_safe_cache_text(cache_file)
    if disk_raw is None:
        return None
    try:
        disk_src = json.loads(disk_raw)
    except ValueError:
        return None
    if isinstance(disk_src, dict):
        SOURCE_EVIDENCE_CACHE.put(cache_key, disk_src)
        return dict(disk_src)
    return None


def _is_repo_mock_server_binary(binary_path: Path) -> bool:
    try:
        return binary_path.resolve() == (ROOT_DIR / "mock_server").resolve()
    except OSError:
        return False


def _direct_source_candidates(binary_path: Path, *, explicit_binary: bool = False) -> list[Path]:
    candidates = [
        binary_path.with_suffix(".cpp"),
        binary_path.with_suffix(".cc"),
        binary_path.with_suffix(".c"),
        ROOT_DIR / f"{binary_path.name}.cpp",
    ]
    if binary_path.name == "mock_server" and (
        not explicit_binary or _is_repo_mock_server_binary(binary_path)
    ):
        candidates.append(ROOT_DIR / "tests" / "native" / "mock_server.cpp")
        candidates.append(ROOT_DIR / "mock_server.cpp")
    return candidates


def _resolve_source_path_and_line(
    binary_path: Path,
    symbol_name: str,
    direct_candidates: list[Path],
    has_binary_fp: bool,
    explicit_binary: bool,
) -> tuple[Path | None, int | None]:
    cpp_path, dwarf_line = (
        _resolve_dwarf_location(binary_path, symbol_name) if has_binary_fp else (None, None)
    )
    if cpp_path is None:
        cpp_path = next((path for path in direct_candidates if path.exists()), None)
    if cpp_path is None and not explicit_binary:
        native_mock = ROOT_DIR / "tests" / "native" / "mock_server.cpp"
        cpp_path = native_mock if native_mock.exists() else (ROOT_DIR / "mock_server.cpp")
    return cpp_path, dwarf_line


def _build_numbered_snippet(
    cpp_path: Path,
    symbol_name: str,
    dwarf_line: int | None,
) -> tuple[dict[str, Any], bool]:
    raw_text = read_safe_text_file(
        cpp_path,
        max_bytes=_MAX_SOURCE_FILE_BYTES,
        check_owner=False,
        errors="replace",
    )
    if raw_text is None:
        return {"file": str(cpp_path), "line": 0, "function": symbol_name, "snippet": ""}, False
    lines = raw_text.splitlines()
    if dwarf_line and 1 <= dwarf_line <= len(lines):
        target_line, matched = dwarf_line, True
    else:
        target_line, matched = _locate_symbol_in_source(lines, symbol_name)
    start_idx = max(0, target_line - 2)
    end_idx = min(len(lines), target_line + 18)
    snippet = "\n".join(
        f"{line_no:4d} | {lines[line_no - 1]}" for line_no in range(start_idx + 1, end_idx + 1)
    )
    return {"file": str(cpp_path), "line": target_line, "function": symbol_name, "snippet": snippet}, matched


def extract_cpp_source_evidence(
    binary_path: Path,
    symbol_name: str = "execute_storage_query",
    *,
    explicit_binary: bool = False,
) -> dict[str, Any]:
    """Extract confined C/C++ source path, line number, and snippet for symbol_name."""
    direct_candidates = _direct_source_candidates(binary_path, explicit_binary=explicit_binary)
    bin_fp = compute_file_fingerprint(binary_path)
    cand_fps = tuple(
        (str(path), compute_file_fingerprint(path)) for path in direct_candidates if path.exists()
    )
    cache_key: tuple[Any, ...] = ("src", bin_fp, cand_fps, symbol_name, explicit_binary)
    cache_dir = get_disk_cache_dir()
    cache_file = (cache_dir / f"src_{cache_digest(cache_key)}.json") if cache_dir else None
    cached_hit = _read_cached_source_evidence(cache_key, cache_file)
    if cached_hit is not None:
        return cached_hit

    cpp_path, dwarf_line = _resolve_source_path_and_line(
        binary_path, symbol_name, direct_candidates, bin_fp is not None, explicit_binary
    )
    if cpp_path is None or not _is_allowed_source_file(cpp_path, binary_path):
        empty_res = {"file": str(binary_path), "line": 0, "function": symbol_name, "snippet": ""}
        SOURCE_EVIDENCE_CACHE.put(cache_key, empty_res)
        return dict(empty_res)

    evidence, matched = _build_numbered_snippet(cpp_path, symbol_name, dwarf_line)
    SOURCE_EVIDENCE_CACHE.put(cache_key, evidence)
    if cache_file is not None and matched:
        atomic_write_text(cache_file, json.dumps(evidence))
    return dict(evidence)
