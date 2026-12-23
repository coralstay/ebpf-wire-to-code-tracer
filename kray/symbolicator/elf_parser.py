# ---
# title: kray.symbolicator.elf_parser
# description: ELF .text 섹션·.symtab/.dynsym(readelf/nm) 로컬 및 원격 SSH 배치 심볼 파서·오프셋 해석 SSOT
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 elf_parser.py는 L0 transport.cache_store의 ELF 캐시·중첩 위치 튜플에 결합되었고,
#   _parse_readelf_symbols(CC=15)가 FF-03 순환복잡도 상한을 초과했으며, 원격 작업 경로
#   ~/ebpf-wire-to-code-tracer를 하드코딩하고 remote_trace_ops.resolve_elf_hex_offset과
#   ELF 오프셋 해석을 중복 구현했다.
#   참고: 만들면서 배우는 클린아키텍처(Dependency Rule), Neal Ford Fitness Functions(FF-03/05),
#   리팩터링 2판(Replace Array with Object, Duplicated Code 제거), 소프트웨어 아키텍처 The Hard Parts,
#   POSIX.1-2024 XBD §12.2 Guideline 10, OWASP ASVS v5.0 V1, CWE-88.
# [동작] 입력: 바이너리 경로 또는 readelf/nm 텍스트 출력 → 처리: .text STT_FUNC 필터링,
#   dataclass(ElfSymbolSnapshot/RemoteElfInfo) 기반 로컬/원격 심볼 로드 및 ELF 파일 오프셋 계산 →
#   출력: 심볼 룩업 테이블, 함수 목록, 또는 16진수 파일 오프셋 문자열.
# [확인] test_unit_abi_proto_symbolicator.py(TestSymbolicatorAndElfParser) 및 test_advanced_quality.py(Round3 fail-fast cd) 통과.
# [한계] readelf/nm이 모두 미설치된 환경에서는 빈 심볼 테이블을 반환하고 Tier-3 오프셋으로 폴백한다.

"""ELF section/symbol table parser, offset resolver SSOT, and cached local/remote loader."""

from __future__ import annotations

import json
import re
import secrets
import shlex
import subprocess
from collections.abc import MutableMapping
from pathlib import Path

from kray.symbolicator.toolchain import (
    ELF_SEC_BASE_CACHE,
    ELF_SYM_CACHE,
    ElfSymbolEntry,
    ElfSymbolSnapshot,
    ElfTextFunction,
    RemoteElfInfo,
    is_elf_file,
    resolve_fast_tool,
)
from kray.transport.cache_store import (
    atomic_write_text,
    cache_digest,
    compute_file_fingerprint,
    get_disk_cache_dir,
    read_safe_cache_text,
)
from kray.transport.ssh_transport import build_remote_ssh_cmd, remote_cd_prefix

__all__ = [
    "extract_elf_section_base",
    "extract_text_section_info",
    "fetch_remote_elf_batch",
    "get_cached_elf_sec_base",
    "ingest_nm_output",
    "ingest_readelf_and_nm",
    "load_local_elf_binary",
    "resolve_elf_hex_offset",
]

_NON_CODE_NAMES = frozenset(
    ("data_start", "__data_start", "_edata", "_end", "__bss_start", "__TMC_END__")
)
_READELF_SYM_LINE_RE = re.compile(
    r"^\s*\d+:\s*([0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+|\d+)\s+(\S+)\s+\S+\s+\S+\s+(?:\[[^\]]+\]\s+)*(\S+)\s+(\S+)"
)
_NM_TEXT_SYM_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s+[Tt]\s+([A-Za-z_][A-Za-z0-9_:~<>\[\]]*)")
_LOCAL_TOOL_TIMEOUT_SEC = 15.0
_MAX_DISK_ELF_CACHE_BYTES = 8 * 1024 * 1024


def extract_text_section_info(readelf_sections_text: str) -> tuple[str | None, int, int, int]:
    """Return (section_index, sh_addr, sh_size, sec_base=sh_addr-sh_offset) for ELF .text."""
    for line in readelf_sections_text.splitlines():
        match = re.search(
            r"\[\s*(\d+)\]\s+\.text\s+PROGBITS\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",
            line,
        )
        if match:
            section_index = match.group(1)
            section_addr = int(match.group(2), 16)
            section_offset = int(match.group(3), 16)
            section_size = int(match.group(4), 16)
            sec_base = (section_addr - section_offset) if section_addr >= section_offset else 0
            return section_index, section_addr, section_size, sec_base
    return None, 0, 0, 0


def extract_elf_section_base(readelf_sections_text: str) -> int:
    """Compute ELF .text section base (sh_addr - sh_offset) from `readelf -SW` output."""
    _, _, _, sec_base = extract_text_section_info(readelf_sections_text)
    return sec_base


def get_cached_elf_sec_base(bin_path: Path) -> int:
    """Return cached ELF .text virtual-to-file base delta for bin_path."""
    fingerprint = compute_file_fingerprint(bin_path)
    if fingerprint is None or not is_elf_file(bin_path):
        return 0
    cached_base = ELF_SEC_BASE_CACHE.get(fingerprint)
    if cached_base is not None:
        return cached_base
    readelf_bin = resolve_fast_tool("readelf")
    sec_base = 0
    if readelf_bin:
        try:
            readelf_sections_text = subprocess.check_output(
                [readelf_bin, "-SW", "--", str(bin_path)],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=_LOCAL_TOOL_TIMEOUT_SEC,
            )
            sec_base = extract_elf_section_base(readelf_sections_text)
        except (OSError, subprocess.SubprocessError):
            sec_base = 0
    ELF_SEC_BASE_CACHE.put(fingerprint, sec_base)
    return sec_base


def _record_symbol_offsets(
    table: dict[tuple[str, int], str],
    mod_name: str,
    symbol_address: int,
    sec_base: int | None,
    symbol_label: str,
) -> None:
    table[(mod_name, symbol_address)] = symbol_label
    if sec_base is not None:
        if sec_base > 0 and symbol_address >= sec_base:
            table[(mod_name, symbol_address - sec_base)] = symbol_label
    elif symbol_address >= 0x400000:
        table[(mod_name, symbol_address - 0x400000)] = symbol_label


def _build_nm_demangled_map(nm_output_text: str) -> dict[int, str]:
    demangled_by_addr: dict[int, str] = {}
    for line in nm_output_text.splitlines():
        match = re.match(
            r"^\s*([0-9a-fA-F]+)\s+([A-Za-z])\s+([A-Za-z_][A-Za-z0-9_:~<>\[\]]*)", line
        )
        if match and match.group(2) in ("T", "t", "W", "w"):
            symbol_address = int(match.group(1), 16)
            sym_base = match.group(3).split("(")[0].split("[")[0].strip()
            demangled_by_addr.setdefault(symbol_address, sym_base)
    return demangled_by_addr


def _is_in_text_section(
    ndx: str,
    symbol_address: int,
    text_info: tuple[str | None, int, int, int],
) -> bool:
    text_ndx, text_addr, text_size, _ = text_info
    if text_ndx is None:
        return ndx not in ("UND", "ABS", "COM")
    if ndx != text_ndx:
        return False
    return text_size <= 0 or (text_addr <= symbol_address < text_addr + text_size)


def _parse_single_readelf_func(
    line: str,
    text_info: tuple[str | None, int, int, int],
) -> tuple[int, str, int] | None:
    match = _READELF_SYM_LINE_RE.match(line)
    if not match:
        return None
    symbol_address = int(match.group(1), 16)
    size_str, sym_type, ndx = match.group(2), match.group(3), match.group(4)
    raw_name = match.group(5).split("@")[0].strip()
    if sym_type != "FUNC" or symbol_address == 0 or not raw_name or raw_name in _NON_CODE_NAMES:
        return None
    if not _is_in_text_section(ndx, symbol_address, text_info):
        return None
    symbol_size = int(size_str, 16) if size_str.startswith("0x") else int(size_str)
    return symbol_address, raw_name, symbol_size


def _parse_readelf_symbols(
    table: dict[tuple[str, int], str],
    mod_name: str,
    readelf_symbols_text: str,
    nm_demangled: dict[int, str],
    text_info: tuple[str | None, int, int, int],
) -> list[tuple[str, int, str]]:
    text_ndx, _, _, raw_sec_base = text_info
    sec_base: int | None = raw_sec_base if text_ndx is not None else None
    text_section_funcs: list[tuple[str, int, str]] = []
    seen_names: set[str] = set()
    for line in readelf_symbols_text.splitlines():
        parsed = _parse_single_readelf_func(line, text_info)
        if parsed is None:
            continue
        symbol_address, raw_name, symbol_size = parsed
        demangled = nm_demangled.get(symbol_address, raw_name)
        _record_symbol_offsets(table, mod_name, symbol_address, sec_base, demangled)
        if raw_name not in seen_names:
            seen_names.add(raw_name)
            text_section_funcs.append((raw_name, symbol_size, demangled))
    return text_section_funcs


def ingest_readelf_and_nm(
    table: dict[tuple[str, int], str],
    mod_name: str,
    readelf_sections_text: str,
    readelf_symbols_text: str,
    nm_output_text: str,
) -> list[tuple[str, int, str]]:
    """Parse ELF .text STT_FUNC entries from readelf -sW with strict nm fallback."""
    text_info = extract_text_section_info(readelf_sections_text)
    text_ndx, text_addr, text_size, raw_sec_base = text_info
    sec_base: int | None = raw_sec_base if text_ndx is not None else None
    nm_demangled = _build_nm_demangled_map(nm_output_text)
    if readelf_symbols_text.strip():
        parsed = _parse_readelf_symbols(
            table, mod_name, readelf_symbols_text, nm_demangled, text_info
        )
        if parsed:
            return parsed

    text_section_funcs: list[tuple[str, int, str]] = []
    for line in nm_output_text.splitlines():
        match = _NM_TEXT_SYM_RE.match(line)
        if not match:
            continue
        symbol_address = int(match.group(1), 16)
        sym_base = match.group(2).split("(")[0].split("[")[0].strip()
        if sym_base in _NON_CODE_NAMES:
            continue
        if text_size > 0 and not (text_addr <= symbol_address < text_addr + text_size):
            continue
        _record_symbol_offsets(table, mod_name, symbol_address, sec_base, sym_base)
        text_section_funcs.append((sym_base, 32, sym_base))
    return text_section_funcs


def ingest_nm_output(
    table: dict[tuple[str, int], str],
    mod_name: str,
    nm_output_text: str,
    sec_base: int | None,
) -> None:
    """Ingest strict text symbols from nm output into lookup table."""
    for line in nm_output_text.splitlines():
        match = _NM_TEXT_SYM_RE.match(line)
        if not match:
            continue
        symbol_address = int(match.group(1), 16)
        sym_base = match.group(2).split("(")[0].split("[")[0].strip()
        if sym_base in _NON_CODE_NAMES:
            continue
        _record_symbol_offsets(table, mod_name, symbol_address, sec_base, sym_base)


def _compute_file_offset_from_nm_line(
    line: str,
    symbol_sub: str,
    sec_base: int | None,
) -> str | None:
    if symbol_sub not in line:
        return None
    parts = line.strip().split()
    if len(parts) < 3 or parts[1] not in ("T", "t", "W", "w"):
        return None
    if not all(ch in "0123456789abcdefABCDEF" for ch in parts[0]):
        return None
    symbol_vaddr = int(parts[0], 16)
    if sec_base is not None:
        if sec_base > 0 and symbol_vaddr >= sec_base:
            file_offset = symbol_vaddr - sec_base
        else:
            file_offset = symbol_vaddr
    elif symbol_vaddr >= 0x400000:
        file_offset = symbol_vaddr - 0x400000
    else:
        file_offset = symbol_vaddr
    return f"0x{file_offset:x}"


def resolve_elf_hex_offset(binary: str, symbol_sub: str, fallback_hex: str) -> str:
    """Resolve ELF file offset for a symbol via readelf/nm with fallback (single SSOT)."""  # ---- 1
    readelf_bin = resolve_fast_tool("readelf") or "readelf"
    nm_bin = resolve_fast_tool("nm") or "nm"
    try:
        section_result = subprocess.run(
            [readelf_bin, "-SW", "--", binary],
            capture_output=True,
            text=True,
            timeout=_LOCAL_TOOL_TIMEOUT_SEC,
            check=False,
        )
        text_ndx, _, _, parsed_base = extract_text_section_info(section_result.stdout)
        sec_base: int | None = parsed_base if text_ndx is not None else None
        nm_result = subprocess.run(
            [nm_bin, "-C", "--", binary],
            capture_output=True,
            text=True,
            timeout=_LOCAL_TOOL_TIMEOUT_SEC,
            check=False,
        )
        if nm_result.returncode != 0 or not nm_result.stdout.strip():
            nm_result = subprocess.run(
                [nm_bin, "-D", "--", binary],
                capture_output=True,
                text=True,
                timeout=_LOCAL_TOOL_TIMEOUT_SEC,
                check=False,
            )
        for line in nm_result.stdout.splitlines():
            resolved = _compute_file_offset_from_nm_line(line, symbol_sub, sec_base)
            if resolved is not None:
                return resolved
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return fallback_hex


def fetch_remote_elf_batch(
    remote_paths: list[str],
    remote_cache: MutableMapping[str, RemoteElfInfo],
    timeout: float = 20.0,
) -> None:
    """Fetch readelf + nm symbol tables for multiple remote binaries in one SSH round-trip."""
    missing = [remote_path for remote_path in remote_paths if remote_path not in remote_cache]
    if not missing:
        return
    nonce = secrets.token_hex(8)
    module_commands: list[str] = []
    for module_index, remote_path in enumerate(missing):
        quoted_remote_path = shlex.quote(remote_path)
        module_commands.append(
            f"echo '===KRAY_MOD_BEGIN_{nonce}:{module_index}==='; "
            f"if test -r {quoted_remote_path}; then "
            f"echo '===KRAY_EXISTS_{nonce}:1==='; "
            f"readelf -SW -- {quoted_remote_path} 2>/dev/null; "
            f"echo '===SYMS_SPLIT_{nonce}==='; "
            f"readelf -sW -- {quoted_remote_path} 2>/dev/null; "
            f"echo '===NM_SPLIT_{nonce}==='; "
            f"nm -C -- {quoted_remote_path} 2>/dev/null; "
            f"nm -D -C -- {quoted_remote_path} 2>/dev/null; "
            f"else echo '===KRAY_EXISTS_{nonce}:0==='; fi; "
            f"echo '===KRAY_MOD_END_{nonce}:{module_index}==='"
        )
    remote_script = f"{remote_cd_prefix()} && {{ {'; '.join(module_commands)}; }}"  # ---- 2
    remote_stdout = subprocess.check_output(
        build_remote_ssh_cmd(remote_script),
        text=True,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
    )
    _parse_remote_batch_chunks(missing, remote_stdout, remote_cache, nonce=nonce)


def _parse_remote_batch_chunks(
    missing: list[str],
    remote_stdout: str,
    remote_cache: MutableMapping[str, RemoteElfInfo],
    *,
    nonce: str = "",
) -> None:
    sfx = f"_{nonce}" if nonce else ""
    exists_tag = f"===KRAY_EXISTS{sfx}:1==="
    for module_index, remote_path in enumerate(missing):
        begin_marker = f"===KRAY_MOD_BEGIN{sfx}:{module_index}==="
        end_marker = f"===KRAY_MOD_END{sfx}:{module_index}==="
        if begin_marker not in remote_stdout or end_marker not in remote_stdout:
            continue
        chunk = remote_stdout.split(begin_marker, 1)[1].split(end_marker, 1)[0]
        if exists_tag not in chunk:
            remote_cache[remote_path] = RemoteElfInfo(exists=False, entries=(), text_functions=())
            continue
        body = chunk.split(exists_tag, 1)[1]
        readelf_sections_text, readelf_symbols_text, nm_text = _split_remote_sections(body, nonce=nonce)
        mod_name = Path(remote_path).name
        module_symbol_table: dict[tuple[str, int], str] = {}
        text_section_funcs = ingest_readelf_and_nm(
            module_symbol_table, mod_name, readelf_sections_text, readelf_symbols_text, nm_text
        )
        entries = tuple(ElfSymbolEntry(address=addr, symbol=sym) for (_, addr), sym in module_symbol_table.items())
        funcs = tuple(
            ElfTextFunction(raw_name=raw, size=size, demangled_name=dem)
            for raw, size, dem in text_section_funcs
        )
        remote_cache[remote_path] = RemoteElfInfo(exists=True, entries=entries, text_functions=funcs)


def _split_remote_sections(body: str, *, nonce: str = "") -> tuple[str, str, str]:
    sfx = f"_{nonce}" if nonce else ""
    syms_tag = f"===SYMS_SPLIT{sfx}==="
    nm_tag = f"===NM_SPLIT{sfx}==="
    if syms_tag in body:
        sec_out, rest = body.split(syms_tag, 1)
        if nm_tag in rest:
            sym_out, nm_text = rest.split(nm_tag, 1)
            return sec_out, sym_out, nm_text
        return sec_out, rest, ""
    if nm_tag in body:
        sec_out, nm_text = body.split(nm_tag, 1)
        return sec_out, "", nm_text
    return "", "", body


def _load_cached_elf_snapshot(
    fingerprint: tuple[str, int, int],
    cache_file: Path | None,
) -> ElfSymbolSnapshot | None:
    cached_snap = ELF_SYM_CACHE.get(fingerprint)
    if cached_snap is not None or cache_file is None:
        return cached_snap
    raw_text = read_safe_cache_text(cache_file)
    if raw_text is None:
        return None
    try:
        raw_dict = json.loads(raw_text)
        if isinstance(raw_dict, dict) and "entries" in raw_dict and "funcs" in raw_dict:
            snapshot = ElfSymbolSnapshot(
                entries=tuple(ElfSymbolEntry(int(addr), str(sym)) for addr, sym in raw_dict["entries"]),
                text_functions=tuple(
                    ElfTextFunction(str(raw), int(size), str(dem))
                    for raw, size, dem in raw_dict["funcs"]
                ),
            )
            ELF_SYM_CACHE.put(fingerprint, snapshot)
            return snapshot
    except (ValueError, TypeError):
        return None
    return None


def _apply_snapshot_to_tables(
    mod_name: str,
    snapshot: ElfSymbolSnapshot,
    table: dict[tuple[str, int], str],
    funcs_by_mod: dict[str, list[tuple[str, int, str]]],
) -> None:
    for entry in snapshot.entries:
        table[(mod_name, entry.address)] = entry.symbol
    funcs_by_mod[mod_name] = [func.as_legacy_tuple() for func in snapshot.text_functions]


def load_local_elf_binary(
    bin_file: Path,
    table: dict[tuple[str, int], str],
    funcs_by_mod: dict[str, list[tuple[str, int, str]]],
) -> None:
    """Load symbol entries & .text functions for one local binary with bounded disk/mem cache."""
    fingerprint = compute_file_fingerprint(bin_file)
    if fingerprint is None:
        return
    mod_name = bin_file.name
    cache_dir = get_disk_cache_dir()
    cache_file = (cache_dir / f"elfsym_{cache_digest(fingerprint)}.json") if cache_dir else None
    cached_snap = _load_cached_elf_snapshot(fingerprint, cache_file)
    if cached_snap is not None:
        _apply_snapshot_to_tables(mod_name, cached_snap, table, funcs_by_mod)
        return

    if not is_elf_file(bin_file):
        funcs_by_mod[mod_name] = []
        ELF_SYM_CACHE.put(fingerprint, ElfSymbolSnapshot(entries=(), text_functions=()))
        if cache_file is not None:
            atomic_write_text(cache_file, json.dumps({"entries": [], "funcs": []}))
        return

    readelf_sections_text, readelf_symbols_text, nm_text = _run_local_readelf_and_nm(bin_file)
    module_symbol_table: dict[tuple[str, int], str] = {}
    text_section_funcs = ingest_readelf_and_nm(
        module_symbol_table, mod_name, readelf_sections_text, readelf_symbols_text, nm_text
    )
    entries = tuple(ElfSymbolEntry(addr, sym) for (_, addr), sym in module_symbol_table.items())
    funcs = tuple(ElfTextFunction(raw, size, dem) for raw, size, dem in text_section_funcs)
    snapshot = ElfSymbolSnapshot(entries=entries, text_functions=funcs)
    _apply_snapshot_to_tables(mod_name, snapshot, table, funcs_by_mod)
    ELF_SYM_CACHE.put(fingerprint, snapshot)
    if cache_file is not None:
        raw_payload = {
            "entries": [[entry.address, entry.symbol] for entry in entries],
            "funcs": [[func.raw_name, func.size, func.demangled_name] for func in funcs],
        }
        atomic_write_text(cache_file, json.dumps(raw_payload), max_bytes=_MAX_DISK_ELF_CACHE_BYTES)


def _run_local_readelf_and_nm(bin_file: Path) -> tuple[str, str, str]:
    readelf_bin = resolve_fast_tool("readelf")
    nm_executable = resolve_fast_tool("nm")
    readelf_sections_text = ""
    readelf_symbols_text = ""
    if readelf_bin:
        try:
            readelf_sections_text = subprocess.check_output(
                [readelf_bin, "-SW", "--", str(bin_file)],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=_LOCAL_TOOL_TIMEOUT_SEC,
            )
            readelf_symbols_text = subprocess.check_output(
                [readelf_bin, "-sW", "--", str(bin_file)],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=_LOCAL_TOOL_TIMEOUT_SEC,
            )
        except (OSError, subprocess.SubprocessError):
            readelf_sections_text, readelf_symbols_text = "", ""

    nm_parts: list[str] = []
    if nm_executable:
        for nm_flags in (["-C"], ["-D", "-C"]):
            try:
                nm_parts.append(
                    subprocess.check_output(
                        [nm_executable, *nm_flags, "--", str(bin_file)],
                        text=True,
                        stderr=subprocess.DEVNULL,
                        timeout=_LOCAL_TOOL_TIMEOUT_SEC,
                    )
                )
            except (OSError, subprocess.SubprocessError):
                pass
    return readelf_sections_text, readelf_symbols_text, "\n".join(nm_parts)


# ======== 노트 ========
# 1 단일 ELF 심볼 파일 오프셋 해석기(SSOT)
#   설명: kray/cli/remote_trace_ops.py에 복제되었던 readelf -SW + nm 파일 오프셋 계산을 L1 elf_parser로 통합한다.
#   관련: kray/cli/remote_trace_ops.py, kray/symbolicator/disassembler.py, test_advanced_quality.py
#   개념: 리팩터링 2판(Duplicated Code 제거), 만들면서 배우는 클린아키텍처
# 2 원격 cd 실패 시 즉시 중단(Fail-Fast SC2164)
#   설명: remote_cd_prefix() 뒤에 ';' 대신 '&& { ...; }'로 연결해 원격 작업 디렉터리 이동 실패 시
#   $HOME에서 잘못된 exists=False를 remote_cache에 오염시키는 결함을 차단한다.
#   관련: kray/transport/ssh_transport.py, kray/symbolicator/disassembler.py, test_advanced_quality.py
#   개념: ShellCheck SC2164, Google Shell Style Guide, 굳코드 배드코드(Fail Fast)
