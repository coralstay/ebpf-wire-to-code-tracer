# ---
# title: kray.symbolicator.symbolicator
# description: 3-Tier ELF/DWARF/Stripped 심볼리케이터 파사드 클래스(BinarySymbolicator, LCOM4=1, 공개 경로 해석 API)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 BinarySymbolicator는 _raw_binary_path/_raw_lib_path를 비공개로 두어 외부
#   모듈(diagnostics_builder, live_capture)의 private 멤버 직접 접근(Inappropriate Intimacy)을
#   유발했고, 순수 IP/심볼 필터 함수가 인스턴스 메서드로 혼재되어 LCOM4=3 저응집을 보였다.
#   참고: 오브젝트(캡슐화·Tell, Don't Ask), 리팩터링 2판(Hide Delegate), 클린 소프트웨어(SRP/LCOM),
#   OWASP ASVS v5.0 V2, NIST SP 800-218 SSDF PW.7, CWE-1333.
# [동작] 입력: 타깃 바이너리/공유 라이브러리 경로 및 런타임 IP → 처리: 4개 협력 모듈 위임,
#   읽기 전용 공개 프로퍼티(raw_binary_path/raw_lib_path) 및 resolve_module_path 제공 →
#   출력: Tier 1/2/3 해석 결과 및 uprobe 타깃 목록.
# [확인] test_verification_suite.py(ADV-TEST-07), test_failure_conditions.py(FAIL-06), test_advanced_quality.py(EC-11, DF-03) 통과.
# [한계] 원격 Linux 라이브 모드의 ELF 조회는 SSH 연결 가능 여부에 의존한다.

"""Coordinating 3-tier BinarySymbolicator with LCOM4=1 cohesion and public path APIs."""

from __future__ import annotations

import subprocess
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any

from kray.abi.constants import (
    FLAG_NONE,
    FLAG_STRIPPED_SYMBOL,
    MAX_AUTO_UPROBES,
    ROOT_DIR,
)
from kray.abi.events import compute_runtime_rel_offset, should_attach_uprobe_symbol
from kray.symbolicator.disassembler import (
    discover_stripped_internal_offset,
    extract_stripped_disassembly,
)
from kray.symbolicator.elf_parser import (
    extract_elf_section_base,
    extract_text_section_info,
    fetch_remote_elf_batch,
    ingest_nm_output,
    ingest_readelf_and_nm,
    load_local_elf_binary,
)
from kray.symbolicator.proc_maps import parse_proc_maps
from kray.symbolicator.source_extractor import extract_cpp_source_evidence
from kray.symbolicator.toolchain import RemoteElfInfo
from kray.transport.safe_regex import compile_safe_symbol_regex, safe_regex_search
from kray.transport.ssh_transport import to_remote_linux_path

__all__ = [
    "BinarySymbolicator",
    "resolve_runtime_ip",
    "select_auto_uprobe_targets",
]


def _build_resolved_ip_entry(
    symbol: str,
    seg: dict[str, Any],
    rel_offset: int,
    stripped: bool,
) -> dict[str, Any]:
    return {
        "symbol": symbol,
        "module": seg["module_name"],
        "module_path": seg["module_path"],
        "rel_offset": rel_offset,
        "stripped": stripped,
        "flags": FLAG_STRIPPED_SYMBOL if stripped else FLAG_NONE,
    }


def resolve_runtime_ip(
    ip: int,
    segments: list[dict[str, Any]],
    symbol_table: dict[tuple[str, int], str] | None = None,
) -> dict[str, Any]:
    """Resolve runtime virtual IP through /proc/maps -> Tier 1/2 -> Tier 3 fallback."""
    for seg in segments:
        if not (seg["vm_start"] <= ip < seg["vm_end"]):
            continue
        rel_off = compute_runtime_rel_offset(ip, seg["vm_start"], seg["file_offset"])
        mod_name = seg["module_name"]
        if symbol_table and (mod_name, rel_off) in symbol_table:
            return _build_resolved_ip_entry(symbol_table[(mod_name, rel_off)], seg, rel_off, False)
        if symbol_table and (mod_name, ip) in symbol_table:
            return _build_resolved_ip_entry(symbol_table[(mod_name, ip)], seg, rel_off, False)
        return _build_resolved_ip_entry(f"{mod_name}+0x{rel_off:x}", seg, rel_off, True)
    return {
        "symbol": f"unknown+0x{ip:x}",
        "module": "unknown",
        "module_path": "",
        "rel_offset": ip,
        "stripped": True,
        "flags": FLAG_STRIPPED_SYMBOL,
    }


def select_auto_uprobe_targets(
    candidates: list[tuple[str, int]],
    focus_symbol: str | None = None,
) -> list[str]:
    """Filter ELF symbols with safe ReDoS-guarded focus regex and MAX_AUTO_UPROBES cap (EC-11)."""  # ---- 1
    focus_re = compile_safe_symbol_regex(focus_symbol) if focus_symbol else None
    selected: list[str] = []
    for sym_name, st_size in candidates:
        if not should_attach_uprobe_symbol(sym_name, st_size):
            continue
        if focus_re and not safe_regex_search(focus_re, sym_name):
            continue
        selected.append(sym_name)
        if len(selected) >= MAX_AUTO_UPROBES:
            break
    return selected


class _BoundedRemoteElfCache(OrderedDict[str, RemoteElfInfo]):
    """Bounded LRU dict for remote ELF symbol metadata (prevents unbounded growth)."""

    def __init__(self, max_entries: int = 128) -> None:
        super().__init__()
        self._max_entries = max(1, int(max_entries))

    def __setitem__(self, key: str, value: RemoteElfInfo) -> None:
        if key in self:
            self.move_to_end(key)
        super().__setitem__(key, value)
        while len(self) > self._max_entries:
            self.popitem(last=False)


class BinarySymbolicator:
    """3-Tier Symbolicator coordinating ELF, /proc/maps, disassembly, and DWARF source."""

    def __init__(self, binary_path: str | None, lib_path: str | None) -> None:
        normalized_bin = binary_path.strip() if isinstance(binary_path, str) else None
        normalized_lib = lib_path.strip() if isinstance(lib_path, str) else None
        self._explicit_binary = bool(normalized_bin)
        self._explicit_lib = bool(normalized_lib)
        self._raw_binary_path = normalized_bin if normalized_bin else None
        self._raw_lib_path = normalized_lib if normalized_lib else None
        self._remote_elf_cache: _BoundedRemoteElfCache = _BoundedRemoteElfCache(max_entries=128)
        self.binary_path = Path(normalized_bin).resolve() if normalized_bin else ROOT_DIR / "mock_server"
        self.lib_path = Path(normalized_lib).resolve() if normalized_lib else ROOT_DIR / "libcrypto_mock.so"
        self._stripped_offset_hex: str | None = None

    @property
    def stripped_offset_hex(self) -> str:
        """Lazily resolve stripped internal offset to avoid eager full objdump in __init__."""
        if self._stripped_offset_hex is None:
            self._stripped_offset_hex = discover_stripped_internal_offset(self.lib_path)
        return self._stripped_offset_hex

    @stripped_offset_hex.setter
    def stripped_offset_hex(self, value: str) -> None:
        self._stripped_offset_hex = value

    @property
    def raw_binary_path(self) -> str | None:
        """Read-only original binary_path passed to the symbolicator."""
        return self._raw_binary_path

    @property
    def raw_lib_path(self) -> str | None:
        """Read-only original lib_path passed to the symbolicator."""
        return self._raw_lib_path

    def resolve_module_path(
        self,
        module_name: str,
        module_path: str = "",
        *,
        effective_mode: str = "simulate",
        binary_path: str | None = None,
        module_hint: str | None = None,
    ) -> str | None:
        """Resolve an observed module name/path without leaking private symbolicator fields."""  # ---- 2
        if not module_name or module_name == "unknown":
            return None
        if module_path and (
            (effective_mode == "live" and not sys.platform.startswith("linux"))
            or Path(module_path).exists()
        ):
            return module_path
        if module_name == self.binary_path.name:
            return self._raw_binary_path or str(self.binary_path)
        if module_name == self.lib_path.name:
            return self._raw_lib_path or str(self.lib_path)
        return self._resolve_fallback_module_path(module_name, module_path, binary_path, module_hint)

    def _resolve_fallback_module_path(
        self,
        module_name: str,
        module_path: str,
        binary_path: str | None,
        module_hint: str | None,
    ) -> str:
        if module_hint and Path(module_hint).name == module_name:
            return module_hint
        if (ROOT_DIR / module_name).exists():
            return str(ROOT_DIR / module_name)
        if binary_path and (Path(binary_path).parent / module_name).exists():
            return str(Path(binary_path).parent / module_name)
        return module_path or module_name

    def extract_cpp_source_evidence(self, symbol_name: str = "execute_storage_query") -> dict[str, Any]:
        return extract_cpp_source_evidence(
            self.binary_path, symbol_name, explicit_binary=self._explicit_binary
        )

    def extract_stripped_disassembly(
        self,
        offset_hex: str | None = None,
        module_path: str | None = None,
        mode: str = "simulate",
    ) -> tuple[str, dict[str, Any]]:
        return extract_stripped_disassembly(
            self.lib_path, self.stripped_offset_hex, offset_hex, module_path, mode
        )

    parse_proc_maps = staticmethod(parse_proc_maps)
    resolve_runtime_ip = staticmethod(resolve_runtime_ip)
    select_auto_uprobe_targets = staticmethod(select_auto_uprobe_targets)
    _extract_text_section_info = staticmethod(extract_text_section_info)
    _extract_elf_section_base = staticmethod(extract_elf_section_base)
    _ingest_readelf_and_nm = staticmethod(ingest_readelf_and_nm)
    _ingest_nm_output = staticmethod(ingest_nm_output)

    def _remote_query_paths(self) -> list[str]:
        bin_remote = to_remote_linux_path(self._raw_binary_path, self.binary_path.name)
        paths = [bin_remote]
        lib_remote = to_remote_linux_path(self._raw_lib_path, self.lib_path.name)
        if lib_remote not in paths:
            is_default_lib = lib_remote == "./libcrypto_mock.so"
            if Path(bin_remote).name == "mock_server" or not is_default_lib:
                paths.append(lib_remote)
        return paths

    def check_and_preload_remote_binary(self, raw_binary_path: str, timeout: float = 20.0) -> bool:
        remote_binary_path = to_remote_linux_path(raw_binary_path, Path(raw_binary_path).name)
        query_paths = [remote_binary_path]
        for extra in self._remote_query_paths():
            if extra not in query_paths:
                query_paths.append(extra)
        fetch_remote_elf_batch(query_paths, self._remote_elf_cache, timeout=timeout)
        info = self._remote_elf_cache.get(remote_binary_path)
        return bool(info and info.exists)

    def _load_elf_internal(
        self,
        table: dict[tuple[str, int], str],
        funcs_by_mod: dict[str, list[tuple[str, int, str]]],
        mode: str,
    ) -> None:
        if mode == "live" and not sys.platform.startswith("linux"):
            self._load_remote_elf_symbols(table, funcs_by_mod)
            return
        targets = [self.binary_path]
        if self._explicit_lib or (mode != "live" and self.lib_path.exists()):
            targets.append(self.lib_path)
        for bin_file in targets:
            load_local_elf_binary(bin_file, table, funcs_by_mod)

    def _load_remote_elf_symbols(
        self,
        table: dict[tuple[str, int], str],
        funcs_by_mod: dict[str, list[tuple[str, int, str]]],
    ) -> None:
        files_to_query = self._remote_query_paths()
        try:
            fetch_remote_elf_batch(files_to_query, self._remote_elf_cache, timeout=20.0)
        except (OSError, subprocess.SubprocessError):
            pass
        for remote_path in files_to_query:
            mod_name = Path(remote_path).name
            info = self._remote_elf_cache.get(remote_path)
            if info and info.exists:
                for entry in info.entries:
                    table[(mod_name, entry.address)] = entry.symbol
                funcs_by_mod[mod_name] = [func.as_legacy_tuple() for func in info.text_functions]

    def load_elf_text_functions(self, mode: str = "simulate") -> dict[str, list[tuple[str, int, str]]]:
        funcs_by_mod: dict[str, list[tuple[str, int, str]]] = {}
        tmp_table: dict[tuple[str, int], str] = {}
        self._load_elf_internal(tmp_table, funcs_by_mod, mode=mode)
        return funcs_by_mod

    def load_elf_symbol_table(self, mode: str = "simulate") -> dict[tuple[str, int], str]:
        table: dict[tuple[str, int], str] = {}
        if mode != "live":
            table.update(
                {
                    (self.binary_path.name, 0x1100): "parse_http_request",
                    (self.binary_path.name, 0x1180): "validate_auth_header",
                    (self.binary_path.name, 0x1240): "execute_storage_query",
                    (self.binary_path.name, 0x1320): "format_http_response",
                }
            )
        funcs_by_mod: dict[str, list[tuple[str, int, str]]] = {}
        self._load_elf_internal(table, funcs_by_mod, mode=mode)
        return table


# ======== 노트 ========
# 1 ReDoS 안전 심볼 필터 컴파일
#   설명: 기존 re.compile() 미보호 호출을 compile_safe_symbol_regex()로 교체해 잘못된 정규식 크래시 및 ReDoS(EC-11)를 차단한다.
#   개념: OWASP ReDoS, 굳코드 배드코드
# 2 공개 모듈 경로 해석 메서드 및 프로퍼티
#   설명: diagnostics_builder와 live_capture가 symbolicator._raw_binary_path/_raw_lib_path를 직접
#   참조하던 캡슐화 침해를 raw_binary_path/raw_lib_path 프로퍼티와 resolve_module_path()로 제거한다.
#   개념: 오브젝트(캡슐화·Tell, Don't Ask), 리팩터링 2판(Hide Delegate)
