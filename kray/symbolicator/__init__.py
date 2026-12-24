# ---
# title: kray.symbolicator
# description: 3-Tier ELF/DWARF/Stripped 심볼리케이터 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] L1 심볼리케이터의 단일 책임 모듈(proc_maps, toolchain, elf_parser, disassembler,
#   source_extractor, symbolicator)을 PEP 562 지연 파사드로 재노출해 전이 결합도를 억제한다.
#   참고: PEP 562, 소프트웨어 아키텍처 The Hard Parts, 클린 소프트웨어(SRP/ADP).
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__ 지연 로드 → 출력: __all__.
# [확인] test_verification_suite.py 및 test_failure_conditions.py 통과.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 파사드이다.

"""L1 3-tier binary symbolication subpackage (PEP 562 lazy facade)."""

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "kray.symbolicator.disassembler",
        (
            "discover_stripped_internal_offset",
            "extract_insn_lines",
            "extract_stripped_disassembly",
            "get_cached_objdump",
        ),
    ),
    (
        "kray.symbolicator.elf_parser",
        (
            "extract_elf_section_base",
            "extract_text_section_info",
            "get_cached_elf_sec_base",
            "ingest_nm_output",
            "ingest_readelf_and_nm",
            "resolve_elf_hex_offset",
        ),
    ),
    ("kray.symbolicator.proc_maps", ("parse_proc_maps",)),
    (
        "kray.symbolicator.perf_map",
        (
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
        ),
    ),
    ("kray.symbolicator.source_extractor", ("extract_cpp_source_evidence",)),
    ("kray.symbolicator.symbolicator", ("BinarySymbolicator",)),
    (
        "kray.symbolicator.toolchain",
        (
            "ElfSymbolEntry",
            "ElfSymbolSnapshot",
            "ElfTextFunction",
            "RemoteElfInfo",
            "is_elf_file",
            "resolve_fast_tool",
        ),
    ),
)

_EXPORTS: dict[str, tuple[str, str]] = {
    attr_name: (module_name, attr_name)
    for module_name, attr_names in _MODULE_EXPORTS
    for attr_name in attr_names
}

__all__ = [
    "PERF_MAP_MAX_ENTRIES",
    "PERF_MAP_MAX_FILE_BYTES",
    "BinarySymbolicator",
    "ElfSymbolEntry",
    "ElfSymbolSnapshot",
    "ElfTextFunction",
    "PerfMapEntry",
    "PerfMapResolver",
    "RemoteElfInfo",
    "discover_stripped_internal_offset",
    "extract_cpp_source_evidence",
    "extract_elf_section_base",
    "extract_insn_lines",
    "extract_stripped_disassembly",
    "extract_text_section_info",
    "get_cached_elf_sec_base",
    "get_cached_objdump",
    "ingest_nm_output",
    "ingest_readelf_and_nm",
    "is_elf_file",
    "load_perf_map_file",
    "lookup_perf_map_entries",
    "parse_nspid_from_status",
    "parse_perf_map_bytes",
    "parse_proc_maps",
    "resolve_elf_hex_offset",
    "resolve_fast_tool",
    "resolve_perf_map_candidates",
    "sanitize_perf_symbol",
]


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
