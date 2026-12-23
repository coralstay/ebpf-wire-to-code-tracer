# ---
# title: kray.symbolicator.disassembler
# description: Stripped 바이너리 objdump -d 역어셈블리·분기 타깃 탐색 및 도메인 Bounded LRU 캐시
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 disassembler.py는 L0 transport.cache_store의 도메인 캐시에 의존했고,
#   _scan_verify_token_branch(CC=14)가 FF-03 순환복잡도 상한을 초과했으며, 축약명 off(FF-05)와
#   하드코딩된 원격 경로 ~/ebpf-wire-to-code-tracer(KRAY_DIR/VM_DIR 무시)를 포함했다.
#   참고: Neal Ford Fitness Functions(FF-03/05), 리팩터링 2판(Decompose Conditional),
#   만들면서 배우는 클린아키텍처(Dependency Rule), POSIX.1-2024 XBD §12.2, OWASP ASVS v5.0 V1/V2, CWE-22/CWE-88.
# [동작] 입력: 바이너리 경로·오프셋 hex·모드 → 처리: 로컬 objdump 또는 REMOTE_DIR 기반 원격 SSH
#   역어셈블리 실행 후 toolchain Bounded LRU 캐싱 → 출력: (sym_key, disassembly_info dict).
# [확인] test_failure_conditions.py(FAIL-06) 및 test_verification_suite.py(ADV-TEST-07) 통과.
# [한계] objdump 미설치 및 시뮬레이션 모드에서는 결정론적 ARM64 대표 명령어 폴백을 제공한다.

"""Disassembly and stripped-offset discovery collaborator for BinarySymbolicator."""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from kray.abi.events import normalize_hex_offset
from kray.symbolicator.elf_parser import get_cached_elf_sec_base
from kray.symbolicator.toolchain import (
    OBJDUMP_CACHE,
    OBJDUMP_RANGE_CACHE,
    REMOTE_OBJDUMP_CACHE,
    STRIPPED_OFFSET_CACHE,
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
from kray.transport.ssh_transport import (
    build_remote_ssh_cmd,
    remote_cd_prefix,
    to_remote_linux_path,
)

__all__ = [
    "discover_stripped_internal_offset",
    "extract_insn_lines",
    "extract_stripped_disassembly",
    "get_cached_objdump",
]

_INSN_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s+")
_FUNC_HEADER_RE = re.compile(r"^[0-9a-fA-F]+\s+<[^>]+>:")
_BRANCH_CALL_RE = re.compile(r"\b(?:bl|callq?)\s+(?:0x)?([0-9a-fA-F]+)")
_FIRST_INSN_ADDR_RE = re.compile(r"^\s*([0-9a-fA-F]{4,16}):\s+")
_STRICT_HEX_OFFSET_RE = re.compile(r"^0x[0-9a-fA-F]{1,16}$")
_MAX_FULL_OBJDUMP_FILE_BYTES = 16 * 1024 * 1024
_MAX_DISK_OBJDUMP_CACHE_BYTES = 8 * 1024 * 1024
_LOCAL_OBJDUMP_TIMEOUT_SEC = 15.0

_REMOTE_DISASM_SCRIPT = """\
import re
import subprocess
import sys

binary_path = sys.argv[1]
file_offset = int(sys.argv[2], 16)
sections_output = subprocess.check_output(
    ["readelf", "-SW", "--", binary_path],
    text=True,
    stderr=subprocess.DEVNULL,
)
section_match = re.search(
    r"\\.text\\s+PROGBITS\\s+([0-9a-fA-F]+)\\s+([0-9a-fA-F]+)",
    sections_output,
)
section_base = 0
if section_match:
    section_addr = int(section_match.group(1), 16)
    section_offset = int(section_match.group(2), 16)
    if section_addr >= section_offset:
        section_base = section_addr - section_offset

virtual_addr = file_offset + section_base
candidate_addrs = (
    [virtual_addr, file_offset] if virtual_addr != file_offset else [file_offset]
)
result_text = ""
for candidate_addr in candidate_addrs:
    objdump_output = subprocess.check_output(
        [
            "objdump",
            "-d",
            f"--start-address=0x{candidate_addr:x}",
            f"--stop-address=0x{candidate_addr + 0x40:x}",
            "--",
            binary_path,
        ],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    instruction_lines = [
        line.strip()
        for line in objdump_output.splitlines()
        if re.match(r"^\\s*[0-9a-fA-F]+:\\s+", line)
    ]
    if instruction_lines:
        result_text = "\\n".join(instruction_lines[:12])
        break
print(result_text)
"""  # ---- 1


def get_cached_objdump(lib_path: Path) -> str:
    """Run `objdump -d` with bounded memory LRU and TOCTOU-safe 0o700 disk cache."""
    fingerprint = compute_file_fingerprint(lib_path)
    cache_file: Path | None = None
    if fingerprint is not None:
        cached = OBJDUMP_CACHE.get(fingerprint)
        if cached is not None:
            return cached
        cache_dir = get_disk_cache_dir()
        cache_file = (cache_dir / f"objdump_{cache_digest(fingerprint)}.txt") if cache_dir else None
        if cache_file is not None:
            disk_out = read_safe_cache_text(cache_file)
            if disk_out is not None:
                OBJDUMP_CACHE.put(fingerprint, disk_out)
                return disk_out

    if fingerprint is not None and fingerprint[2] > _MAX_FULL_OBJDUMP_FILE_BYTES:
        return ""
    objdump_bin = resolve_fast_tool("objdump") or "objdump"
    objdump_output = subprocess.check_output(
        [objdump_bin, "-d", "--", str(lib_path)],
        text=True,
        stderr=subprocess.DEVNULL,
        timeout=_LOCAL_OBJDUMP_TIMEOUT_SEC,
    )
    if fingerprint is not None:
        OBJDUMP_CACHE.put(fingerprint, objdump_output)
        if cache_file is not None:
            atomic_write_text(cache_file, objdump_output, max_bytes=_MAX_DISK_OBJDUMP_CACHE_BYTES)
    return objdump_output


def extract_insn_lines(disasm_text: str, target_addr: int, max_lines: int = 12) -> list[str]:
    """Slice up to max_lines disassembly instructions starting at target_addr."""
    target_hex = f"{target_addr:x}"
    target_re = re.compile(rf"^\s*0*{re.escape(target_hex)}:\s+")
    instructions: list[str] = []
    capturing = False
    for line in disasm_text.splitlines():
        if not capturing and target_re.match(line.lower()):
            capturing = True
        if not capturing:
            continue
        if line.strip() == "" and len(instructions) >= 4:
            break
        if _INSN_LINE_RE.match(line):
            instructions.append(line.strip())
            if len(instructions) >= max_lines:
                break
    return instructions


def _collect_verify_token_lines(disasm_output: str) -> list[str]:
    lines: list[str] = []
    in_verify = False
    for line in disasm_output.splitlines():
        if "verify_request_token" in line and ":" in line:
            in_verify = True
            continue
        if not in_verify:
            continue
        if _FUNC_HEADER_RE.match(line.strip()):
            break
        lines.append(line)
    return lines


def _first_instruction_address(disasm_output: str) -> str:
    for line in disasm_output.splitlines():
        insn_addr_match = _FIRST_INSN_ADDR_RE.match(line)
        if insn_addr_match:
            return f"0x{int(insn_addr_match.group(1), 16):x}"
    return "0x1140"


def _scan_verify_token_branch(disasm_output: str) -> str:
    fallback_target: str | None = None
    for line in _collect_verify_token_lines(disasm_output):
        branch_match = _BRANCH_CALL_RE.search(line)
        if not branch_match:
            continue
        addr_int = int(branch_match.group(1), 16)
        if addr_int <= 0:
            continue
        if "@plt" in line or "strlen" in line:
            fallback_target = fallback_target or f"0x{addr_int:x}"
            continue
        return f"0x{addr_int:x}"
    return fallback_target or _first_instruction_address(disasm_output)


def discover_stripped_internal_offset(lib_path: Path) -> str:
    """Locate stripped internal branch target offset inside libcrypto_mock.so."""
    fingerprint = compute_file_fingerprint(lib_path)
    if fingerprint is None:
        return "0x1140"
    cached_offset = STRIPPED_OFFSET_CACHE.get(fingerprint)
    if cached_offset is not None:
        return cached_offset
    result = "0x1140"
    try:
        result = _scan_verify_token_branch(get_cached_objdump(lib_path))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    STRIPPED_OFFSET_CACHE.put(fingerprint, result)
    return result


def _extract_remote_disassembly(
    target_raw: str,
    module_name: str,
    normalized_offset_hex: str,
    offset_int: int,
) -> list[str]:
    remote_module_path = to_remote_linux_path(target_raw, module_name)
    remote_cache_key = (remote_module_path, offset_int)
    cached = REMOTE_OBJDUMP_CACHE.get(remote_cache_key)
    if cached is not None:
        return list(cached)
    remote_command = (
        f"{remote_cd_prefix()} && "
        f"python3 -c {shlex.quote(_REMOTE_DISASM_SCRIPT)} "
        f"{shlex.quote(remote_module_path)} {shlex.quote(normalized_offset_hex)}"
    )
    try:
        remote_stdout = subprocess.check_output(
            build_remote_ssh_cmd(remote_command), text=True, stderr=subprocess.DEVNULL, timeout=20.0
        )
        instructions = [
            line.strip() for line in remote_stdout.splitlines() if _INSN_LINE_RE.match(line)
        ][:12]
        if instructions:
            REMOTE_OBJDUMP_CACHE.put(remote_cache_key, list(instructions))
        return instructions
    except (OSError, subprocess.SubprocessError, ValueError):
        return []


def _extract_local_elf_range(target_path: Path, candidate_addresses: list[int]) -> list[str]:
    objdump_bin = resolve_fast_tool("objdump") or "objdump"
    for address in candidate_addresses:
        try:
            disasm_segment_stdout = subprocess.check_output(
                [
                    objdump_bin,
                    "-d",
                    f"--start-address=0x{address:x}",
                    f"--stop-address=0x{address + 0x40:x}",
                    "--",
                    str(target_path),
                ],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=_LOCAL_OBJDUMP_TIMEOUT_SEC,
            )
            instructions = extract_insn_lines(disasm_segment_stdout, address, max_lines=12)
            if not instructions:
                instructions = [
                    line.strip()
                    for line in disasm_segment_stdout.splitlines()
                    if _INSN_LINE_RE.match(line)
                ][:12]
            if instructions:
                return instructions
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return []


def _extract_local_disassembly(target_path: Path, offset_int: int, mode: str) -> list[str]:
    fingerprint = compute_file_fingerprint(target_path)
    if fingerprint is None:
        return []
    range_cache_key = (fingerprint[0], fingerprint[1], fingerprint[2], offset_int)
    cached_range = OBJDUMP_RANGE_CACHE.get(range_cache_key)
    if cached_range is not None:
        return list(cached_range)

    section_base = get_cached_elf_sec_base(target_path)
    candidate_addresses = (
        [offset_int + section_base, offset_int] if section_base > 0 else [offset_int]
    )
    instructions = (
        _extract_local_elf_range(target_path, candidate_addresses) if is_elf_file(target_path) else []
    )
    if not instructions:
        instructions = _extract_from_full_objdump(target_path, candidate_addresses, mode)
    if instructions:
        OBJDUMP_RANGE_CACHE.put(range_cache_key, list(instructions))
    return instructions


def _extract_from_full_objdump(
    target_path: Path,
    candidate_addresses: list[int],
    mode: str,
) -> list[str]:
    try:
        full_objdump_output = get_cached_objdump(target_path)
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    for address in candidate_addresses:
        matched = extract_insn_lines(full_objdump_output, address, max_lines=12)
        if matched:
            return matched
    if mode != "live":
        return [
            line.strip()
            for line in full_objdump_output.splitlines()
            if _INSN_LINE_RE.match(line)
        ][:10]
    return []


def extract_stripped_disassembly(
    lib_path: Path,
    default_offset_hex: str,
    offset_hex: str | None = None,
    module_path: str | None = None,
    mode: str = "simulate",
) -> tuple[str, dict[str, Any]]:
    """Extract disassembly instructions for stripped <module>+0x<offset>."""
    normalized_offset_hex = normalize_hex_offset(offset_hex or default_offset_hex)
    if not _STRICT_HEX_OFFSET_RE.match(normalized_offset_hex):
        raise ValueError(f"Invalid hex offset for disassembly: {offset_hex or default_offset_hex!r}")
    offset_int = int(normalized_offset_hex, 16)

    target_raw = module_path if module_path else str(lib_path)
    module_name = Path(target_raw).name if target_raw else lib_path.name
    symbol_key = f"{module_name}+{normalized_offset_hex}"

    if mode == "live" and not sys.platform.startswith("linux") and module_name != "unknown":
        instructions = _extract_remote_disassembly(
            target_raw, module_name, normalized_offset_hex, offset_int
        )
    else:
        instructions = _extract_local_disassembly(Path(target_raw), offset_int, mode)

    if not instructions and mode != "live":
        instructions = [
            f"{normalized_offset_hex[2:]}: d10083ff  sub sp, sp, #0x20",
            f"{offset_int + 4:x}: f90007e0  str x0, [sp, #8]",
            f"{offset_int + 8:x}: d28464a8  mov x8, #0x2325",
            f"{offset_int + 12:x}: d65f03c0  ret",
        ]
    return symbol_key, {
        "module": target_raw,
        "offset": normalized_offset_hex,
        "stripped": True,
        "instructions": instructions,
    }


# ======== 노트 ========
# 1 원격 역어셈블리 멀티라인 파이썬 스크립트
#   설명: 기존 1줄 압축 인라인 문자열(E741 'l', 금지 축약어 off, 337자 줄)을 PEP 8 준수 멀티라인 스크립트로 분리해 정적 검사(ruff/AST)와 가독성을 보장한다.
#   관련: kray/symbolicator/elf_parser.py, kray/transport/ssh_transport.py, test_advanced_quality.py
#   개념: PEP 8(E741), 읽기 쉬운 코드(Ch.2/4), 굳코드 배드코드(Ch.2)
