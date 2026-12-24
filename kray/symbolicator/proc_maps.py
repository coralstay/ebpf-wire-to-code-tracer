# ---
# title: kray.symbolicator.proc_maps
# description: Linux /proc/<PID>/maps 실행 가능(r-xp) 메모리 세그먼트 순수 파서
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 751줄 BinarySymbolicator에서 /proc/<PID>/maps 파싱 책임을 단일 책임 모듈로
#   추출한다(리팩터링 2판 Extract Class, 클린 소프트웨어 SRP).
# [동작] 입력: /proc/<PID>/maps 텍스트 → 처리: 실행 비트('x')가 있는 매핑 행에서
#   vm_start, vm_end, file_offset, module_path 추출 → 출력: 세그먼트 dict 리스트.
# [확인] test_failure_conditions.py(FAIL-06) 및 test_verification_suite.py(ADV-TEST-07) 통과.
# [한계] 익명 매핑([vdso], [heap]) 등 6열 미만 행은 건너뛴다.

"""Pure parser for Linux /proc/<PID>/maps executable segments."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def parse_proc_maps(maps_text: str) -> list[dict[str, Any]]:
    """Extract executable (r-xp) segments from /proc/<PID>/maps lines."""
    segments: list[dict[str, Any]] = []
    for raw_line in maps_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        addr_range, perms, file_off_hex = parts[0], parts[1], parts[2]
        raw_module_path = parts[5].strip()
        if raw_module_path.endswith(" (deleted)"):
            module_path = raw_module_path[: -len(" (deleted)")].strip()
        else:
            module_path = raw_module_path
        if not module_path or "x" not in perms or "-" not in addr_range:
            continue
        start_hex, end_hex = addr_range.split("-", 1)
        try:
            vm_start = int(start_hex, 16)
            vm_end = int(end_hex, 16)
            file_offset = int(file_off_hex, 16)
        except ValueError:
            continue
        if vm_start >= vm_end:
            continue
        segments.append(
            {
                "vm_start": vm_start,
                "vm_end": vm_end,
                "file_offset": file_offset,
                "module_path": module_path,
                "module_name": Path(module_path).name,
            }
        )
    return segments
