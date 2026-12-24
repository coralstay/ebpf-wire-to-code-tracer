# ---
# title: kray.runtime.c_harness_bridge
# description: C 시뮬레이션 하네스(libtracer_kernel_sim) 원자적 컴파일 및 ctypes 브리지
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 다중 프로세스가 동시에 libtracer_kernel_sim을 빌드할 때 부분 기록된 공유 라이브러리를
#   로드하는 레이스(EC-21)를 임시 파일 + os.replace() 원자적 교체로 제거한다
#   (리팩터링 2판 Extract Module, POSIX rename(2) 원자성, 데이터 중심 어플리케이션 설계).
# [동작] 입력: ROOT_DIR의 kernel_sim_harness.c / tracer_kernel.c → 처리: mtime 비교 후
#   필요 시 임시 경로에 컴파일·원자적 치환하고 ctypes 시그니처 바인딩 → 출력: CDLL 또는 None.
# [확인] test_verification_suite.py(ADV-TEST-01) 및 test_advanced_quality.py(CT-02)로 검증.
# [한계] 컴파일러(clang/gcc/cc)가 없거나 C 소스 컴파일 실패 시 None을 반환한다.

"""Atomic builder and ctypes FFI loader for libtracer_kernel_sim."""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

from kray.abi.constants import ROOT_DIR
from kray.abi.events import KrayEvent

__all__ = [
    "C_HARNESS_LOCK",
    "get_c_harness_lib",
    "reset_cached_harness_lib",
]

C_HARNESS_LOCK = threading.RLock()
_C_HARNESS_LIB: ctypes.CDLL | None = None


def reset_cached_harness_lib() -> None:
    """Clear in-process CDLL cache (primarily for deterministic testing)."""
    global _C_HARNESS_LIB
    with C_HARNESS_LOCK:
        _C_HARNESS_LIB = None


_PERFMAP_SIM_SOURCES: tuple[str, ...] = (
    "daemon/daemon_perfmap_parse.c",
    "daemon/daemon_perfmap.c",
    "daemon/daemon_perfmap_lru.c",
)


def _needs_rebuild(lib_path: Path, harness_src: Path, kernel_src: Path) -> bool:
    if not lib_path.exists():
        return True
    if not harness_src.exists():
        return False
    try:
        lib_mtime = lib_path.stat().st_mtime
        tracked_sources = [harness_src, kernel_src, *(ROOT_DIR / rel for rel in _PERFMAP_SIM_SOURCES)]
        return any(src.exists() and src.stat().st_mtime > lib_mtime for src in tracked_sources)
    except OSError:
        return False


def _compile_harness_atomically(harness_src: Path, lib_path: Path) -> bool:
    """Compile C harness to a unique sibling path and promote via os.replace()."""  # ---- 1
    compiler_bin = shutil.which("clang") or shutil.which("gcc") or "cc"
    suffix = lib_path.suffix
    temp_path = lib_path.parent / (
        f".{lib_path.stem}.tmp.{os.getpid()}.{threading.get_ident()}{suffix}"
    )
    perfmap_sources = [str(ROOT_DIR / rel) for rel in _PERFMAP_SIM_SOURCES]
    build_cmd = [
        compiler_bin,
        "-std=gnu17",
        "-O2",
        f"-I{ROOT_DIR}",
        "-fPIC",
        "-dynamiclib" if sys.platform == "darwin" else "-shared",
        str(harness_src),
        *perfmap_sources,
        "-o",
        str(temp_path),
    ]
    try:
        subprocess.run(
            build_cmd,
            cwd=str(ROOT_DIR),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.replace(temp_path, lib_path)
    except (OSError, subprocess.SubprocessError):
        temp_path.unlink(missing_ok=True)
        return False
    return True


def _configure_harness_signatures(lib: ctypes.CDLL) -> None:
    lib.sim_reset_all.argtypes = []
    lib.sim_reset_all.restype = None
    lib.sim_configure_runtime.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint16,
        ctypes.c_uint8,
        ctypes.c_uint64,
    ]
    lib.sim_configure_runtime.restype = None
    lib.sim_pop_event.argtypes = [ctypes.POINTER(KrayEvent)]
    lib.sim_pop_event.restype = ctypes.c_int
    lib.sim_get_drop_count.argtypes = []
    lib.sim_get_drop_count.restype = ctypes.c_uint64
    lib.sim_verify_zero_templates_untouched.argtypes = []
    lib.sim_verify_zero_templates_untouched.restype = ctypes.c_int
    lib.sim_run_full_wire_to_code_pipeline.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_int,
    ]
    lib.sim_run_full_wire_to_code_pipeline.restype = ctypes.c_int


def get_c_harness_lib() -> ctypes.CDLL | None:
    """Load or atomically compile libtracer_kernel_sim (.dylib / .so)."""
    global _C_HARNESS_LIB
    with C_HARNESS_LOCK:
        if _C_HARNESS_LIB is not None:
            return _C_HARNESS_LIB
        lib_name = (
            "libtracer_kernel_sim.dylib"
            if sys.platform == "darwin"
            else "libtracer_kernel_sim.so"
        )
        lib_path = ROOT_DIR / lib_name
        harness_src = ROOT_DIR / "tests" / "native" / "kernel_sim_harness.c"
        kernel_src = ROOT_DIR / "progs" / "tracer_kernel.c"
        if (
            _needs_rebuild(lib_path, harness_src, kernel_src)
            and harness_src.exists()
            and not _compile_harness_atomically(harness_src, lib_path)
            and not lib_path.exists()
        ):
            return None
        if not lib_path.exists():
            return None
        try:
            lib = ctypes.CDLL(str(lib_path))
            _configure_harness_signatures(lib)
            _C_HARNESS_LIB = lib
            return lib
        except (OSError, AttributeError):
            return None


# ======== 노트 ========
# 1 원자적 공유 라이브러리 컴파일·교체
#   설명: 여러 워커 프로세스가 동일한 libtracer_kernel_sim 경로에 직접 -o 출력하면 dlopen 시 잘린 ELF/Mach-O로 충돌할 수 있으므로, PID·TID별 임시 파일에 컴파일한 뒤 같은 디렉터리에서 os.replace로 원자적으로 교체한다.
#   개념: POSIX rename(2) · 데이터 중심 어플리케이션 설계 · EC-21
