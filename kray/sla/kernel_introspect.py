# ---
# title: kray.sla.kernel_introspect
# description: Linux sysctl·bpftool·tracefs·/proc 조회 및 워커 스레드 안전 SysctlGuard 어댑터
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 bpf_introspect.py(26개 함수, 15개 임포트 FF-06 상한)가 커널 상태 조회와 C 하네스
#   빌드/실행 책임을 혼재했고, SysctlGuard가 워커 스레드에서 signal.signal() ValueError를
#   유발하며 비이진 sysctl(예: bpf_jit_enable='2') 종료 시 '0'으로 덮어쓰는 결함이 있었다.
#   또한 SysctlGuard 복구 실패 시 post_value가 '0'으로 남아 Fail-Open되는 결함(CWE-636),
#   read_sysctl/write_sysctl 및 parse_kprobe_*의 인자/임의파일 읽기 주입(CWE-88/CWE-22),
#   find_daemon_pid()의 음수/0 PID 미검증(CWE-20)을 근본 차단한다.
#   참고 도서: 리팩터링 2판(Extract Module), 클린 소프트웨어(SRP), 굳코드 배드코드, 실용주의 프로그래머.
#   참고 표준: OWASP ASVS v5.0, NIST SP 800-218 SSDF PW.1/PW.2, MITRE CWE-20/CWE-22/CWE-88/CWE-636,
#   Linux bpf(2), bpftool-prog(8), Linux Documentation/trace/kprobetrace.rst, proc(5), POSIX Signals.
# [동작] 입력: bpftool/sysctl/tracefs 쿼리 및 SysctlGuard 컨텍스트 → 처리: sysctl 키/값 및
#   tracefs 마운트 루트 화이트리스트 검증과 '--' 종결자 강제, 양의 PID 검증, SysctlGuard
#   활성화 시 post_value 갱신 및 복구 실패 시 restore_failed=True Fail-Closed 기록 → 출력: 구조화 dict.
# [확인] test_unit_transport_and_sla.py, test_advanced_quality.py 통과.
# [한계] 실제 bpftool/tracefs 조회는 Linux 커널과 권한(CAP_BPF/sudo)을 요구한다.

"""Cohesive Linux kernel BPF/tracefs/sysctl introspection and thread-safe SysctlGuard."""

from __future__ import annotations

import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kray.abi.constants import PINNED_RUNTIME_CONFIG_MAP
from kray.transport.process_runner import is_valid_positive_pid, sudo_prefix

if TYPE_CHECKING:
    from typing import Self

PINNED_CONFIG_PATH = PINNED_RUNTIME_CONFIG_MAP
_ALLOWED_TRACEFS_ROOTS = frozenset({"/sys/kernel/tracing", "/sys/kernel/debug/tracing"})
_SYSCTL_FIRST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")
_SYSCTL_SEG_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-")
_SYSCTL_VAL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")

__all__ = [
    "PINNED_CONFIG_PATH",
    "SysctlGuard",
    "bpftool_json",
    "clear_pinned_config",
    "collect_environment_meta",
    "detect_tracefs_root",
    "find_daemon_pid",
    "parse_kprobe_events",
    "parse_kprobe_profile",
    "path_exists_privileged",
    "read_drop_counter_map",
    "read_process_memory",
    "read_sysctl",
    "run_command",
    "run_status",
    "snapshot_kray_maps",
    "snapshot_kray_progs",
    "write_sysctl",
]


def run_command(
    argv: list[str],
    *,
    check: bool = True,
    timeout: float | None = None,
) -> str:
    """Execute a command via execve (shell=False) and return stdout."""
    completed_process = subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and completed_process.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={completed_process.returncode}): {' '.join(argv)}\n"
            f"stdout={completed_process.stdout.strip()}\n"
            f"stderr={completed_process.stderr.strip()}"
        )
    return completed_process.stdout


def run_status(argv: list[str]) -> int:
    """Execute a command via execve (shell=False) and return its exit code."""
    return subprocess.run(argv, shell=False, check=False).returncode


def _is_valid_sysctl_segment(segment: str, allowed_chars: frozenset[str]) -> bool:
    return bool(segment) and all(ch in allowed_chars for ch in segment)


def _validate_sysctl_key(key: str) -> str:
    if not isinstance(key, str) or not (1 <= len(key) <= 128) or "." not in key:
        raise ValueError(f"Invalid sysctl key: {key!r}")
    parts = key.split(".")
    if not _is_valid_sysctl_segment(parts[0], _SYSCTL_FIRST_CHARS):
        raise ValueError(f"Invalid sysctl key: {key!r}")
    if any(not _is_valid_sysctl_segment(seg, _SYSCTL_SEG_CHARS) for seg in parts[1:]):
        raise ValueError(f"Invalid sysctl key: {key!r}")
    return key


def _validate_sysctl_value(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError(f"Invalid sysctl value: {value!r}")
    if any(ch not in _SYSCTL_VAL_CHARS for ch in value):
        raise ValueError(f"Invalid sysctl value: {value!r}")
    return value


def _validate_tracefs_root(tracefs_root: str) -> str:
    if tracefs_root not in _ALLOWED_TRACEFS_ROOTS:
        raise ValueError(f"Untrusted tracefs root rejected: {tracefs_root!r}")
    return tracefs_root


def read_sysctl(key: str) -> str:
    """Read and strip the current value of a validated Linux sysctl kernel parameter."""
    safe_key = _validate_sysctl_key(key)
    return run_command(["sysctl", "-n", "--", safe_key]).strip()


def write_sysctl(key: str, value: str) -> None:
    """Write a validated Linux sysctl kernel parameter using sudo -n when unprivileged."""
    safe_key = _validate_sysctl_key(key)
    safe_val = _validate_sysctl_value(value)
    run_command([*sudo_prefix(), "sysctl", "-w", "--", f"{safe_key}={safe_val}"])


def bpftool_json(*args: str) -> Any:
    """Invoke bpftool -j with the given arguments and decode its JSON output."""
    raw = run_command([*sudo_prefix(), "bpftool", "-j", *args])
    if not raw.strip():
        return []
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Malformed bpftool JSON for {args}: {exc}") from exc


def path_exists_privileged(path: str) -> bool:
    """Return True if path exists, falling back to sudo -n test -e when unprivileged."""
    if os.geteuid() == 0:
        return os.path.exists(path)
    return (
        subprocess.run(
            [*sudo_prefix(), "test", "-e", path],
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )


def clear_pinned_config() -> None:
    """Remove any stale pinned kray runtime config BPF map path quietly."""
    subprocess.run(
        [*sudo_prefix(), "rm", "-f", "--", PINNED_CONFIG_PATH],
        shell=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def _extract_valid_pid(process_info: dict[str, Any]) -> int | None:
    raw_pid = process_info.get("pid")
    if is_valid_positive_pid(raw_pid):
        return int(raw_pid)
    return None


def find_daemon_pid(kray_progs: list[dict[str, Any]]) -> int | None:
    """Locate the strictly positive kray-daemon or tracer_daemon PID owning the attached BPF programs."""
    for prog in kray_progs:
        for process_info in prog.get("pids", []):
            pid = _extract_valid_pid(process_info)
            if pid is not None and process_info.get("comm") in ("kray-daemon", "tracer_daemon"):
                return pid
    for prog in kray_progs:
        for process_info in prog.get("pids", []):
            pid = _extract_valid_pid(process_info)
            if pid is not None:
                return pid
    return None


def read_process_memory(pid: int | None) -> dict[str, int]:
    """Read VmRSS, VmSize, and VmHWM (in kB) for pid from /proc/<pid>/status."""
    memory_metrics = {"vm_rss_kb": 0, "vm_size_kb": 0, "vm_hwm_kb": 0}
    if not is_valid_positive_pid(pid):
        return memory_metrics
    try:
        status_lines = Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines()
    except OSError:
        return memory_metrics
    for line in status_lines:
        if line.startswith("VmRSS:"):
            memory_metrics["vm_rss_kb"] = int(line.split()[1])
        elif line.startswith("VmSize:"):
            memory_metrics["vm_size_kb"] = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            memory_metrics["vm_hwm_kb"] = int(line.split()[1])
    return memory_metrics


def snapshot_kray_progs(
    before_prog_ids: set[int],
    daemon_pid: int | None,
) -> dict[int, dict[str, Any]]:
    """Snapshot BPF programs newly attached by tracer_daemon keyed by program ID."""
    progs = bpftool_json("prog", "show")
    kray_programs: dict[int, dict[str, Any]] = {}
    for prog in progs:
        bpf_prog_id = prog.get("id")
        if bpf_prog_id is None or bpf_prog_id in before_prog_ids:
            continue
        pids = [int(process_info["pid"]) for process_info in prog.get("pids", [])]
        if daemon_pid is not None and pids and daemon_pid not in pids:
            continue
        kray_programs[int(bpf_prog_id)] = prog
    return kray_programs


def snapshot_kray_maps(kray_progs: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    """Return bpftool map metadata entries referenced by the given BPF programs."""
    owned_map_ids = {
        int(bpf_map_id)
        for prog in kray_progs.values()
        for bpf_map_id in prog.get("map_ids", [])
    }
    maps = bpftool_json("map", "show")
    return [item for item in maps if int(item.get("id", -1)) in owned_map_ids]


def read_drop_counter_map(kray_maps: list[dict[str, Any]]) -> int:
    """Read the scalar ring-buffer drop counter value from drop_cnt_map via bpftool."""
    for item in kray_maps:
        if "drop_" not in item.get("name", ""):
            continue
        dump = bpftool_json("map", "dump", "id", str(item["id"]))
        if not dump or not isinstance(dump, list):
            continue
        entry = dump[0]
        if "formatted" in entry and isinstance(entry["formatted"].get("value"), int):
            return int(entry["formatted"]["value"])
        raw_hex_bytes = entry.get("value", [])
        if isinstance(raw_hex_bytes, list) and raw_hex_bytes:
            raw_bytes = bytes(int(hex_byte, 16) for hex_byte in raw_hex_bytes)
            return int.from_bytes(raw_bytes, byteorder=sys.byteorder, signed=False)
    return 0


def detect_tracefs_root() -> str | None:
    """Return the active tracefs mount root containing kprobe_profile, or None."""
    for candidate in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        if path_exists_privileged(f"{candidate}/kprobe_profile"):
            return candidate
    return None


def parse_kprobe_profile(tracefs_root: str) -> dict[str, tuple[int, int]]:
    """Parse tracefs kprobe_profile from an allowlisted tracefs mount root."""
    safe_root = _validate_tracefs_root(tracefs_root)
    raw = run_command([*sudo_prefix(), "cat", "--", f"{safe_root}/kprobe_profile"])
    profile_counts: dict[str, tuple[int, int]] = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                profile_counts[parts[0]] = (int(parts[1]), int(parts[2]))
            except ValueError:
                pass
    return profile_counts


def parse_kprobe_events(tracefs_root: str) -> list[str]:
    """Read and return non-empty registration lines from an allowlisted tracefs mount root."""
    safe_root = _validate_tracefs_root(tracefs_root)
    raw = run_command([*sudo_prefix(), "cat", "--", f"{safe_root}/kprobe_events"])
    return [line.strip() for line in raw.splitlines() if line.strip()]


def _read_mem_total_kb() -> int:
    try:
        mem_lines = Path("/proc/meminfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    for line in mem_lines:
        if line.startswith("MemTotal:"):
            return int(line.split()[1])
    return 0


def collect_environment_meta() -> dict[str, Any]:
    """Collect host kernel, CPU, memory, BPF JIT, and compiler toolchain metadata."""
    mem_total_kb = _read_mem_total_kb()
    bpftool_version_lines = run_command(["bpftool", "version"], check=False).strip().splitlines()
    veristat_path = shutil.which("veristat")
    clang_version_lines = run_command(["clang", "--version"], check=False).strip().splitlines()
    gcc_version_lines = run_command(["gcc", "--version"], check=False).strip().splitlines()
    jit_enable = read_sysctl("net.core.bpf_jit_enable")

    return {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hostname": socket.gethostname(),
        "kernel_release": platform.release(),
        "kernel_version": platform.version(),
        "arch": platform.machine(),
        "ncpus": os.cpu_count() or 1,
        "mem_total_kb": mem_total_kb,
        "mem_total_gib": round(mem_total_kb / (1024 * 1024), 2),
        "bpftool_version": bpftool_version_lines[0] if bpftool_version_lines else "unknown",
        "libbpf_version": (
            bpftool_version_lines[1] if len(bpftool_version_lines) > 1 else "unknown"
        ),
        "veristat_available": bool(veristat_path),
        "veristat_path": veristat_path or "",
        "clang_version": clang_version_lines[0] if clang_version_lines else "unknown",
        "gcc_version": gcc_version_lines[0] if gcc_version_lines else "unknown",
        "python_version": platform.python_version(),
        "bpf_jit_enable": int(jit_enable) if jit_enable.isdigit() else jit_enable,
    }


class SysctlGuard:
    """Context manager guaranteeing exact sysctl restoration safely from any thread (EC-28)."""  # ---- 1

    def __init__(
        self,
        key: str = "kernel.bpf_stats_enabled",
        active_value: str = "1",
        *,
        reader: Callable[[str], str] = read_sysctl,
        writer: Callable[[str, str], None] = write_sysctl,
        install_sigterm: bool = True,
    ) -> None:
        """Configure the guarded sysctl key, active value, and I/O callbacks."""
        self.key = key
        self.active_value = active_value
        self._reader = reader
        self._writer = writer
        self._install_sigterm = install_sigterm
        self.pre_value = "0"
        self.post_value = "0"
        self.restore_failed = False
        self._prev_sigterm: Any = None

    def _can_manage_signal(self) -> bool:
        return self._install_sigterm and threading.current_thread() is threading.main_thread()

    def _read_post_value_fail_closed(self) -> str:
        try:
            return self._reader(self.key)
        except (OSError, RuntimeError, ValueError):
            return self.active_value

    def __enter__(self) -> Self:
        """Snapshot the current sysctl value, arm SIGTERM on main thread, and write active_value."""
        self.restore_failed = False
        self.pre_value = self._reader(self.key)
        self.post_value = self.pre_value
        if self._can_manage_signal():
            def _handle_sigterm(_signum: int, _frame: Any) -> None:
                raise SystemExit(143)

            self._prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        try:
            self._writer(self.key, self.active_value)
            self.post_value = self.active_value
        except BaseException:
            if self._prev_sigterm is not None and self._can_manage_signal():
                signal.signal(signal.SIGTERM, self._prev_sigterm)
                self._prev_sigterm = None
            raise
        return self

    def __exit__(self, _exc_type: object, _exc_value: object, _exc_tb: object) -> None:
        """Restore the pre-run sysctl value and previous SIGTERM handler, failing closed on error."""
        restore_target = self.pre_value
        try:
            self._writer(self.key, restore_target)
            self.post_value = self._reader(self.key)
        except (OSError, RuntimeError, ValueError) as exc:
            self.restore_failed = True
            self.post_value = self._read_post_value_fail_closed()
            sys.stderr.write(f"[!] Failed to restore {self.key}={restore_target}: {exc}\n")
        finally:
            if self._prev_sigterm is not None and self._can_manage_signal():
                signal.signal(signal.SIGTERM, self._prev_sigterm)
                self._prev_sigterm = None


_LEGACY_ALIASES: dict[str, Any] = {
    "PINNED_CFG_PATH": PINNED_CONFIG_PATH,
    "clear_pinned_cfg": clear_pinned_config,
    "path_exists_priv": path_exists_privileged,
    "read_drop_cnt_map": read_drop_counter_map,
    "read_proc_mem": read_process_memory,
    "run_cmd": run_command,
}


def __getattr__(name: str) -> Any:
    """Resolve backward-compatible abbreviated helper aliases lazily per PEP 562."""
    if name in _LEGACY_ALIASES:
        return _LEGACY_ALIASES[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public and legacy-alias kernel_introspect attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__) | set(_LEGACY_ALIASES))


# ======== 노트 ========
# 1 워커 스레드 안전 및 정확한 pre_value 원복 SysctlGuard
#   설명: 워커 스레드 진입 시 signal.signal() ValueError를 방지하기 위해 메인 스레드 여부를 검사하고,
#   종료 시 '0'/'1' 이진 가정 대신 실측된 self.pre_value(예: bpf_jit_enable='2')를 그대로 복원한다.
#   관련: kray/sla/pillars.py, kray/sla/runner.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: Linux bpf(2), Python signal Docs, POSIX Signals, 실용주의 프로그래머
