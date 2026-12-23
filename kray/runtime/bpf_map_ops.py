# ---
# title: kray.runtime.bpf_map_ops
# description: Linux BPF 고정 맵(PINNED_RUNTIME_CONFIG_MAP)·/proc 스캔·루프백 프로브·uprobe 오프셋 해석 SSOT
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존에 /sys/fs/bpf/kray_runtime_config_map 경로·대기/정리 루프가 4개 모듈(live_capture,
#   remote_trace_ops, remote_verify_ops, state_store)에 복제되었고, L3 state_store가
#   sudo bpftool 및 /proc/*/comm 스캔을 직접 호출하며 TCP/UDP 루프백 프로브와 uprobe_offset
#   파싱이 여러 계층에 중복 구현되어 있었다.
#   참고: 만들면서 배우는 클린아키텍처(계층 경계), 리팩터링 2판(Duplicated Code 제거, Extract Module),
#   소프트웨어 아키텍처 The Hard Parts(Connascence of Value & Algorithm), OWASP ASVS v5.0 V2,
#   CWE-22/CWE-78/CWE-88, 굳코드 배드코드.
# [동작] 입력: BPF 설정 스냅샷·포트·프로토콜·uprobe_offset 문자열 → 처리: 단일 SSOT 상수 기반
#   BPF 맵 정리/대기/핫리로드, /proc/*/comm 탐색, 컨텍스트 매니저 TCP/UDP 루프백 프로브 → 출력: 상태/결과.
# [확인] test_verification_suite.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] BPF 맵 조작과 /proc 스캔은 Linux 런타임에서 활성화되며 macOS에서는 안전하게 no-op/False를 반환한다.

"""Single Source of Truth for BPF pinned config map ops, /proc comm lookup, and loopback probes."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kray.abi.constants import PINNED_RUNTIME_CONFIG_MAP, ROOT_DIR
from kray.abi.events import KrayRuntimeCfg
from kray.transport.process_runner import sudo_prefix

__all__ = [
    "PINNED_RUNTIME_CONFIG_MAP",
    "check_udp_listener",
    "clear_pinned_runtime_config_map",
    "find_pids_by_comm",
    "has_live_pinned_kray_map",
    "probe_loopback_listeners",
    "resolve_uprobe_offset_and_lib",
    "send_udp_probe",
    "sync_linux_pinned_bpf_map",
    "try_tcp_loopback_connect",
    "validate_iface",
    "validate_uprobe_offset",
    "wait_for_pinned_runtime_config_map",
]

_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$")
_UPROBE_OFFSET_RE = re.compile(r"^(?:([A-Za-z0-9][A-Za-z0-9._-]{0,127}):)?(0[xX][0-9a-fA-F]{1,16})$")


def validate_iface(iface: str) -> str:
    """Validate Linux network interface name (IFNAMSIZ-1 <= 15, no leading '-' or shell chars)."""
    if not isinstance(iface, str) or not _IFACE_RE.match(iface):
        raise ValueError(f"Invalid network interface name: {iface!r}")
    return iface


def validate_uprobe_offset(uprobe_offset: str) -> tuple[str | None, str]:
    """Validate '[module:]0x<hex>' uprobe offset strictly without path traversal or shell chars."""
    if not isinstance(uprobe_offset, str):
        raise TypeError(f"uprobe_offset must be a string, got {type(uprobe_offset).__name__}")
    match = _UPROBE_OFFSET_RE.match(uprobe_offset)
    if not match:
        raise ValueError(f"Invalid uprobe_offset format: {uprobe_offset!r}")
    parsed_mod = match.group(1)
    if parsed_mod is not None and ".." in parsed_mod:
        raise ValueError(f"Invalid uprobe_offset module name: {parsed_mod!r}")
    return parsed_mod, f"0x{match.group(2)[2:].lower()}"


def _default_pin_path(map_path: Path | None) -> Path:
    return Path(PINNED_RUNTIME_CONFIG_MAP) if map_path is None else map_path


def clear_pinned_runtime_config_map(map_path: Path | None = None) -> None:
    """Remove any stale pinned kray_runtime_config_map before starting tracer_daemon."""
    target = _default_pin_path(map_path)
    if os.geteuid() != 0:
        res = subprocess.run(
            [*sudo_prefix(), "rm", "-f", "--", str(target)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
        if res.returncode == 0:
            return
    try:
        target.unlink()
    except OSError:
        pass


def _pinned_map_exists(target: Path) -> bool:
    if os.geteuid() == 0:
        return target.exists()
    check_res = subprocess.run(
        [*sudo_prefix(), "test", "-e", str(target)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5.0,
        check=False,
    )
    return check_res.returncode == 0


def wait_for_pinned_runtime_config_map(
    daemon_process: subprocess.Popen[Any],
    *,
    max_polls: int = 100,
    timeout_sec: float | None = None,
    map_path: Path | None = None,
) -> bool:
    """Poll until tracer_daemon pins its runtime config map or exits."""
    target = _default_pin_path(map_path)
    deadline = (time.monotonic() + timeout_sec) if timeout_sec is not None else None
    polls = 0
    while True:
        if daemon_process.poll() is not None:
            return False
        if _pinned_map_exists(target):
            return True
        polls += 1
        if deadline is not None and time.monotonic() >= deadline:
            return False
        if deadline is None and polls >= max_polls:
            return False
        time.sleep(0.05)


def _proc_comm_matches(pid_str: str, expected_comm: bytes) -> bool:
    try:
        with open(f"/proc/{pid_str}/comm", "rb") as comm_file:
            return comm_file.read(32).strip() == expected_comm
    except OSError:
        return False


def find_pids_by_comm(target_comm: str, exclude: set[int] | None = None) -> list[int]:
    """Scan /proc/<pid>/comm for processes matching target_comm (max 15 chars)."""
    expected = target_comm[:15].encode("utf-8", errors="ignore")
    excluded = exclude or set()
    matched: list[int] = []
    try:
        entries = list(os.scandir("/proc"))
    except OSError:
        return matched
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid_int = int(entry.name)
        if pid_int not in excluded and _proc_comm_matches(entry.name, expected):
            matched.append(pid_int)
    return matched


def has_live_pinned_kray_map(pinned_map: Path | None = None) -> bool:
    """Return True if the pinned BPF config map is visible or kray-daemon/tracer_daemon is running."""
    target = _default_pin_path(pinned_map)
    if os.geteuid() == 0 or os.access(target.parent, os.R_OK | os.X_OK):
        return target.exists()
    return bool(find_pids_by_comm("kray-daemon") or find_pids_by_comm("tracer_daemon"))


def sync_linux_pinned_bpf_map(
    runtime_cfg: dict[str, Any] | Callable[[], dict[str, Any]],
    hotreload_lock: threading.Lock,
    pinned_map: Path | None = None,
) -> None:
    """Update pinned kray_runtime_config_map[0] on Linux via bpftool if daemon is active."""
    if not sys.platform.startswith("linux"):
        return
    target = _default_pin_path(pinned_map)
    if not has_live_pinned_kray_map(target):
        return
    bpftool_bin = shutil.which("bpftool") or "/usr/sbin/bpftool"
    if not Path(bpftool_bin).exists():
        return
    with hotreload_lock:
        latest_cfg = runtime_cfg() if callable(runtime_cfg) else runtime_cfg
        cfg_struct = KrayRuntimeCfg(
            target_pid=int(latest_cfg["target_pid"]),
            target_port=int(latest_cfg["target_port"]),
            capture_enabled=1 if latest_cfg["capture_enabled"] else 0,
            filter_flags=int(latest_cfg.get("filter_flags", 0)),
            config_epoch=int(latest_cfg["config_epoch"]),
        )
        val_hex = [f"0x{byte:02x}" for byte in bytes(cfg_struct)]
        argv = [*sudo_prefix(), bpftool_bin, "map", "update", "pinned", str(target)]
        argv.extend(["key", "0x00", "0x00", "0x00", "0x00", "value", *val_hex])
        try:
            subprocess.run(
                argv, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5
            )
        except (OSError, subprocess.SubprocessError):
            pass


def try_tcp_loopback_connect(
    family: int,
    host: str,
    port: int,
    timeout_sec: float = 0.2,
) -> bool:
    """Probe whether a local TCP loopback listener accepts connections on (host, port)."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe_sock:
            probe_sock.settimeout(timeout_sec)
            return probe_sock.connect_ex((host, port)) == 0
    except OSError:
        return False


def check_udp_listener(port_num: int) -> tuple[bool, bool]:
    """Return (is_bound, is_ipv6) if any local UDP socket is bound on port_num."""
    hex_port = f":{port_num:04X}"
    for proc_udp_path, is_v6 in (("/proc/net/udp", False), ("/proc/net/udp6", True)):
        try:
            lines = Path(proc_udp_path).read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for udp_table_line in lines:
            cols = udp_table_line.split()
            if len(cols) >= 4 and cols[1].upper().endswith(hex_port) and cols[3] in ("07", "01"):
                return True, is_v6
    return False, False


def probe_loopback_listeners(
    port_num: int,
    proto_filter: str,
) -> tuple[bool, bool, bool, bool]:
    """Return (tcp_open, tcp_is_ipv6, udp_open, udp_is_ipv6) for local loopback listeners."""
    tcp_open = False
    tcp_ipv6 = False
    lowered_proto = str(proto_filter).lower()
    if lowered_proto != "udp":
        tcp_open = try_tcp_loopback_connect(socket.AF_INET, "127.0.0.1", port_num)
        if not tcp_open and try_tcp_loopback_connect(socket.AF_INET6, "::1", port_num):
            tcp_open = True
            tcp_ipv6 = True
    if tcp_open or lowered_proto not in ("udp", "all"):
        return tcp_open, tcp_ipv6, False, False
    udp_open, udp_ipv6 = check_udp_listener(port_num)
    return False, False, udp_open, udp_ipv6


def send_udp_probe(port_num: int, use_ipv6: bool) -> None:
    """Send one bounded UDP loopback probe packet using a context-managed socket."""
    family = socket.AF_INET6 if use_ipv6 else socket.AF_INET
    udp_dst = ("::1" if use_ipv6 else "127.0.0.1", port_num)
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as udp_probe_sock:
            udp_probe_sock.settimeout(0.2)
            udp_probe_sock.sendto(b"KRAY_UDP_PROBE", udp_dst)
            try:
                udp_probe_sock.recvfrom(1024)
            except OSError:
                pass
    except OSError:
        pass


def resolve_uprobe_offset_and_lib(
    binary_path: str | None,
    lib_path: str | None,
    uprobe_offset: str | None,
) -> tuple[str | None, str | None, str | None]:
    """Parse validated 'module:0xoffset' or '0xoffset' and resolve module in approved dirs."""
    if not uprobe_offset:
        return lib_path, None, None
    parsed_mod, parsed_hex = validate_uprobe_offset(uprobe_offset)
    if parsed_mod is None:
        return lib_path, None, parsed_hex
    effective_lib = lib_path
    if not effective_lib:
        candidates: list[Path] = []
        if binary_path:
            candidates.append(Path(binary_path).resolve().parent / parsed_mod)
        candidates.append(ROOT_DIR / parsed_mod)
        for cand in candidates:
            if cand.exists() and not cand.is_symlink():
                effective_lib = str(cand.resolve())
                break
    return effective_lib, parsed_mod, parsed_hex
