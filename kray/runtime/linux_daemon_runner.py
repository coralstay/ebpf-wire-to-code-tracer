# ---
# title: kray.runtime.linux_daemon_runner
# description: 로컬 Linux eBPF 데몬(tracer_daemon) 기동·/proc/maps 스냅샷·Uprobe 심볼 선택 어댑터
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 live_capture.py(21 imports, 769L)에서 로컬 Linux 데몬 실행·/proc 프로브·Uprobe
#   심볼 선택 책임을 응집 모듈로 분리해 FF-06(imports<=15) 및 FF-03(CC<=12)을 달성하고,
#   bpf_map_ops SSOT를 재사용해 중복 프로브·BPF 맵 폴링을 제거한다.
#   참고: Neal Ford Fitness Functions(FF-03/05/06), 리팩터링 2판(Extract Module, Decompose Conditional),
#   OWASP ASVS v5.0 V2, POSIX.1-2024 XBD §12.2, CWE-22/CWE-88/CWE-1333.
# [동작] 입력: CaptureConfig·바이너리/데몬 경로·BinarySymbolicator → 처리: Uprobe 인자 조립,
#   로컬 리스너 프로브, tracer_daemon 실행 및 /proc/<pid>/maps 수집 → 출력: (records, events, maps).
# [확인] test_verification_suite.py 및 arch-fitness.py --strict 통과.
# [한계] 실제 로컬 BPF 부착 실행은 Linux 커널 및 권한(CAP_BPF/sudo)을 요구한다.

"""Local Linux tracer_daemon execution, /proc/maps snapshotting, and Uprobe symbol selection."""

from __future__ import annotations

import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from kray.abi.constants import ROOT_DIR
from kray.abi.events import KrayEvent, normalize_hex_offset
from kray.cli.daemon_locator import resolve_daemon_binary
from kray.runtime.bpf_map_ops import (
    clear_pinned_runtime_config_map,
    find_pids_by_comm,
    probe_loopback_listeners,
    send_udp_probe,
    validate_iface,
    validate_uprobe_offset,
    wait_for_pinned_runtime_config_map,
)
from kray.runtime.capture_parser import parse_live_jsonl_events
from kray.symbolicator.symbolicator import BinarySymbolicator
from kray.transport.process_runner import stop_process_safely, sudo_prefix
from kray.transport.safe_regex import compile_safe_symbol_regex, safe_regex_search

__all__ = [
    "build_local_uprobe_args",
    "run_local_linux_capture",
    "run_local_linux_daemon",
    "select_live_uprobe_symbol",
]

_CRT_NOISE_SYMBOLS = frozenset(
    {
        "main",
        "_start",
        "_init",
        "_fini",
        "frame_dummy",
        "register_tm_clones",
        "deregister_tm_clones",
        "__do_global_dtors_aux",
        "_dl_relocate_static_pie",
        "call_weak_fn",
        "atexit",
        "__libc_csu_init",
        "__libc_csu_fini",
        "data_start",
        "__data_start",
    }
)
_IDENT_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_:]*$")


def _match_focus_symbol(
    text_funcs: list[tuple[str, int, str]],
    focus_symbol: str,
) -> str:
    for raw_name, _, demangled in text_funcs:
        if focus_symbol in (raw_name, demangled):
            return raw_name
    regex = compile_safe_symbol_regex(focus_symbol)
    for raw_name, _, demangled in text_funcs:
        if safe_regex_search(regex, raw_name) or safe_regex_search(regex, demangled):
            return raw_name
    return focus_symbol


def _is_eligible_app_symbol(raw_name: str, demangled: str) -> bool:
    if raw_name in _CRT_NOISE_SYMBOLS or demangled in _CRT_NOISE_SYMBOLS:
        return False
    if raw_name.startswith("__") or demangled.startswith("__"):
        return False
    return bool(_IDENT_SYMBOL_RE.match(raw_name))


def select_live_uprobe_symbol(
    server_bin: Path,
    text_funcs: list[tuple[str, int, str]],
    focus_symbol: str | None,
    symbolicator: BinarySymbolicator,
) -> str | None:
    """Choose the best Uprobe target symbol(s) for a live Linux binary."""
    if focus_symbol:
        return _match_focus_symbol(text_funcs, focus_symbol)
    if server_bin.name == "mock_server" and any(
        "execute_storage_query" in (raw, dem) for raw, _, dem in text_funcs
    ):
        return "execute_storage_query"
    if not text_funcs:
        return None
    app_candidates = [
        (raw_name, size)
        for raw_name, size, demangled in text_funcs
        if _is_eligible_app_symbol(raw_name, demangled)
    ]
    selected = symbolicator.select_auto_uprobe_targets(app_candidates)
    return ",".join(selected[:32]) if selected else None


def build_local_uprobe_args(
    config: Any,
    server_bin: Path,
    symbolicator: BinarySymbolicator,
    parsed_mod: str | None,
    parsed_hex: str | None,
) -> list[str]:
    """Assemble validated tracer_daemon -b/-s/-o flags for local Linux Uprobe attachment."""
    if parsed_hex:
        spec = f"{parsed_mod}:{parsed_hex}" if parsed_mod else parsed_hex
        valid_mod, valid_hex = validate_uprobe_offset(spec)
        mod_target = server_bin
        if valid_mod:
            search = (
                server_bin.resolve().parent / valid_mod,
                ROOT_DIR / valid_mod,
                symbolicator.lib_path,
            )
            mod_target = next((cand for cand in search if cand.exists() and not cand.is_symlink()), server_bin)
        return ["-b", str(mod_target.resolve()), "-o", normalize_hex_offset(valid_hex)]
    if sys.platform.startswith("linux") and server_bin.exists():
        text_funcs = symbolicator.load_elf_text_functions(mode="live").get(server_bin.name, [])
        chosen = select_live_uprobe_symbol(server_bin, text_funcs, config.focus_symbol, symbolicator)
        return ["-b", str(server_bin), "-s", chosen] if chosen else ["-b", str(server_bin)]
    if config.focus_symbol and _IDENT_SYMBOL_RE.match(config.focus_symbol):
        return ["-b", str(server_bin), "-s", config.focus_symbol]
    return []


def _read_proc_maps_if_nonempty(candidate_pid: int) -> str:
    proc_maps_path = Path(f"/proc/{candidate_pid}/maps")
    try:
        if not proc_maps_path.exists():
            return ""
        text = proc_maps_path.read_text(encoding="utf-8", errors="ignore")
        return text if text.strip() else ""
    except OSError:
        return ""


def _snapshot_live_maps(server_bin: Path, base_pid: int, explicit_pid: int = 0) -> str:
    candidate_pids: list[int] = []
    for pid_val in (explicit_pid, base_pid):
        if pid_val > 0 and pid_val not in candidate_pids:
            candidate_pids.append(pid_val)
    if server_bin.exists():
        candidate_pids.extend(find_pids_by_comm(server_bin.name, exclude=set(candidate_pids)))
    for candidate_pid in candidate_pids:
        maps_text = _read_proc_maps_if_nonempty(candidate_pid)
        if maps_text:
            return maps_text
    return ""


def _send_http_probe(connect_port: int, use_ipv6: bool, query_mode: str) -> None:
    family = socket.AF_INET6 if use_ipv6 else socket.AF_INET
    addr = ("::1" if use_ipv6 else "127.0.0.1", connect_port)
    host_hdr = f"[::1]:{connect_port}" if use_ipv6 else f"127.0.0.1:{connect_port}"
    payload = f"GET /compute?input={query_mode} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
    try:
        with socket.socket(family, socket.SOCK_STREAM) as http_probe_sock:
            http_probe_sock.settimeout(1.5)
            http_probe_sock.connect(addr)
            http_probe_sock.sendall(payload.encode("utf-8"))
            while http_probe_sock.recv(4096):
                pass
    except OSError:
        pass


def _drive_live_probes(
    daemon_process: subprocess.Popen[str],
    server_bin: Path,
    config: Any,
    probe_state: tuple[bool, bool, bool, bool],
    live_maps_text: str,
) -> str:
    tcp_open, use_ipv6, udp_open, udp_ipv6 = probe_state
    connect_port = int(config.port) if int(config.port) > 0 else 8080
    query_mode = "normal" if config.fast_mode else "futex"
    if daemon_process.poll() is None and tcp_open:
        for _ in range(4):
            if daemon_process.poll() is not None:
                break
            if not live_maps_text:
                live_maps_text = _snapshot_live_maps(server_bin, int(config.pid))
            _send_http_probe(connect_port, use_ipv6, query_mode)
            time.sleep(0.25)
    elif daemon_process.poll() is None and udp_open:
        for _ in range(2):
            if daemon_process.poll() is not None:
                break
            send_udp_probe(connect_port, udp_ipv6)
            time.sleep(0.2)
    return live_maps_text


def _binary_has_bpf_file_caps(binary: Path) -> bool:
    getcap_bin = next(
        (candidate for candidate in ("/usr/sbin/getcap", "/sbin/getcap", "/usr/bin/getcap") if Path(candidate).exists()),
        "",
    )
    if not getcap_bin:
        return False
    try:
        res = subprocess.run(
            [getcap_bin, str(binary)],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        out = res.stdout.lower()
        return ("cap_bpf" in out) or ("cap_sys_admin" in out)
    except (OSError, subprocess.SubprocessError):
        return False


def _build_local_daemon_argv(
    config: Any,
    daemon_bin: Path,
    uprobe_args: list[str],
    has_listener: bool,
) -> list[str]:
    duration_sec = "3" if has_listener else "2"
    safe_iface = validate_iface(str(config.iface))
    resolved_bin = daemon_bin.resolve()
    prefix = [] if _binary_has_bpf_file_caps(resolved_bin) else sudo_prefix()
    daemon_argv = [
        *([*prefix, "--"] if prefix else []),
        str(resolved_bin),
        "-p",
        str(int(config.port)),
        "-i",
        safe_iface,
        "-d",
        duration_sec,
        "-j",
        *uprobe_args,
    ]
    if int(config.pid) > 0:
        daemon_argv.extend(["-t", str(config.pid)])
    return daemon_argv


def _terminate_daemon_quietly(daemon_process: subprocess.Popen[str], *, use_sudo: bool = False) -> None:
    if daemon_process.poll() is None:
        stop_process_safely(daemon_process, use_sudo=use_sudo, timeout_sec=2.0)


def run_local_linux_daemon(
    config: Any,
    daemon_bin: Path,
    server_bin: Path,
    uprobe_args: list[str],
) -> tuple[list[dict[str, Any]], list[KrayEvent], str]:
    """Run local Linux tracer_daemon, drive loopback probes, and collect events + maps."""
    connect_port = int(config.port) if int(config.port) > 0 else 8080
    probe_state = probe_loopback_listeners(connect_port, config.proto)
    tcp_open, _, udp_open, _ = probe_state
    live_maps_text = _snapshot_live_maps(server_bin, int(config.pid))
    daemon_argv = _build_local_daemon_argv(config, daemon_bin, uprobe_args, tcp_open or udp_open)
    uses_sudo = bool(daemon_argv and daemon_argv[0] == "sudo")

    clear_pinned_runtime_config_map()
    daemon_process = subprocess.Popen(
        daemon_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        wait_for_pinned_runtime_config_map(daemon_process, max_polls=100)
        live_maps_text = _drive_live_probes(
            daemon_process, server_bin, config, probe_state, live_maps_text
        )
        out_str, err_str = daemon_process.communicate(timeout=60.0)
        if daemon_process.returncode not in (0, None):
            detail = (err_str or "").strip() or (out_str or "").strip()
            raise RuntimeError(f"Live tracer_daemon failed (rc={daemon_process.returncode}): {detail}")
        raw_records, events, _ = parse_live_jsonl_events(out_str)
        if not live_maps_text:
            first_pid = next((int(event.pid) for event in events if int(event.pid) > 0), 0)
            live_maps_text = _snapshot_live_maps(server_bin, int(config.pid), first_pid)
        return raw_records, events, live_maps_text
    finally:
        _terminate_daemon_quietly(daemon_process, use_sudo=uses_sudo)


def run_local_linux_capture(
    config: Any,
    symbolicator: BinarySymbolicator,
    parsed_mod: str | None,
    parsed_hex: str | None,
) -> tuple[list[dict[str, Any]], list[KrayEvent], str]:
    """Validate local Linux binaries, build Uprobe flags, and execute kray-daemon/tracer_daemon."""
    daemon_bin = resolve_daemon_binary()
    has_explicit_target = bool(config.binary_path)
    server_bin = (
        Path(config.binary_path).resolve()
        if has_explicit_target
        else (ROOT_DIR / "mock_server").resolve()
    )
    if has_explicit_target and not server_bin.exists():
        raise FileNotFoundError(f"Live target binary not found: {server_bin}")
    if daemon_bin is None or not daemon_bin.exists():
        raise FileNotFoundError(
            "Compiled kray-daemon/tracer_daemon binary not found (run './install.sh' or 'make install')"
        )
    uprobe_args = (
        build_local_uprobe_args(config, server_bin, symbolicator, parsed_mod, parsed_hex)
        if (has_explicit_target or parsed_hex)
        else []
    )
    return run_local_linux_daemon(config, daemon_bin, server_bin, uprobe_args)
