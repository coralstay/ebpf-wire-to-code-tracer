# ---
# title: kray.cli.remote_trace_ops
# description: 원격 Rocky Linux 9.8 게스트 라이브 eBPF 트레이스 실행기(SSOT 위임·FF-03 준수)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] remote_trace_ops에 중복 구현되었던 TCP/UDP 루프백 프로브, BPF 고정 맵 대기/삭제,
#   ELF 오프셋 해석을 L2 bpf_map_ops 및 L1 elf_parser SSOT로 통합하고, 고복잡도 함수
#   (remote_trace CC=16, _apply_default_daemon_args CC=13, _finalize_remote_trace_output CC=13)를
#   FF-03(CC<=12) 이하로 분해한다.
#   참고: Code Complete 2 Ch.8·Ch.19, 리팩터링 2판(Duplicated Code 제거·Extract Function),
#   소프트웨어 아키텍처 The Hard Parts(Connascence of Algorithm), OWASP ASVS v5.0 V5/V12,
#   RFC 3986, CWE-918/CWE-732/CWE-200, 굳코드 배드코드.
# [동작] 입력: 원격 트레이스 인자 리스트 → 처리: TraceCliOptions 파싱, 리스너 탐색/mock_server
#   기동, tracer_daemon 실행 및 프로브 전송 → 출력: 표준 종료 코드.
# [확인] test_property_and_regression.py, test_advanced_quality.py 및 arch-fitness.py --strict 통과.
# [한계] 실제 커널 BPF 첨부는 Rocky Linux 9.8 aarch64 게스트에서만 동작한다.

"""Modularized remote live eBPF trace executor for Rocky Linux 9.8 guests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import TextIO

from kray.cli.trace_args import (
    TraceCliOptions,
    build_probe_url,
    parse_remote_trace_options,
)
from kray.proto import dissect_frame, format_frame_tree
from kray.runtime.bpf_map_ops import (
    check_udp_listener,
    clear_pinned_runtime_config_map,
    probe_loopback_listeners,
    send_udp_probe,
    wait_for_pinned_runtime_config_map,
)
from kray.symbolicator.elf_parser import resolve_elf_hex_offset
from kray.transport.cache_store import atomic_write_text
from kray.transport.process_runner import stop_process_safely

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

__all__ = [
    "check_udp_listener",
    "clamp_future_mtimes",
    "remote_trace",
    "resolve_elf_hex_offset",
]


def _clamp_file_mtime(entry: Path, now: float) -> None:
    try:
        if entry.stat().st_mtime > now + 1.0:
            os.utime(entry, (now, now))
    except OSError:
        pass


def clamp_future_mtimes() -> None:
    """Clamp source mtimes ahead of VM wall clock (e.g. host/VM clock skew after sleep)."""
    now = time.time()
    for root_dir in (Path(), Path("progs"), Path("daemon"), Path("kray")):
        if not root_dir.is_dir():
            continue
        for entry in root_dir.iterdir():
            if entry.is_file():
                _clamp_file_mtime(entry, now)


def _ensure_remote_binaries(json_mode: bool) -> None:
    clamp_future_mtimes()
    daemon_bin = Path("./tracer_daemon")
    src_deps = [
        Path("progs/kray_common.h"),
        Path("progs/kray_bpf_core_compat.h"),
        *Path("daemon").glob("*.c"),
        *Path("daemon").glob("*.h"),
        *Path("progs").glob("*.h"),
        *Path("progs").glob("*.bpf.c"),
    ]
    needs_build = (not daemon_bin.exists()) or any(
        dep.exists() and dep.stat().st_mtime > daemon_bin.stat().st_mtime for dep in src_deps
    )
    if needs_build:
        subprocess.run(
            ["make", "tracer_daemon"],
            stdout=sys.stderr if json_mode else None,
            stderr=sys.stderr if json_mode else None,
            check=True,
        )
    if not Path("./mock_server").exists() or not Path("./libcrypto_mock.so").exists():
        subprocess.run(
            [
                "g++", "-std=c++17", "-O0", "-g", "-fno-inline", "-fno-omit-frame-pointer",
                "-fPIC", "-shared", "tests/native/libcrypto_mock.cpp", "-o", "libcrypto_mock.so",
            ],
            check=True,
        )
        subprocess.run(["strip", "-x", "libcrypto_mock.so"], check=True)
        subprocess.run(
            [
                "g++", "-std=c++17", "-O0", "-g", "-fno-inline", "-fno-omit-frame-pointer",
                "-pthread", "tests/native/mock_server.cpp", "-ldl", "-o", "mock_server",
            ],
            check=True,
        )


def _extract_target_port(daemon_args: list[str]) -> tuple[str, str, bool]:
    target_port = "8080"
    has_port_flag = False
    for token_index, token in enumerate(daemon_args):
        if token in ("-p", "--port") and token_index + 1 < len(daemon_args):
            target_port = daemon_args[token_index + 1]
            has_port_flag = True
        elif token.startswith("--port="):
            target_port = token.split("=", 1)[1]
            has_port_flag = True
    if not target_port.isdigit() or not (0 <= int(target_port) <= 65535):
        raise ValueError(f"Invalid target port: {target_port!r}")
    srv_port = target_port if int(target_port) > 0 else "8080"
    return target_port, srv_port, has_port_flag


def _probe_remote_listeners(srv_port: int, proto_filter: str) -> tuple[bool, str, bool, bool]:
    """Delegate TCP/UDP loopback listener probing to L2 bpf_map_ops SSOT."""  # ---- 1
    tcp_open, tcp_v6, udp_open, udp_v6 = probe_loopback_listeners(srv_port, proto_filter)
    connect_host = "::1" if (tcp_open and tcp_v6) else "127.0.0.1"
    return tcp_open, connect_host, udp_open, udp_v6


def _has_any_flag(daemon_args: list[str], flags: tuple[str, ...]) -> bool:
    return any(flag in daemon_args for flag in flags)


def _apply_default_daemon_args(daemon_args: list[str]) -> None:
    if not _has_any_flag(daemon_args, ("-d", "--duration")):
        daemon_args.extend(["-d", "3"])
    has_binary = _has_any_flag(daemon_args, ("-b", "--binary"))
    has_symbol = _has_any_flag(daemon_args, ("-s", "--symbol"))
    has_offset = _has_any_flag(daemon_args, ("-o", "--offset"))
    if not has_binary:
        if has_symbol:
            daemon_args.extend(["-b", "./mock_server"])
        elif not has_offset:
            daemon_args.extend(["-b", "./mock_server", "-s", "execute_storage_query"])
        return
    has_mock_binary = any(token in ("./mock_server", "mock_server") for token in daemon_args)
    if has_mock_binary and not (has_symbol or has_offset):
        daemon_args.extend(["-s", "execute_storage_query"])


def _send_remote_http_traffic(
    daemon_proc: subprocess.Popen[bytes],
    connect_host: str,
    srv_port: str,
    custom_url: str,
    json_mode: bool,
) -> None:
    host_url = f"[::1]:{srv_port}" if connect_host == "::1" else f"127.0.0.1:{srv_port}"
    probe_url = build_probe_url(host_url, custom_url)
    if not json_mode:
        print("[+] tracer_daemon attached to kernel hooks. Generating live traffic...\n")
        print("================================================================================")
        print(" [ACTUAL APPLICATION TRAFFIC (L7 Wire Payload)]")
        print("================================================================================")
        print(f"GET {custom_url} HTTP/1.1 | Host: {connect_host}:{srv_port}\n")
    curl_res = subprocess.run(
        ["curl", "-g", "-i", "-s", "-S", "--max-time", "5", "--proto", "=http,https", "--", probe_url],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    for _ in range(3):
        if daemon_proc.poll() is not None:
            break
        time.sleep(0.25)
        subprocess.run(
            ["curl", "-g", "-s", "--max-time", "5", "--proto", "=http,https", "--", probe_url],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    if not json_mode:
        for line in curl_res.stdout.splitlines():
            print(f"    {line}")
        print()
        req_wire = (
            f"GET {custom_url} HTTP/1.1\r\n"
            f"Host: {host_url}\r\n"
            "User-Agent: curl\r\n"
            "Accept: */*\r\n\r\n"
        ).encode()
        print(format_frame_tree(dissect_frame(req_wire, proto_hint="http1")))
        print()


def _send_remote_udp_traffic(daemon_proc: subprocess.Popen[bytes], srv_port: int, udp_is_v6: bool) -> None:
    for _ in range(2):
        if daemon_proc.poll() is not None:
            break
        send_udp_probe(srv_port, udp_is_v6)
        time.sleep(0.2)


def _extract_pid_from_json_log(log_path: Path) -> int:
    if not log_path.exists():
        return 0
    for raw_line in log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw_line.strip()
        if not (stripped.startswith("{") and '"pid":' in stripped):
            continue
        try:
            pid_val = int(json.loads(stripped).get("pid", 0))
        except (ValueError, TypeError):
            continue
        if pid_val > 0:
            return pid_val
    return 0


def _snapshot_remote_maps(server_proc: subprocess.Popen[bytes] | None, json_mode: bool, log_path: Path) -> None:
    maps_pid = server_proc.pid if server_proc is not None else 0
    if maps_pid == 0 and json_mode:
        maps_pid = _extract_pid_from_json_log(log_path)
    if maps_pid <= 0:
        return
    proc_maps = Path(f"/proc/{maps_pid}/maps")
    try:
        if proc_maps.exists():
            atomic_write_text(
                Path("live_trace.maps"),
                proc_maps.read_text(encoding="utf-8", errors="ignore"),
                mode=0o600,
            )
    except OSError:
        pass


def _emit_daemon_failure(daemon_exit_code: int, log_path: Path, err_log_path: Path) -> int:
    err_txt = err_log_path.read_text(encoding="utf-8", errors="replace") if err_log_path.exists() else ""
    if not err_txt.strip() and log_path.exists():
        err_txt = log_path.read_text(encoding="utf-8", errors="replace")
    if err_txt.strip():
        sys.stderr.write(err_txt)
    return int(daemon_exit_code)


def _finalize_remote_trace_output(
    daemon_exit_code: int,
    log_path: Path,
    err_log_path: Path,
    options: TraceCliOptions,
    srv_port: str,
) -> int:
    if daemon_exit_code != 0:
        return _emit_daemon_failure(daemon_exit_code, log_path, err_log_path)
    if not options.json_mode:
        print("================================================================================")
        print(" [CORRELATED eBPF WIRE-TO-CODE TELEMETRY STREAM]")
        print("================================================================================")
    log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    if log_text:
        sys.stdout.write(log_text)
        sys.stdout.flush()
    has_events = (
        any(line.strip().startswith("{") for line in log_text.splitlines())
        if options.json_mode
        else bool(log_text.strip())
    )
    if options.no_autostart and not has_events:
        sys.stderr.write(f"[-] Live kernel capture observed 0 events on port {srv_port}\n")
        return 1
    return 0


def _maybe_start_mock_server(
    port_open: bool,
    udp_open: bool,
    options: TraceCliOptions,
    srv_port: str,
) -> subprocess.Popen[bytes] | None:
    if port_open or udp_open or options.no_autostart or options.proto_filter == "udp":
        return None
    server_proc = subprocess.Popen(
        ["./mock_server", srv_port],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.3)
    return server_proc


def _open_private_log_file(path: Path) -> TextIO:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        os.close(fd)
        raise
    return os.fdopen(fd, "w", encoding="utf-8")


def _run_daemon_and_traffic(
    daemon_cmd: list[str],
    log_path: Path,
    err_log_path: Path,
    listener_state: tuple[bool, str, bool, bool],
    server_proc: subprocess.Popen[bytes] | None,
    srv_port: str,
    options: TraceCliOptions,
) -> int:
    port_open, connect_host, udp_open, udp_v6 = listener_state
    with _open_private_log_file(log_path) as log_file, _open_private_log_file(err_log_path) as err_file:
        daemon_proc = subprocess.Popen(
            daemon_cmd,
            stdout=log_file,
            stderr=err_file if options.json_mode else subprocess.STDOUT,
        )
        try:
            wait_for_pinned_runtime_config_map(daemon_proc, max_polls=80)
            if port_open or server_proc is not None:
                _send_remote_http_traffic(daemon_proc, connect_host, srv_port, options.custom_url, options.json_mode)
            elif udp_open:
                _send_remote_udp_traffic(daemon_proc, int(srv_port), udp_v6)
            daemon_proc.wait()
        finally:
            if daemon_proc.poll() is None:
                stop_process_safely(daemon_proc, use_sudo=True, timeout_sec=3.0)
    return int(daemon_proc.returncode or 0)


def remote_trace(args: list[str], workspace_dir: Path) -> int:
    """Execute live kernel tracing workflow on the target Linux host."""  # ---- 2
    os.chdir(workspace_dir)
    try:
        options = parse_remote_trace_options(
            args,
            resolve_offset=True,
            offset_resolver=resolve_elf_hex_offset,
        )
        daemon_args = list(options.daemon_args)
        target_port, srv_port, has_port_flag = _extract_target_port(daemon_args)
    except ValueError as exc:
        sys.stderr.write(f"[-] Error: {exc}\n")
        return 64

    _ensure_remote_binaries(options.json_mode)
    listener_state = _probe_remote_listeners(int(srv_port), options.proto_filter)
    port_open, _, udp_open, _ = listener_state
    server_proc = _maybe_start_mock_server(port_open, udp_open, options, srv_port)

    if not options.json_mode:
        srv_pid_str = str(server_proc.pid) if server_proc is not None else "external"
        print(f"[+] Target server running (PID: {srv_pid_str}, Port: {srv_port})")
    _apply_default_daemon_args(daemon_args)
    daemon_cmd = ["sudo", "./tracer_daemon", *([] if has_port_flag else ["-p", target_port]), *daemon_args]
    log_path = Path("live_trace.json" if options.json_mode else "live_trace.log")
    err_log_path = Path("live_trace.err")
    clear_pinned_runtime_config_map()

    try:
        daemon_exit_code = _run_daemon_and_traffic(
            daemon_cmd, log_path, err_log_path, listener_state, server_proc, srv_port, options
        )
        if daemon_exit_code == 0:
            _snapshot_remote_maps(server_proc, options.json_mode, log_path)
        return _finalize_remote_trace_output(daemon_exit_code, log_path, err_log_path, options, srv_port)
    finally:
        stop_process_safely(server_proc)


# ======== 노트 ========
# 1 L2 bpf_map_ops 및 L1 elf_parser 단일 SSOT 위임
#   설명: TCP/UDP 루프백 프로브, BPF 고정 맵 대기/정리, ELF 오프셋 해석 중복을 제거하고 단일 공유 구현에 위임한다.
#   개념: 리팩터링 2판(Duplicated Code 제거) · 소프트웨어 아키텍처 The Hard Parts
# 2 안전한 자식 프로세스 수명 관리
#   설명: 전역 killall -9 대신 자신이 기동한 server_proc PID만 try/finally에서 stop_process_safely로 회수해 동일 호스트의 무관한 프로세스 피해를 방지한다.
#   개념: 리팩터링 2판 Extract Function · EC-30
