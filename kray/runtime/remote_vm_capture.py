# ---
# title: kray.runtime.remote_vm_capture
# description: macOS 호스트에서 원격 Linux VM으로 라이브 eBPF 트레이스를 위임하는 SSH 브리지 어댑터
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 live_capture.py(21 imports)에서 macOS→원격 VM 캡처 브리지를 분리해 FF-06 임포트
#   한도(<=15)를 준수하고, 하드코딩된 ~/ebpf-wire-to-code-tracer/live_trace.maps 경로를
#   remote_cd_prefix()(KRAY_DIR/VM_DIR SSOT)로 교체한다.
#   참고: Neal Ford Fitness Functions(FF-06), 리팩터링 2판(Extract Module), 소프트웨어 아키텍처 The Hard Parts,
#   OWASP ASVS v5.0 V1/V5, CWE-78/CWE-200/CWE-732.
# [동작] 입력: CaptureConfig·BinarySymbolicator·오프셋 힌트 → 처리: krayctl trace -j 호출 후
#   SSH로 원격 live_trace.maps 조회 및 JSONL 파싱 → 출력: (raw_records, events, live_maps).
# [확인] test_verification_suite.py 및 arch-fitness.py --strict 통과.
# [한계] 원격 VM 연결이 불가능한 오프라인 환경에서는 SSH 단계에서 RuntimeError를 반환한다.

"""Remote VM capture bridge invoking krayctl trace over SSH from non-Linux hosts."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from kray.abi.constants import ROOT_DIR
from kray.abi.events import KrayEvent, normalize_hex_offset
from kray.runtime.bpf_map_ops import validate_iface, validate_uprobe_offset
from kray.runtime.capture_parser import parse_live_jsonl_events
from kray.runtime.linux_daemon_runner import select_live_uprobe_symbol
from kray.symbolicator.symbolicator import BinarySymbolicator
from kray.transport.ssh_transport import (
    build_remote_ssh_cmd,
    remote_cd_prefix,
    to_remote_linux_path,
)

__all__ = ["run_remote_macos_trace"]


def _append_remote_uprobe_args(
    remote_cmd: list[str],
    config: Any,
    symbolicator: BinarySymbolicator,
    parsed_mod: str | None,
    parsed_hex: str | None,
) -> None:
    if parsed_hex:
        spec = f"{parsed_mod}:{parsed_hex}" if parsed_mod else parsed_hex
        valid_mod, valid_hex = validate_uprobe_offset(spec)
        remote_mod = to_remote_linux_path(valid_mod or config.binary_path, "libcrypto_mock.so")
        hex_val = normalize_hex_offset(valid_hex)
        remote_cmd.extend(["-b", remote_mod, "-o", hex_val])
        return
    remote_bin = "./mock_server"
    if config.binary_path:
        remote_bin = to_remote_linux_path(config.binary_path, Path(config.binary_path).name)
        remote_cmd.extend(["-b", remote_bin])
    text_funcs = symbolicator.load_elf_text_functions(mode="live").get(Path(remote_bin).name, [])
    chosen = select_live_uprobe_symbol(Path(remote_bin), text_funcs, config.focus_symbol, symbolicator)
    if chosen:
        remote_cmd.extend(["-s", chosen])


def _resolve_krayctl_trace_prefix() -> list[str]:
    repo_krayctl = ROOT_DIR / "krayctl"
    if repo_krayctl.is_file():
        return [sys.executable, str(repo_krayctl), "trace"]
    installed_krayctl = shutil.which("krayctl")
    if installed_krayctl:
        return [installed_krayctl, "trace"]
    return [sys.executable, "-m", "kray", "trace", "--demo"]


def run_remote_macos_trace(
    config: Any,
    symbolicator: BinarySymbolicator,
    parsed_mod: str | None,
    parsed_hex: str | None,
) -> tuple[list[dict[str, Any]], list[KrayEvent], str]:
    """Execute krayctl trace -j targeting the remote Linux VM and fetch live_trace.maps."""
    if config.binary_path:
        remote_bin_check = to_remote_linux_path(config.binary_path, Path(config.binary_path).name)
        if not symbolicator.check_and_preload_remote_binary(remote_bin_check, timeout=20.0):
            raise FileNotFoundError(f"Live target binary not found on target host: {config.binary_path}")
    safe_iface = validate_iface(str(config.iface))
    remote_cmd = [
        *_resolve_krayctl_trace_prefix(),
        "-j",
        "--no-autostart",
        "-p",
        str(int(config.port)),
        "-i",
        safe_iface,
        "--proto",
        str(config.proto).lower(),
    ]
    if int(config.pid) > 0:
        remote_cmd.extend(["-t", str(int(config.pid))])
    _append_remote_uprobe_args(remote_cmd, config, symbolicator, parsed_mod, parsed_hex)

    trace_process = subprocess.run(
        remote_cmd, capture_output=True, text=True, timeout=90.0, check=False
    )
    if trace_process.returncode != 0:
        detail = (trace_process.stderr or "").strip() or (trace_process.stdout or "").strip()
        raise RuntimeError(f"Remote live trace failed (rc={trace_process.returncode}): {detail}")
    raw_records, events, _ = parse_live_jsonl_events(trace_process.stdout)
    try:
        live_maps = subprocess.check_output(
            build_remote_ssh_cmd(f"{remote_cd_prefix()} && cat -- live_trace.maps 2>/dev/null || true"),
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=20.0,
        )
    except (OSError, subprocess.SubprocessError):
        live_maps = ""
    finally:
        try:
            subprocess.run(
                build_remote_ssh_cmd(f"{remote_cd_prefix()} && rm -f -- live_trace.maps"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    return raw_records, events, live_maps
