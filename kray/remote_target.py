#!/usr/bin/env python3
# ---
# title: kray.remote_target
# description: Rocky Linux 9.8 게스트 원격 실행 파사드 및 진입점(L3 kray.cli·L2 bpf_map_ops 위임)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] remote_target.py의 분산된 import 문(16건, FF-06 상한 초과)과 중복 BPF 고정 맵
#   대기/정리 코드를 L3 kray.cli 그룹 import 및 L2 bpf_map_ops SSOT로 정리하고 기존 CLI
#   액션과 _read_first_line 테스트 계약을 100% 보존한다.
#   참고: Neal Ford Evolutionary Fitness Functions(FF-06), 리팩터링 2판(Extract Module).
# [동작] 입력: CLI 액션(status/build/selftest/trace/verify-claims/verify-batch 등) →
#   처리: 해당 게스트 오퍼레이션 위임 → 출력: 종료 코드(SIGPIPE 정상 처리).
# [확인] test_property_and_regression.py(PBT-11/REG-03), test_advanced_quality.py, arch-fitness.py --strict.
# [한계] 실제 커널 BPF 로드·실행은 Rocky Linux 9.8 aarch64 게스트에서만 동작한다.

"""Pure-Python remote guest executor facade for Rocky Linux 9.8 aarch64."""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import time
from pathlib import Path

WORKSPACE_DIR = Path(__file__).resolve().parent.parent
if str(WORKSPACE_DIR) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_DIR))

from kray.cli import remote_trace_ops as _remote_trace_ops
from kray.cli import remote_verify_ops as _remote_verify_ops
from kray.cli import trace_args as _trace_args
from kray.runtime.bpf_map_ops import (
    clear_pinned_runtime_config_map,
    wait_for_pinned_runtime_config_map,
)
from kray.transport.cli_policy import run_with_clean_sigpipe
from kray.transport.process_runner import stop_process_safely

_check_udp_listener = _remote_trace_ops.check_udp_listener
_clamp_future_mtimes = _remote_trace_ops.clamp_future_mtimes
_remote_trace_impl = _remote_trace_ops.remote_trace
_resolve_elf_hex_offset = _remote_trace_ops.resolve_elf_hex_offset
_remote_verify_batch_impl = _remote_verify_ops.remote_verify_batch
_remote_verify_claims_impl = _remote_verify_ops.remote_verify_claims
_parse_remote_trace_args_impl = _trace_args.parse_remote_trace_args

__all__ = [
    "WORKSPACE_DIR",
    "_check_udp_listener",
    "_clamp_future_mtimes",
    "_read_first_line",
    "_resolve_elf_hex_offset",
    "main",
    "parse_remote_trace_args",
    "read_first_nonempty_line",
    "remote_build",
    "remote_check_artifacts",
    "remote_selftest",
    "remote_status",
    "remote_test_invalid_nic",
    "remote_test_json_purity",
    "remote_test_selective_layer",
    "remote_test_sigkill_recovery",
    "remote_test_symbol_resolve",
    "remote_test_verdict_and_max_events",
    "remote_trace",
    "remote_verify_batch",
    "remote_verify_claims",
]


def _read_first_line(path: str, default: str = "N/A") -> str:
    """Read and strip the first line of a file, returning default if empty or missing."""
    file_path = Path(path)
    if file_path.exists():
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            return lines[0].strip() if lines else default
        except OSError:
            return default
    return default


def read_first_nonempty_line(path: str, default: str = "N/A") -> str:
    """Read the first non-whitespace line of a file, returning default otherwise."""
    file_path = Path(path)
    if not file_path.exists():
        return default
    try:
        for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped:
                return stripped
    except OSError:
        return default
    return default


def _cmd_output_first_line(argv: list[str]) -> str:
    try:
        cmd_result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        lines = cmd_result.stdout.splitlines() if cmd_result.stdout else []
        return lines[0].strip() if lines else "N/A"
    except OSError:
        return "N/A"


def remote_status() -> int:
    btf_ok = Path("/sys/kernel/btf/vmlinux").is_file()
    mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore") if Path("/proc/mounts").exists() else ""
    bpf_fs_ok = "/sys/fs/bpf" in mounts
    cg_max, cg_cur = Path("/sys/fs/cgroup/memory.max"), Path("/sys/fs/cgroup/memory.current")
    cg_str = (
        f"memory.max={_read_first_line(str(cg_max))}, current={_read_first_line(str(cg_cur))}"
        if cg_max.exists() and cg_cur.exists()
        else "Not Cgroups v2"
    )
    print(f"Kernel Release:    {platform.release()}")
    print(f"Architecture:      {platform.machine()}")
    print(f"BPF JIT Enabled:   {_read_first_line('/proc/sys/net/core/bpf_jit_enable')}")
    print(f"BTF vmlinux:       {'Available (/sys/kernel/btf/vmlinux)' if btf_ok else 'MISSING'}")
    print(f"BPF Filesystem:    {'Mounted on /sys/fs/bpf' if bpf_fs_ok else 'NOT MOUNTED'}")
    print(f"Clang Version:     {_cmd_output_first_line(['clang', '--version'])}")
    print(f"bpftool Version:   {_cmd_output_first_line(['bpftool', 'version'])}")
    print(f"Cgroups v2 Mem:    {cg_str}")
    if btf_ok and bpf_fs_ok:
        print("Target VM Readiness: OK")
        return 0
    return 1


def remote_build() -> int:
    os.chdir(WORKSPACE_DIR)
    _clamp_future_mtimes()
    print("[*] Compiling micro-BPF modules...")
    subprocess.run(["make", "-C", "progs", "all"], check=True)
    print("[*] Linking unified composite BPF object via bpftool gen object and generating skeleton...")
    subprocess.run(
        [
            "bpftool", "gen", "object", "tracer_kernel_bpf.o",
            "progs/tracer_l2_xdp.bpf.o", "progs/tracer_l3_ip.bpf.o", "progs/tracer_l4_tcp.bpf.o",
            "progs/tracer_l5_syscall.bpf.o", "progs/tracer_l6_sched.bpf.o", "progs/tracer_l7_uprobe.bpf.o",
        ],
        check=True,
    )
    with open("tracer_kernel.skel.h", "wb") as skel_out:
        subprocess.run(["bpftool", "gen", "skeleton", "tracer_kernel_bpf.o"], stdout=skel_out, check=True)
    print("[*] Compiling test_progs, tracer_daemon, libtracer_kernel_sim.so, and mock binaries...")
    hardening_flags = [
        "-fstack-protector-strong",
        "-D_FORTIFY_SOURCE=2",
        "-Wformat",
        "-Wformat-security",
        "-fPIE",
        "-pie",
        "-Wl,-z,noexecstack",
        "-Wl,-z,relro,-z,now",
    ]
    daemon_c_files = sorted(str(p) for p in Path("daemon").glob("*.c"))
    sim_c_files = [
        "tests/native/kernel_sim_harness.c",
        "daemon/daemon_perfmap_parse.c",
        "daemon/daemon_perfmap.c",
        "daemon/daemon_perfmap_lru.c",
    ]
    subprocess.run(["gcc", "-std=gnu17", "-O2", "-Wall", "-Werror", "-I.", "-fPIC", "-shared", *sim_c_files, "-o", "libtracer_kernel_sim.so"], check=True)
    subprocess.run(["gcc", "-std=gnu17", "-O2", "-g", "-Wall", "-Werror", "-I.", "tests/native/test_progs.c", "-lbpf", "-lelf", "-lz", "-o", "test_progs"], check=True)
    subprocess.run(["gcc", "-std=gnu17", "-O2", "-g", "-Wall", "-Werror", "-I.", *hardening_flags, *daemon_c_files, "-lbpf", "-lelf", "-lz", "-o", "tracer_daemon"], check=True)
    subprocess.run(["g++", "-std=c++17", "-O0", "-g", "-Wall", "-Werror", "-fno-inline", "-fno-omit-frame-pointer", "-fPIC", "-shared", "tests/native/libcrypto_mock.cpp", "-o", "libcrypto_mock.so"], check=True)
    subprocess.run(["strip", "-x", "libcrypto_mock.so"], check=True)
    subprocess.run(["g++", "-std=c++17", "-O0", "-g", "-Wall", "-Werror", "-fno-inline", "-fno-omit-frame-pointer", "-pthread", "tests/native/mock_server.cpp", "-ldl", "-o", "mock_server"], check=True)
    print("[+] Remote build completed successfully!")
    return 0


def remote_selftest(layer_filter: str = "all") -> int:
    os.chdir(WORKSPACE_DIR)
    subprocess.run(["gcc", "-O2", "-g", "-Wall", "-Werror", "-I.", "tests/native/test_progs.c", "-lbpf", "-lelf", "-lz", "-o", "test_progs"], check=True)
    return subprocess.run(["sudo", "./test_progs", layer_filter], check=False).returncode


def remote_trace(args: list[str]) -> int:
    return _remote_trace_impl(args, WORKSPACE_DIR)


def remote_verify_claims() -> int:
    return _remote_verify_claims_impl(WORKSPACE_DIR, _read_first_line)


def remote_verify_batch(start_id: int = 1, end_id: int = 100) -> int:
    return _remote_verify_batch_impl(WORKSPACE_DIR, start_id=start_id, end_id=end_id)


def parse_remote_trace_args(
    args: list[str],
    resolve_offset: bool = True,
) -> tuple[list[str], str, bool, bool, str]:
    """Parse remote_trace CLI tokens with ELF offset resolution hook."""
    return _parse_remote_trace_args_impl(
        args,
        resolve_offset=resolve_offset,
        offset_resolver=_resolve_elf_hex_offset,
    )


def remote_check_artifacts() -> int:
    os.chdir(WORKSPACE_DIR)
    artifacts_ready = (
        Path("tracer_daemon").is_file() and os.access("tracer_daemon", os.X_OK)
        and Path("test_progs").is_file() and os.access("test_progs", os.X_OK)
        and Path("tracer_kernel_bpf.o").is_file()
    )
    return 0 if artifacts_ready else 1


def remote_test_sigkill_recovery() -> int:
    os.chdir(WORKSPACE_DIR)
    subprocess.run(["make", "tracer_daemon"], check=True)
    first_daemon = subprocess.Popen(
        ["sudo", "./tracer_daemon", "-p", "8080", "-i", "lo"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.2)
    child_res = subprocess.run(
        ["pgrep", "-P", str(first_daemon.pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    target_pids = [tok for tok in child_res.stdout.split() if tok.isdigit()]
    target_pids.append(str(first_daemon.pid))
    for pid_tok in target_pids:
        subprocess.run(
            ["sudo", "kill", "-9", "--", pid_tok],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    first_daemon.wait(timeout=5)
    time.sleep(0.4)
    recovery_run = subprocess.run(
        ["sudo", "timeout", "2", "./tracer_daemon", "-p", "8080", "-i", "lo"],
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stdout.write(recovery_run.stderr)
    return 0


def remote_test_invalid_nic() -> int:
    os.chdir(WORKSPACE_DIR)
    run_result = subprocess.run(
        ["sudo", "timeout", "2", "./tracer_daemon", "-p", "8080", "-i", "nonexistent_nic0"],
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stdout.write(run_result.stderr)
    return 0


def remote_test_json_purity() -> int:
    os.chdir(WORKSPACE_DIR)
    clear_pinned_runtime_config_map()
    server_proc = subprocess.Popen(["./mock_server", "8080"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.4)
        daemon = subprocess.Popen(
            ["sudo", "./tracer_daemon", "-p", "8080", "-j", "-c", "8", "-d", "3"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_pinned_runtime_config_map(daemon, timeout_sec=20.0)
        for _ in range(3):
            if daemon.poll() is not None:
                break
            subprocess.run(
                ["curl", "-s", "http://127.0.0.1:8080/compute?input=iso_test"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            time.sleep(0.15)
        out, _ = daemon.communicate(timeout=30)
    finally:
        stop_process_safely(server_proc)
    sys.stdout.write(out)
    return 0


def remote_test_symbol_resolve() -> int:
    os.chdir(WORKSPACE_DIR)
    run_symtab = subprocess.run(
        ["sudo", "./tracer_daemon", "-p", "8080", "-L", "7", "-b", "./mock_server", "-s", "execute_storage_query", "-d", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    run_dynsym = subprocess.run(
        ["sudo", "./tracer_daemon", "-p", "8080", "-L", "7", "-b", "./libcrypto_mock.so", "-s", "verify_request_token", "-d", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    run_missing = subprocess.run(
        ["sudo", "./tracer_daemon", "-p", "8080", "-b", "./mock_server", "-s", "nonexistent_fn_xyz999", "-d", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stdout.write(
        f"RC1={run_symtab.returncode}\n{run_symtab.stderr}\n"
        f"RC2={run_dynsym.returncode}\n{run_dynsym.stderr}\n"
        f"RC3={run_missing.returncode}\n{run_missing.stderr}\n"
    )
    passed = (
        run_symtab.returncode == 0 and ".symtab" in run_symtab.stderr
        and run_dynsym.returncode == 0 and ".dynsym" in run_dynsym.stderr
        and run_missing.returncode == 65
    )
    if passed:
        print("[+] Symbol resolution & fail-fast verification passed!")
    return 0 if passed else 1


def remote_test_selective_layer() -> int:
    os.chdir(WORKSPACE_DIR)
    run_result = subprocess.run(
        ["sudo", "./tracer_daemon", "-p", "8080", "-L", "4", "-d", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stdout.write(f"RC={run_result.returncode}\n{run_result.stderr}\n")
    passed = run_result.returncode == 0 and "Selective Layer Isolation (L4): bypassed 6" in run_result.stderr
    if passed:
        print("[+] Selective layer attachment & -L filtering verified!")
    return 0 if passed else 1


def remote_test_verdict_and_max_events() -> int:
    os.chdir(WORKSPACE_DIR)
    clear_pinned_runtime_config_map()
    server_proc = subprocess.Popen(["./mock_server", "8080"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.4)
        daemon = subprocess.Popen(
            ["sudo", "./tracer_daemon", "-p", "8080", "-c", "3", "-d", "4"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_pinned_runtime_config_map(daemon, timeout_sec=20.0)
        for _ in range(4):
            if daemon.poll() is not None:
                break
            subprocess.run(
                ["curl", "-s", "http://127.0.0.1:8080/compute?input=verdict_test"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            time.sleep(0.25)
        out, err = daemon.communicate(timeout=30)
    finally:
        stop_process_safely(server_proc)
    stdout_lines = len([line for line in out.splitlines() if line.strip()])
    sys.stdout.write(f"RC={daemon.returncode}\nSTDOUT_LINES={stdout_lines}\n{err}\n")
    passed = daemon.returncode == 0 and stdout_lines == 3 and "[VERDICT]" in err
    if passed:
        print("[+] Max-events (-c) and [VERDICT] bottleneck summary verified!")
    return 0 if passed else 1


def _handle_verify_batch_cli(rest: list[str]) -> int:
    try:
        start_id = int(rest[0]) if len(rest) >= 1 else 1
        end_id = int(rest[1]) if len(rest) >= 2 else 100
    except ValueError:
        sys.stderr.write("Error: verify-batch expects integer start_id and end_id (1..100)\n")
        return 2
    if not (1 <= start_id <= end_id <= 100):
        sys.stderr.write(
            f"Error: verify-batch range out of bounds ({start_id}..{end_id}); must satisfy 1 <= start <= end <= 100\n"
        )
        return 2
    return remote_verify_batch(start_id, end_id)


def main(argv: list[str] | None = None) -> int:
    cli_args = sys.argv[1:] if argv is None else list(argv)
    if not cli_args:
        return 2
    action, rest = cli_args[0], cli_args[1:]
    zero_arg_actions = {
        "status": remote_status,
        "build": remote_build,
        "verify-claims": remote_verify_claims,
        "check-artifacts": remote_check_artifacts,
        "test-sigkill-recovery": remote_test_sigkill_recovery,
        "test-invalid-nic": remote_test_invalid_nic,
        "test-json-purity": remote_test_json_purity,
        "test-symbol-resolve": remote_test_symbol_resolve,
        "test-selective-layer": remote_test_selective_layer,
        "test-verdict-and-max-events": remote_test_verdict_and_max_events,
    }
    if action in zero_arg_actions:
        return zero_arg_actions[action]()
    if action == "selftest":
        return remote_selftest(rest[0] if rest else "all")
    if action == "trace":
        return remote_trace(rest)
    if action == "verify-batch":
        return _handle_verify_batch_cli(rest)
    return 2


if __name__ == "__main__":
    sys.exit(run_with_clean_sigpipe(lambda: main(sys.argv[1:])))
