# ---
# title: kray.host_ops_suites
# description: kray 호스트 측 검증·카오스·클레임·통합 테스트 서브커맨드 실행기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] host_ops.py(636줄)에서 테스트 스위트 오케스트레이션(cmd_chaos, cmd_claims, cmd_run_all,
#   cmd_test)을 분리해 핵심 원격 동기화·트레이스 실행기와 테스트 디스패처의 결합도를 낮춘다.
# [동작] 입력: CLI 인자 리스트 및 host_ops 컨텍스트 콜백 → 처리: 인자 검증 후 로컬 또는 원격
#   테스트 스크립트 실행 → 출력: 표준 BSD sysexits 종료 코드.
# [확인] test_all_command_scenarios.py, test_cli_installable.py, test_property_and_regression.py 통과.
# [한계] 원격 실행(-r/--remote)은 SSH 대상 호스트 가용성과 sudo 권한에 의존한다.

"""Host-side kray verification suite runners (chaos, claims, run-all, test)."""

from __future__ import annotations

import shlex
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kray import EX_CLI_USAGE_ERROR, EX_OK
from kray.cli.trace_args import has_help_flag
from kray.help_docs import help_test, print_banner
from kray.transport.cli_policy import ColorPolicy
from kray.transport.ssh_transport import (
    build_ssh_prefix,
    remote_cd_prefix,
    validate_ssh_host,
)

_KNOWN_TEST_FLAGS = frozenset(
    {
        "-r", "--remote",
        "-s", "--suite",
        "-f", "--failure", "failure",
        "-c", "--cli", "cli",
        "-m", "--scenarios", "scenarios",
        "--all", "all",
    }
)


def run_cmd_chaos(args: list[str], *, local_dir: Path, subprocess_mod: Any = subprocess) -> int:
    if has_help_flag(args):
        print("Usage: kray chaos")
        print("Execute chaos & fuzzing stress test suite.")
        return EX_OK
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    print(f"{palette.blue}[*] Executing Chaos Edge-Case Stress Validation Suite...{palette.reset}")
    return subprocess_mod.run(
        [sys.executable, str(local_dir / "tests" / "test_verification_suite.py"), "-v", "-k", "adv_04|adv_05|adv_06|adv_08"],
        check=False,
    ).returncode


def run_cmd_claims(
    args: list[str],
    *,
    local_dir: Path,
    sync_fn: Callable[[], int],
    remote_fn: Callable[[str], int],
    subprocess_mod: Any = subprocess,
) -> int:
    if has_help_flag(args):
        print("Usage: kray claims")
        print("Verify Claims 1-5 on target Linux kernel and Claim 6 in local failure-conditions suite.")
        return EX_OK
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    sync_rc = sync_fn()
    if sync_rc != 0:
        return sync_rc
    exit_code = remote_fn("verify-claims")
    if exit_code != 0:
        return exit_code
    print(f"\n{palette.bold}{palette.blue}[CLAIM 6] Local Failure Conditions Simulation Suite{palette.reset}")
    exit_code = subprocess_mod.run(
        [sys.executable, str(local_dir / "tests" / "test_failure_conditions.py"), "--iterations", "5"],
        check=False,
    ).returncode
    if exit_code == 0:
        print(f"{palette.green}[+] Claims 1-5 verified on target Linux kernel; Claim 6 verified on local C simulator.{palette.reset}")
    return exit_code


def run_cmd_run_all(
    args: list[str],
    *,
    local_dir: Path,
    selftest_fn: Callable[[list[str]], int],
    subprocess_mod: Any = subprocess,
) -> int:
    if has_help_flag(args):
        print("Usage: kray run-all")
        print("Execute configured verification suites (selftest, live packets, failure checks, unittest).")
        return EX_OK
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    suites = (
        ("[SUITE 1/7] Michael Kerrisk TLPI CLI Standards & Sysexits Suite", [sys.executable, str(local_dir / "tests" / "test_cli_standards.py")]),
        ("[SUITE 2/7] Failure Conditions 20-Iteration Continuous Reliability Suite", [sys.executable, str(local_dir / "tests" / "test_failure_conditions.py"), "--iterations", "20"]),
        ("[SUITE 3/7] Real Packet Wire Transmission & Socket Interception Suite", [sys.executable, str(local_dir / "tests" / "test_live_packets.py")]),
        ("[SUITE 4/7] 22-Protocol Data Frame Decode Suite", [sys.executable, "-m", "kray", "proto", "test"]),
        ("[SUITE 5/7] 24-Suite Full Integration Verification Suite", [sys.executable, str(local_dir / "tests" / "test_verification_suite.py")]),
    )
    for title, command_argv in suites:
        print(f"\n{palette.bold}{palette.blue}{title}{palette.reset}")
        exit_code = subprocess_mod.run(command_argv, check=False).returncode
        if exit_code != 0:
            return exit_code
    print(f"\n{palette.bold}{palette.blue}[SUITE 6/7] Target Machine (Rocky Linux 9.8 aarch64) Native Selftests{palette.reset}")
    exit_code = selftest_fn(["all"])
    if exit_code != 0:
        return exit_code
    print(f"\n{palette.bold}{palette.blue}[SUITE 7/7] Exhaustive CLI Command Scenario Matrix Verification Suite{palette.reset}")
    exit_code = subprocess_mod.run([sys.executable, str(local_dir / "tests" / "test_all_command_scenarios.py")], check=False).returncode
    if exit_code == 0:
        print(f"\n{palette.bold}{palette.green}ALL 7 TEST SUITES EXECUTED SUCCESSFULLY WITH 100% PASS RATE!{palette.reset}")
    return exit_code


def _select_test_mode(arg_set: set[str]) -> str:
    mode_precedence: tuple[tuple[str, frozenset[str]], ...] = (
        ("all", frozenset({"--all", "all"})),
        ("scenarios", frozenset({"-m", "--scenarios", "scenarios"})),
        ("cli", frozenset({"-c", "--cli", "cli"})),
        ("failure", frozenset({"-f", "--failure", "failure"})),
        ("suite", frozenset({"-s", "--suite"})),
    )
    for mode_name, aliases in mode_precedence:
        if arg_set & aliases:
            return mode_name
    return "live_packets"


@dataclass(frozen=True)
class HostOpsSuiteDeps:
    """Dependency bundle passed from host_ops to suite dispatchers."""

    local_dir: Path
    sync_fn: Callable[[], int]
    build_fn: Callable[[list[str]], int]
    run_all_fn: Callable[[list[str]], int]
    target_host_fn: Callable[[], str]
    remote_dir_fn: Callable[[], str]
    subprocess_mod: Any = subprocess


def _run_remote_test_script(
    script_name: str,
    *,
    use_sudo: bool,
    deps: HostOpsSuiteDeps,
) -> int:
    rel_script = f"tests/{script_name}" if not script_name.startswith("tests/") else script_name
    if sys.platform.startswith("linux"):
        command_argv = (["sudo", "--"] if use_sudo else []) + [sys.executable, str(deps.local_dir / rel_script)]
        return deps.subprocess_mod.run(command_argv, check=False).returncode
    sync_rc = deps.sync_fn()
    if sync_rc != 0:
        return sync_rc
    target_host = validate_ssh_host(deps.target_host_fn())
    remote_dir = deps.remote_dir_fn()
    remote_prefix = "sudo python3" if use_sudo else "python3"
    remote_cmd = f"{remote_cd_prefix(remote_dir)} && {remote_prefix} {shlex.quote(rel_script)}"
    return deps.subprocess_mod.run([*build_ssh_prefix(target_host), remote_cmd], check=False).returncode


def run_cmd_test(args: list[str], *, deps: HostOpsSuiteDeps) -> int:
    if has_help_flag(args):
        return help_test()
    unknown = [arg for arg in args if arg not in _KNOWN_TEST_FLAGS]
    if unknown:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Unknown test option '{unknown[0]}'{err_palette.reset}\n")
        return EX_CLI_USAGE_ERROR

    arg_set = set(args)
    run_remote_flag = bool(arg_set & {"-r", "--remote"})
    mode = _select_test_mode(arg_set)

    def _run_build_then(script_name: str) -> int:
        print_banner(sys.stderr)
        build_rc = deps.build_fn([])
        if build_rc != 0:
            return build_rc
        return deps.subprocess_mod.run(
            [sys.executable, str(deps.local_dir / "tests" / script_name)],
            check=False,
        ).returncode

    def _run_local_or_remote(script_name: str, use_sudo: bool) -> int:
        print_banner(sys.stderr)
        if run_remote_flag:
            return _run_remote_test_script(script_name, use_sudo=use_sudo, deps=deps)
        return deps.subprocess_mod.run(
            [sys.executable, str(deps.local_dir / "tests" / script_name)],
            check=False,
        ).returncode

    dispatch = {
        "all": lambda: deps.run_all_fn([]),
        "scenarios": lambda: _run_build_then("test_all_command_scenarios.py"),
        "cli": lambda: _run_build_then("test_cli_standards.py"),
        "failure": lambda: _run_local_or_remote("test_failure_conditions.py", False),
        "suite": lambda: (
            print_banner(sys.stderr),
            deps.subprocess_mod.run(
                [sys.executable, str(deps.local_dir / "tests" / "test_verification_suite.py"), "-v"],
                check=False,
            ).returncode,
        )[1],
        "live_packets": lambda: _run_local_or_remote("test_live_packets.py", True),
    }
    return dispatch[mode]()
