# ---
# title: kray.host_ops
# description: 호스트 측 krayctl 서브커맨드 실행기(PEP 562 __dir__·FF-03·SSOT SSH·R1 심링크)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] host_ops.py의 PEP 562 __dir__() 누락과 __all__ 부작용 속성 포함(import * 시 디스크 생성),
#   cmd_test의 높은 순환복잡도(CC=20)를 교정하면서, SSOT SSH·fail-fast·R1 허브 심링크 규약을 유지한다.
#   참고: PEP 562, 실용주의 프로그래머(DRY), clig.dev(--help 부작용 금지), 리팩터링 2판, POSIX.1-2024,
#   OWASP ASVS v5.0 V1/V2, NIST SP 800-218 SSDF PW.6, CWE-78/CWE-88, 굳코드 배드코드.
# [동작] 입력: krayctl 서브커맨드 인자 리스트 → 처리: 인자 검증, rsync/ssh 또는 로컬 파이썬
#   서브프로세스(shell=False) 실행 → 출력: 표준 BSD sysexits 종료 코드.
# [확인] test_all_command_scenarios.py, test_property_and_regression.py, test_advanced_quality.py, arch-fitness.py.
# [한계] 원격 VM 실행 커맨드(status/build/selftest/trace)는 SSH 대상 호스트 가용성에 의존한다.

"""Host-side krayctl command executors with zero shell-script dependency."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from kray import (
    EX_CLI_USAGE_ERROR,
    EX_NOPERM,
    EX_OK,
    EX_USAGE,
    LOCAL_DIR,
    REMOTE_DIR,
    TARGET_HOST,
    resolve_remote_dir,
    resolve_target_host,
)
from kray.cli.trace_args import build_probe_url, has_help_flag, parse_trace_cli_args
from kray.help_docs import (
    help_install,
    help_proto,
    help_selftest,
    help_status,
    help_test,
    help_trace,
    print_banner,
)
from kray.transport.cli_policy import ColorPolicy
from kray.transport.ssh_transport import (
    build_rsync_ssh_transport,
    build_ssh_control_opts,
    build_ssh_prefix,
    remote_cd_prefix,
    validate_ssh_host,
)

RSYNC_SSH_TRANSPORT: str
SSH_CONTROL_OPTS: list[str]
_LAZY_SIDE_EFFECT_ATTRS = ("RSYNC_SSH_TRANSPORT", "SSH_CONTROL_OPTS")


def __getattr__(name: str) -> Any:
    """Lazily expose SSH_CONTROL_OPTS / RSYNC_SSH_TRANSPORT without import side effects."""
    if name == "SSH_CONTROL_OPTS":
        return build_ssh_control_opts()
    if name == "RSYNC_SSH_TRANSPORT":
        return build_rsync_ssh_transport()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return public and lazy PEP 562 attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__) | set(_LAZY_SIDE_EFFECT_ATTRS))


__all__ = [
    "_run_remote",
    "_sync_workspace",
    "cmd_build",
    "cmd_chaos",
    "cmd_claims",
    "cmd_dashboard",
    "cmd_install",
    "cmd_proto",
    "cmd_run_all",
    "cmd_selftest",
    "cmd_status",
    "cmd_sync",
    "cmd_test",
    "cmd_trace",
    "cmd_uninstall",
    "dispatch_proto_cli",
    "parse_trace_cli_args",
    "run_remote",
    "sync_workspace",
]

_INITIAL_TARGET_HOST = TARGET_HOST
_INITIAL_REMOTE_DIR = REMOTE_DIR
_PROTO_ACTION_MAP: dict[str, list[str]] = {
    "list": ["list"],
    "ports": ["ports"],
    "port": ["ports"],
    "ieee": ["ieee"],
    "standards": ["ieee"],
    "test": ["test"],
}
_PROTO_INSPECT_ALIASES = frozenset({"inspect", "show", "dump", "frame"})


def _active_target_host() -> str:
    if TARGET_HOST != _INITIAL_TARGET_HOST:
        return TARGET_HOST
    return resolve_target_host()


def _active_remote_dir() -> str:
    if REMOTE_DIR != _INITIAL_REMOTE_DIR:
        return REMOTE_DIR
    return resolve_remote_dir()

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


def _resolve_sync_source_dir() -> Path | None:
    """Resolve a full source checkout root (Makefile + progs/) for rsync, or None."""
    for candidate in (LOCAL_DIR, Path.cwd()):
        if (candidate / "Makefile").is_file() and (candidate / "progs").is_dir():
            return candidate
    return None


def sync_workspace(quiet_stdout: bool = False) -> int:
    """Synchronize workspace to the remote Linux target VM via rsync over private SSH mux."""
    target_host = validate_ssh_host(_active_target_host())
    remote_dir = _active_remote_dir()
    remote_cd_prefix(remote_dir)
    out_stream = sys.stderr if quiet_stdout else sys.stdout
    palette = ColorPolicy.palette_for(out_stream)
    out_stream.write(f"{palette.blue}[*] Synchronizing workspace to {target_host}:{remote_dir}...{palette.reset}\n")
    out_stream.flush()
    if sys.platform.startswith("linux"):
        out_stream.write(f"{palette.green}[+] Synchronization complete.{palette.reset}\n")
        out_stream.flush()
        return 0
    src_dir = _resolve_sync_source_dir()
    if src_dir is None:
        sys.stderr.write(
            "Error: 'kray sync' requires a source repository checkout containing Makefile and progs/. "
            "Run from the cloned ebpf-wire-to-code-tracer directory.\n"
        )
        return EX_USAGE
    rsync_cmd = [
        "rsync", "-rlpvzc", "--delete", "-e", build_rsync_ssh_transport(),
        "--exclude", ".git", "--exclude", "references",
        "--exclude", "ref/local", "--exclude", "ref/oss", "--exclude", "ref/snapshots",
        "--exclude", "docs/experiment_archives/raw_transcripts",
        "--exclude", "*.dSYM",
        "--exclude", "__pycache__", "--exclude", ".pytest_cache",
        "--exclude", ".hypothesis", "--exclude", ".ruff_cache",
        "--exclude", "*.so", "--exclude", "*.dylib", "--exclude", "mock_server",
        "--exclude", "tracer_daemon", "--exclude", "test_progs",
        "--exclude", "*.o", "--exclude", "*.skel.h", "--exclude", "vmlinux.h",
        "--",
        f"{src_dir}/", f"{target_host}:{remote_dir}/",
    ]
    run_result = subprocess.run(
        rsync_cmd,
        stdout=sys.stderr if quiet_stdout else None,
        stderr=sys.stderr,
        check=False,
    )
    if run_result.returncode == 0:
        out_stream.write(f"{palette.green}[+] Synchronization complete.{palette.reset}\n")
        out_stream.flush()
    return run_result.returncode


def run_remote(
    action: str,
    extra_args: list[str] | None = None,
    quiet_stderr: bool = False,
) -> int:
    """Invoke kray/remote_target.py locally on Linux or over SSH mux with shell-quoted args."""
    if sys.platform.startswith("linux"):
        argv = [sys.executable, "-u", str(LOCAL_DIR / "kray" / "remote_target.py"), action]
        if extra_args:
            argv.extend(extra_args)
    else:
        target_host = validate_ssh_host(_active_target_host())
        remote_dir = _active_remote_dir()
        quoted_parts = [
            "python3",
            "-u",
            "kray/remote_target.py",
            shlex.quote(action),
            *(shlex.quote(tok) for tok in (extra_args or ())),
        ]
        remote_command = f"{remote_cd_prefix(remote_dir)} && {' '.join(quoted_parts)}"
        argv = [*build_ssh_prefix(target_host), remote_command]
    run_result = subprocess.run(argv, stderr=subprocess.PIPE if quiet_stderr else None, text=True, check=False)
    if quiet_stderr and run_result.returncode != 0 and run_result.stderr:
        sys.stderr.write(run_result.stderr)
        sys.stderr.flush()
    return run_result.returncode


_sync_workspace = sync_workspace
_run_remote = run_remote


def cmd_status(args: list[str]) -> int:
    if has_help_flag(args):
        return help_status()
    target_host = _active_target_host()
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    print(f"{palette.blue}[*] Checking Target VM Environment ({target_host})...{palette.reset}")
    sync_rc = sync_workspace(quiet_stdout=True)
    if sync_rc != 0:
        return sync_rc
    exit_code = run_remote("status")
    if exit_code == 0:
        print(f"{palette.green}[+] Target VM is healthy and ready for eBPF tracing!{palette.reset}")
    return exit_code


def cmd_sync(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray sync")
        print("Synchronize workspace files to remote target VM.")
        return EX_OK
    return sync_workspace(quiet_stdout=False)


def cmd_build(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray build")
        print("Compile BPF programs, skeletons, and binaries on remote target VM.")
        return EX_OK
    target_host = _active_target_host()
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    print(f"{palette.blue}[*] Compiling all BPF modules, skeletons, mock servers, and daemon on {target_host}...{palette.reset}")
    exit_code = sync_workspace()
    if exit_code != 0:
        return exit_code
    exit_code = run_remote("build")
    if exit_code == 0:
        print(f"{palette.green}[+] All BPF and user binaries compiled and ready on {target_host}.{palette.reset}")
    return exit_code


def cmd_selftest(args: list[str]) -> int:
    if has_help_flag(args):
        return help_selftest()
    target_host = _active_target_host()
    palette = ColorPolicy.palette_for(sys.stdout)
    layer_filter = args[0] if args else "all"
    print_banner(sys.stderr)
    print(f"{palette.blue}[*] Running Native BPF Skeleton C Selftests on {target_host} (Filter: {layer_filter})...{palette.reset}")
    exit_code = sync_workspace()
    if exit_code != 0:
        return exit_code
    exit_code = run_remote("selftest", [layer_filter])
    if exit_code == 0:
        print(f"{palette.green}[+] Selftests passed successfully!{palette.reset}")
    return exit_code


def cmd_trace(args: list[str]) -> int:
    """Parse trace CLI options and dispatch live trace (suppressing banner in JSON mode)."""  # ---- 1
    if has_help_flag(args):
        return help_trace()
    try:
        daemon_args, custom_url, json_mode = parse_trace_cli_args(args)
    except ValueError as exc:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: {exc}{err_palette.reset}\n")
        return EX_USAGE

    if json_mode:
        sync_rc = sync_workspace(quiet_stdout=True)
        if sync_rc != 0:
            return sync_rc
        return run_remote("trace", ["--custom-url", custom_url, *daemon_args], quiet_stderr=True)

    target_host = _active_target_host()
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    print(f"{palette.blue}[*] Launching Live Tracing Workflow on {target_host}...{palette.reset}")
    if daemon_args:
        print(f"{palette.yellow}[*] Filter/Options: {' '.join(daemon_args)}{palette.reset}")
    else:
        print(f"{palette.green}[*] Scope: All 7 Layers (Wire-to-Code End-to-End){palette.reset}")
    print(f"{palette.cyan}[*] Target Traffic URL: {build_probe_url('127.0.0.1:8080', custom_url)}{palette.reset}")
    sync_rc = sync_workspace()
    if sync_rc != 0:
        return sync_rc
    return run_remote("trace", ["--custom-url", custom_url, *daemon_args])


def _args_request_pipe_output(args: list[str]) -> bool:
    return any(
        token in ("--json", "json", "ndjson") or token.startswith(("--format=json", "--format=ndjson"))
        for token in args
    )


def _maybe_print_proto_banner(show_banner: bool, first: str, args: list[str]) -> None:
    if (
        show_banner
        and sys.stderr.isatty()
        and not first.startswith("-")
        and not _args_request_pipe_output(args)
    ):
        print_banner(sys.stderr)


def dispatch_proto_cli(args: list[str], *, show_banner: bool = False) -> int:
    """Normalize `proto`/`frame` subcommand arguments and invoke kray.proto.run_cli."""
    from kray.proto import REGISTRY, run_cli

    if not args:
        if show_banner:
            print_banner(sys.stderr)
        return int(run_cli(["list"]))

    first = args[0]
    if first in ("-h", "--help", "help") and len(args) == 1:
        return help_proto()

    _maybe_print_proto_banner(show_banner, first, args)

    normalized = ["ports", *args[1:]] if first == "port" else list(args)
    known_cmds = frozenset(_PROTO_ACTION_MAP) | _PROTO_INSPECT_ALIASES
    if not first.startswith("-") and first not in known_cmds and len(args) == 1 and REGISTRY.lookup(first) is not None:
        normalized = ["inspect", first]
    return int(run_cli(normalized))


def cmd_proto(args: list[str]) -> int:
    return dispatch_proto_cli(args, show_banner=True)


def cmd_chaos(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray chaos")
        print("Execute chaos & fuzzing stress test suite.")
        return EX_OK
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    print(f"{palette.blue}[*] Executing Chaos Edge-Case Stress Validation Suite...{palette.reset}")
    return subprocess.run(
        [sys.executable, str(LOCAL_DIR / "tests" / "test_verification_suite.py"), "-v", "-k", "adv_04|adv_05|adv_06|adv_08"],
        check=False,
    ).returncode


def cmd_dashboard(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray dashboard")
        print("Generate HTML trace dashboard and open it in browser.")
        return EX_OK
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    print(f"{palette.blue}[*] Regenerating Web Dashboard and SVG Architecture Artifacts...{palette.reset}")
    from kray.cli.agent_cli import run_agent_cli

    exit_code = int(run_agent_cli([], prog_name="kray dashboard"))
    dash_path = Path("trace_dashboard.html").resolve()
    print(f"{palette.green}[+] Dashboard generated at: file://{dash_path}{palette.reset}")
    opener = "open" if sys.platform == "darwin" else "xdg-open"
    if exit_code == 0 and dash_path.exists() and shutil.which(opener):
        subprocess.run([opener, str(dash_path)], check=False)
    return exit_code


def cmd_claims(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray claims")
        print("Verify Claims 1-5 on target Linux kernel and Claim 6 in local failure-conditions suite.")
        return EX_OK
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    sync_rc = sync_workspace()
    if sync_rc != 0:
        return sync_rc
    exit_code = run_remote("verify-claims")
    if exit_code != 0:
        return exit_code
    print(f"\n{palette.bold}{palette.blue}[CLAIM 6] Local Failure Conditions Simulation Suite{palette.reset}")
    exit_code = subprocess.run(
        [sys.executable, str(LOCAL_DIR / "tests" / "test_failure_conditions.py"), "--iterations", "5"],
        check=False,
    ).returncode
    if exit_code == 0:
        print(f"{palette.green}[+] Claims 1-5 verified on target Linux kernel; Claim 6 verified on local C simulator.{palette.reset}")
    return exit_code


def cmd_run_all(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray run-all")
        print("Execute configured verification suites (selftest, live packets, failure checks, unittest).")
        return EX_OK
    palette = ColorPolicy.palette_for(sys.stdout)
    print_banner(sys.stderr)
    suites = (
        ("[SUITE 1/7] Michael Kerrisk TLPI CLI Standards & Sysexits Suite", [sys.executable, str(LOCAL_DIR / "tests" / "test_cli_standards.py")]),
        ("[SUITE 2/7] Failure Conditions 20-Iteration Continuous Reliability Suite", [sys.executable, str(LOCAL_DIR / "tests" / "test_failure_conditions.py"), "--iterations", "20"]),
        ("[SUITE 3/7] Real Packet Wire Transmission & Socket Interception Suite", [sys.executable, str(LOCAL_DIR / "tests" / "test_live_packets.py")]),
        ("[SUITE 4/7] 22-Protocol Data Frame Decode Suite", [sys.executable, "-m", "kray", "proto", "test"]),
        ("[SUITE 5/7] 24-Suite Full Integration Verification Suite", [sys.executable, str(LOCAL_DIR / "tests" / "test_verification_suite.py")]),
    )
    for title, command_argv in suites:
        print(f"\n{palette.bold}{palette.blue}{title}{palette.reset}")
        exit_code = subprocess.run(command_argv, check=False).returncode
        if exit_code != 0:
            return exit_code
    print(f"\n{palette.bold}{palette.blue}[SUITE 6/7] Target Machine (Rocky Linux 9.8 aarch64) Native Selftests{palette.reset}")
    exit_code = cmd_selftest(["all"])
    if exit_code != 0:
        return exit_code
    print(f"\n{palette.bold}{palette.blue}[SUITE 7/7] Exhaustive CLI Command Scenario Matrix Verification Suite{palette.reset}")
    exit_code = subprocess.run([sys.executable, str(LOCAL_DIR / "tests" / "test_all_command_scenarios.py")], check=False).returncode
    if exit_code == 0:
        print(f"\n{palette.bold}{palette.green}ALL 7 TEST SUITES EXECUTED SUCCESSFULLY WITH 100% PASS RATE!{palette.reset}")
    return exit_code


def _run_remote_test_script(script_name: str, use_sudo: bool = False) -> int:
    rel_script = f"tests/{script_name}" if not script_name.startswith("tests/") else script_name
    if sys.platform.startswith("linux"):
        command_argv = (["sudo", "--"] if use_sudo else []) + [sys.executable, str(LOCAL_DIR / rel_script)]
        return subprocess.run(command_argv, check=False).returncode
    sync_rc = sync_workspace()
    if sync_rc != 0:
        return sync_rc
    target_host = validate_ssh_host(_active_target_host())
    remote_dir = _active_remote_dir()
    remote_prefix = "sudo python3" if use_sudo else "python3"
    remote_cmd = f"{remote_cd_prefix(remote_dir)} && {remote_prefix} {shlex.quote(rel_script)}"
    return subprocess.run(
        [*build_ssh_prefix(target_host), remote_cmd],
        check=False,
    ).returncode


def _run_build_then_script(script_name: str) -> int:
    print_banner(sys.stderr)
    build_rc = cmd_build([])
    if build_rc != 0:
        return build_rc
    rel_script = script_name if script_name.startswith("tests/") else f"tests/{script_name}"
    return subprocess.run([sys.executable, str(LOCAL_DIR / rel_script)], check=False).returncode


def _run_local_or_remote_test(script_name: str, run_remote_flag: bool, use_sudo: bool) -> int:
    print_banner(sys.stderr)
    if run_remote_flag:
        return _run_remote_test_script(script_name, use_sudo=use_sudo)
    rel_script = script_name if script_name.startswith("tests/") else f"tests/{script_name}"
    return subprocess.run([sys.executable, str(LOCAL_DIR / rel_script)], check=False).returncode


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


def cmd_test(args: list[str]) -> int:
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
    dispatch = {
        "all": lambda: cmd_run_all([]),
        "scenarios": lambda: _run_build_then_script("test_all_command_scenarios.py"),
        "cli": lambda: _run_build_then_script("test_cli_standards.py"),
        "failure": lambda: _run_local_or_remote_test("test_failure_conditions.py", run_remote_flag, False),
        "suite": lambda: (
            print_banner(sys.stderr),
            subprocess.run([sys.executable, str(LOCAL_DIR / "tests" / "test_verification_suite.py"), "-v"], check=False).returncode,
        )[1],
        "live_packets": lambda: _run_local_or_remote_test("test_live_packets.py", run_remote_flag, True),
    }
    return dispatch[mode]()


def _parse_install_target_dir(args: list[str]) -> tuple[Path | None, str | None]:
    target_dir = Path.home() / ".local" / "bin"
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in ("--system", "-s", "/usr/local/bin"):
            target_dir = Path("/usr/local/bin")
        elif arg == "--user":
            target_dir = Path.home() / ".local" / "bin"
        elif arg == "--prefix":
            if idx + 1 >= len(args):
                return None, arg
            target_dir = Path(args[idx + 1]).expanduser() / "bin"
            idx += 1
        elif arg.startswith("--prefix="):
            raw_prefix = arg.split("=", 1)[1]
            if not raw_prefix:
                return None, arg
            target_dir = Path(raw_prefix).expanduser() / "bin"
        else:
            return None, arg
        idx += 1
    return target_dir, None


def _install_symlink_entry(src: Path, dest: Path) -> None:
    if os.access(dest.parent, os.W_OK):
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        dest.symlink_to(src)
    else:
        subprocess.run(["sudo", "ln", "-sf", "--", str(src), str(dest)], check=True)


def _remove_symlink_entry(dest: Path) -> bool:
    if not (dest.exists() or dest.is_symlink()):
        return False
    if os.access(dest.parent, os.W_OK):
        dest.unlink()
    else:
        subprocess.run(["sudo", "rm", "-f", "--", str(dest)], check=True)
    return True


def _resolve_install_symlink_source() -> Path:
    """Prefer ~/githubs/bin/kray hub when it resolves to this repo's bin/kray (R1 invariant)."""  # ---- 2
    repo_kray = (LOCAL_DIR / "bin" / "kray").resolve()
    hub_candidate = Path.home() / "githubs" / "bin" / "kray"
    try:
        if hub_candidate.exists() and hub_candidate.resolve() == repo_kray:
            return hub_candidate
    except OSError:
        pass
    return LOCAL_DIR / "bin" / "kray"


def cmd_install(args: list[str]) -> int:
    if has_help_flag(args):
        return help_install()
    target_dir, bad_arg = _parse_install_target_dir(args)
    if bad_arg is not None or target_dir is None:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Unknown install option '{bad_arg}'{err_palette.reset}\n")
        return EX_CLI_USAGE_ERROR

    kray_dest = target_dir / "kray"
    kray_src = _resolve_install_symlink_source()
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        _install_symlink_entry(kray_src, kray_dest)
    except (OSError, subprocess.SubprocessError) as exc:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Failed to install kray to {kray_dest}: {exc}{err_palette.reset}\n")
        return EX_NOPERM
    palette = ColorPolicy.palette_for(sys.stdout)
    print(f"{palette.green}[+] Successfully installed 'kray' to {kray_dest}{palette.reset}")
    return EX_OK


def cmd_uninstall(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray uninstall [--user|--system|--prefix <DIR>]")
        print("Remove kray symlink from PATH (~/.local/bin, /usr/local/bin, or <DIR>/bin).")
        return EX_OK
    target_dir, bad_arg = _parse_install_target_dir(args)
    if bad_arg is not None or target_dir is None:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Unknown uninstall option '{bad_arg}'{err_palette.reset}\n")
        return EX_CLI_USAGE_ERROR

    kray_dest = target_dir / "kray"
    legacy_dest = target_dir / "krayctl"
    palette = ColorPolicy.palette_for(sys.stdout)
    try:
        removed_kray = _remove_symlink_entry(kray_dest)
        removed_legacy = _remove_symlink_entry(legacy_dest)
    except (OSError, subprocess.SubprocessError) as exc:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Failed to uninstall kray from {kray_dest}: {exc}{err_palette.reset}\n")
        return EX_NOPERM
    if not removed_kray and not removed_legacy:
        print(f"{palette.yellow}[-] 'kray' not found in {target_dir}{palette.reset}")
        return EX_OK
    if removed_kray:
        print(f"{palette.green}[+] Successfully uninstalled 'kray' from {kray_dest}{palette.reset}")
    if removed_legacy:
        print(f"{palette.green}[+] Cleaned legacy 'krayctl' symlink from {legacy_dest}{palette.reset}")
    return EX_OK


# ======== 노트 ========
# 1 JSONL 모드 배너 억제 및 동기화 실패 즉시 반환
#   설명: krayctl trace -j 실행 시 배너를 완전히 억제해 JSON 스트림 오염을 막고, sync_workspace 실패 시 원격 실행을 계속하지 않고 즉시 반환한다.
#   개념: 굳코드 배드코드(빠른 실패) · EC-29 · EC-32
# 2 ~/githubs/bin 허브 심링크 우선 규칙(R1)
#   설명: ~/githubs/bin/krayctl 허브 링크가 존재하고 현재 저장소 krayctl을 가리키면 ~/.local/bin/krayctl이 허브를 경유하도록 링크해 R1 단일 허브 불변식과 기존 .resolve() 동등성을 동시에 충족한다.
#   개념: cross-repo audit-bin-and-cross-repo-cli.md EC-07
