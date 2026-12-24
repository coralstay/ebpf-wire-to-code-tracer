# ---
# title: kray.host_ops
# description: 호스트 측 kray 서브커맨드 실행기(PEP 562 __dir__·SSOT SSH·원격 트레이스)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-23'
# ---
# [왜] host_ops.py에서 PATH 심링크 설치·제거(host_ops_install.py)와 검증 스위트 실행기
#   (host_ops_suites.py)를 분리해 원격 SSH 동기화·빌드·트레이스 오케스트레이션의 응집도를 높인다.
# [동작] 입력: kray 서브커맨드 인자 리스트 → 처리: 인자 검증, rsync/ssh 또는 로컬 파이썬
#   서브프로세스(shell=False) 실행 및 설치·테스트 모듈 위임 → 출력: 표준 BSD sysexits 종료 코드.
# [확인] test_all_command_scenarios.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] 원격 VM 실행 커맨드(status/build/selftest/trace)는 SSH 대상 호스트 가용성에 의존한다.

"""Host-side kray command executors with zero shell-script dependency."""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from kray import (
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
    help_proto,
    help_selftest,
    help_status,
    help_trace,
    print_banner,
)
from kray.host_ops_install import (
    _parse_install_target_dir,
    run_cmd_install,
    run_cmd_uninstall,
)
from kray.host_ops_suites import (
    _KNOWN_TEST_FLAGS,
    HostOpsSuiteDeps,
    _select_test_mode,
    run_cmd_chaos,
    run_cmd_claims,
    run_cmd_run_all,
    run_cmd_test,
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
_COMPAT_HELPER_EXPORTS = (_KNOWN_TEST_FLAGS, _parse_install_target_dir, _select_test_mode)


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


def cmd_chaos(args: list[str]) -> int:
    return run_cmd_chaos(args, local_dir=LOCAL_DIR, subprocess_mod=subprocess)


def cmd_claims(args: list[str]) -> int:
    return run_cmd_claims(
        args, local_dir=LOCAL_DIR, sync_fn=sync_workspace,
        remote_fn=run_remote, subprocess_mod=subprocess,
    )


def cmd_run_all(args: list[str]) -> int:
    return run_cmd_run_all(
        args, local_dir=LOCAL_DIR, selftest_fn=cmd_selftest, subprocess_mod=subprocess
    )


def cmd_test(args: list[str]) -> int:
    deps = HostOpsSuiteDeps(
        local_dir=LOCAL_DIR,
        sync_fn=sync_workspace,
        build_fn=cmd_build,
        run_all_fn=cmd_run_all,
        target_host_fn=_active_target_host,
        remote_dir_fn=_active_remote_dir,
        subprocess_mod=subprocess,
    )
    return run_cmd_test(args, deps=deps)


def cmd_install(args: list[str]) -> int:
    return run_cmd_install(args, local_dir=LOCAL_DIR, subprocess_mod=subprocess)


def cmd_uninstall(args: list[str]) -> int:
    return run_cmd_uninstall(args, subprocess_mod=subprocess)


# ======== 노트 ========
# 1 JSONL 모드 배너 억제 및 동기화 실패 즉시 반환
#   설명: kray trace -j 실행 시 배너를 완전히 억제해 JSON 스트림 오염을 막고, sync_workspace 실패 시 원격 실행을 계속하지 않고 즉시 반환한다.
#   관련: kray/host_ops_install.py, kray/host_ops_suites.py, kray/cli/trace_args.py
#   개념: 굳코드 배드코드(빠른 실패) · EC-29 · EC-32
