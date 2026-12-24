# ---
# title: kray.cli.kray_main
# description: 독립 설치형 대표 CLI `kray` 최상위 지연 디스패처(--host/--daemon·전 서브커맨드 통합)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 제어/분석/프로토콜/벤치마크 기능이 krayctl, tracer_daemon, tracer_agent.py,
#   kray_sla_benchmark.py, kray_proto_dissector.py로 파편화되어 설치형 단일 CLI UX가 부족했다.
#   표준 설치 명령어 `kray` 아래 운영·진단·분석·설치 서브커맨드를 통합하고, importlib 지연
#   디스패치로 FF-06(imports<=15, Ce<=12)과 즉각적인 기동 속도를 유지한다
#   (POSIX.1-2024 XBD §12.2, clig.dev, BSD <sysexits.h>, Neal Ford FF-06, OWASP ASVS v5.0, CWE-88).
# [동작] 입력: CLI 인자 리스트(argv) → 처리: 전역 옵션(--host/--daemon) 분리, POSIX '--' 해석,
#   서브커맨드별 지연 로딩 실행 → 출력: 표준 BSD sysexits 종료 코드.
# [확인] test_cli_installable.py 및 test_advanced_quality.py(FF-01..09) 통과.
# [한계] verify/selftest의 소스 빌드 기반 랩 실행은 소스 체크아웃 또는 원격 VM 연결이 필요하다.

"""Top-level lazy command dispatcher for the standalone installable `kray` CLI."""

from __future__ import annotations

import importlib
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kray import EX_CLI_USAGE_ERROR, EX_OK, EX_USAGE, resolve_target_host
from kray.cli.kray_help import (
    print_kray_help_install,
    print_kray_help_trace,
    print_kray_usage,
    print_kray_version,
)
from kray.cli.trace_args import has_help_flag
from kray.transport.cli_policy import ColorPolicy, run_with_clean_sigpipe
from kray.transport.ssh_transport import validate_ssh_host

__all__ = ["GlobalCliOptions", "cli_main", "main", "parse_global_options"]


@dataclass(frozen=True)
class GlobalCliOptions:
    """Global options parsed before the `kray` subcommand token."""

    host: str | None = None
    daemon: str | None = None


def _load_attr(module_path: str, attr_name: str) -> Any:
    return getattr(importlib.import_module(module_path), attr_name)


def _validate_daemon_option(raw_daemon: str) -> str:
    if not raw_daemon or raw_daemon.startswith("-") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_daemon):
        raise ValueError(f"Invalid --daemon path: {raw_daemon!r}")
    return raw_daemon


def parse_global_options(argv: list[str]) -> tuple[GlobalCliOptions, list[str]]:
    """Parse and validate global options (--host, --daemon) preceding the subcommand."""
    host: str | None = None
    daemon: str | None = None
    idx = 0
    while idx < len(argv):
        token = argv[idx]
        if token == "--":
            return GlobalCliOptions(host=host, daemon=daemon), argv[idx + 1 :]
        if token == "--host":
            if idx + 1 >= len(argv):
                raise ValueError("Missing argument value for '--host'")
            host = validate_ssh_host(argv[idx + 1])
            idx += 2
        elif token.startswith("--host="):
            host = validate_ssh_host(token.split("=", 1)[1])
            idx += 1
        elif token == "--daemon":
            if idx + 1 >= len(argv):
                raise ValueError("Missing argument value for '--daemon'")
            daemon = _validate_daemon_option(argv[idx + 1])
            idx += 2
        elif token.startswith("--daemon="):
            daemon = _validate_daemon_option(token.split("=", 1)[1])
            idx += 1
        else:
            break
    return GlobalCliOptions(host=host, daemon=daemon), argv[idx:]


def _cmd_proto_inprocess(args: list[str]) -> int:
    return int(_load_attr("kray.host_ops", "dispatch_proto_cli")(args, show_banner=False))


def _cmd_frame_inprocess(args: list[str]) -> int:
    if not args:
        return _cmd_proto_inprocess(["list"])
    if args[0] in ("-h", "--help", "help") and len(args) == 1:
        return _cmd_proto_inprocess(args)
    return _cmd_proto_inprocess(["frame", *args])


def _extract_html_out_path(agent_args: list[str]) -> str:
    html_out = "trace_dashboard.html"
    for idx, tok in enumerate(agent_args):
        if tok == "--":
            break
        if tok == "--html-out" and idx + 1 < len(agent_args):
            html_out = agent_args[idx + 1]
        elif tok.startswith("--html-out=") and len(tok) > len("--html-out="):
            html_out = tok.split("=", 1)[1]
    return html_out


def _cmd_dashboard_inprocess(args: list[str]) -> int:
    if has_help_flag(args):
        print("Usage: kray dashboard [--html-out <path>] [--no-open] [agent-options...]")
        print("Generate interactive HTML trace dashboard and SVG architecture diagrams.")
        return EX_OK
    no_open = "--no-open" in args
    agent_args = [tok for tok in args if tok != "--no-open"]
    html_out = _extract_html_out_path(agent_args)
    run_agent_cli = _load_attr("kray.cli.agent_cli", "run_agent_cli")
    rc = int(run_agent_cli(agent_args, prog_name="kray dashboard"))
    dash_path = Path(html_out).resolve()
    if rc == 0 and dash_path.exists():
        print(f"[+] Dashboard generated at: {dash_path}")
        if not no_open:
            opener = "open" if sys.platform == "darwin" else "xdg-open"
            if shutil.which(opener):
                subprocess.run([opener, str(dash_path)], check=False)
    return rc


def _cmd_status_unified(args: list[str], opts: GlobalCliOptions) -> int:
    if has_help_flag(args):
        print("Usage: kray [--host <ssh-host>] status [--json]")
        print("Check Linux kernel BTF, BPF JIT, tracefs, privileges, and kray-daemon readiness.")
        return EX_OK
    target_host = opts.host or (None if sys.platform.startswith("linux") else resolve_target_host())
    run_doctor = _load_attr("kray.cli.doctor", "run_doctor")
    return int(run_doctor(args, host=target_host, explicit_daemon=opts.daemon))


def _cmd_install_unified(args: list[str], uninstall: bool) -> int:
    if has_help_flag(args):
        return print_kray_help_install()
    fn_name = "cmd_uninstall" if uninstall else "cmd_install"
    return int(_load_attr("kray.host_ops", fn_name)(args))


def _run_with_global_host(opts: GlobalCliOptions, fn: Callable[[list[str]], int], rest: list[str]) -> int:
    if not opts.host and not opts.daemon:
        return int(fn(rest))
    prev_host = os.environ.get("KRAY_HOST")
    prev_daemon = os.environ.get("KRAY_DAEMON")
    if opts.host:
        os.environ["KRAY_HOST"] = opts.host
    if opts.daemon:
        os.environ["KRAY_DAEMON"] = opts.daemon
    try:
        return int(fn(rest))
    finally:
        if opts.host:
            if prev_host is None:
                os.environ.pop("KRAY_HOST", None)
            else:
                os.environ["KRAY_HOST"] = prev_host
        if opts.daemon:
            if prev_daemon is None:
                os.environ.pop("KRAY_DAEMON", None)
            else:
                os.environ["KRAY_DAEMON"] = prev_daemon


def _dispatch_help(rest: list[str]) -> int:
    if not rest:
        return print_kray_usage(EX_OK)
    topic = rest[0]
    direct_help: dict[str, Callable[[], int]] = {
        "trace": print_kray_help_trace,
        "install": print_kray_help_install,
        "uninstall": print_kray_help_install,
        "completion": lambda: int(_load_attr("kray.cli.completion", "run_completion")(["--help"])),
        "doctor": lambda: int(_load_attr("kray.cli.doctor", "run_doctor")(["--help"])),
        "status": lambda: _cmd_status_unified(["--help"], GlobalCliOptions()),
        "dashboard": lambda: _cmd_dashboard_inprocess(["--help"]),
        "agent": lambda: int(_load_attr("kray.cli.agent_cli", "run_agent_cli")(["--help"], prog_name="kray agent")),
        "snapshot": lambda: int(_load_attr("kray.cli.snapshot_cli", "run_snapshot_cli")(["--help"])),
        "bench": lambda: int(_load_attr("kray.sla.runner", "main")(["--help"])),
        "version": print_kray_version,
        "help": lambda: print_kray_usage(EX_OK),
    }
    if topic in direct_help:
        return direct_help[topic]()
    return int(_load_attr("kray.cli.krayctl_main", "main")(["help", *rest]))


def _build_command_dispatch(opts: GlobalCliOptions) -> dict[str, Callable[[list[str]], int]]:
    return {
        "help": _dispatch_help,
        "version": lambda _args: print_kray_version(),
        "trace": lambda rest: int(_load_attr("kray.cli.kray_trace", "run_kray_trace")(rest, host=opts.host, explicit_daemon=opts.daemon)),
        "doctor": lambda rest: int(_load_attr("kray.cli.doctor", "run_doctor")(rest, host=opts.host, explicit_daemon=opts.daemon)),
        "status": lambda rest: _cmd_status_unified(rest, opts),
        "proto": _cmd_proto_inprocess,
        "frame": _cmd_frame_inprocess,
        "agent": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.cli.agent_cli", "run_agent_cli")(r, prog_name="kray agent")), rest),
        "snapshot": lambda rest: int(_load_attr("kray.cli.snapshot_cli", "run_snapshot_cli")(rest)),
        "bench": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.sla.runner", "main")(r)), rest),
        "dashboard": lambda rest: _run_with_global_host(opts, _cmd_dashboard_inprocess, rest),
        "inspect": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.help_docs", "cmd_inspect")(r)), rest),
        "completion": lambda rest: int(_load_attr("kray.cli.completion", "run_completion")(rest)),
        "verify": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.verify_scenarios", "run_verify")(r, _load_attr("kray.host_ops", "cmd_trace"))), rest),
        "selftest": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.host_ops", "cmd_selftest")(r)), rest),
        "build": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.host_ops", "cmd_build")(r)), rest),
        "sync": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.host_ops", "cmd_sync")(r)), rest),
        "test": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.host_ops", "cmd_test")(r)), rest),
        "chaos": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.host_ops", "cmd_chaos")(r)), rest),
        "claims": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.host_ops", "cmd_claims")(r)), rest),
        "run-all": lambda rest: _run_with_global_host(opts, lambda r: int(_load_attr("kray.host_ops", "cmd_run_all")(r)), rest),
        "install": lambda rest: _cmd_install_unified(rest, uninstall=False),
        "uninstall": lambda rest: _cmd_install_unified(rest, uninstall=True),
    }


def main(argv: list[str]) -> int:
    """Dispatch top-level `kray` CLI invocations with POSIX '--' and global options."""
    try:
        opts, remaining = parse_global_options(argv)
    except ValueError as exc:
        err_pal = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_pal.red}Error: {exc}{err_pal.reset}\n")
        return EX_USAGE

    if not remaining:
        return print_kray_usage(EX_OK)

    command, rest = remaining[0], remaining[1:]
    if command in ("-h", "--help"):
        return _dispatch_help(rest)
    if command in ("-V", "--version"):
        return print_kray_version()

    dispatch = _build_command_dispatch(opts)
    if command in dispatch:
        return dispatch[command](rest)

    err_pal = ColorPolicy.palette_for(sys.stderr)
    sys.stderr.write(f"{err_pal.red}Error: Unknown command or option '{command}'{err_pal.reset}\n")
    sys.stderr.write("Try 'kray --help' for available commands.\n")
    return EX_CLI_USAGE_ERROR


def cli_main() -> int:
    """Console script entrypoint registered in pyproject.toml [project.scripts]."""
    return run_with_clean_sigpipe(lambda: main(sys.argv[1:]))
