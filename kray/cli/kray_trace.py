# ---
# title: kray.cli.kray_trace
# description: 프로덕션 우선 독립 실행 `kray trace` 실행기(로컬 kray-daemon·원격 SSH 직접 스트리밍·--demo 분리)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 krayctl trace는 저장소 rsync 및 mock_server 데모 자동 기동에 묶여 있어,
#   독립 설치된 Linux/macOS CLI에서 실제 서비스 포트/PID를 저장소 없이 추적할 수 없었다.
#   프로덕션 직접 추적(로컬 설치 데몬 또는 원격 SSH 직접 실행)을 기본값으로 두고,
#   기존 데모 흐름은 --demo 플래그로 명시 분리한다(clig.dev, POSIX.1-2024 XBD §12.2, BSD <sysexits.h>,
#   OWASP ASVS v5.0, CWE-78/CWE-88, 굳코드 배드코드).
# [동작] 입력: trace CLI 인자 및 선택적 host/daemon 오버라이드 → 처리: --demo 분리,
#   로컬 Linux 데몬 직접 실행 또는 원격 SSH 데몬 실행 → 출력: 데몬 종료 코드(0/64/69/77).
# [확인] test_cli_installable.py 및 ebpf-wire-to-code-tracer 격리 PREFIX 실설치 추적 테스트로 검증.
# [한계] 실제 커널 훅 부착은 Linux 호스트의 CAP_BPF 또는 sudo 권한을 필요로 한다.

"""Production-first `kray trace` executor (standalone local daemon or direct remote SSH)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys

from kray import (
    EX_UNAVAILABLE,
    EX_USAGE,
    resolve_remote_dir,
    resolve_target_host,
)
from kray.cli.daemon_locator import (
    build_remote_daemon_exec_script,
    resolve_daemon_binary,
)
from kray.cli.kray_help import print_kray_help_trace
from kray.cli.trace_args import (
    DEFAULT_TRACE_URL,
    TraceCliOptions,
    has_help_flag,
    parse_trace_cli_options,
)
from kray.transport.cli_policy import ColorPolicy
from kray.transport.process_runner import sudo_prefix
from kray.transport.ssh_transport import build_ssh_prefix, validate_ssh_host

__all__ = ["run_kray_trace", "split_kray_trace_wrapper_args"]

_VALUE_WRAPPER_FLAGS: dict[str, str] = {"--host": "host", "--daemon": "daemon"}
_DAEMON_BOOL_SHORT_OPTS = frozenset({"j", "v", "V", "h"})


def _is_json_flag_token(token: str) -> bool:
    if token in ("-j", "--json"):
        return True
    if not token.startswith("-") or token.startswith("--") or len(token) < 2:
        return False
    for ch in token[1:]:
        if ch == "j":
            return True
        if ch not in _DAEMON_BOOL_SHORT_OPTS:
            return False
    return False


def _consume_wrapper_token(
    args: list[str],
    idx: int,
    state: dict[str, object],
    passthrough: list[str],
) -> int:
    token = args[idx]
    if token == "--demo":
        state["demo_mode"] = True
        return 1
    if token in _VALUE_WRAPPER_FLAGS:
        if idx + 1 >= len(args):
            raise ValueError(f"Missing argument value for '{token}'")
        state[_VALUE_WRAPPER_FLAGS[token]] = args[idx + 1]
        return 2
    for flag_name, key in _VALUE_WRAPPER_FLAGS.items():
        prefix = f"{flag_name}="
        if token.startswith(prefix):
            state[key] = token[len(prefix) :]
            return 1
    if _is_json_flag_token(token):
        state["json_mode"] = True
    passthrough.append(token)
    return 1


def _validate_daemon_override(raw_daemon: str) -> str:
    if not raw_daemon or raw_daemon.startswith("-") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_daemon):
        raise ValueError(f"Invalid --daemon path: {raw_daemon!r}")
    return raw_daemon


def split_kray_trace_wrapper_args(
    args: list[str],
    default_host: str | None = None,
    default_daemon: str | None = None,
) -> tuple[list[str], str | None, str | None, bool, bool]:
    """Extract and validate kray-only wrapper flags (--host, --daemon, --demo)."""
    state: dict[str, object] = {
        "host": default_host,
        "daemon": default_daemon,
        "demo_mode": False,
        "json_mode": False,
    }
    passthrough: list[str] = []
    idx = 0
    while idx < len(args):
        if args[idx] == "--":
            passthrough.extend(args[idx:])
            break
        idx += _consume_wrapper_token(args, idx, state, passthrough)
    raw_host = state["host"] if isinstance(state["host"], str) else None
    raw_daemon = state["daemon"] if isinstance(state["daemon"], str) else None
    safe_host = validate_ssh_host(raw_host) if raw_host is not None else None
    safe_daemon = _validate_daemon_override(raw_daemon) if raw_daemon is not None else None
    return (
        passthrough,
        safe_host,
        safe_daemon,
        bool(state["demo_mode"]),
        bool(state["json_mode"]),
    )


def _run_subprocess_forwarding_sigint(argv: list[str]) -> int:
    proc = subprocess.Popen(argv)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        try:
            proc.send_signal(signal.SIGINT)
            return proc.wait(timeout=10.0)
        except (OSError, subprocess.SubprocessError):
            proc.terminate()
            return proc.wait()


def _run_local_linux_trace(daemon_args: list[str], explicit_daemon: str | None) -> int:
    daemon_bin = resolve_daemon_binary(explicit_daemon)
    if daemon_bin is None:
        pal = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(
            f"{pal.red}Error: kray-daemon (or tracer_daemon) binary not found in PATH or install prefix.{pal.reset}\n"
            "Remediation: Run './install.sh' or 'make install' on this Linux host, or pass '--daemon <path>'.\n"
        )
        return EX_UNAVAILABLE
    prefix = sudo_prefix()
    argv = [*prefix, "--", str(daemon_bin.resolve()), *daemon_args] if prefix else [str(daemon_bin.resolve()), *daemon_args]
    return _run_subprocess_forwarding_sigint(argv)


def _run_remote_linux_trace(
    host: str,
    daemon_args: list[str],
    explicit_daemon: str | None,
    json_mode: bool,
) -> int:
    if not json_mode:
        pal = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(
            f"{pal.cyan}[*] Streaming production trace from Linux host '{host}' (pass --demo for mock_server lab)...{pal.reset}\n"
        )
        sys.stderr.flush()
    remote_script = build_remote_daemon_exec_script(
        explicit_daemon, resolve_remote_dir(), daemon_args
    )
    ssh_argv = [*build_ssh_prefix(host), remote_script]
    return _run_subprocess_forwarding_sigint(ssh_argv)


def _run_demo_trace(daemon_args: list[str], target_host: str | None) -> int:
    from kray import host_ops

    prev_host = os.environ.get("KRAY_HOST")
    if target_host:
        os.environ["KRAY_HOST"] = validate_ssh_host(target_host)
    try:
        return host_ops.cmd_trace(daemon_args)
    finally:
        if target_host:
            if prev_host is None:
                os.environ.pop("KRAY_HOST", None)
            else:
                os.environ["KRAY_HOST"] = prev_host


def _reject_demo_only_flags_in_production(parsed: TraceCliOptions) -> str | None:
    if parsed.no_autostart:
        return (
            "Option '--no-autostart' is only used in lab mode ('kray trace --demo'); "
            "production 'kray trace' never auto-starts mock_server."
        )
    if parsed.proto_filter != "all":
        return (
            f"Option '--proto {parsed.proto_filter}' is not supported by kray-daemon in direct trace mode. "
            "Pass '--demo' for the built-in lab workflow, or filter protocols via 'kray agent --proto ...'."
        )
    if parsed.custom_url != DEFAULT_TRACE_URL:
        return (
            f"Option '-u/--url {parsed.custom_url}' is only supported in lab mode ('kray trace --demo'); "
            "production 'kray trace' traces live traffic passively."
        )
    return None


def run_kray_trace(
    args: list[str],
    host: str | None = None,
    explicit_daemon: str | None = None,
) -> int:
    """Execute production-first `kray trace` (or legacy lab workflow when `--demo` is set)."""
    if has_help_flag(args):
        return print_kray_help_trace()
    try:
        daemon_args, target_host, daemon_override, demo_mode, json_mode = split_kray_trace_wrapper_args(
            args, default_host=host, default_daemon=explicit_daemon
        )
        parsed = parse_trace_cli_options(daemon_args)
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return EX_USAGE

    if demo_mode:
        return _run_demo_trace(daemon_args, target_host)
    demo_err = _reject_demo_only_flags_in_production(parsed)
    if demo_err is not None:
        sys.stderr.write(f"Error: {demo_err}\n")
        return EX_USAGE
    if target_host:
        return _run_remote_linux_trace(target_host, daemon_args, daemon_override, json_mode)
    if sys.platform.startswith("linux"):
        return _run_local_linux_trace(daemon_args, daemon_override)
    return _run_remote_linux_trace(resolve_target_host(), daemon_args, daemon_override, json_mode)
