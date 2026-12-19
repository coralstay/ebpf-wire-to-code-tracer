# ---
# title: kray.cli.doctor
# description: kray doctor 커널 BTF·JIT·tracefs·권한·데몬 설치 사전 진단기(로컬/원격·JSON 출력)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 독립 설치형 CLI 사용자는 실행 전 현재 머신(또는 원격 Linux 호스트)에 BTF, BPF JIT,
#   tracefs, 권한, kray-daemon이 준비됐는지 한 번에 확인하고 조치 안내를 받아야 한다(clig.dev,
#   Michael Kerrisk TLPI, BSD <sysexits.h>, OWASP ASVS v5.0, CWE-88/CWE-636, 굳코드 배드코드).
# [동작] 입력: CLI 인자(--json, --host, --daemon) → 처리: 로컬 OS 또는 원격 SSH 호스트의
#   커널·도구·데몬 상태 점검 → 출력: 구조화 JSON 또는 색상 진단표 및 EX_OK(0)/EX_UNAVAILABLE(69).
# [확인] test_cli_installable.py 및 macOS/ebpf-wire-to-code-tracer 실실행 검증.
# [한계] 원격 호스트 진단은 SSH 접속 가능 여부에 의존한다.

"""Preflight environment doctor for installed kray CLI and Linux eBPF hosts."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from kray import (
    EX_CLI_USAGE_ERROR,
    EX_OK,
    EX_UNAVAILABLE,
    EX_USAGE,
    VERSION,
    resolve_remote_dir,
    resolve_target_host,
)
from kray.cli.daemon_locator import is_repo_checkout, resolve_daemon_binary
from kray.cli.trace_args import has_help_flag
from kray.transport.cli_policy import ColorPolicy
from kray.transport.ssh_transport import (
    build_ssh_prefix,
    quote_remote_arg,
    validate_ssh_host,
)

__all__ = ["collect_local_doctor_report", "collect_remote_doctor_report", "run_doctor"]

_DOCTOR_VALUE_FLAGS: dict[str, str] = {"--host": "host", "--daemon": "daemon"}

_REMOTE_PROBE_PY = (
    "import json, os, pathlib, platform, shutil, subprocess, sys\n"
    "rdir = (sys.argv[1] if len(sys.argv) > 1 else 'ebpf-wire-to-code-tracer').strip() or 'ebpf-wire-to-code-tracer'\n"
    "exp_d = (sys.argv[2] if len(sys.argv) > 2 else '').strip()\n"
    "repo_bin = os.path.join(rdir, 'tracer_daemon') if rdir.startswith('/') else "
    "os.path.expanduser(os.path.join('~', rdir[2:] if rdir.startswith('~/') else rdir, 'tracer_daemon'))\n"
    "btf = os.path.exists('/sys/kernel/btf/vmlinux')\n"
    "jit_p = pathlib.Path('/proc/sys/net/core/bpf_jit_enable')\n"
    "jit = jit_p.read_text(encoding='utf-8').strip() if jit_p.exists() else 'unknown'\n"
    "tfs = '/sys/kernel/tracing' if os.path.isdir('/sys/kernel/tracing') else "
    "('/sys/kernel/debug/tracing' if os.path.isdir('/sys/kernel/debug/tracing') else None)\n"
    "cands = [shutil.which('kray-daemon'), shutil.which('tracer_daemon'), "
    "os.path.expanduser('~/.local/bin/kray-daemon'), os.path.expanduser('~/.local/bin/tracer_daemon'), "
    "'/usr/local/bin/kray-daemon', '/usr/local/bin/tracer_daemon', repo_bin]\n"
    "if exp_d:\n"
    "    exp_p = os.path.expanduser(exp_d)\n"
    "    daemon = exp_p if (os.path.isfile(exp_p) and os.access(exp_p, os.X_OK)) else None\n"
    "else:\n"
    "    daemon = next((p for p in cands if p and os.path.isfile(p) and os.access(p, os.X_OK)), None)\n"
    "sudo_ok = os.geteuid() == 0\n"
    "if not sudo_ok and shutil.which('sudo'):\n"
    "    try:\n"
    "        sudo_ok = subprocess.run(['sudo', '-n', 'true'], "
    "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode == 0\n"
    "    except (OSError, subprocess.SubprocessError):\n"
    "        sudo_ok = False\n"
    "print(json.dumps({'platform': 'linux', 'arch': platform.machine(), 'kernel': platform.release(), "
    "'btf': btf, 'bpf_jit': jit, 'tracefs': tfs, 'daemon': daemon, 'privileged': sudo_ok, "
    "'bpftool': shutil.which('bpftool'), 'clang': shutil.which('clang')}))"
)


def _read_text_quiet(file_path: Path) -> str | None:
    try:
        return file_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _check_sudo_ready() -> bool:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    if not shutil.which("sudo"):
        return False
    try:
        res = subprocess.run(
            ["sudo", "-n", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return res.returncode == 0


def _collect_linux_checks(explicit_daemon: str | None) -> list[dict[str, Any]]:
    daemon_path = resolve_daemon_binary(explicit_daemon)
    btf_ok = Path("/sys/kernel/btf/vmlinux").exists()
    jit_val = _read_text_quiet(Path("/proc/sys/net/core/bpf_jit_enable")) or "unknown"
    tracefs = next(
        (cand for cand in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing") if Path(cand).is_dir()),
        None,
    )
    sudo_ready = _check_sudo_ready()
    return [
        {"name": "kernel_btf", "ok": btf_ok, "required": True, "detail": "/sys/kernel/btf/vmlinux" if btf_ok else "missing"},
        {"name": "bpf_jit", "ok": jit_val in ("1", "2"), "required": False, "detail": f"bpf_jit_enable={jit_val}"},
        {"name": "tracefs", "ok": tracefs is not None, "required": False, "detail": tracefs or "not mounted"},
        {"name": "privileges", "ok": sudo_ready, "required": False, "detail": "root or passwordless sudo" if sudo_ready else "needs sudo/CAP_BPF"},
        {"name": "kray_daemon", "ok": daemon_path is not None, "required": True, "detail": str(daemon_path) if daemon_path else "not found (run ./install.sh or make install)"},
    ]


def _collect_macos_checks() -> list[dict[str, Any]]:
    ssh_bin = shutil.which("ssh")
    dot_bin = shutil.which("dot")
    return [
        {"name": "local_cli_tools", "ok": True, "required": True, "detail": "proto, agent (simulate/SVG/HTML/MCP), completion ready"},
        {"name": "ssh_client", "ok": ssh_bin is not None, "required": False, "detail": ssh_bin or "missing"},
        {"name": "graphviz_dot", "ok": dot_bin is not None, "required": False, "detail": dot_bin or "optional (install graphviz for SVG)"},
        {
            "name": "remote_target",
            "ok": True,
            "required": False,
            "detail": (
                f"default host={resolve_target_host()} "
                f"(not probed locally; run 'kray doctor --host {resolve_target_host()}' to verify Linux kernel)"
            ),
        },
    ]


def collect_local_doctor_report(explicit_daemon: str | None = None) -> dict[str, Any]:
    """Collect structured preflight health diagnostics for the local host."""
    is_linux = sys.platform.startswith("linux")
    checks = _collect_linux_checks(explicit_daemon) if is_linux else _collect_macos_checks()
    ready = all(item["ok"] for item in checks if item["required"])
    return {
        "kray_version": VERSION,
        "mode": "local-linux" if is_linux else "macos-client",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "arch": platform.machine(),
        "repo_checkout": is_repo_checkout(),
        "ready": ready,
        "checks": checks,
    }


def _validate_doctor_daemon(raw_daemon: str) -> str:
    if not raw_daemon or raw_daemon.startswith("-") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_daemon):
        raise ValueError(f"Invalid --daemon path: {raw_daemon!r}")
    return raw_daemon


def _build_remote_checks(
    host: str,
    data: dict[str, Any],
    explicit_daemon: str | None,
) -> list[dict[str, Any]]:
    verified_daemon = data.get("daemon")
    daemon_ok = bool(verified_daemon)
    if daemon_ok:
        daemon_detail = str(verified_daemon)
    elif explicit_daemon:
        daemon_detail = f"{explicit_daemon} (not found or not executable on remote host)"
    else:
        daemon_detail = "not installed on remote host"
    kernel_info = f"{data.get('kernel', '?')} {data.get('arch', '?')}"
    return [
        {"name": "ssh_connect", "ok": True, "required": True, "detail": f"{host} ({kernel_info})"},
        {"name": "kernel_btf", "ok": bool(data.get("btf")), "required": True, "detail": "/sys/kernel/btf/vmlinux" if data.get("btf") else "missing"},
        {"name": "bpf_jit", "ok": str(data.get("bpf_jit")) in ("1", "2"), "required": False, "detail": f"bpf_jit_enable={data.get('bpf_jit')}"},
        {"name": "tracefs", "ok": bool(data.get("tracefs")), "required": False, "detail": str(data.get("tracefs") or "not mounted")},
        {"name": "privileges", "ok": bool(data.get("privileged")), "required": False, "detail": "root or passwordless sudo" if data.get("privileged") else "needs sudo/CAP_BPF"},
        {"name": "kray_daemon", "ok": daemon_ok, "required": True, "detail": daemon_detail},
    ]


def _remote_error_report(host: str, detail: str) -> dict[str, Any]:
    return {
        "kray_version": VERSION,
        "mode": "remote-linux",
        "host": host,
        "ready": False,
        "checks": [{"name": "ssh_connect", "ok": False, "required": True, "detail": detail}],
    }


def collect_remote_doctor_report(host: str, explicit_daemon: str | None = None) -> dict[str, Any]:
    """Probe a remote Linux host over SSH ControlMaster and return structured diagnostics."""
    safe_host = validate_ssh_host(host)
    safe_daemon = _validate_doctor_daemon(explicit_daemon) if explicit_daemon is not None else ""
    ssh_argv = [
        *build_ssh_prefix(safe_host),
        "python3",
        "-c",
        quote_remote_arg(_REMOTE_PROBE_PY),
        quote_remote_arg(resolve_remote_dir()),
    ]
    if safe_daemon:
        ssh_argv.append(quote_remote_arg(safe_daemon))
    try:
        res = subprocess.run(ssh_argv, capture_output=True, text=True, timeout=15.0, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return _remote_error_report(safe_host, str(exc))
    if res.returncode != 0 or not res.stdout.strip():
        detail = (res.stderr or res.stdout or f"exit {res.returncode}").strip()
        return _remote_error_report(safe_host, detail)
    try:
        data = json.loads(res.stdout.strip().splitlines()[-1])
    except json.JSONDecodeError as exc:
        return _remote_error_report(safe_host, f"invalid remote probe JSON: {exc}")
    if not isinstance(data, dict):
        return _remote_error_report(safe_host, f"unexpected remote probe payload type: {type(data).__name__}")
    checks = _build_remote_checks(safe_host, data, explicit_daemon)
    ready = all(c["ok"] for c in checks if c["required"])
    return {"kray_version": VERSION, "mode": "remote-linux", "host": safe_host, "ready": ready, "checks": checks}


def _render_report_text(report: dict[str, Any]) -> None:
    pal = ColorPolicy.palette_for(sys.stdout)
    header = f"kray doctor v{report['kray_version']} ({report['mode']})"
    if report.get("host"):
        header += f" -> {report['host']}"
    print(f"{pal.bold}{header}{pal.reset}")
    for check in report["checks"]:
        badge = f"{pal.green}[OK]{pal.reset}" if check["ok"] else (f"{pal.red}[FAIL]{pal.reset}" if check["required"] else f"{pal.yellow}[WARN]{pal.reset}")
        print(f"  {badge} {check['name']:<16} {check['detail']}")
    verdict = f"{pal.green}READY{pal.reset}" if report["ready"] else f"{pal.red}NOT READY{pal.reset}"
    print(f"Status: {verdict}")


def _consume_doctor_token(args: list[str], idx: int, state: dict[str, object]) -> int:
    token = args[idx]
    if token in ("-j", "--json"):
        state["json_output"] = True
        return 1
    if token in _DOCTOR_VALUE_FLAGS:
        if idx + 1 >= len(args):
            raise ValueError(f"Missing argument value for '{token}'")
        state[_DOCTOR_VALUE_FLAGS[token]] = args[idx + 1]
        return 2
    for flag_name, key in _DOCTOR_VALUE_FLAGS.items():
        prefix = f"{flag_name}="
        if token.startswith(prefix):
            val = token[len(prefix) :]
            if not val:
                raise ValueError(f"Empty argument value for '{flag_name}'")
            state[key] = val
            return 1
    raise LookupError(f"Unknown doctor option '{token}'")


def _parse_doctor_args(
    args: list[str],
    default_host: str | None,
    default_daemon: str | None,
) -> tuple[bool, str | None, str | None]:
    state: dict[str, object] = {
        "json_output": False,
        "host": default_host,
        "daemon": default_daemon,
    }
    idx = 0
    while idx < len(args):
        idx += _consume_doctor_token(args, idx, state)
    raw_host = state["host"] if isinstance(state["host"], str) else None
    raw_daemon = state["daemon"] if isinstance(state["daemon"], str) else None
    safe_host = validate_ssh_host(raw_host) if raw_host is not None else None
    safe_daemon = _validate_doctor_daemon(raw_daemon) if raw_daemon is not None else None
    return bool(state["json_output"]), safe_host, safe_daemon


def run_doctor(args: list[str], host: str | None = None, explicit_daemon: str | None = None) -> int:
    """Execute `kray doctor` with optional --json, --host, and --daemon overrides."""
    if has_help_flag(args):
        print("Usage: kray doctor [--host <ssh-host>] [--daemon <path>] [--json]")
        print("Inspect kernel BTF, BPF JIT, tracefs, privileges, and kray-daemon availability.")
        return EX_OK
    try:
        json_output, target_host, daemon_override = _parse_doctor_args(args, host, explicit_daemon)
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return EX_USAGE
    except LookupError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return EX_CLI_USAGE_ERROR
    report = (
        collect_remote_doctor_report(target_host, daemon_override)
        if target_host
        else collect_local_doctor_report(daemon_override)
    )
    if json_output:
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        _render_report_text(report)
    return EX_OK if report["ready"] else EX_UNAVAILABLE
