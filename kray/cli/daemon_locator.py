# ---
# title: kray.cli.daemon_locator
# description: 설치 경로·PATH·환경변수 기반 kray-daemon/tracer_daemon 바이너리 탐색 SSOT
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-13'
# ---
# [왜] 기존 linux_daemon_runner와 remote_trace_ops가 저장소 루트(LOCAL_DIR/tracer_daemon)를
#   하드코딩해 pip/pipx/PREFIX로 설치한 독립 CLI 환경에서 커널 데몬을 찾지 못했다.
#   또한 sudo로 <PREFIX>/bin/kray를 직접 실행하면 sudo의 secure_path가 PATH와 HOME을
#   초기화하므로, 실행 진입점과 나란한 형제 bin/ 디렉터리를 우선 탐색해야 한다.
#   명시 옵션(--daemon) -> KRAY_DAEMON -> 설치 형제 bin/ -> PATH -> 표준 PREFIX -> 저장소 폴백 순으로
#   단일 진실 원천(SSOT) 탐색기를 제공한다(실용주의 프로그래머 DRY/SSOT, clig.dev,
#   POSIX.1-2024 XBD §12.2, OWASP ASVS v5.0, CWE-88).
# [동작] 입력: 명시 데몬 경로(선택) 또는 원격 호스트명 → 처리: 실행 가능 파일 검증 및
#   우선순위 탐색 → 출력: 로컬 Path(또는 None) 및 원격 데몬 실행 셸 식.
# [확인] test_cli_installable.py(단위·격리 설치 검증) 및 ebpf-wire-to-code-tracer 실설치 테스트 통과.
# [한계] 실제 커널 데몬 실행 자체는 Linux 커널과 권한(CAP_BPF/sudo)을 요구한다.

"""Single Source of Truth for locating installed kray-daemon / tracer_daemon binaries."""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from pathlib import Path

from kray import LOCAL_DIR

__all__ = [
    "DAEMON_BINARY_NAMES",
    "build_remote_daemon_exec_script",
    "is_repo_checkout",
    "resolve_daemon_binary",
    "resolve_remote_daemon_shell_expr",
]

DAEMON_BINARY_NAMES: tuple[str, ...] = ("kray-daemon", "tracer_daemon")


def _is_executable_file(candidate: Path) -> bool:
    try:
        return candidate.is_file() and os.access(str(candidate), os.X_OK)
    except OSError:
        return False


def is_repo_checkout() -> bool:
    """Return True when kray is running directly from a source git checkout."""
    return (LOCAL_DIR / "progs" / "kray_common.h").is_file()


def _iter_co_located_bin_dirs() -> list[Path]:
    """Return sibling bin/ directories next to an installed kray/krayctl binary."""
    dirs: list[Path] = []

    def _add(directory: Path) -> None:
        if directory not in dirs:
            dirs.append(directory)

    if sys.argv and sys.argv[0]:
        raw_argv0 = sys.argv[0]
        argv0_path = Path(raw_argv0)
        if argv0_path.name in ("kray", "krayctl"):
            if os.sep in raw_argv0 or (os.altsep and os.altsep in raw_argv0):
                _add(argv0_path.parent)
            try:
                _add(argv0_path.resolve().parent)
            except OSError:
                pass

    if LOCAL_DIR.name == "kray" and LOCAL_DIR.parent.name == "lib":
        _add(LOCAL_DIR.parent.parent / "bin")
    return dirs


def _iter_standard_candidates() -> list[Path]:
    home_bin = Path.home() / ".local" / "bin"
    search_dirs = (
        home_bin,
        Path("/usr/local/bin"),
        Path("/usr/bin"),
        LOCAL_DIR,
    )
    candidates: list[Path] = []
    for directory in search_dirs:
        for binary_name in DAEMON_BINARY_NAMES:
            candidates.append(directory / binary_name)
    return candidates


def _is_safe_daemon_override(raw_path: str) -> bool:
    if not raw_path or raw_path.startswith("-"):
        return False
    return not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path)


def _resolve_explicit_daemon_override(override: str) -> Path | None:
    if not _is_safe_daemon_override(override):
        return None
    try:
        explicit = Path(override).expanduser().resolve()
    except OSError:
        return None
    return explicit if _is_executable_file(explicit) else None


def _find_daemon_in_path() -> Path | None:
    for binary_name in DAEMON_BINARY_NAMES:
        found = shutil.which(binary_name)
        if found:
            path_obj = Path(found)
            if _is_executable_file(path_obj):
                return path_obj
    return None


def resolve_daemon_binary(explicit_path: str | None = None) -> Path | None:
    """Locate an executable kray-daemon or tracer_daemon binary in deterministic priority order."""  # ---- 1
    override = explicit_path or os.environ.get("KRAY_DAEMON")
    if override:
        return _resolve_explicit_daemon_override(override)

    co_located = (
        sibling_dir / binary_name
        for sibling_dir in _iter_co_located_bin_dirs()
        for binary_name in DAEMON_BINARY_NAMES
    )
    for candidate in co_located:
        if _is_executable_file(candidate):
            return candidate

    in_path = _find_daemon_in_path()
    if in_path is not None:
        return in_path

    for candidate in _iter_standard_candidates():
        if _is_executable_file(candidate):
            return candidate
    return None


def _format_remote_repo_daemon_expr(remote_repo_dir: str) -> str:
    target_dir = remote_repo_dir.strip() or "ebpf-wire-to-code-tracer"
    if target_dir.startswith("/"):
        return shlex.quote(f"{target_dir.rstrip('/')}/tracer_daemon")
    rel_dir = target_dir.removeprefix("~/")
    rel_dir = rel_dir.strip("/")
    suffix = f"/{rel_dir}/tracer_daemon" if rel_dir else "/tracer_daemon"
    return f'"$HOME"{shlex.quote(suffix)}'


def resolve_remote_daemon_shell_expr(
    explicit_daemon: str | None = None,
    remote_repo_dir: str = "ebpf-wire-to-code-tracer",
) -> str:
    """Build a POSIX-safe shell expression selecting exactly one remote daemon binary path."""
    if explicit_daemon:
        if not _is_safe_daemon_override(explicit_daemon):
            raise ValueError(f"Invalid explicit remote daemon path: {explicit_daemon!r}")
        return shlex.quote(explicit_daemon)
    fallback_expr = _format_remote_repo_daemon_expr(remote_repo_dir)
    return (
        '"$('
        "if command -v kray-daemon >/dev/null 2>&1; then command -v kray-daemon; "
        "elif command -v tracer_daemon >/dev/null 2>&1; then command -v tracer_daemon; "
        'elif [ -f "$HOME/.local/bin/kray-daemon" ] && [ -x "$HOME/.local/bin/kray-daemon" ]; then '
        'printf \'%s\\n\' "$HOME/.local/bin/kray-daemon"; '
        'elif [ -f "$HOME/.local/bin/tracer_daemon" ] && [ -x "$HOME/.local/bin/tracer_daemon" ]; then '
        'printf \'%s\\n\' "$HOME/.local/bin/tracer_daemon"; '
        "elif [ -f /usr/local/bin/kray-daemon ] && [ -x /usr/local/bin/kray-daemon ]; then "
        "printf '%s\\n' /usr/local/bin/kray-daemon; "
        "elif [ -f /usr/local/bin/tracer_daemon ] && [ -x /usr/local/bin/tracer_daemon ]; then "
        "printf '%s\\n' /usr/local/bin/tracer_daemon; "
        "elif [ -f /usr/bin/kray-daemon ] && [ -x /usr/bin/kray-daemon ]; then "
        "printf '%s\\n' /usr/bin/kray-daemon; "
        f"else printf '%s\\n' {fallback_expr}; "
        'fi)"'
    )


def build_remote_daemon_exec_script(
    explicit_daemon: str | None,
    remote_repo_dir: str,
    daemon_args: list[str],
) -> str:
    """Build a POSIX-safe remote shell script that resolves and execs kray-daemon."""
    daemon_expr = resolve_remote_daemon_shell_expr(explicit_daemon, remote_repo_dir)
    quoted_args = " ".join(shlex.quote(arg) for arg in daemon_args)
    args_suffix = f" {quoted_args}" if quoted_args else ""
    return (
        f"KRAY_BIN={daemon_expr}; "
        'if [ ! -f "$KRAY_BIN" ] || [ ! -x "$KRAY_BIN" ]; then '
        "printf '%s\\n' \"Error: kray-daemon not found on remote host "
        '(tried PATH, ~/.local/bin, /usr/local/bin)" >&2; '
        "exit 69; "
        "fi; "
        'if [ "$(id -u)" -eq 0 ]; then '
        f'exec "$KRAY_BIN"{args_suffix}; '
        'elif command -v getcap >/dev/null 2>&1 && '
        'getcap "$KRAY_BIN" 2>/dev/null | grep -Eq "cap_(bpf|sys_admin)"; then '
        f'exec "$KRAY_BIN"{args_suffix}; '
        "else "
        f'exec sudo -n -- "$KRAY_BIN"{args_suffix}; '
        "fi"
    )


# ======== 노트 ========
# 1 결정론적 데몬 바이너리 탐색 우선순위
#   설명: --daemon/KRAY_DAEMON 명시 지정이 최우선이며, 미지정 시 설치된 kray/krayctl의 형제 bin/(sudo secure_path 대응) -> PATH(kray-daemon -> tracer_daemon) -> ~/.local/bin -> /usr/local/bin -> /usr/bin -> 저장소 체크아웃 순으로 탐색한다.
#   관련: kray/cli/kray_trace.py, kray/cli/doctor.py, kray/runtime/linux_daemon_runner.py
#   개념: 실용주의 프로그래머(SSOT), POSIX PATH 탐색 규약
