# ---
# title: kray.transport.ssh_transport
# description: SSH ControlMaster·rsync 전송 옵션 단일 진실 원천(SSOT) 및 프로세스 캐시 ControlPath
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 ssh_transport.py는 PEP 562 __dir__()와 __all__이 누락되었고, 함정 환경에서
#   mkdtemp() 폴백 디렉터리를 호출마다 새로 생성해 ControlMaster 소켓 재사용이 깨지고 임시
#   디렉터리가 누수되었다. 또한 build_ssh_prefix()에 호스트 허용 목록 검증과 '--' 옵션 종결자가
#   누락되어 '-oProxyCommand=...' 인자 주입(CWE-88/CWE-78)이 가능했고, ControlPath의 '%' 토큰
#   이스케이프 및 to_remote_linux_path/remote_cd_prefix의 '..'/NUL/절대경로 검증이 미흡했다.
#   참고: MITRE CWE-88/CWE-78/CWE-22/CWE-367/CWE-377, OWASP ASVS v5.0, NIST SP 800-218 SSDF PW.1/PW.2,
#   POSIX.1-2024 XBD §12.2 Guideline 10, PEP 562, Freedesktop XDG BaseDir Spec, 굳코드 배드코드,
#   Code Complete 2 Ch.8, 리팩터링 2판, 실용주의 프로그래머(DRY/SSOT).
# [동작] 입력: 원격 명령 문자열·호스트·로컬 경로 → 처리: 호스트 화이트리스트 검증 및 '--' 종결자
#   강제, ControlPath '%'→'%%' 이스케이프·공백/따옴표 차단, cache_store 공용 ensure_private_dir 0o700
#   검증, '..'/NUL/제어문자 거부 원격 경로 정규화 → 출력: shell=False 실행용 argv 리스트 및 PEP 562 파사드.
# [확인] test_unit_transport_and_sla.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] SSH 데몬 접속 자체는 네트워크/원격 VM 가용성에 의존하며 오프라인에서는 단위 검증한다.

"""Single Source of Truth for SSH ControlMaster, rsync transport, and remote workspace paths."""

from __future__ import annotations

import atexit
import os
import posixpath
import re
import shlex
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any

from kray import resolve_remote_dir, resolve_target_host
from kray.abi.constants import ROOT_DIR
from kray.transport.cache_store import ensure_private_dir, is_verified_private_dir
from kray.transport.cli_policy import XdgResolver

__all__ = [
    "build_remote_ssh_command",
    "build_rsync_ssh_transport",
    "build_ssh_control_opts",
    "build_ssh_prefix",
    "get_private_ssh_control_dir",
    "quote_remote_arg",
    "remote_cd_prefix",
    "to_remote_linux_path",
    "validate_ssh_host",
]

_LAZY_SIDE_EFFECT_ATTRS = ("RSYNC_SSH_TRANSPORT", "SSH_CONTROL_OPTS")
_LAZY_COMPAT_ALIASES = ("build_remote_ssh_cmd",)
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SSH_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9][A-Za-z0-9._:-]{0,254}|\[[0-9A-Fa-f:]{2,45}\]|:[0-9A-Fa-f:]{1,44})$"
)
_FORBIDDEN_REMOTE_ABS_PREFIXES = (
    "/etc/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/root/",
    "/boot/",
)


class _FallbackDirCache:
    """Lock-protected process-scoped cache for mkdtemp() SSH control directories."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cached_temp_root: Path | None = None
        self._cached_dir: Path | None = None
        self._created_dirs: list[Path] = []

    def get_or_create(self, temp_root: Path) -> Path:
        """Return an existing verified fallback directory for temp_root or create one."""
        with self._lock:
            if (
                self._cached_dir is not None
                and temp_root == self._cached_temp_root
                and is_verified_private_dir(self._cached_dir)
            ):
                return self._cached_dir
            fallback_dir = Path(tempfile.mkdtemp(prefix="kray-ssh-"))
            os.chmod(str(fallback_dir), 0o700)
            if not is_verified_private_dir(fallback_dir):
                raise PermissionError(
                    f"Unable to secure private SSH control directory: {fallback_dir}"
                )
            self._cached_temp_root = temp_root
            self._cached_dir = fallback_dir
            self._created_dirs.append(fallback_dir)
            return fallback_dir

    def cleanup(self) -> None:
        """Remove all process-created fallback SSH control directories at interpreter exit."""
        with self._lock:
            dirs_to_remove = list(self._created_dirs)
            self._created_dirs.clear()
        for fallback_path in dirs_to_remove:
            shutil.rmtree(fallback_path, ignore_errors=True)


_FALLBACK_DIR_CACHE = _FallbackDirCache()
atexit.register(_FALLBACK_DIR_CACHE.cleanup)


def get_private_ssh_control_dir() -> Path:
    """Return a verified 0o700 user-owned directory for SSH ControlMaster sockets (CWE-367 / XDG)."""  # ---- 1
    candidates: list[Path] = []
    xdg_runtime = XdgResolver.resolve_runtime_dir()
    if xdg_runtime is not None:
        candidates.append(xdg_runtime / "kray-ssh")
    temp_root = Path(tempfile.gettempdir())
    candidates.append(temp_root / f"kray-ssh-uid{os.geteuid()}")

    for candidate in candidates:
        if ensure_private_dir(candidate):
            return candidate
    return _FALLBACK_DIR_CACHE.get_or_create(temp_root)


_SUN_PATH_SAFE_DIR_MAX = 42  # Reserve room for "/c-" + 40-char %C + 17-char OpenSSH temp suffix <= 103B sun_path


def _has_control_or_nul(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_safe_control_dir_str(raw_dir: str) -> bool:
    if not raw_dir or _has_control_or_nul(raw_dir):
        return False
    return not any(ch.isspace() or ch in ("'", '"') for ch in raw_dir)


def _extract_ssh_host_part(host: str) -> str:
    if "@" not in host:
        return host
    user_part, _, host_part = host.partition("@")
    if "@" in host_part or not _SSH_USER_RE.match(user_part):
        raise ValueError(f"Invalid SSH user@host target: {host!r}")
    return host_part


def validate_ssh_host(host: str) -> str:
    """Validate an SSH host/alias against leading-dash and metacharacter injection (CWE-88)."""
    if not isinstance(host, str) or not host or len(host) > 255:
        raise ValueError(f"Invalid SSH host: {host!r}")
    if host.startswith("-") or _has_control_or_nul(host) or any(ch.isspace() for ch in host):
        raise ValueError(f"Invalid SSH host: {host!r}")
    target_part = _extract_ssh_host_part(host)
    if not _SSH_HOST_RE.match(target_part):
        raise ValueError(f"Invalid SSH host target: {host!r}")
    return host


def build_ssh_control_opts() -> list[str]:
    """Build SSH ControlMaster argv options lazily using an isolated user-private socket path."""  # ---- 2
    control_dir = get_private_ssh_control_dir()
    raw_dir = str(control_dir)
    if len(raw_dir) > _SUN_PATH_SAFE_DIR_MAX or not _is_safe_control_dir_str(raw_dir):
        short_dir = Path("/tmp") / f"kray-ssh-uid{os.geteuid()}"
        if ensure_private_dir(short_dir) and _is_safe_control_dir_str(str(short_dir)):
            control_dir = short_dir
            raw_dir = str(control_dir)
    if not _is_safe_control_dir_str(raw_dir):
        raise ValueError(f"Unsafe SSH ControlPath directory: {raw_dir!r}")
    escaped_dir = raw_dir.replace("%", "%%")
    suffix = "c-%C" if len(raw_dir) <= _SUN_PATH_SAFE_DIR_MAX else "c-%r@%h:%p"
    control_path = f"{escaped_dir.rstrip('/')}/{suffix}"
    return [
        "-o",
        "ControlMaster=auto",
        "-o",
        f"ControlPath={control_path}",
        "-o",
        "ControlPersist=60s",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=4",
    ]


def build_rsync_ssh_transport() -> str:
    """Assemble rsync -e SSH transport string lazily without import-time filesystem side effects."""
    control_opts = build_ssh_control_opts()
    return "ssh -q -o LogLevel=QUIET " + " ".join(shlex.quote(token) for token in control_opts)


def __getattr__(name: str) -> Any:
    """Provide lazy backward-compatible access to SSH_CONTROL_OPTS, RSYNC_SSH_TRANSPORT, and aliases."""
    if name == "SSH_CONTROL_OPTS":
        return build_ssh_control_opts()
    if name == "RSYNC_SSH_TRANSPORT":
        return build_rsync_ssh_transport()
    if name == "build_remote_ssh_cmd":
        return build_remote_ssh_command
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Expose all public and lazy PEP 562 attributes consistently per PEP 562."""
    return sorted(
        set(globals()) | set(__all__) | set(_LAZY_SIDE_EFFECT_ATTRS) | set(_LAZY_COMPAT_ALIASES)
    )


def build_ssh_prefix(host: str | None = None) -> list[str]:
    """Assemble shell=False SSH prefix targeting validated host with '--' option terminator."""
    target_host = validate_ssh_host(resolve_target_host() if host is None else host)
    return ["ssh", "-q", "-o", "LogLevel=QUIET", *build_ssh_control_opts(), "--", target_host]


def quote_remote_arg(value: str) -> str:
    """Shell-quote a token for safe OpenSSH remote command concatenation."""
    return shlex.quote(value)


def _validate_remote_path_str(raw: str, *, field_name: str) -> None:
    if _has_control_or_nul(raw):
        raise ValueError(f"Invalid {field_name}: control characters or NUL bytes forbidden")
    segments = raw.replace("\\", "/").split("/")
    if ".." in segments:
        raise ValueError(f"Invalid {field_name}: path traversal ('..') forbidden")


def remote_cd_prefix(remote_dir: str | None = None) -> str:
    """Return a shell-safe `cd <remote_workspace>` command honoring KRAY_DIR / VM_DIR."""
    raw_dir = resolve_remote_dir() if remote_dir is None else remote_dir
    if _has_control_or_nul(raw_dir):
        raise ValueError("Invalid remote_dir: control characters or NUL bytes forbidden")
    target_dir = raw_dir.strip()
    if not target_dir:
        target_dir = "ebpf-wire-to-code-tracer"
    _validate_remote_path_str(target_dir, field_name="remote_dir")
    if target_dir.startswith("/"):
        return f"cd -- {shlex.quote(target_dir)}"
    if target_dir.startswith("~/"):
        return f"cd -- ~/{shlex.quote(target_dir[2:])}"
    return f"cd -- ~/{shlex.quote(target_dir)}"


def build_remote_ssh_command(remote_command: str, host: str | None = None) -> list[str]:
    """Assemble a shell=False SSH command list targeting the configured remote host."""
    return [*build_ssh_prefix(host), remote_command]


def to_remote_linux_path(raw_ref: str | None, default_name: str) -> str:
    """Map a local macOS/Linux artifact path into a validated remote VM Linux path."""
    _validate_remote_path_str(default_name, field_name="default_name")
    if not raw_ref:
        return f"./{default_name}"
    _validate_remote_path_str(raw_ref, field_name="remote_path")
    try:
        resolved_ref = Path(raw_ref).resolve()
        relative_path = resolved_ref.relative_to(ROOT_DIR.resolve())
        return f"./{relative_path.as_posix()}"
    except ValueError:
        pass
    if raw_ref.startswith("/private/tmp/"):
        return raw_ref[len("/private") :]
    if raw_ref.startswith("/"):
        collapsed = "/" + raw_ref.lstrip("/")
        norm_clean = posixpath.normpath(collapsed)
        if norm_clean == "/":
            raise ValueError(f"Sensitive remote system path forbidden: {raw_ref!r}")
        norm_abs = norm_clean.rstrip("/") + "/"
        if any(norm_abs.startswith(prefix) for prefix in _FORBIDDEN_REMOTE_ABS_PREFIXES):
            raise ValueError(f"Sensitive remote system path forbidden: {raw_ref!r}")
        return norm_clean
    return f"./{raw_ref}"


# ======== 노트 ========
# 1 프로세스 단위 캐시 mkdtemp() 폴백 및 atexit 정리
#   설명: 심볼릭 링크 함정으로 mkdtemp()로 폴백할 때 호출마다 새 디렉터리를 만들면 SSH ControlMaster
#   멀티플렉싱이 깨지고 임시 디렉터리가 누수된다. _FallbackDirCache 상태 객체가 Lock으로 프로세스당 1회 캐시하고 atexit에서 정리한다.
#   관련: kray/transport/cache_store.py, kray/symbolicator/elf_parser.py, test_advanced_quality.py
#   개념: CWE-367, CWE-377, OpenSSH ControlMaster, Code Complete 2 Ch.8
# 2 완전한 PEP 562 파사드 및 부작용 배제 __all__
#   설명: __dir__()을 구현해 dir() 일관성을 확보하고, 디스크 생성 부작용을 유발하는 지연 속성
#   (SSH_CONTROL_OPTS, RSYNC_SSH_TRANSPORT)을 __all__에서 제외해 `from ... import *` 부작용을 차단한다.
#   관련: kray/transport/__init__.py, kray_sla_benchmark.py, test_advanced_quality.py
#   개념: PEP 562(https://peps.python.org/pep-0562/), clig.dev
