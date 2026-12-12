# ---
# title: kray.transport
# description: L0 인프라 전송 어댑터(CLI 정책·안전 정규식·SSH·프로세스·범용 LRU 캐시) PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 eager 배럴 __init__.py는 하위 모듈 1개만 임포트해도 subprocess·tempfile·threading과
#   모든 L0 어댑터를 즉시 로드해 전이 팬아웃(Ce>12)을 유발했고, __dir__() 누락 및 부작용 속성
#   (SSH_CONTROL_OPTS/RSYNC_SSH_TRANSPORT)의 __all__ 포함으로 `import *` 시 디스크 생성이 발생했다.
#   참고: PEP 562, 만들면서 배우는 클린아키텍처(Outbound Adapter), 소프트웨어 아키텍처 The Hard Parts.
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__로 요청된 하위 모듈만 지연 로드 →
#   출력: 표준화된 L0 인프라 헬퍼 및 일관된 __dir__() 목록.
# [확인] test_property_and_regression.py 및 test_advanced_quality.py(PEP 562/런타임 격리) 통과.
# [한계] 실행 로직 없는 순수 PEP 562 지연 파사드이다.

"""L0 shared transport, CLI policy, process lifecycle, safe regex, and cache facade."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "BoundedLruCache": ("kray.transport.cache_store", "BoundedLruCache"),
    "atomic_write_text": ("kray.transport.cache_store", "atomic_write_text"),
    "cache_digest": ("kray.transport.cache_store", "cache_digest"),
    "compute_file_fingerprint": ("kray.transport.cache_store", "compute_file_fingerprint"),
    "ensure_private_dir": ("kray.transport.cache_store", "ensure_private_dir"),
    "get_disk_cache_dir": ("kray.transport.cache_store", "get_disk_cache_dir"),
    "has_symlink_in_path": ("kray.transport.cache_store", "has_symlink_in_path"),
    "is_verified_private_dir": ("kray.transport.cache_store", "is_verified_private_dir"),
    "read_safe_cache_text": ("kray.transport.cache_store", "read_safe_cache_text"),
    "read_safe_text_file": ("kray.transport.cache_store", "read_safe_text_file"),
    "AnsiPalette": ("kray.transport.cli_policy", "AnsiPalette"),
    "ColorPolicy": ("kray.transport.cli_policy", "ColorPolicy"),
    "XdgResolver": ("kray.transport.cli_policy", "XdgResolver"),
    "parse_args_posix": ("kray.transport.cli_policy", "parse_args_posix"),
    "run_with_clean_sigpipe": ("kray.transport.cli_policy", "run_with_clean_sigpipe"),
    "compile_safe_regex": ("kray.transport.safe_regex", "compile_safe_regex"),
    "compile_safe_symbol_regex": ("kray.transport.safe_regex", "compile_safe_symbol_regex"),
    "safe_regex_search": ("kray.transport.safe_regex", "safe_regex_search"),
    "ManagedSubprocess": ("kray.transport.process_runner", "ManagedSubprocess"),
    "is_valid_positive_pid": ("kray.transport.process_runner", "is_valid_positive_pid"),
    "pid_alive": ("kray.transport.process_runner", "pid_alive"),
    "pid_alive_priv": ("kray.transport.process_runner", "pid_alive_priv"),
    "stop_process_safely": ("kray.transport.process_runner", "stop_process_safely"),
    "sudo_prefix": ("kray.transport.process_runner", "sudo_prefix"),
    "build_remote_ssh_cmd": ("kray.transport.ssh_transport", "build_remote_ssh_command"),
    "build_remote_ssh_command": ("kray.transport.ssh_transport", "build_remote_ssh_command"),
    "build_rsync_ssh_transport": ("kray.transport.ssh_transport", "build_rsync_ssh_transport"),
    "build_ssh_control_opts": ("kray.transport.ssh_transport", "build_ssh_control_opts"),
    "build_ssh_prefix": ("kray.transport.ssh_transport", "build_ssh_prefix"),
    "get_private_ssh_control_dir": ("kray.transport.ssh_transport", "get_private_ssh_control_dir"),
    "quote_remote_arg": ("kray.transport.ssh_transport", "quote_remote_arg"),
    "remote_cd_prefix": ("kray.transport.ssh_transport", "remote_cd_prefix"),
    "to_remote_linux_path": ("kray.transport.ssh_transport", "to_remote_linux_path"),
    "validate_ssh_host": ("kray.transport.ssh_transport", "validate_ssh_host"),
}
_LAZY_SIDE_EFFECT_ATTRS = ("RSYNC_SSH_TRANSPORT", "SSH_CONTROL_OPTS")

__all__ = [
    "AnsiPalette",
    "BoundedLruCache",
    "ColorPolicy",
    "ManagedSubprocess",
    "XdgResolver",
    "atomic_write_text",
    "build_remote_ssh_cmd",
    "build_remote_ssh_command",
    "build_rsync_ssh_transport",
    "build_ssh_control_opts",
    "build_ssh_prefix",
    "cache_digest",
    "compile_safe_regex",
    "compile_safe_symbol_regex",
    "compute_file_fingerprint",
    "ensure_private_dir",
    "get_disk_cache_dir",
    "get_private_ssh_control_dir",
    "has_symlink_in_path",
    "is_valid_positive_pid",
    "is_verified_private_dir",
    "parse_args_posix",
    "pid_alive",
    "pid_alive_priv",
    "quote_remote_arg",
    "read_safe_cache_text",
    "read_safe_text_file",
    "remote_cd_prefix",
    "run_with_clean_sigpipe",
    "safe_regex_search",
    "stop_process_safely",
    "sudo_prefix",
    "to_remote_linux_path",
    "validate_ssh_host",
]


def __getattr__(name: str) -> Any:
    """Lazily resolve transport helpers and side-effecting SSH options on demand."""  # ---- 1
    if name in _LAZY_SIDE_EFFECT_ATTRS:
        ssh_module = importlib.import_module("kray.transport.ssh_transport")
        return getattr(ssh_module, name)
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public and lazy PEP 562 transport attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__) | set(_LAZY_SIDE_EFFECT_ATTRS))


# ======== 노트 ========
# 1 PEP 562 지연 배럴 파사드
#   설명: 서브모듈 임포트 시 무관한 I/O 어댑터 로딩을 차단하고 부작용 속성을 __all__에서 제외한다.
#   관련: kray/transport/ssh_transport.py, test_advanced_quality.py
#   개념: PEP 562, 만들면서 배우는 클린아키텍처, 소프트웨어 아키텍처 The Hard Parts
