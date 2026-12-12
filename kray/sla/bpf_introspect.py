# ---
# title: kray.sla.bpf_introspect
# description: kernel_introspect·harness_runner 분리 후 하위 호환성을 유지하는 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 26함수·15임포트 God 어댑터 bpf_introspect.py를 kernel_introspect.py와
#   harness_runner.py로 응집 분리하고 불필요한 stop_process 중개자를 제거하면서,
#   기존 테스트(from kray.sla.bpf_introspect import SysctlGuard) 호환성을 100% 유지한다.
#   참고: 리팩터링 2판(Extract Module, Remove Middle Man), PEP 562, 클린 소프트웨어(SRP).
# [동작] 입력: 모듈 속성 조회 → 처리: PEP 562 __getattr__로 kernel_introspect·harness_runner 위임 →
#   출력: 호환 커널 조회 및 C 하네스 실행 심볼.
# [확인] test_advanced_quality.py(ST-03, FI-01, Defect #7/#10) 통과.
# [한계] 신규 호출자는 kray.sla.kernel_introspect 또는 kray.sla.harness_runner를 직접 임포트한다.

"""Backward-compatible PEP 562 lazy facade over kernel_introspect and harness_runner."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from kray.sla.harness_runner import (
        compile_c_harnesses,
        run_openloop,
        wait_for_daemon_ready,
        wait_for_port,
    )
    from kray.sla.kernel_introspect import (
        PINNED_CFG_PATH,
        SysctlGuard,
        bpftool_json,
        clear_pinned_cfg,
        collect_environment_meta,
        detect_tracefs_root,
        find_daemon_pid,
        parse_kprobe_events,
        parse_kprobe_profile,
        path_exists_priv,
        read_drop_cnt_map,
        read_proc_mem,
        read_sysctl,
        run_cmd,
        run_status,
        snapshot_kray_maps,
        snapshot_kray_progs,
        write_sysctl,
    )

_EXPORTS: dict[str, tuple[str, str]] = {
    "PINNED_CFG_PATH": ("kray.sla.kernel_introspect", "PINNED_CFG_PATH"),
    "SysctlGuard": ("kray.sla.kernel_introspect", "SysctlGuard"),
    "bpftool_json": ("kray.sla.kernel_introspect", "bpftool_json"),
    "clear_pinned_cfg": ("kray.sla.kernel_introspect", "clear_pinned_cfg"),
    "collect_environment_meta": ("kray.sla.kernel_introspect", "collect_environment_meta"),
    "detect_tracefs_root": ("kray.sla.kernel_introspect", "detect_tracefs_root"),
    "find_daemon_pid": ("kray.sla.kernel_introspect", "find_daemon_pid"),
    "parse_kprobe_events": ("kray.sla.kernel_introspect", "parse_kprobe_events"),
    "parse_kprobe_profile": ("kray.sla.kernel_introspect", "parse_kprobe_profile"),
    "path_exists_priv": ("kray.sla.kernel_introspect", "path_exists_priv"),
    "read_drop_cnt_map": ("kray.sla.kernel_introspect", "read_drop_cnt_map"),
    "read_proc_mem": ("kray.sla.kernel_introspect", "read_proc_mem"),
    "read_sysctl": ("kray.sla.kernel_introspect", "read_sysctl"),
    "run_cmd": ("kray.sla.kernel_introspect", "run_cmd"),
    "run_status": ("kray.sla.kernel_introspect", "run_status"),
    "snapshot_kray_maps": ("kray.sla.kernel_introspect", "snapshot_kray_maps"),
    "snapshot_kray_progs": ("kray.sla.kernel_introspect", "snapshot_kray_progs"),
    "write_sysctl": ("kray.sla.kernel_introspect", "write_sysctl"),
    "compile_c_harnesses": ("kray.sla.harness_runner", "compile_c_harnesses"),
    "run_openloop": ("kray.sla.harness_runner", "run_openloop"),
    "wait_for_daemon_ready": ("kray.sla.harness_runner", "wait_for_daemon_ready"),
    "wait_for_port": ("kray.sla.harness_runner", "wait_for_port"),
}

__all__ = [
    "PINNED_CFG_PATH",
    "SysctlGuard",
    "bpftool_json",
    "clear_pinned_cfg",
    "collect_environment_meta",
    "compile_c_harnesses",
    "detect_tracefs_root",
    "find_daemon_pid",
    "parse_kprobe_events",
    "parse_kprobe_profile",
    "path_exists_priv",
    "read_drop_cnt_map",
    "read_proc_mem",
    "read_sysctl",
    "run_cmd",
    "run_openloop",
    "run_status",
    "snapshot_kray_maps",
    "snapshot_kray_progs",
    "wait_for_daemon_ready",
    "wait_for_port",
    "write_sysctl",
]


def __getattr__(name: str) -> Any:
    """Lazily resolve kernel_introspect and harness_runner exports per PEP 562."""
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public backward-compatible bpf_introspect attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__))
