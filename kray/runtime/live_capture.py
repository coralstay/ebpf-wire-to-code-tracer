# ---
# title: kray.runtime.live_capture
# description: Wire-to-Code 캡처 오케스트레이터(CaptureConfig·엄격 계약 검증·FF-06 분해 파사드)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 live_capture.py(21 imports, 769L)가 FF-06 임포트 한도(15)와 FF-03 순환복잡도 한도(12)를
#   초과했고, symbolicator._raw_lib_path 비공개 멤버에 직접 접근했으며, run_c_harness_wire_to_code_pipeline이
#   config와 충돌 인자·미지원 **options를 침묵 무시하는 계약 결함이 있었다.
#   참고: Neal Ford Fitness Functions(FF-02/03/05/06), 리팩터링 2판(Extract Module, Introduce
#   Parameter Object), 오브젝트(방어적 계약·빠른 실패·캡슐화).
# [동작] 입력: CaptureConfig 또는 호환 키워드 인자 → 처리: 충돌/미지원 인자 즉시 TypeError 검증 후
#   capture_parser·linux_daemon_runner·remote_vm_capture·sim_capture 위임 → 출력: 상관 결과 dict.
# [확인] test_verification_suite.py(ADV-TEST-01), test_advanced_quality.py(계약/FF-06), arch-fitness.py 통과.
# [한계] macOS 샌드박스에서는 로컬 Linux BPF 데몬을 실행할 수 없으며 simulate 모드가 기본이다.

"""Wire-to-Code capture orchestrator coordinating live daemon, remote VM, and C simulator."""

from __future__ import annotations

import socket
import sys
from dataclasses import dataclass
from typing import Any

from kray.correlator.sim_correlator import correlate_and_symbolicate_sim_events
from kray.runtime.bpf_map_ops import resolve_uprobe_offset_and_lib
from kray.runtime.capture_parser import (
    build_observed_network_summary,
    filter_live_proto,
    parse_live_jsonl_events,
)
from kray.runtime.linux_daemon_runner import run_local_linux_capture
from kray.runtime.remote_vm_capture import run_remote_macos_trace
from kray.runtime.sim_capture import run_sim_harness_capture
from kray.symbolicator.symbolicator import BinarySymbolicator

__all__ = [
    "CaptureConfig",
    "build_observed_network_summary",
    "execute_wire_to_code_capture",
    "parse_live_jsonl_events",
    "run_c_harness_wire_to_code_pipeline",
]

_UNSET: Any = object()
_ALLOWED_CAPTURE_KWARGS = frozenset(
    {
        "pid",
        "iface",
        "mode",
        "focus_symbol",
        "uprobe_offset",
        "proto",
        "net_layer",
        "symbolicator",
    }
)


@dataclass(frozen=True)
class CaptureConfig:
    """Parameter object encapsulating Wire-to-Code capture arguments."""

    binary_path: str | None = None
    lib_path: str | None = None
    port: int = 8080
    fast_mode: bool = False
    pid: int = 0
    iface: str = "lo"
    mode: str = "simulate"
    focus_symbol: str | None = None
    uprobe_offset: str | None = None
    proto: str = "all"
    net_layer: str = "all"
    symbolicator: BinarySymbolicator | None = None


def _resolve_ifindex(iface: str) -> int:
    try:
        return socket.if_nametoindex(iface) if iface else 1
    except OSError:
        return 1


def _resolve_capture_symbolicator(
    config: CaptureConfig,
    effective_lib: str | None,
) -> BinarySymbolicator:
    symbolicator = config.symbolicator
    if symbolicator is None or (effective_lib and effective_lib != symbolicator.raw_lib_path):
        return BinarySymbolicator(binary_path=config.binary_path, lib_path=effective_lib)
    return symbolicator


def _run_live_capture_branch(
    config: CaptureConfig,
    symbolicator: BinarySymbolicator,
    parsed_mod: str | None,
    parsed_hex: str | None,
) -> tuple[list[dict[str, Any]], list[Any], str]:
    if sys.platform.startswith("linux"):
        raw_records, events, live_maps = run_local_linux_capture(
            config, symbolicator, parsed_mod, parsed_hex
        )
    else:
        raw_records, events, live_maps = run_remote_macos_trace(
            config, symbolicator, parsed_mod, parsed_hex
        )
    if not events:
        raise RuntimeError(
            f"Live kernel eBPF capture observed 0 events on port {config.port} (iface={config.iface}); "
            "verify target is actively receiving traffic"
        )
    raw_records, events = filter_live_proto(raw_records, events, config.proto, config.port)
    return raw_records, events, live_maps


def _extract_first_event_pid(events: list[Any]) -> int:
    for event in events:
        if int(event.pid) > 0:
            return int(event.pid)
    return 0


def execute_wire_to_code_capture(config: CaptureConfig) -> dict[str, Any]:
    """Execute full Wire-to-Code capture (live daemon, remote VM, or C simulation harness)."""
    effective_lib, parsed_mod, parsed_hex = resolve_uprobe_offset_and_lib(
        config.binary_path, config.lib_path, config.uprobe_offset
    )
    symbolicator = _resolve_capture_symbolicator(config, effective_lib)
    stripped_off_int = int(symbolicator.stripped_offset_hex, 16)
    main_tid = int(config.pid) if int(config.pid) > 0 else 10420
    worker_tid = (main_tid + 5) if int(config.pid) > 0 else 10425
    ifindex = _resolve_ifindex(config.iface)

    raw_records: list[dict[str, Any]] = []
    live_maps_text = ""
    zero_ok = True
    live_invoked = config.mode == "live"
    if live_invoked:
        raw_records, events, live_maps_text = _run_live_capture_branch(
            config, symbolicator, parsed_mod, parsed_hex
        )
    else:
        events, zero_ok = run_sim_harness_capture(
            main_tid, worker_tid, config.port, ifindex, stripped_off_int, config.fast_mode
        )

    capture_result = correlate_and_symbolicate_sim_events(
        events,
        symbolicator,
        stripped_off_int,
        target_pid=config.pid,
        mode=config.mode,
        proc_maps_text=live_maps_text,
    )
    if live_invoked and int(capture_result.get("trace_count", 0)) == 0:
        raise RuntimeError(
            f"Live capture captured {len(events)} raw event(s) on port {config.port}, "
            "but 0 correlated request transactions"
        )
    capture_result["observed_net"] = (
        build_observed_network_summary(
            capture_result.get("req_id", 0), capture_result.get("events", []), raw_records
        )
        if capture_result.get("trace_count", 0) > 0
        else {}
    )
    capture_result.update(
        {
            "zero_templates_untouched": zero_ok,
            "mode": config.mode,
            "live_daemon_invoked": live_invoked,
            "iface": config.iface,
            "ifindex": ifindex,
        }
    )
    live_pid = _extract_first_event_pid(capture_result.get("events", []))
    capture_result["target_pid"] = live_pid if (live_invoked and live_pid > 0) else main_tid
    return capture_result


def run_c_harness_wire_to_code_pipeline(
    binary_path: Any = _UNSET,
    lib_path: Any = _UNSET,
    port: Any = _UNSET,
    fast_mode: Any = _UNSET,
    *,
    config: CaptureConfig | None = None,
    **options: Any,
) -> dict[str, Any]:
    """Backward-compatible entry point rejecting conflicting config+options eagerly."""  # ---- 1
    unknown = set(options) - _ALLOWED_CAPTURE_KWARGS
    if unknown:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    explicit_args = [
        arg_name
        for arg_name, arg_val in (
            ("binary_path", binary_path),
            ("lib_path", lib_path),
            ("port", port),
            ("fast_mode", fast_mode),
        )
        if arg_val is not _UNSET
    ]
    if config is not None:
        if explicit_args or options:
            conflicting = sorted([*explicit_args, *options.keys()])
            raise TypeError(
                f"Cannot pass both 'config' and individual option(s): {', '.join(conflicting)}"
            )
        return execute_wire_to_code_capture(config)
    return execute_wire_to_code_capture(
        CaptureConfig(
            binary_path=None if binary_path is _UNSET else binary_path,
            lib_path=None if lib_path is _UNSET else lib_path,
            port=8080 if port is _UNSET else port,
            fast_mode=False if fast_mode is _UNSET else fast_mode,
            **options,
        )
    )


# ======== 노트 ========
# 1 Parameter Object 충돌 인자 즉시 거부
#   설명: config 객체와 개별 위치/키워드 인자 또는 미지원 **options가 동시 전달되면 침묵 무시하지 않고
#   즉시 TypeError를 발생시켜 방어적 계약을 강제한다.
#   개념: 오브젝트(방어적 계약·빠른 실패), 리팩터링 2판(Introduce Parameter Object)
