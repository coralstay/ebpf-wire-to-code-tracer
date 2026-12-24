# ---
# title: kray.correlator.sim_correlator
# description: 64B KrayEvent 스트림의 단일 스레드 토폴로지 해석·요청 선택·메타데이터 디코딩 및 L7 심볼 상관기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 sim_correlator._resolve_thread_ids(CC=20)와 diagnostics_builder._resolve_tids(CC=21)가
#   동일한 PID/Acceptor TID/Worker TID 해석을 중복 구현해 서로 다른 결과를 반환하는 알고리즘
#   결합도(Connascence of Algorithm) 드리프트가 발생했고, _select_completed_traces(CC=13)가
#   FF-03 순환복잡도 상한(12)을 초과했다.
#   참고: 소프트웨어 아키텍처 The Hard Parts(Connascence of Algorithm), 리팩터링 2판(Duplicated Code,
#   Introduce Parameter Object, Decompose Conditional), Neal Ford Fitness Functions(FF-03).
# [동작] 입력: KrayEvent 리스트·BinarySymbolicator·오프셋·PID·모드 → 처리: 단일 불변 ThreadTopology
#   해석(resolve_thread_topology), RequestCorrelator 집계, /proc/maps+심볼 해석 및 자기 시간 계산 →
#   출력: thread_topology를 포함한 상관 결과 dict.
# [확인] test_verification_suite.py 및 test_advanced_quality.py(스레드 토폴로지 일관성·MR-03) 통과.
# [한계] 단일 호출에서 대표 트레이스 1건(가장 많은 레이어를 통과한 req_id)을 주 반환 대상으로 선정한다.

"""Correlates 64B KrayEvent streams and provides the SSOT ThreadTopology resolver."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kray.abi.constants import (
    FLAG_SKB_DROP,
    FLAG_TCP_RETRANSMIT,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_FUNC,
    OSI_L4_SOCKET,
    OSI_L5_SYSCALL_MEM,
)
from kray.abi.events import KrayEvent
from kray.abi.metadata_decoder import decode_event_metadata
from kray.correlator.request_correlator import RequestCorrelator

__all__ = [
    "ThreadTopology",
    "correlate_and_symbolicate_sim_events",
    "resolve_thread_topology",
]

_DEFAULT_SIM_PID = 10420
_SIM_WORKER_TID_OFFSET = 5


@dataclass(frozen=True)
class ThreadTopology:
    """Immutable SSOT thread topology shared by L1 correlator and L2 diagnostics builder."""  # ---- 1

    effective_pid: int
    acceptor_tid: int
    worker_tid: int


def _first_positive_event_pid(trace_events: list[KrayEvent]) -> int:
    for event in trace_events:
        if int(event.pid) > 0:
            return int(event.pid)
    return 0


def _find_socket_acceptor_tid(trace_events: list[KrayEvent]) -> int | None:
    for event in trace_events:
        if (
            int(event.layer_type) == LAYER_USER_ENTRY
            and int(event.call_depth) == OSI_L4_SOCKET
            and int(event.tid) > 0
        ):
            return int(event.tid)
    return None


def _find_distinct_worker_tid(trace_events: list[KrayEvent], acceptor_tid: int) -> int | None:
    for event in trace_events:
        candidate_tid = int(event.tid)
        if candidate_tid > 0 and candidate_tid != acceptor_tid:
            return candidate_tid
    return None


def resolve_thread_topology(
    trace_events: list[KrayEvent],
    target_pid: int,
    mode: str,
) -> ThreadTopology:
    """Resolve (effective_pid, acceptor_tid, worker_tid) via one canonical algorithm."""
    explicit_pid = int(target_pid)
    event_pid = _first_positive_event_pid(trace_events)
    if explicit_pid > 0:
        effective_pid = explicit_pid
    elif event_pid > 0:
        effective_pid = event_pid
    else:
        effective_pid = 0 if mode == "live" else _DEFAULT_SIM_PID

    socket_tid = _find_socket_acceptor_tid(trace_events)
    acceptor_tid = socket_tid if socket_tid is not None else effective_pid
    distinct_worker = _find_distinct_worker_tid(trace_events, acceptor_tid)
    if distinct_worker is not None:
        worker_tid = distinct_worker
    elif mode == "live":
        worker_tid = acceptor_tid
    else:
        worker_tid = acceptor_tid + _SIM_WORKER_TID_OFFSET
    return ThreadTopology(
        effective_pid=effective_pid,
        acceptor_tid=acceptor_tid,
        worker_tid=worker_tid,
    )


def _group_uncorrelated_events(events: list[KrayEvent]) -> dict[int, list[KrayEvent]]:
    by_req: dict[int, list[KrayEvent]] = {}
    for event in events:
        req_key = int(event.req_id)
        if req_key != 0:
            by_req.setdefault(req_key, []).append(event)
    if by_req:
        best_req = max(by_req.keys(), key=lambda req_key: len(by_req[req_key]))
        return {best_req: by_req[best_req]}
    drop_mask = FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT
    if not any((int(event.flags) & drop_mask) != 0 for event in events):
        return {}
    return {
        0: [
            event
            for event in events
            if (int(event.flags) & drop_mask) != 0
            or int(event.layer_type) in (LAYER_INGRESS_NIC, LAYER_KERNEL_NET)
        ]
    }


def _select_completed_traces(events: list[KrayEvent]) -> dict[int, list[KrayEvent]]:
    correlator = RequestCorrelator()
    for event in events:
        correlator.ingest(event)
    completed = correlator.flush_and_get_completed_traces()
    if completed or not events:
        return completed
    return _group_uncorrelated_events(events)


_MAX_PROC_MAPS_BYTES = 16 * 1024 * 1024


def _read_bounded_proc_maps(maps_path: Path) -> str:
    try:
        with maps_path.open("rb") as handle:
            raw = handle.read(_MAX_PROC_MAPS_BYTES)
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _load_proc_maps_text(
    symbolicator: Any,
    effective_target_pid: int,
    mode: str,
    proc_maps_text: str,
) -> str:
    live_maps = proc_maps_text[:_MAX_PROC_MAPS_BYTES] if proc_maps_text else ""
    if not live_maps:
        maps_path = (
            Path(f"/proc/{effective_target_pid}/maps")
            if effective_target_pid > 0
            else Path("/proc/self/maps")
        )
        if not maps_path.exists() and mode != "live":
            maps_path = Path("/proc/self/maps")
        if maps_path.exists():
            live_maps = _read_bounded_proc_maps(maps_path)

    extra_segments: list[str] = []
    if mode != "live":
        if symbolicator.binary_path.name not in live_maps:
            extra_segments.append(
                f"00400000-00410000 r-xp 00000000 08:01 1001 {symbolicator.binary_path}"
            )
        if symbolicator.lib_path.name not in live_maps:
            extra_segments.append(
                f"7f00001000-7f00010000 r-xp 00000000 08:01 1002 {symbolicator.lib_path}"
            )
    return (live_maps + "\n" + "\n".join(extra_segments)).strip()


def _build_symbolicated_func(
    event: KrayEvent,
    resolved: dict[str, Any],
    entry_ts: int,
    worker_bio_ns: int,
    *,
    mode: str = "simulate",
) -> dict[str, Any]:
    on_cpu_ns = int(event.duration_ns)
    effective_entry = (
        int(event.timestamp) - on_cpu_ns
        if (entry_ts == 0 and on_cpu_ns > 0 and int(event.timestamp) > on_cpu_ns)
        else entry_ts
    )
    measured_off_cpu_ns = (
        max(0, (int(event.timestamp) - effective_entry) - on_cpu_ns)
        if effective_entry > 0 and int(event.timestamp) > effective_entry
        else 0
    )
    off_cpu_ns = (
        max(worker_bio_ns, measured_off_cpu_ns)
        if (mode != "live" and resolved["symbol"] == "execute_storage_query")
        else measured_off_cpu_ns
    )
    total_dur_ns = on_cpu_ns + off_cpu_ns
    return {
        "symbol_or_probe": resolved["symbol"],
        "module": resolved["module"],
        "module_path": resolved.get("module_path", ""),
        "rel_offset": resolved["rel_offset"],
        "tid": int(event.tid),
        "parent_tid": int(event.parent_tid),
        "call_depth": int(event.call_depth),
        "entry_ts": effective_entry,
        "exit_ts": int(event.timestamp),
        "total_dur_ns": total_dur_ns,
        "duration_ms": round(total_dur_ns / 1_000_000.0, 3),
        "self_duration_ms": round(total_dur_ns / 1_000_000.0, 3),
        "on_cpu_ms": round(on_cpu_ns / 1_000_000.0, 3),
        "off_cpu_ms": round(off_cpu_ns / 1_000_000.0, 3),
        "stripped": bool(resolved["stripped"]),
        "flags": int(event.flags) | int(resolved["flags"]),
    }


def _symbolicate_trace_events(
    trace_events: list[KrayEvent],
    symbolicator: Any,
    segments: list[dict[str, Any]],
    symbol_table: dict[tuple[str, int], str],
    worker_tid: int,
    *,
    mode: str = "simulate",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    worker_bio_ns = sum(
        int(ev.duration_ns)
        for ev in trace_events
        if int(ev.layer_type) == LAYER_USER_ENTRY
        and int(ev.call_depth) == OSI_L5_SYSCALL_MEM
        and int(ev.tid) == worker_tid
    )
    decoded_hops: list[dict[str, Any]] = []
    symbolicated_functions: list[dict[str, Any]] = []
    uprobe_entry_stacks: dict[tuple[int, int, int], list[int]] = {}

    for event in trace_events:
        decoded_hops.append(
            {
                "req_id": int(event.req_id),
                "layer_type": int(event.layer_type),
                "call_depth": int(event.call_depth),
                "is_return": int(event.is_return),
                "tid": int(event.tid),
                "parent_tid": int(event.parent_tid),
                "flags": int(event.flags),
                "metadata": decode_event_metadata(event),
            }
        )
        if int(event.layer_type) != LAYER_USER_FUNC:
            continue
        key = (int(event.tid), int(event.call_depth), int(event.ip))
        if int(event.is_return) == 0:
            uprobe_entry_stacks.setdefault(key, []).append(int(event.timestamp))
            continue
        resolved = symbolicator.resolve_runtime_ip(int(event.ip), segments, symbol_table)
        stack = uprobe_entry_stacks.get(key)
        entry_ts = stack.pop() if stack else 0
        symbolicated_functions.append(
            _build_symbolicated_func(event, resolved, entry_ts, worker_bio_ns, mode=mode)
        )
    return decoded_hops, symbolicated_functions


def _index_children_by_tid_depth(
    symbolicated_functions: list[dict[str, Any]],
) -> dict[tuple[int, int], tuple[list[int], list[dict[str, Any]]]]:
    by_tid_depth: dict[tuple[int, int], list[dict[str, Any]]] = {}
    for func_entry in symbolicated_functions:
        entry_ts = func_entry["entry_ts"]
        if entry_ts > 0 and func_entry["exit_ts"] >= entry_ts:
            by_tid_depth.setdefault((func_entry["tid"], func_entry["call_depth"]), []).append(func_entry)
    indexed: dict[tuple[int, int], tuple[list[int], list[dict[str, Any]]]] = {}
    for key, entries in by_tid_depth.items():
        entries.sort(key=lambda item: item["entry_ts"])
        indexed[key] = ([item["entry_ts"] for item in entries], entries)
    return indexed


def _sum_direct_child_ns(
    func_entry: dict[str, Any],
    starts: list[int],
    children: list[dict[str, Any]],
) -> int:
    from bisect import bisect_left

    parent_exit_ts = func_entry["exit_ts"]
    idx = bisect_left(starts, func_entry["entry_ts"])
    child_ns = 0
    while idx < len(children) and starts[idx] <= parent_exit_ts:
        child_func = children[idx]
        if child_func is not func_entry and child_func["exit_ts"] <= parent_exit_ts:
            child_ns += child_func["total_dur_ns"]
        idx += 1
    return child_ns


def _compute_exclusive_self_durations(symbolicated_functions: list[dict[str, Any]]) -> None:
    """Subtract direct child durations from nested call-tree parents in O(M log M)."""
    indexed_children = _index_children_by_tid_depth(symbolicated_functions)
    for func_entry in symbolicated_functions:
        if func_entry["entry_ts"] <= 0 or func_entry["exit_ts"] < func_entry["entry_ts"]:
            continue
        child_bucket = indexed_children.get((func_entry["tid"], func_entry["call_depth"] + 1))
        if child_bucket is None:
            continue
        child_ns = _sum_direct_child_ns(func_entry, child_bucket[0], child_bucket[1])
        self_ns = max(0, func_entry["total_dur_ns"] - child_ns)
        func_entry["self_duration_ms"] = round(self_ns / 1_000_000.0, 3)


def correlate_and_symbolicate_sim_events(
    events: list[KrayEvent],
    symbolicator: Any,
    stripped_offset_int: int,
    target_pid: int = 0,
    mode: str = "simulate",
    proc_maps_text: str = "",
) -> dict[str, Any]:
    """Correlate raw 64B KrayEvent records, decode metadata, and symbolicate L7 call trees."""
    _ = stripped_offset_int
    completed = _select_completed_traces(events)
    if not completed:
        return {
            "trace_count": 0,
            "events": [],
            "layers_seen": [],
            "osi_sublayers_seen": [],
            "decoded_hops": [],
            "symbolicated_functions": [],
            "lifecycle_drop_events": [],
            "thread_topology": resolve_thread_topology([], target_pid, mode),
        }

    req_id, trace_events = max(
        completed.items(),
        key=lambda item: (len({int(ev.layer_type) for ev in item[1]}), len(item[1])),
    )
    topology = resolve_thread_topology(trace_events, target_pid, mode)
    maps_text = _load_proc_maps_text(symbolicator, topology.effective_pid, mode, proc_maps_text)
    segments = symbolicator.parse_proc_maps(maps_text)
    symbol_table = symbolicator.load_elf_symbol_table(mode=mode)
    decoded_hops, symbolicated_functions = _symbolicate_trace_events(
        trace_events, symbolicator, segments, symbol_table, topology.worker_tid, mode=mode
    )
    _compute_exclusive_self_durations(symbolicated_functions)

    lifecycle_drop_events = (
        [ev for ev in events if int(ev.req_id) == 0 and (int(ev.flags) & FLAG_SKB_DROP) != 0]
        if int(req_id) != 0
        else []
    )
    return {
        "trace_count": len(completed),
        "req_id": req_id,
        "events": trace_events,
        "lifecycle_drop_events": lifecycle_drop_events,
        "thread_topology": topology,
        "layers_seen": sorted({int(ev.layer_type) for ev in trace_events}),
        "osi_sublayers_seen": sorted(
            {decode_event_metadata(ev)["osi_layer_id"] for ev in trace_events}
        ),
        "decoded_hops": decoded_hops,
        "symbolicated_functions": symbolicated_functions,
    }


# ======== 노트 ========
# 1 스레드 토폴로지 단일 해석 SSOT
#   설명: sim_correlator와 diagnostics_builder가 각자 구현해 드리프트하던 PID/Acceptor/Worker TID
#   계산을 불변 ThreadTopology 값 객체와 resolve_thread_topology 단일 함수로 통합한다.
#   개념: 소프트웨어 아키텍처 The Hard Parts(Connascence of Algorithm), 리팩터링 2판(Duplicated Code)
