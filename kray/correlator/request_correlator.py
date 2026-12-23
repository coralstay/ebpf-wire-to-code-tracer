# ---
# title: kray.correlator.request_correlator
# description: 64B KrayEvent 요청별 상관기(CQS 분리·상한 버퍼·유한 샘플링률·불변 백필·LCOM4=1 응집)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 RequestCorrelator에 이벤트 디코더(_parse_int/_parse_ip_addr/_coerce_event)가
#   혼재되어 LCOM4=3 저응집 및 live_capture의 private 호출(Inappropriate Intimacy)이 발생했다.
#   디코딩을 L0 kray.abi.events.coerce_event로 추출해 RequestCorrelator를 순수 상태 상관 단일
#   책임(LCOM4=1)으로 응집한다.
#   참고: 리팩터링 2판(Separate Query from Modifier, Extract Function), 오브젝트(캡슐화),
#   클린 소프트웨어(SRP/LCOM), 데이터 중심 어플리케이션 설계(Bounded State).
# [동작] 입력: KrayEvent/64B bytes/JSON dict 스트림 → 처리: L0 coerce_event 변환, 상한 deque/버퍼
#   관리, 진행 중 req_id 완주 보장, 불변 shadow-stack backfill, CQS 조회/flush 분리 → 출력: 완료 트레이스 맵.
# [확인] test_property_and_regression.py(PBT-12) 및 test_advanced_quality.py(ST-01, CT-04, MT-03, EC-17) 통과.
# [한계] max_active_buffers 초과 시 가장 오래된 미완료 버퍼가 자동 퇴출된다.

"""Bounded thread-safe KrayEvent request correlator with CQS and high cohesion (LCOM4=1)."""

from __future__ import annotations

import math
import threading
from collections import deque
from typing import Any

from kray.abi.constants import (
    LAYER_EGRESS_NIC,
    LAYER_USER_EXIT,
    LAYER_USER_FUNC,
    OSI_L2_DATALINK,
)
from kray.abi.events import KrayEvent, coerce_event

__all__ = ["RequestCorrelator"]


def _validate_sampling_rate(rate: float) -> float:
    parsed = float(rate)
    if not math.isfinite(parsed):
        raise ValueError(f"sampling_rate must be finite, got: {rate!r}")
    return max(0.0, min(1.0, parsed))


def _validate_grace_window_ms(grace_window_ms: float) -> float:
    parsed = float(grace_window_ms)
    if not math.isfinite(parsed) or parsed < 0.0:
        raise ValueError(f"grace_window_ms must be a finite non-negative number, got: {grace_window_ms!r}")
    return parsed


def _clone_event(event: KrayEvent) -> KrayEvent:
    return KrayEvent.from_buffer_copy(event)


def _backfill_shadow_stack(events_list: list[KrayEvent]) -> None:
    shadow_stacks: dict[int, list[KrayEvent]] = {}
    for event in events_list:
        if int(event.layer_type) != LAYER_USER_FUNC:
            continue
        thread_id = int(event.tid)
        if int(event.is_return) == 0:
            shadow_stacks.setdefault(thread_id, []).append(event)
            continue
        stack = shadow_stacks.get(thread_id)
        if not stack:
            continue
        match_idx = -1
        for idx in range(len(stack) - 1, -1, -1):
            if int(stack[idx].call_depth) == int(event.call_depth):
                match_idx = idx
                break
        if match_idx < 0:
            continue
        entry_event = stack.pop(match_idx)
        del stack[match_idx:]
        if int(event.ip) == 0:
            event.ip = entry_event.ip
        if int(event.duration_ns) == 0 and int(event.timestamp) >= int(entry_event.timestamp):
            event.duration_ns = int(event.timestamp) - int(entry_event.timestamp)


class RequestCorrelator:
    """Correlates 64B KrayEvent streams per req_id with bounded state and CQS."""

    MAX_COMPLETED_TRACES = 4096
    MAX_LIFECYCLE_EVENTS = 4096
    MAX_ACTIVE_BUFFERS = 4096
    MAX_EVENTS_PER_TRACE = 1024

    def __init__(
        self,
        grace_window_ms: float = 50.0,
        max_completed_traces: int = 4096,
        sampling_rate: float = 1.0,
        max_lifecycle_events: int = 4096,
        max_active_buffers: int = 4096,
        max_events_per_trace: int = 1024,
    ) -> None:
        self._lock = threading.RLock()
        valid_grace_ms = _validate_grace_window_ms(grace_window_ms)
        self.grace_window_ns = int(valid_grace_ms * 1_000_000)
        self.max_completed_traces = max(1, int(max_completed_traces))
        self.max_active_buffers = max(1, int(max_active_buffers))
        self.max_events_per_trace = max(1, int(max_events_per_trace))
        self.sampling_rate = _validate_sampling_rate(sampling_rate)
        self._buffers: dict[int, list[KrayEvent]] = {}
        self._first_seen_ts: dict[int, int] = {}
        self._exit_seen_ts: dict[int, int] = {}
        self._completed: dict[int, list[KrayEvent]] = {}
        self._dirty_completed: set[int] = set()
        self.connection_lifecycle_events: deque[KrayEvent] = deque(
            maxlen=max(1, int(max_lifecycle_events))
        )
        self.max_event_drop_count: int = 0
        self.dropped_trace_events: int = 0

    def set_sampling_rate(self, rate: float) -> None:
        validated = _validate_sampling_rate(rate)
        with self._lock:
            self.sampling_rate = validated

    def _should_sample(self, req_id: int) -> bool:
        if req_id in self._buffers or req_id in self._completed:  # ---- 1
            return True
        if self.sampling_rate >= 1.0:
            return True
        if self.sampling_rate <= 0.0:
            return False
        bucket = ((int(req_id) * 11400714819323198485) & 0xFFFF) / 65536.0
        return bucket < self.sampling_rate

    def ingest(self, raw_event: Any) -> None:
        """Ingest one 64B KrayEvent, bytes, or dict record into the bounded correlator."""
        event = coerce_event(raw_event)
        with self._lock:
            req_id = int(event.req_id)
            self.max_event_drop_count = max(self.max_event_drop_count, int(event.drop_count))
            if req_id == 0:
                self.connection_lifecycle_events.append(event)
                return
            if not self._should_sample(req_id):
                return
            if req_id in self._completed:
                completed_events = self._completed[req_id]
                if len(completed_events) >= self.max_events_per_trace:
                    self.dropped_trace_events += 1
                    return
                completed_events.append(_clone_event(event))
                self._dirty_completed.add(req_id)
                return
            if req_id not in self._buffers:
                self._evict_overflow_buffers()
                self._first_seen_ts[req_id] = int(event.timestamp)
            buf = self._buffers.setdefault(req_id, [])
            if len(buf) >= self.max_events_per_trace:
                self.dropped_trace_events += 1
                return
            buf.append(_clone_event(event))
            self._check_completion_trigger(req_id, event)

    ingest_event = ingest

    def _evict_overflow_buffers(self) -> None:
        while len(self._buffers) >= self.max_active_buffers:
            oldest_req = next(iter(self._buffers))
            self._buffers.pop(oldest_req, None)
            self._first_seen_ts.pop(oldest_req, None)
            self._exit_seen_ts.pop(oldest_req, None)

    def _check_completion_trigger(self, req_id: int, event: KrayEvent) -> None:
        layer_type = int(event.layer_type)
        if layer_type == LAYER_USER_EXIT:
            self._exit_seen_ts[req_id] = int(event.timestamp)
            if req_id in self._completed:
                self._finalize_request(req_id)
        elif (
            layer_type == LAYER_EGRESS_NIC
            and int(event.call_depth) == OSI_L2_DATALINK
            and int(event.is_return) == 1
        ) or req_id in self._completed:
            self._finalize_request(req_id)

    def _sort_and_backfill(self, events_list: list[KrayEvent]) -> None:
        events_list.sort(key=lambda ev: (int(ev.timestamp), int(ev.layer_type), int(ev.is_return)))
        _backfill_shadow_stack(events_list)

    def _normalize_dirty_completed(self) -> None:
        if not self._dirty_completed:
            return
        for dirty_req_id in list(self._dirty_completed):
            events_list = self._completed.get(dirty_req_id)
            if events_list is not None:
                self._sort_and_backfill(events_list)
        self._dirty_completed.clear()

    def _finalize_request(self, req_id: int) -> None:
        events_list = self._buffers.pop(req_id, [])
        self._first_seen_ts.pop(req_id, None)
        self._exit_seen_ts.pop(req_id, None)
        if req_id in self._completed:
            prev_events = self._completed.pop(req_id, [])
            remaining = max(0, self.max_events_per_trace - len(prev_events))
            if len(events_list) > remaining:
                self.dropped_trace_events += len(events_list) - remaining
                events_list = events_list[:remaining]
            events_list = prev_events + events_list
        self._sort_and_backfill(events_list)
        self._dirty_completed.discard(req_id)
        self._completed[req_id] = events_list
        while len(self._completed) > self.max_completed_traces:
            oldest_key = next(iter(self._completed))
            self._completed.pop(oldest_key, None)
            self._dirty_completed.discard(oldest_key)

    def _is_request_expired(self, req_id: int, current_ts_ns: int | None) -> bool:
        if current_ts_ns is None:
            return True
        if req_id in self._exit_seen_ts:
            return (current_ts_ns - self._exit_seen_ts[req_id]) >= self.grace_window_ns
        if req_id in self._first_seen_ts:
            return (current_ts_ns - self._first_seen_ts[req_id]) >= (self.grace_window_ns * 4)
        return False

    def flush_expired(self, current_ts_ns: int | None = None) -> None:
        """Finalize in-flight requests whose grace window has elapsed (or all if None)."""
        with self._lock:
            for req_id in list(self._buffers.keys()):
                if self._is_request_expired(req_id, current_ts_ns):
                    self._finalize_request(req_id)

    def snapshot_completed_traces(self) -> dict[int, list[KrayEvent]]:
        """Pure CQS query returning immutable cloned completed traces without flushing active buffers (EC-17)."""  # ---- 2
        with self._lock:
            self._normalize_dirty_completed()
            return {
                req_id: [_clone_event(ev) for ev in events]
                for req_id, events in self._completed.items()
            }

    def flush_and_get_completed_traces(self) -> dict[int, list[KrayEvent]]:
        """Explicit command+query finalizing all buffered traces before returning cloned snapshots."""
        with self._lock:
            self.flush_expired(current_ts_ns=None)
            self._normalize_dirty_completed()
            return {
                req_id: [_clone_event(ev) for ev in events]
                for req_id, events in self._completed.items()
            }

    # Backward-compatible alias preserved for existing tests
    get_completed_traces = flush_and_get_completed_traces


# ======== 노트 ========
# 1 비행 중(in-flight) 요청 완주 보장
#   설명: 이미 _buffers에 수집 중인 req_id는 set_sampling_rate 하향 변경 후에도 후속 홉이 탈락하지 않도록 보장한다(EC-17).
#   개념: 데이터 중심 어플리케이션 설계, 굳코드 배드코드
# 2 CQS 순수 조회 메서드 신설
#   설명: 내부 버퍼를 파괴적으로 flush하지 않는 snapshot_completed_traces()를 분리하고 기존 get_completed_traces() 호환 별칭을 보존한다(EC-17).
#   개념: 리팩터링 2판(Separate Query from Modifier)
