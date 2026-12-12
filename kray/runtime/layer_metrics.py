# ---
# title: kray.runtime.layer_metrics
# description: Stage-2 7-Layer 이벤트 나노초 누적 집계(LayerMetrics) 및 불변 값 객체(DiagnosisContext·HopSpec)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 1,093줄 단일 모듈 diagnostics_builder.py에서 Stage-2 이벤트 나노초 집계(LayerMetrics·
#   aggregate_layer_metrics)와 불변 값 객체(DiagnosisContext·HopSpec)를 Stage-3 진단 조립과
#   분리해 모듈 응집도를 높이고 축약 식별자(dur, ms, parsed_off_mod_hint)를 명확히 개명한다.
#   참고: 켄트 벡의 Tidy First(Extract Helper / Cohesion), 리팩터링 2판(Replace Array with Object,
#   Feature Envy 제거), 소프트웨어 아키텍처 The Hard Parts(Connascence of Position → Name),
#   읽기 쉬운 코드 Ch.2, Code Complete 2 Ch.11.
# [동작] 입력: C 하네스 캡처 결과·PID·포트·실행 모드 → 처리: resolve_thread_topology로 스레드
#   토폴로지 결정 후 KrayEvent별 나노초 지연·바이트·드랍 카운터 누적 → 출력: LayerMetrics.
# [확인] test_verification_suite.py(TEST-04..12), test_advanced_quality.py(F11/F15), arch-fitness.py 통과.
# [한계] 타임라인 조립과 병목 분류는 Stage-3 모듈 kray.runtime.diagnostics_builder가 담당한다.

"""Stage-2 typed domain value objects and integer-nanosecond 7-layer event accumulator."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kray.abi.constants import (
    FLAG_SKB_DROP,
    FLAG_TCP_RETRANSMIT,
    FLAG_THREAD_HANDOFF,
    LAYER_EGRESS_NIC,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_EXIT,
    LAYER_USER_FUNC,
    OSI_L2_DATALINK,
    OSI_L3_IP,
    OSI_L4_SOCKET,
    OSI_L4_TCP,
    OSI_L5_SYSCALL_MEM,
    OSI_L6_PRE_COMPUTE,
)
from kray.abi.events import KrayEvent
from kray.abi.metadata_decoder import decode_event_metadata
from kray.correlator.sim_correlator import resolve_thread_topology

__all__ = [
    "DiagnosisContext",
    "HopSpec",
    "LayerMetrics",
    "aggregate_layer_metrics",
]


@dataclass(frozen=True)
class DiagnosisContext:
    """Typed immutable context replacing the 12-key untyped pipeline context dict."""  # ---- 1

    binary_path: str | None = None
    parsed_offset_module_hint: str | None = None
    port: int = 8080
    pid: int = 0
    effective_iface: str = "lo"
    effective_mode: str = "simulate"
    focus_symbol: str | None = None
    uprobe_offset: str | None = None
    simulate_drops: int = 0
    fast_mode: bool = False
    net_layer: str = "all"
    proto: str = "all"


@dataclass(frozen=True)
class HopSpec:
    """Typed immutable hop descriptor replacing the 11-element positional tuple."""  # ---- 2

    layer_type: int
    osi_layer: str
    symbol_or_probe: str
    module: str
    tid: int
    parent_tid: int
    duration_ms: float
    self_duration_ms: float
    user_call_depth: int
    stripped: bool
    flags: int

    def to_timeline_dict(self, hop_index: int, total_rtt_ms: float) -> dict[str, Any]:
        """Serialize this hop descriptor into a hop_timeline JSON entry."""
        pct_of_rtt = (
            round((self.duration_ms / total_rtt_ms) * 100.0, 2)
            if total_rtt_ms > 0
            else 0.0
        )
        return {
            "hop_index": hop_index,
            "layer_type": self.layer_type,
            "osi_layer": self.osi_layer,
            "symbol_or_probe": self.symbol_or_probe,
            "module": self.module,
            "tid": self.tid,
            "parent_tid": self.parent_tid,
            "duration_ms": self.duration_ms,
            "self_duration_ms": self.self_duration_ms,
            "user_call_depth": self.user_call_depth,
            "pct_of_rtt": pct_of_rtt,
            "stripped": self.stripped,
            "flags": self.flags,
            "is_return": False,
        }


@dataclass
class LayerMetrics:
    """Cohesive integer-nanosecond accumulator owning all 7-layer event aggregation."""  # ---- 3

    l2_in_ns: int = 0
    l3_in_ns: int = 0
    l4_in_ns: int = 0
    sock_in_ns: int = 0
    sys_in_ns: int = 0
    sched_runq_ns: int = 0
    sched_lock_ns: int = 0
    storage_block_io_ns: int = 0
    sys_out_ns: int = 0
    sock_out_ns: int = 0
    l4_out_ns: int = 0
    l3_out_ns: int = 0
    l2_out_ns: int = 0
    qdisc_delay_ns: int = 0
    obs_rx_cpu: int = 0
    obs_rx_bytes: int = 0
    obs_tx_bytes: int = 0
    obs_src_port: int = 0
    obs_copy_in: int = 0
    obs_l5_copy_in: int = 0
    obs_copy_out: int = 0
    obs_xmit_bytes: int = 0
    obs_page_faults: int = 0
    obs_prev_cpu: int = 0
    obs_target_cpu: int = 0
    obs_cpu_migrated: bool = False
    obs_sched_events: int = 0
    obs_handoff_pairs: set[tuple[int, int]] = field(default_factory=set)
    obs_retransmits: int = 0
    obs_skb_drops: int = 0
    obs_ringbuf_drops: int = 0
    obs_sched_gate_seen: bool = False
    effective_pid: int = 0
    effective_acceptor_tid: int = 0
    effective_worker_tid: int = 0

    def to_milliseconds(self, nanoseconds: int) -> float:
        """Convert integer nanoseconds to milliseconds rounded to 3 decimal places."""
        return round(nanoseconds / 1_000_000.0, 3)

    def ms(self, nanoseconds: int) -> float:
        """Backward-compatible alias delegating to to_milliseconds."""
        return self.to_milliseconds(nanoseconds)

    def record_event(
        self,
        event: KrayEvent,
        meta: dict[str, Any],
        first_uprobe_ts: int,
        target_port: int,
    ) -> None:
        """Accumulate counters and exact nanosecond durations for one KrayEvent."""
        self.obs_ringbuf_drops = max(self.obs_ringbuf_drops, int(event.drop_count))
        flags = int(event.flags)
        if flags & FLAG_SKB_DROP:
            self.obs_skb_drops += 1
        if flags & FLAG_TCP_RETRANSMIT:
            self.obs_retransmits += 1
        if int(event.src_port) > 0 and int(event.src_port) != int(target_port):
            self.obs_src_port = int(event.src_port)
        layer_type = int(event.layer_type)
        if layer_type in (LAYER_INGRESS_NIC, LAYER_KERNEL_NET):
            self._record_ingress_event(event, meta)
        elif layer_type == LAYER_USER_ENTRY:
            self._record_user_entry_event(event, meta, first_uprobe_ts)
        elif layer_type in (LAYER_USER_EXIT, LAYER_EGRESS_NIC):
            self._record_egress_event(event, meta)

    def _record_ingress_event(self, event: KrayEvent, meta: dict[str, Any]) -> None:
        layer_type = int(event.layer_type)
        call_depth = int(event.call_depth)
        duration_ns = int(event.duration_ns)
        if layer_type == LAYER_INGRESS_NIC and call_depth == OSI_L2_DATALINK:
            self.l2_in_ns += duration_ns
            self.obs_rx_cpu = int(meta.get("cpu_id", self.obs_rx_cpu))
            packet_length = int(meta.get("pkt_len", 0))
            if packet_length > 0:
                self.obs_rx_bytes = max(self.obs_rx_bytes, packet_length)
        elif layer_type == LAYER_KERNEL_NET and call_depth == OSI_L3_IP:
            self.l3_in_ns += duration_ns
            if self.obs_rx_bytes == 0 and int(meta.get("pkt_len", 0)) > 0:
                self.obs_rx_bytes = int(meta["pkt_len"])
        elif layer_type == LAYER_KERNEL_NET and call_depth == OSI_L4_TCP:
            self.l4_in_ns += duration_ns

    def _record_user_entry_event(
        self,
        event: KrayEvent,
        meta: dict[str, Any],
        first_uprobe_ts: int,
    ) -> None:
        call_depth = int(event.call_depth)
        duration_ns = int(event.duration_ns)
        if call_depth == OSI_L4_SOCKET:
            self.sock_in_ns += duration_ns
            recv_bytes = int(meta.get("copied_or_sent_bytes", 0))
            if recv_bytes > 0 and self.obs_rx_bytes == 0:
                self.obs_rx_bytes = recv_bytes
            if recv_bytes > 0 and self.obs_copy_in == 0:
                self.obs_copy_in = recv_bytes
        elif call_depth == OSI_L5_SYSCALL_MEM:
            self.obs_page_faults += int(meta.get("page_faults", 0))
            if int(event.tid) == self.effective_acceptor_tid:
                self.sys_in_ns += duration_ns
                if int(meta.get("copied_or_bio_bytes", 0)) > 0:
                    self.obs_l5_copy_in += int(meta["copied_or_bio_bytes"])
            else:
                self.storage_block_io_ns += duration_ns
        elif call_depth == OSI_L6_PRE_COMPUTE:
            self._record_sched_gate_event(event, meta, first_uprobe_ts)

    def _record_sched_gate_event(
        self,
        event: KrayEvent,
        meta: dict[str, Any],
        first_uprobe_ts: int,
    ) -> None:
        flags = int(event.flags)
        has_handoff = (flags & FLAG_THREAD_HANDOFF) != 0 or (
            int(event.parent_tid) > 0 and int(event.tid) != int(event.parent_tid)
        )
        if has_handoff and int(event.tid) > 0:
            self.obs_handoff_pairs.add((int(event.parent_tid), int(event.tid)))
        is_pre_gate = (
            first_uprobe_ts == 0
            or int(event.timestamp) <= first_uprobe_ts
            or (flags & FLAG_THREAD_HANDOFF) != 0
        )
        if not is_pre_gate:
            return
        if not self.obs_sched_gate_seen:
            self.obs_sched_gate_seen = True
            self.obs_prev_cpu = int(meta.get("prev_cpu_id", 0))
        self.obs_sched_events += 1
        self.sched_runq_ns += int(meta.get("runq_or_off_cpu_ns", 0))
        self.sched_lock_ns += int(meta.get("lock_wait_ns", 0))
        self.obs_target_cpu = int(meta.get("target_cpu_id", self.obs_target_cpu))
        self.obs_cpu_migrated = bool(self.obs_prev_cpu != self.obs_target_cpu)

    def _record_socket_exit(
        self,
        event: KrayEvent,
        meta: dict[str, Any],
        duration_ns: int,
    ) -> None:
        if int(event.is_return) != 0:
            self.sock_out_ns += duration_ns
            return
        self.sys_out_ns += duration_ns
        sent_bytes = int(meta.get("copied_or_sent_bytes", meta.get("payload_len", 0)))
        if sent_bytes > 0:
            self.obs_copy_out += sent_bytes
            self.obs_tx_bytes = self.obs_tx_bytes or self.obs_copy_out

    def _record_l2_egress(
        self,
        event: KrayEvent,
        meta: dict[str, Any],
        duration_ns: int,
    ) -> None:
        self.l2_out_ns += duration_ns
        packet_length = int(meta.get("pkt_len", 0))
        if int(event.is_return) == 1:
            self.qdisc_delay_ns += duration_ns
            if packet_length > 0:
                self.obs_xmit_bytes += packet_length
        elif self.obs_xmit_bytes == 0 and packet_length > 0:
            self.obs_tx_bytes = packet_length

    def _record_egress_event(self, event: KrayEvent, meta: dict[str, Any]) -> None:
        layer_type = int(event.layer_type)
        call_depth = int(event.call_depth)
        duration_ns = int(event.duration_ns)
        if layer_type == LAYER_USER_EXIT and call_depth == OSI_L4_SOCKET:
            self._record_socket_exit(event, meta, duration_ns)
            return
        if layer_type != LAYER_EGRESS_NIC:
            return
        if call_depth == OSI_L4_TCP:
            self.l4_out_ns += duration_ns
        elif call_depth == OSI_L3_IP:
            self.l3_out_ns += duration_ns
        elif call_depth == OSI_L2_DATALINK:
            self._record_l2_egress(event, meta, duration_ns)
            return
        packet_length = int(meta.get("pkt_len", 0))
        if self.obs_xmit_bytes == 0 and packet_length > 0:
            self.obs_tx_bytes = packet_length

    def finalize(self, lifecycle_drop_events: list[KrayEvent]) -> None:
        """Apply lifecycle drop counts and canonical byte-count fallbacks."""
        for lifecycle_event in lifecycle_drop_events:
            if int(lifecycle_event.flags) & FLAG_SKB_DROP:
                self.obs_skb_drops += 1
        if self.obs_l5_copy_in > 0:
            self.obs_copy_in = self.obs_l5_copy_in
        if self.obs_xmit_bytes > 0:
            self.obs_tx_bytes = self.obs_xmit_bytes
        elif self.obs_copy_out > 0 and self.obs_tx_bytes < self.obs_copy_out:
            self.obs_tx_bytes = self.obs_copy_out


def _find_first_uprobe_timestamp(c_events: list[KrayEvent]) -> int:
    timestamps = [
        int(event.timestamp)
        for event in c_events
        if int(event.layer_type) == LAYER_USER_FUNC
        and int(event.is_return) == 0
        and int(event.timestamp) > 0
    ]
    return min(timestamps, default=0)


def aggregate_layer_metrics(
    c_harness_result: dict[str, Any],
    pid: int,
    port: int,
    effective_mode: str,
) -> LayerMetrics:
    """Aggregate all 64B KrayEvent durations in exact integer nanoseconds."""
    c_events: list[KrayEvent] = c_harness_result.get("events", [])
    topology = resolve_thread_topology(c_events, pid, effective_mode)
    metrics = LayerMetrics(
        effective_pid=topology.effective_pid,
        effective_acceptor_tid=topology.acceptor_tid,
        effective_worker_tid=topology.worker_tid,
    )
    first_uprobe_ts = _find_first_uprobe_timestamp(c_events)
    for event in c_events:
        metrics.record_event(event, decode_event_metadata(event), first_uprobe_ts, port)
    metrics.finalize(c_harness_result.get("lifecycle_drop_events", []))
    return metrics


# ======== 노트 ========
# 1 불변 DiagnosisContext 값 객체
#   설명: 12개 매직 키로 강등되던 untyped context dict를 불변 DiagnosisContext로 치환해 의미 결합도를 제거한다.
#   관련: kray/runtime/diagnostics_builder.py, kray/runtime/pipeline.py, test_advanced_quality.py
#   개념: 리팩터링 2판(Introduce Parameter Object, Preserve Whole Object)
# 2 불변 HopSpec 값 객체
#   설명: 11원소 무명 위치 튜플 언패킹(Connascence of Position)을 명시적 필드 dataclass로 대체한다.
#   관련: kray/runtime/diagnostics_builder.py, test_advanced_quality.py
#   개념: 소프트웨어 아키텍처 The Hard Parts(Connascence of Position → Name)
# 3 LayerMetrics 행위 응집(Feature Envy 해소)
#   설명: 35개 가변 필드를 외부 5개 함수가 직접 변이하던 빈약 모델(Anemic Data Bag)을 record_event() 메서드 체계로 통합한다.
#   관련: kray/runtime/diagnostics_builder.py, kray/correlator/sim_correlator.py, test_advanced_quality.py
#   개념: 리팩터링 2판(Move Function, Feature Envy), 오브젝트(도메인 응집도)
