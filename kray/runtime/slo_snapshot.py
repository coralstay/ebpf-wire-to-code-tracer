# ---
# title: kray.runtime.slo_snapshot
# description: DRAFT-4 비침습 타겟 부착 프로파일 및 R_net·R_tail·R_verdict 정적 JSON 스냅샷 집계 순수 코어
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] 실운영 타겟(react-next-spring-postgresql-terraform-aws 등)의 소스를 수정하지 않고
#   외부 eBPF 커널 텔레메트리에서 커널 드롭·재전송률(R_net), 꼬리 지연 초과율(R_tail),
#   병목·장애 판정 빈도(R_verdict)와 L2..L7 분위수(p50/p95/p99)를 정적 JSON 스냅샷으로
#   산출해 상주 시계열 브로커 없이 정량 계측한다. 참고: backlog/drafts/draft-4, ADR-02.
# [동작] 입력: tracer_daemon JSONL 이벤트 목록(및 선택적 kernel_histogram), 임계치 tau5/tau6,
#   비침습 타겟 프로파일 이름 -> 처리: 요청별 L5 dwell/L6 runq·이상 플래그·분위수 집계 ->
#   출력: R_net·R_tail·R_verdict·L2..L7 분위수·비침습 경계 메타데이터가 담긴 결정론적 dict.
# [확인] tests/test_phase1_mn_and_stack.py, scripts/verify_draft4_snapshot.py, arch-fitness 검증.
# [한계] 입력에 포함되지 않은 외부 서비스 프로세스의 커널 이벤트는 추론하지 않으며,
#   Always-On 억제 모드에서는 kernel_histogram 카운트를 총 요청 모수로 보정한다.

"""Non-invasive target attachment profiles and DRAFT-4 R_net/R_tail/R_verdict JSON snapshot core."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from kray.abi.constants import (
    FLAG_SKB_DROP,
    FLAG_TCP_RETRANSMIT,
    FLAG_TCP_RST,
    KERNEL_NETWORK_LAYERS,
    OSI_L4_SOCKET,
    OSI_L5_SYSCALL_MEM,
    OSI_L6_PRE_COMPUTE,
)
from kray.runtime.capture_parser import parse_live_jsonl_stream

__all__ = [
    "DEFAULT_TAU5_DWELL_NS",
    "DEFAULT_TAU6_RUNQ_NS",
    "SNAPSHOT_SCHEMA_VERSION",
    "TARGET_PROFILES",
    "TargetAttachmentProfile",
    "build_slo_snapshot",
    "build_slo_snapshot_from_jsonl",
    "compute_layer_quantiles_us",
    "compute_slo_rates",
    "get_target_profile",
]

SNAPSHOT_SCHEMA_VERSION = 1
DEFAULT_TAU5_DWELL_NS = 5_000_000
DEFAULT_TAU6_RUNQ_NS = 2_000_000

_LAYER_KEYS: tuple[str, ...] = (
    "L2_DATALINK",
    "L3_IP",
    "L4_TRANSPORT",
    "L4.5_SOCKET",
    "L5_SYSCALL",
    "L6_SCHED",
    "L7_APP",
)


@dataclass(frozen=True)
class TargetAttachmentProfile:
    """Read-only non-invasive eBPF attachment profile for an external workload."""

    name: str
    target_repo: str
    target_owner: str
    http_port: int
    db_port: int
    attachment_mode: str
    recommended_http_flags: tuple[str, ...]
    recommended_db_flags: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize profile metadata for inclusion in a static JSON snapshot."""
        return {
            "name": self.name,
            "target_repo": self.target_repo,
            "target_owner": self.target_owner,
            "http_port": self.http_port,
            "db_port": self.db_port,
            "attachment_mode": self.attachment_mode,
            "recommended_http_flags": list(self.recommended_http_flags),
            "recommended_db_flags": list(self.recommended_db_flags),
        }


TARGET_PROFILES: dict[str, TargetAttachmentProfile] = {
    "spring-postgres": TargetAttachmentProfile(
        name="spring-postgres",
        target_repo="react-next-spring-postgresql-terraform-aws",
        target_owner="claude",
        http_port=8080,
        db_port=5432,
        attachment_mode="non-invasive external kernel telemetry (zero target source edits)",
        recommended_http_flags=("--always-on", "-p", "8080", "-m", "10000", "-j"),
        recommended_db_flags=("--always-on", "-p", "5432", "-m", "5000", "-j"),
    ),
    "generic": TargetAttachmentProfile(
        name="generic",
        target_repo="local",
        target_owner="antigravity",
        http_port=8080,
        db_port=0,
        attachment_mode="non-invasive external kernel telemetry",
        recommended_http_flags=("--always-on", "-p", "8080", "-m", "10000", "-j"),
        recommended_db_flags=(),
    ),
}


def get_target_profile(profile_name: str) -> TargetAttachmentProfile:
    """Resolve a registered non-invasive attachment profile by name."""
    normalized = profile_name.strip().lower()
    if normalized not in TARGET_PROFILES:
        valid_names = ", ".join(sorted(TARGET_PROFILES))
        raise ValueError(f"Unknown target profile {profile_name!r} (valid: {valid_names})")
    return TARGET_PROFILES[normalized]


def _parse_int_field(raw_value: Any, default: int = 0) -> int:
    if isinstance(raw_value, bool):
        return int(raw_value)
    if isinstance(raw_value, int):
        return raw_value
    if isinstance(raw_value, float):
        return int(raw_value)
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if not cleaned:
            return default
        try:
            return int(cleaned, 16) if cleaned.startswith(("0x", "0X")) else int(cleaned, 10)
        except ValueError:
            return default
    return default


def _extract_drop_reason(record: Mapping[str, Any]) -> int:
    if "drop_reason" in record:
        return _parse_int_field(record.get("drop_reason"), 0)
    return _parse_int_field(record.get("ip"), 0)


def _record_is_l5_dwell(record: Mapping[str, Any]) -> bool:
    if "dwell_ns" in record:
        return True
    call_depth = _parse_int_field(record.get("call_depth"), 0)
    osi_layer = _parse_int_field(record.get("osi"), 0)
    return call_depth in (OSI_L4_SOCKET, OSI_L5_SYSCALL_MEM) or osi_layer == 5


def _record_is_l6_runq(record: Mapping[str, Any]) -> bool:
    if "runq_ns" in record:
        return True
    call_depth = _parse_int_field(record.get("call_depth"), 0)
    osi_layer = _parse_int_field(record.get("osi"), 0)
    return call_depth == OSI_L6_PRE_COMPUTE or osi_layer == 6


def _extract_hist_request_floor(kernel_histogram: Mapping[str, Any] | None) -> int:
    if not isinstance(kernel_histogram, Mapping):
        return 0
    layers = kernel_histogram.get("layers")
    if not isinstance(layers, Mapping):
        return 0
    l45_info = layers.get("L4.5_SOCKET")
    l5_info = layers.get("L5_SYSCALL")
    l45_count = _parse_int_field(l45_info.get("count"), 0) if isinstance(l45_info, Mapping) else 0
    l5_count = _parse_int_field(l5_info.get("count"), 0) if isinstance(l5_info, Mapping) else 0
    return max(l45_count, l5_count)


def _accumulate_record_anomalies(
    record: Mapping[str, Any],
    req_id: int,
    counters: dict[str, int],
    non_ok_requests: set[int],
) -> None:
    flags = _parse_int_field(record.get("flags"), 0)
    layer_type = _parse_int_field(record.get("layer_type", record.get("layer", 0)), 0)
    has_drop_gt2 = bool(flags & FLAG_SKB_DROP) and _extract_drop_reason(record) > 2
    has_retrans = bool(flags & FLAG_TCP_RETRANSMIT)
    has_net_rst = bool(flags & FLAG_TCP_RST) and layer_type in KERNEL_NETWORK_LAYERS
    if has_drop_gt2:
        counters["skb_drop_gt2"] += 1
    if has_retrans:
        counters["tcp_retransmit"] += 1
    if has_net_rst:
        counters["tcp_rst"] += 1
    explicit_verdict = str(record.get("verdict", "")).strip().upper()
    has_bad_verdict = bool(explicit_verdict) and explicit_verdict != "OK"
    if req_id != 0 and (has_drop_gt2 or has_retrans or has_net_rst or has_bad_verdict):
        non_ok_requests.add(req_id)


def _accumulate_record_latencies(
    record: Mapping[str, Any],
    req_id: int,
    dwell_by_req: dict[int, int],
    runq_by_req: dict[int, int],
) -> None:
    if req_id == 0:
        return
    duration_ns = _parse_int_field(record.get("duration_ns"), 0)
    if _record_is_l5_dwell(record):
        dwell_val = _parse_int_field(record.get("dwell_ns"), duration_ns)
        dwell_by_req[req_id] = max(dwell_by_req.get(req_id, 0), dwell_val)
    if _record_is_l6_runq(record):
        runq_val = _parse_int_field(record.get("runq_ns"), duration_ns)
        runq_by_req[req_id] = max(runq_by_req.get(req_id, 0), runq_val)


def _calc_rate_pct(numerator: int, denominator: int, *, nonzero_empty_pct: float = 0.0) -> float:
    if denominator > 0:
        return round((numerator / denominator) * 100.0, 4)
    return nonzero_empty_pct if numerator > 0 else 0.0


def compute_slo_rates(
    raw_records: Sequence[Mapping[str, Any]],
    *,
    tau5_dwell_ns: int = DEFAULT_TAU5_DWELL_NS,
    tau6_runq_ns: int = DEFAULT_TAU6_RUNQ_NS,
    kernel_histogram: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute exact DRAFT-4 R_net, R_tail, and R_verdict rates and raw counters."""  # ---- 1
    traced_requests: set[int] = set()
    non_ok_requests: set[int] = set()
    dwell_by_req: dict[int, int] = {}
    runq_by_req: dict[int, int] = {}
    counters = {"skb_drop_gt2": 0, "tcp_retransmit": 0, "tcp_rst": 0}

    for record in raw_records:
        req_id = _parse_int_field(record.get("req_id"), 0)
        if req_id != 0:
            traced_requests.add(req_id)
        _accumulate_record_anomalies(record, req_id, counters, non_ok_requests)
        _accumulate_record_latencies(record, req_id, dwell_by_req, runq_by_req)

    tail_breach_requests = {
        req_id
        for req_id in traced_requests
        if dwell_by_req.get(req_id, 0) > tau5_dwell_ns or runq_by_req.get(req_id, 0) > tau6_runq_ns
    }
    non_ok_requests.update(tail_breach_requests)

    observed_requests = max(len(traced_requests), _extract_hist_request_floor(kernel_histogram))
    net_anomalies = counters["skb_drop_gt2"] + counters["tcp_retransmit"]
    r_net_pct = _calc_rate_pct(net_anomalies, observed_requests, nonzero_empty_pct=100.0)
    r_tail_pct = _calc_rate_pct(len(tail_breach_requests), observed_requests)
    r_verdict_pct = _calc_rate_pct(len(non_ok_requests), observed_requests, nonzero_empty_pct=100.0)
    is_degraded = r_net_pct > 0.0 or r_tail_pct > 0.0 or r_verdict_pct > 0.0
    return {
        "r_net_pct": r_net_pct,
        "r_tail_pct": r_tail_pct,
        "r_verdict_pct": r_verdict_pct,
        "verdict_status": "DEGRADED" if is_degraded else "OK",
        "counts": {
            "observed_requests": observed_requests,
            "traced_requests": len(traced_requests),
            "skb_drop_reason_gt2": counters["skb_drop_gt2"],
            "tcp_retransmit": counters["tcp_retransmit"],
            "tcp_rst": counters["tcp_rst"],
            "tail_breach_requests": len(tail_breach_requests),
            "non_ok_verdict_requests": len(non_ok_requests),
        },
        "thresholds_ns": {
            "tau5_dwell_ns": tau5_dwell_ns,
            "tau6_runq_ns": tau6_runq_ns,
        },
    }


def _nearest_rank_quantile(sorted_values: Sequence[float], quantile: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil(quantile * len(sorted_values)))
    return round(float(sorted_values[min(rank - 1, len(sorted_values) - 1)]), 2)


def _classify_layer_bucket(record: Mapping[str, Any]) -> str | None:
    call_depth = _parse_int_field(record.get("call_depth"), 0)
    osi_layer = _parse_int_field(record.get("osi"), 0)
    if call_depth == OSI_L4_SOCKET:
        return "L4.5_SOCKET"
    if call_depth == OSI_L5_SYSCALL_MEM:
        return "L5_SYSCALL"
    if call_depth == OSI_L6_PRE_COMPUTE:
        return "L6_SCHED"
    osi_map = {
        2: "L2_DATALINK",
        3: "L3_IP",
        4: "L4_TRANSPORT",
        5: "L5_SYSCALL",
        6: "L6_SCHED",
        7: "L7_APP",
    }
    return osi_map.get(osi_layer)


def _quantiles_from_kernel_histogram(layers_map: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for layer_key in _LAYER_KEYS:
        entry = layers_map.get(layer_key)
        if isinstance(entry, Mapping):
            result[layer_key] = {
                "count": _parse_int_field(entry.get("count"), 0),
                "p50_us": round(float(entry.get("p50_us", 0.0)), 2),
                "p95_us": round(float(entry.get("p95_us", 0.0)), 2),
                "p99_us": round(float(entry.get("p99_us", 0.0)), 2),
                "max_us": round(float(entry.get("max_us", 0.0)), 2),
            }
        else:
            result[layer_key] = {"count": 0, "p50_us": 0.0, "p95_us": 0.0, "p99_us": 0.0, "max_us": 0.0}
    return result


def compute_layer_quantiles_us(
    raw_records: Sequence[Mapping[str, Any]],
    *,
    kernel_histogram: Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Compute per-layer L2..L7 p50/p95/p99/max latency quantiles in microseconds."""
    if isinstance(kernel_histogram, Mapping) and isinstance(kernel_histogram.get("layers"), Mapping):
        return _quantiles_from_kernel_histogram(kernel_histogram["layers"])

    samples_by_layer: dict[str, list[float]] = {key: [] for key in _LAYER_KEYS}
    for record in raw_records:
        bucket = _classify_layer_bucket(record)
        if bucket is None:
            continue
        duration_ns = _parse_int_field(record.get("duration_ns"), 0)
        samples_by_layer[bucket].append(duration_ns / 1000.0)

    quantiles: dict[str, dict[str, Any]] = {}
    for layer_key in _LAYER_KEYS:
        ordered = sorted(samples_by_layer[layer_key])
        quantiles[layer_key] = {
            "count": len(ordered),
            "p50_us": _nearest_rank_quantile(ordered, 0.50),
            "p95_us": _nearest_rank_quantile(ordered, 0.95),
            "p99_us": _nearest_rank_quantile(ordered, 0.99),
            "max_us": round(ordered[-1], 2) if ordered else 0.0,
        }
    return quantiles


def build_slo_snapshot(
    raw_records: Sequence[Mapping[str, Any]],
    *,
    profile_name: str = "spring-postgres",
    kernel_histogram: Mapping[str, Any] | None = None,
    tau5_dwell_ns: int = DEFAULT_TAU5_DWELL_NS,
    tau6_runq_ns: int = DEFAULT_TAU6_RUNQ_NS,
    host_label: str = "local",
    extra_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the complete static DRAFT-4 JSON snapshot from parsed telemetry records."""
    profile = get_target_profile(profile_name)
    rates = compute_slo_rates(
        raw_records,
        tau5_dwell_ns=tau5_dwell_ns,
        tau6_runq_ns=tau6_runq_ns,
        kernel_histogram=kernel_histogram,
    )
    quantiles = compute_layer_quantiles_us(raw_records, kernel_histogram=kernel_histogram)
    snapshot: dict[str, Any] = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "kind": "kray_slo_snapshot",
        "host": host_label,
        "profile": profile.to_dict(),
        "rates": rates,
        "layer_quantiles_us": quantiles,
        "formulas": {
            "R_net": "(N_kfree_skb(reason>2) + N_tcp_retransmit) / N_req * 100%",
            "R_tail": "|{q in Q | dwell_ns(q) > tau_5 or runq_ns(q) > tau_6}| / |Q| * 100%",
            "R_verdict": "N_(VERDICT != OK) / N_traced_req * 100%",
        },
        "non_invasive_boundary": {
            "modifies_target_repo": False,
            "requires_persistent_broker": False,
        },
    }
    if extra_metadata:
        snapshot["metadata"] = dict(extra_metadata)
    return snapshot


def build_slo_snapshot_from_jsonl(
    raw_jsonl: str,
    *,
    profile_name: str = "spring-postgres",
    tau5_dwell_ns: int = DEFAULT_TAU5_DWELL_NS,
    tau6_runq_ns: int = DEFAULT_TAU6_RUNQ_NS,
    host_label: str = "local",
    extra_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse raw tracer_daemon JSONL stdout and build a DRAFT-4 static JSON snapshot."""
    raw_records, _events, malformed_count, kernel_histogram = parse_live_jsonl_stream(raw_jsonl)
    merged_meta = dict(extra_metadata or {})
    merged_meta["malformed_lines_skipped"] = malformed_count
    merged_meta["has_kernel_histogram"] = kernel_histogram is not None
    return build_slo_snapshot(
        raw_records,
        profile_name=profile_name,
        kernel_histogram=kernel_histogram,
        tau5_dwell_ns=tau5_dwell_ns,
        tau6_runq_ns=tau6_runq_ns,
        host_label=host_label,
        extra_metadata=merged_meta,
    )


# ======== 노트 ========
# 1 DRAFT-4 3대 런타임 장애·지연 빈도 정식 계산
#   설명: 커널 드롭(reason>2)·TCP 재전송률(R_net), L5/L6 꼬리 임계 초과율(R_tail), 비정상 판정률(R_verdict)을
#     Always-On 커널 히스토그램 모수 보정과 함께 정확히 산출한다.
#   개념: backlog/drafts/draft-4 · Functional Core, Imperative Shell
