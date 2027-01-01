# ---
# title: kray.sla.openloop_stats
# description: Open-Loop 지연 퍼센타일·RFC 5481 PDV·RFC 3393/5481 IPDV·BPF 델타·ABABAB SLA 순수 통계 엔진 및 TypedDict 스키마
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 kray_sla_benchmark.py에서 순수 수학 함수들이 OS/SSH I/O와 혼재되어 있었고,
#   빈 ON 라운드의 공허한 참 통과(EC-23), 전 티어 드랍 시 fallback_rps 거짓 보고(EC-24),
#   NaN 퍼센타일·음수 지연·배열 길이 불일치 미검증(EC-25), 그리고 C 생성기 dropped_samples의
#   무시(EC-26 연계) 및 무타입 dict 계약(Connascence of Meaning) 결함이 존재했다.
#   참고: RFC 5481 §4, RFC 3393, RFC 8259 §6, 소프트웨어 아키텍처 The Hard Parts,
#   리팩터링 2판(Replace Primitive with Object), 만들면서 배우는 클린아키텍처(Pure Domain).
# [동작] 입력: 나노초 지연 벡터·BPF 프로그램 스냅샷·스윕 티어·ABABAB 라운드 목록 →
#   처리: 유한수·길이·비음수·dropped_samples==0 경계 검증 후 결정론적 퍼센타일/PDV/IPDV/SLA
#   판정 산출 → 출력: TypedDict 스키마 준수 RFC 8259(NaN/Inf 불가) 집계 딕셔너리.
# [확인] test_property_and_regression.py(PBT-08~10, REG-02) 및 test_advanced_quality.py(EC-23~26) 통과.
# [한계] RFC 3393 IPDV는 입력 intended_ns가 스케줄 도착 순서(시계열)로 정렬돼 있음을 전제한다.

"""Pure-domain Open-Loop latency, RFC 5481 PDV, RFC 3393 IPDV, and SLA gate statistics."""

from __future__ import annotations

import math
import statistics
from typing import Any, TypedDict

__all__ = [
    "OpenLoopGenResult",
    "SlaReport",
    "SweepTierResult",
    "compute_percentile_ms",
    "compute_prog_deltas",
    "parse_positive_int_list",
    "select_sla_tiers",
    "summarize_ababab_rounds",
    "summarize_openloop_latencies_ns",
]


class OpenLoopGenResult(TypedDict, total=False):
    """Typed contract emitted by the C open-loop load generator (c_templates.OPENLOOP_GEN_C)."""

    achieved_rps: float
    total_ok: int
    errors: int
    dropped_samples: int
    intended_p50_ms: float
    intended_p95_ms: float
    intended_p99_ms: float
    intended_p999_ms: float
    service_p50_ms: float
    service_p95_ms: float
    service_p99_ms: float
    service_p999_ms: float
    schedule_lag_p99_ms: float
    rfc5481_pdv_p50_ms: float
    rfc5481_pdv_p99_ms: float
    rfc5481_pdv_p999_ms: float
    rfc8239_ipdv_mean_ms: float
    rfc8239_ipdv_p99_ms: float


SweepTierResult = TypedDict(
    "SweepTierResult",
    {
        "target_rps": int,
        "achieved_rps": float,
        "total_ok": int,
        "errors": int,
        "dropped_samples": int,
        "intended_p50_ms": float,
        "intended_p95_ms": float,
        "intended_p99_ms": float,
        "intended_p999_ms": float,
        "service_p50_ms": float,
        "service_p95_ms": float,
        "service_p99_ms": float,
        "service_p999_ms": float,
        "schedule_lag_p99_ms": float,
        "rfc5481_pdv_p99_ms": float,
        "rfc5481_pdv_p999_ms": float,
        "rfc8239_ipdv_p99_ms": float,
        "ringbuf_drops": int,
        "zero_drop": bool,
        "bpf_cpu_pct_all_cores": float,
        "bpf_cpu_pct_single_core": float,
        "bpf_total_run_cnt": int,
        "daemon_vm_rss_kb": int,
        "top_hooks": list[dict[str, Any]],
    },
    total=False,
)


class SlaReport(TypedDict, total=False):
    """Top-level schema shared across SLA benchmark runner and Markdown scorecard renderer."""

    schema_version: str
    draft: str
    environment: dict[str, Any]
    sysctl_guard: dict[str, Any]
    pillar1_bpf_profiling: dict[str, Any]
    pillar2_kretprobe_nmissed: dict[str, Any]
    pillar3_openloop_sla: dict[str, Any]


_ABABAB_METRICS_KEYS: tuple[str, ...] = (
    "intended_p50_ms",
    "intended_p95_ms",
    "intended_p99_ms",
    "intended_p999_ms",
    "service_p50_ms",
    "service_p95_ms",
    "service_p99_ms",
    "service_p999_ms",
    "rfc5481_pdv_p50_ms",
    "rfc5481_pdv_p99_ms",
    "rfc5481_pdv_p999_ms",
    "rfc8239_ipdv_mean_ms",
    "rfc8239_ipdv_p99_ms",
)


def _build_prog_delta_row(
    prog_id: int,
    prog_before: dict[str, Any],
    prog_after: dict[str, Any],
    wall_ns: int,
    ncpus: int,
) -> dict[str, Any]:
    delta_run_count = max(
        0, int(prog_after.get("run_cnt", 0)) - int(prog_before.get("run_cnt", 0))
    )
    delta_run_time_ns = max(
        0, int(prog_after.get("run_time_ns", 0)) - int(prog_before.get("run_time_ns", 0))
    )
    avg_run_ns = (delta_run_time_ns / delta_run_count) if delta_run_count > 0 else 0.0
    cpu_all = (
        (delta_run_time_ns / (wall_ns * ncpus) * 100.0) if (wall_ns > 0 and ncpus > 0) else 0.0
    )
    cpu_single = (delta_run_time_ns / wall_ns * 100.0) if wall_ns > 0 else 0.0
    bytes_xlated = int(prog_after.get("bytes_xlated", 0))
    bytes_jited = int(prog_after.get("bytes_jited", 0))
    bytes_memlock = int(prog_after.get("bytes_memlock", 0))
    return {
        "id": prog_id,
        "name": prog_after.get("name", f"prog_{prog_id}"),
        "type": prog_after.get("type", "unknown"),
        "delta_run_cnt": delta_run_count,
        "delta_run_time_ns": delta_run_time_ns,
        "avg_run_ns": round(avg_run_ns, 2),
        "cpu_pct_all_cores": round(cpu_all, 4),
        "cpu_pct_single_core": round(cpu_single, 4),
        "bytes_xlated": bytes_xlated,
        "xlated_insns": bytes_xlated // 8,
        "bytes_jited": bytes_jited,
        "bytes_memlock": bytes_memlock,
    }


def compute_prog_deltas(
    progs_before: dict[int, dict[str, Any]],
    progs_after: dict[int, dict[str, Any]],
    wall_ns: int,
    ncpus: int,
) -> dict[str, Any]:
    """Compute non-negative per-program BPF runtime deltas and CPU overhead percentages."""
    rows = [
        _build_prog_delta_row(
            prog_id, progs_before.get(prog_id, {}), prog_after, wall_ns, ncpus
        )
        for prog_id, prog_after in sorted(progs_after.items())
    ]
    rows.sort(
        key=lambda row: (row["delta_run_time_ns"], row["delta_run_cnt"], row["bytes_xlated"]),
        reverse=True,
    )
    sum_run_count = sum(row["delta_run_cnt"] for row in rows)
    sum_run_time_ns = sum(row["delta_run_time_ns"] for row in rows)
    sum_bytes_xlated = sum(row["bytes_xlated"] for row in rows)
    sum_bytes_jited = sum(row["bytes_jited"] for row in rows)
    sum_prog_memlock = sum(row["bytes_memlock"] for row in rows)
    total_cpu_all = (
        (sum_run_time_ns / (wall_ns * ncpus) * 100.0) if (wall_ns > 0 and ncpus > 0) else 0.0
    )
    total_cpu_single = (sum_run_time_ns / wall_ns * 100.0) if wall_ns > 0 else 0.0
    clamped_wall = max(0, wall_ns)
    return {
        "wall_ns": clamped_wall,
        "wall_sec": round(clamped_wall / 1e9, 4),
        "ncpus": ncpus,
        "total_progs": len(rows),
        "active_progs": sum(1 for row in rows if row["delta_run_cnt"] > 0),
        "sum_delta_run_cnt": sum_run_count,
        "sum_delta_run_time_ns": sum_run_time_ns,
        "total_bpf_cpu_pct_all_cores": round(total_cpu_all, 4),
        "total_bpf_cpu_pct_single_core": round(total_cpu_single, 4),
        "total_bytes_xlated": sum_bytes_xlated,
        "total_xlated_insns": sum_bytes_xlated // 8,
        "total_bytes_jited": sum_bytes_jited,
        "total_prog_bytes_memlock": sum_prog_memlock,
        "programs": rows,
    }


_compute_prog_deltas = compute_prog_deltas


def compute_percentile_ms(samples_ns: list[int], pct: float) -> float:
    """Compute linearly interpolated percentile in ms rejecting non-finite pct (EC-25)."""  # ---- 1
    if not math.isfinite(pct):
        raise ValueError(f"Percentile must be finite, got: {pct!r}")
    if not samples_ns:
        return 0.0
    clamped_pct = min(100.0, max(0.0, float(pct)))
    ordered = sorted(max(0, int(sample)) for sample in samples_ns)
    sample_count = len(ordered)
    interpolated_rank = (clamped_pct / 100.0) * float(sample_count - 1)
    lower_index = math.floor(interpolated_rank)
    upper_index = min(sample_count - 1, math.ceil(interpolated_rank))
    weight_fraction = interpolated_rank - float(lower_index)
    interpolated_ns = (
        float(ordered[lower_index]) * (1.0 - weight_fraction)
        + float(ordered[upper_index]) * weight_fraction
    )
    return interpolated_ns / 1e6


def _mean_ms(samples: list[int]) -> float:
    return round((sum(samples) / len(samples)) / 1e6, 4) if samples else 0.0


def _max_ms(samples: list[int]) -> float:
    return round(max(samples) / 1e6, 4) if samples else 0.0


def _normalize_latency_inputs(
    intended_ns: list[int],
    service_ns: list[int] | None,
    lag_ns: list[int] | None,
) -> tuple[list[int], list[int], list[int]]:
    if service_ns is not None and len(service_ns) != len(intended_ns):
        raise ValueError(
            f"service_ns length ({len(service_ns)}) must match intended_ns ({len(intended_ns)})"
        )
    if lag_ns is not None and len(lag_ns) != len(intended_ns):
        raise ValueError(
            f"lag_ns length ({len(lag_ns)}) must match intended_ns ({len(intended_ns)})"
        )
    intended = [max(0, int(sample)) for sample in intended_ns]
    service = [max(0, int(sample)) for sample in (intended if service_ns is None else service_ns)]
    lag = [max(0, int(sample)) for sample in ([0] * len(intended) if lag_ns is None else lag_ns)]
    return intended, service, lag


def summarize_openloop_latencies_ns(
    intended_ns: list[int],
    service_ns: list[int] | None = None,
    lag_ns: list[int] | None = None,
) -> dict[str, float]:
    """Compute Open-Loop percentiles, RFC 5481 §4.2 PDV, and RFC 3393 IPDV in ms (EC-25)."""
    intended, service, lag = _normalize_latency_inputs(intended_ns, service_ns, lag_ns)
    min_intended = min(intended) if intended else 0
    pdv_samples = [sample - min_intended for sample in intended]
    ipdv_samples = [
        abs(intended[sample_index] - intended[sample_index - 1])
        for sample_index in range(1, len(intended))
    ]

    return {
        "intended_min_ms": round(min_intended / 1e6, 4),
        "intended_mean_ms": _mean_ms(intended),
        "intended_p50_ms": round(compute_percentile_ms(intended, 50.0), 4),
        "intended_p95_ms": round(compute_percentile_ms(intended, 95.0), 4),
        "intended_p99_ms": round(compute_percentile_ms(intended, 99.0), 4),
        "intended_p999_ms": round(compute_percentile_ms(intended, 99.9), 4),
        "intended_max_ms": _max_ms(intended),
        "service_mean_ms": _mean_ms(service),
        "service_p50_ms": round(compute_percentile_ms(service, 50.0), 4),
        "service_p95_ms": round(compute_percentile_ms(service, 95.0), 4),
        "service_p99_ms": round(compute_percentile_ms(service, 99.0), 4),
        "service_p999_ms": round(compute_percentile_ms(service, 99.9), 4),
        "schedule_lag_p99_ms": round(compute_percentile_ms(lag, 99.0), 4),
        "rfc5481_pdv_p50_ms": round(compute_percentile_ms(pdv_samples, 50.0), 4),
        "rfc5481_pdv_p99_ms": round(compute_percentile_ms(pdv_samples, 99.0), 4),
        "rfc5481_pdv_p999_ms": round(compute_percentile_ms(pdv_samples, 99.9), 4),
        "rfc5481_pdv_max_ms": _max_ms(pdv_samples),
        "rfc8239_ipdv_mean_ms": _mean_ms(ipdv_samples),
        "rfc8239_ipdv_p99_ms": round(compute_percentile_ms(ipdv_samples, 99.0), 4),
    }


def _is_valid_zero_drop_tier(tier: SweepTierResult) -> bool:
    target_rps = int(tier.get("target_rps", 0))
    achieved_rps = float(tier.get("achieved_rps", 0.0))
    bpf_cpu = float(tier.get("bpf_cpu_pct_all_cores", 0.0))
    dropped_samples = int(tier.get("dropped_samples", 0))
    if target_rps <= 0 or not math.isfinite(achieved_rps) or not math.isfinite(bpf_cpu):
        return False
    return bool(tier.get("zero_drop")) and dropped_samples == 0 and achieved_rps >= 0.95 * float(target_rps)


def _tiers_under_cpu_limit(tiers: list[SweepTierResult], max_cpu_pct: float) -> list[SweepTierResult]:
    return [tier for tier in tiers if float(tier.get("bpf_cpu_pct_all_cores", 0.0)) < max_cpu_pct]


def select_sla_tiers(sweep_results: list[SweepTierResult], fallback_rps: int = 0) -> tuple[int, int]:
    """Select (max_zero_drop_rps, rated_sla_rps); returns (0, 0) if all tested tiers dropped (EC-24)."""  # ---- 2
    if not sweep_results:
        return fallback_rps, fallback_rps
    zero_drop_tiers = [tier for tier in sweep_results if _is_valid_zero_drop_tier(tier)]
    if not zero_drop_tiers:
        return 0, 0

    max_zero_drop_rps = max(int(tier["target_rps"]) for tier in zero_drop_tiers)
    sla_eligible = _tiers_under_cpu_limit(zero_drop_tiers, 2.5)
    if not sla_eligible:
        sla_eligible = _tiers_under_cpu_limit(zero_drop_tiers, 3.0)
    rated_sla_rps = (
        max(int(tier["target_rps"]) for tier in sla_eligible) if sla_eligible else max_zero_drop_rps
    )
    return max_zero_drop_rps, rated_sla_rps


def _require_finite(value: float, label: str) -> float:
    if not math.isfinite(value):
        raise ValueError(f"Non-finite SLA metric '{label}': {value!r}")
    return value


def _aggregate_round_metric(items: list[dict[str, Any]], key: str) -> dict[str, float]:
    values = [_require_finite(float(item.get(key, 0.0)), key) for item in items]
    if not values:
        return {"mean": 0.0, "median": 0.0, "min": 0.0, "max": 0.0}
    return {
        "mean": round(statistics.mean(values), 4),
        "median": round(statistics.median(values), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


def _relative_delta_pct(baseline_value: float, active_value: float) -> float | None:
    if baseline_value > 0.0:
        return round((active_value - baseline_value) / baseline_value * 100.0, 2)
    return None if active_value > 0.0 else 0.0


def _build_ababab_deltas(
    baseline_summary: dict[str, dict[str, float]],
    active_summary: dict[str, dict[str, float]],
) -> dict[str, dict[str, float | None]]:
    deltas: dict[str, dict[str, float | None]] = {}
    for key in _ABABAB_METRICS_KEYS:
        baseline_median = baseline_summary[key]["median"]
        active_median = active_summary[key]["median"]
        baseline_mean = baseline_summary[key]["mean"]
        active_mean = active_summary[key]["mean"]
        deltas[key] = {
            "delta_median_ms": round(active_median - baseline_median, 4),
            "delta_median_pct": _relative_delta_pct(baseline_median, active_median),
            "delta_mean_ms": round(active_mean - baseline_mean, 4),
            "delta_mean_pct": _relative_delta_pct(baseline_mean, active_mean),
        }
    return deltas


def _mean_finite_round_field(items: list[dict[str, Any]], field_name: str) -> float:
    values = [_require_finite(float(item.get(field_name, 0.0)), field_name) for item in items]
    return round(statistics.mean(values), 4) if values else 0.0


def _filter_rounds_by_mode(rounds: list[dict[str, Any]], mode: str) -> list[dict[str, Any]]:
    return [item for item in rounds if item.get("mode") == mode]


def _sum_round_int(items: list[dict[str, Any]], key: str) -> int:
    return sum(int(item.get(key, 0)) for item in items)


def _summarize_mode_metrics(items: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    return {key: _aggregate_round_metric(items, key) for key in _ABABAB_METRICS_KEYS}


def summarize_ababab_rounds(rounds: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate ABABAB OFF/ON rounds enforcing zero ringbuf_drops and zero dropped_samples (EC-23/26)."""  # ---- 3
    baseline_rounds = _filter_rounds_by_mode(rounds, "OFF")
    active_rounds = _filter_rounds_by_mode(rounds, "ON")

    baseline_summary = _summarize_mode_metrics(baseline_rounds)
    active_summary = _summarize_mode_metrics(active_rounds)
    deltas = _build_ababab_deltas(baseline_summary, active_summary)

    on_bpf_cpu_mean = _mean_finite_round_field(active_rounds, "bpf_cpu_pct_all_cores")
    on_bpf_cpu_single_mean = _mean_finite_round_field(active_rounds, "bpf_cpu_pct_single_core")
    on_total_drops = _sum_round_int(active_rounds, "ringbuf_drops")
    on_total_dropped_samples = _sum_round_int(active_rounds, "dropped_samples")
    total_on_requests = _sum_round_int(active_rounds, "total_ok")
    on_total_errors = _sum_round_int(active_rounds, "errors")
    has_valid_on_traffic = bool(active_rounds) and total_on_requests > 0 and on_total_errors == 0

    return {
        "off": baseline_summary,
        "on": active_summary,
        "deltas": deltas,
        "total_off_requests": _sum_round_int(baseline_rounds, "total_ok"),
        "total_on_requests": total_on_requests,
        "on_total_errors": on_total_errors,
        "on_total_dropped_samples": on_total_dropped_samples,
        "on_bpf_cpu_pct_all_cores_mean": on_bpf_cpu_mean,
        "on_bpf_cpu_pct_single_core_mean": on_bpf_cpu_single_mean,
        "on_total_ringbuf_drops": on_total_drops,
        "sla_bpf_cpu_under_3pct": has_valid_on_traffic and (on_bpf_cpu_mean < 3.0),
        "sla_zero_drop": (
            has_valid_on_traffic and (on_total_drops == 0) and (on_total_dropped_samples == 0)
        ),
    }


def parse_positive_int_list(csv_str: str, flag_name: str) -> list[int]:
    """Parse a comma-separated list of strictly positive integers."""
    raw_tokens = [token.strip() for token in csv_str.split(",") if token.strip()]
    if not raw_tokens:
        raise ValueError(f"{flag_name} must contain at least one positive integer")
    values: list[int] = []
    for raw_token in raw_tokens:
        try:
            parsed_value = int(raw_token)
        except ValueError as exc:
            raise ValueError(f"{flag_name} contains non-integer value: '{raw_token}'") from exc
        if parsed_value <= 0:
            raise ValueError(
                f"{flag_name} values must be positive (> 0), got: {parsed_value}"
            )
        values.append(parsed_value)
    return values


# ======== 노트 ========
# 1 비유한 퍼센타일·음수 지연 방어
#   설명: NaN/Inf 퍼센타일을 ValueError로 거부하고 음수 지연을 0으로 클램핑한다(EC-25).
#   관련: kray/sla/pillars.py, test_property_and_regression.py, test_advanced_quality.py
#   개념: RFC 5481 §4, RFC 3393, 굳코드 배드코드
# 2 전 티어 드랍 및 dropped_samples 발생 시 거짓 무손실 RPS 차단
#   설명: 비어 있지 않은 스윕에서 무손실 티어가 0건이거나 dropped_samples > 0이면 무손실 후보에서 제외한다(EC-24/26).
#   관련: kray/sla/pillars.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: 굳코드 배드코드(거짓 정상값 반환 금지)
# 3 ABABAB 공허한 참 및 C 생성기 샘플 유실(dropped_samples) 차단
#   설명: ON 라운드 부재·성공 요청 0건·HTTP 오류·dropped_samples>0 시 sla_zero_drop을 False로 강제한다(EC-23/26).
#   관련: kray/sla/pillars.py, kray/sla/scorecard_renderer.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: RFC 8259 §6, 유닛 테스팅 단위 테스트
