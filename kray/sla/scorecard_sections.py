# ---
# title: kray.sla.scorecard_sections
# description: SLA 성적표 Pillar 1·2·3 및 ABABAB·재현성 섹션 순수 Markdown 렌더러
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] scorecard_renderer.py(737줄)에서 Pillar 1·2·3 및 재현성 푸터 렌더링을 분리해
#   총괄 판정·보안 검증과 세부 표 포매팅의 책임을 분리하고 각 파일을 380줄 이하로 유지한다.
# [동작] 입력: SlaReport dict, 검증된 anchors, render_context, md_safe 콜백 → 처리: 순수 문자열
#   조립으로 Pillar 1/2/3/ABABAB/푸터 Markdown 섹션 생성 → 출력: Markdown 줄 리스트.
# [확인] test_unit_transport_and_sla.py, test_advanced_quality.py, test_round5_security_regressions.py 통과.
# [한계] 입력 필드 정제(_md_safe)와 링크 스킴 검증은 scorecard_renderer.py가 선행 보장한다.

"""Pure Markdown section renderers for SLA scorecard Pillars 1-3 and reproducibility footer."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from kray.sla.openloop_stats import SlaReport

_ABABAB_TABLE_ROWS: tuple[tuple[str, str], ...] = (
    ("Intended Latency `p50`", "intended_p50_ms"),
    ("Intended Latency `p95`", "intended_p95_ms"),
    ("Intended Latency `p99`", "intended_p99_ms"),
    ("Intended Latency `p99.9`", "intended_p999_ms"),
    ("Service Latency `p50`", "service_p50_ms"),
    ("Service Latency `p95`", "service_p95_ms"),
    ("Service Latency `p99`", "service_p99_ms"),
    ("Service Latency `p99.9`", "service_p999_ms"),
    ("IETF RFC 5481 PDV `p50` (`lat - min`)", "rfc5481_pdv_p50_ms"),
    ("IETF RFC 5481 PDV `p99` (`lat - min`)", "rfc5481_pdv_p99_ms"),
    ("IETF RFC 5481 PDV `p99.9` (`lat - min`)", "rfc5481_pdv_p999_ms"),
    ("IETF RFC 3393 / RFC 5481 IPDV Mean (`|lat_i - lat_{i-1}|`)", "rfc8239_ipdv_mean_ms"),
    ("IETF RFC 3393 / RFC 5481 IPDV `p99` (`|lat_i - lat_{i-1}|`)", "rfc8239_ipdv_p99_ms"),
)


def _format_pct_delta(percent_delta: float | None) -> str:
    return "N/A" if percent_delta is None else f"{percent_delta:+.2f}%"


def _render_pillar1_rated_hooks(
    pillar3_report: dict[str, Any],
    core_label: str,
    md_safe: Callable[[Any], str],
) -> list[str]:
    pillar3_rated_programs = (pillar3_report.get("rated_on_prog_snapshot") or {}).get("programs", [])
    pillar3_rated_active_programs = [row for row in pillar3_rated_programs if row["delta_run_cnt"] > 0]
    if not pillar3_rated_active_programs:
        return []
    pillar3_snapshot = pillar3_report["rated_on_prog_snapshot"]
    lines = [
        (
            f"### 2.2 Per-Hook Runtime Cost — High-RPS Rated SLA Workload "
            f"(`{pillar3_report['rated_sla_rps']} RPS`, "
            f"`{pillar3_snapshot['wall_sec']:.2f}s`, Top 15 Hooks)"
        ),
        "",
        (
            f"| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | "
            f"CPU% ({core_label}) | CPU% (1-core) |"
        ),
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in pillar3_rated_active_programs[:15]:
        lines.append(
            f"| `{md_safe(row['name'])}` | `{md_safe(row['type'])}` | `{row['delta_run_cnt']:,}` | "
            f"`{row['delta_run_time_ns']:,}` | **`{row['avg_run_ns']:.1f}`** | "
            f"`{row['cpu_pct_all_cores']:.4f}%` | `{row['cpu_pct_single_core']:.4f}%` |"
        )
    lines.append("")
    return lines


def _render_pillar1_maps_table(
    pillar1_report: dict[str, Any],
    anchors: dict[str, str],
    ringbuf_label: str,
    md_safe: Callable[[Any], str],
) -> list[str]:
    total_map_mib = pillar1_report["total_map_bytes_memlock"] / 1048576
    lines = [
        (
            f"### 2.3 Kernel BPF Map Locked Memory Breakdown "
            f"(`bpftool -j map show`, `DRAFT-1` `{ringbuf_label}` RingBuf)"
        ),
        "",
        (
            f"[`BPF_RINGBUF_OUTPUT`]({anchors['common_rb']}) configured at "
            f"`{ringbuf_label}` (scaled down under "
            f"[`s_cgroup_low_headroom`]({anchors['daemon_rb']}); "
            f"total `{pillar1_report['map_count']}` maps = **`{total_map_mib:.2f} MiB`**)."
        ),
        "",
        (
            "| Kernel Map Name (`15`-char truncated) | Type | `max_entries` | "
            "`bytes_memlock` (B) | `bytes_memlock` (MiB) |"
        ),
        "| :--- | :--- | ---: | ---: | ---: |",
    ]
    for map_entry in pillar1_report["maps"]:
        lines.append(
            f"| `{md_safe(map_entry['name'])}` | `{md_safe(map_entry['type'])}` | "
            f"`{map_entry['max_entries']:,}` | `{map_entry['bytes_memlock']:,}` | "
            f"`{map_entry['bytes_memlock'] / 1048576:.3f}` |"
        )
    lines.extend(["", "---", ""])
    return lines


def render_pillar1_section(
    report: SlaReport,
    anchors: dict[str, str],
    render_context: dict[str, Any],
    md_safe: Callable[[Any], str],
) -> list[str]:
    env = report["environment"]
    pillar1_report = report["pillar1_bpf_profiling"]
    pillar3_report = report["pillar3_openloop_sla"]
    pillar1_prog_stats = pillar1_report["prog_stats"]
    pillar1_active_programs = [
        row for row in pillar1_prog_stats["programs"] if row["delta_run_cnt"] > 0
    ]
    core_label = render_context["core_label"]
    ringbuf_label = render_context["ringbuf_label"]
    lines = [
        "## 2. Pillar 1 — Linux Standard BPF Runtime, Memory & Verifier Profiling",
        "",
        (
            f"- **Collector**: [`run_pillar1_bpf_profiling`]({anchors['bench_p1']}) driving "
            f"`{md_safe(pillar1_report['target'])}` (`{render_context['pillar1_total_programs']}` loaded, "
            f"`{pillar1_prog_stats['active_progs']}` active, "
            f"`{pillar1_prog_stats['wall_sec']:.2f}s`, "
            f"`{pillar1_report['load_summary']['total_ok']}` requests, "
            f"`ringbuf_drops = {pillar1_report['ringbuf_drops']}`)."
        ),
        (
            f"- **Verifier & JIT Footprint**: `veristat_available={env['veristat_available']}`, "
            f"**`{pillar1_prog_stats['total_xlated_insns']:,}` total xlated BPF insns** "
            f"(`{pillar1_prog_stats['total_bytes_xlated']:,} B`), "
            f"**`{pillar1_prog_stats['total_bytes_jited']:,} B` {render_context['arch_label']} "
            f"JIT**, **`{pillar1_prog_stats['total_prog_bytes_memlock']:,} B` prog memlock**."
        ),
        "",
        (
            "### 2.1 Per-Hook Runtime Cost — Full 7-Layer `mock_server` Workload "
            "(Sorted by `Δrun_time_ns`)"
        ),
        "",
        (
            f"| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | "
            f"CPU% ({core_label}) | `xlated` Insns | `jited` (B) |"
        ),
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in pillar1_active_programs[:20]:
        lines.append(
            f"| `{md_safe(row['name'])}` | `{md_safe(row['type'])}` | `{row['delta_run_cnt']:,}` | "
            f"`{row['delta_run_time_ns']:,}` | **`{row['avg_run_ns']:.1f}`** | "
            f"`{row['cpu_pct_all_cores']:.4f}%` | `{row['xlated_insns']:,}` | "
            f"`{row['bytes_jited']:,}` |"
        )
    lines.append("")
    lines.extend(_render_pillar1_rated_hooks(pillar3_report, core_label, md_safe))
    lines.extend(_render_pillar1_maps_table(pillar1_report, anchors, ringbuf_label, md_safe))
    return lines


def render_pillar2_section(report: SlaReport, anchors: dict[str, str]) -> list[str]:
    pillar2_report = report["pillar2_kretprobe_nmissed"]
    pre_baseline = pillar2_report["pre_fix_observed_baseline"]
    lines = [
        (
            "## 3. Pillar 2 — High-Concurrency Blocking Socket "
            "`kretprobe` Instance Pool (`nmissed`) Audit"
        ),
        "",
        (
            f"- **Collector**: [`run_pillar2_kretprobe_nmissed_audit`]({anchors['bench_p2']}) — "
            f"pre-fix `{pre_baseline['concurrent_blocking_sockets']}` sockets missed "
            f"**`{pre_baseline['silent_missed_returns']}` returns** "
            f"(`maxactive={pre_baseline['default_maxactive']}`)."
        ),
        (
            f"- **Remediation**: [`kray_attach_kernel_program`]({anchors['sweeper_kret']}) "
            f"invoked from [`tracer_daemon.c`]({anchors['daemon_attach']}) registers tracefs "
            f"`kprobe_events` with explicit `r2048:`."
        ),
        "",
        "### 3.1 Post-Fix Empirical Verification (`kprobe_profile` + `bpftool` Entry/Return Parity)",
        "",
        (
            "| Concurrent Blocking Sockets | Configured `maxactive` | "
            "`kprobe_profile` `Δnmissed` (All 7 Probes) | "
            "`tcp_recvmsg` Entry / Return (`bpftool`) | "
            "`tcp_sendmsg` Entry / Return (`bpftool`) | "
            "Post-Exit `kprobe_events` Leftovers |"
        ),
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for run in pillar2_report["post_fix_runs"]:
        crosscheck_counts = run["bpftool_crosscheck"]
        lines.append(
            f"| **`{run['concurrent_blocking_sockets']}`** "
            f"(`{run['handled']}/{run['concurrent_blocking_sockets']}` OK) | "
            f"`r{run['configured_maxactive']}` | **`{run['total_delta_nmissed']}`** | "
            f"`{crosscheck_counts['kprobe__tcp_recvmsg_delta']}` / "
            f"`{crosscheck_counts['kretprobe__tcp_recvmsg_delta']}` "
            f"(diff `{crosscheck_counts['tcp_recvmsg_entry_ret_diff']}`) | "
            f"`{crosscheck_counts['kprobe__tcp_sendmsg_delta']}` / "
            f"`{crosscheck_counts['kretprobe__tcp_sendmsg_delta']}` "
            f"(diff `{crosscheck_counts['tcp_sendmsg_entry_ret_diff']}`) | "
            f"`{run['leftover_kprobe_events_after_exit']}` |"
        )
    lines.extend(["", "---", ""])
    return lines


def _render_pillar3_ababab_section(
    pillar3_report: dict[str, Any],
    core_label: str,
    md_safe: Callable[[Any], str],
) -> list[str]:
    pillar3_summary = pillar3_report["ababab_summary"]
    pillar3_deltas = pillar3_summary["deltas"]
    lines = [
        (
            f"### 4.2 6-Round Interleaved `ABABAB` Comparison at "
            f"`{pillar3_report['rated_sla_rps']:,} RPS` "
            f"(`OFF, ON, OFF, ON, OFF, ON`, Warmup Discarded)"
        ),
        "",
        (
            "| Metric (Open-Loop Coordinated Omission Corrected) | "
            "`OFF` Median (3 rounds) | `ON` Median (3 rounds) | "
            "`Δ` Absolute (ms) | `Δ` Relative (%) |"
        ),
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for label, key in _ABABAB_TABLE_ROWS:
        if key not in pillar3_deltas:
            continue
        delta = pillar3_deltas[key]
        lines.append(
            f"| {label} | `{pillar3_summary['off'][key]['median']:.3f}` | "
            f"`{pillar3_summary['on'][key]['median']:.3f}` | "
            f"**`{delta['delta_median_ms']:+.3f}`** | "
            f"`{_format_pct_delta(delta['delta_median_pct'])}` |"
        )
    lines.extend(
        [
            "",
            "#### Per-Round Raw `ABABAB` Telemetry",
            "",
            (
                f"| Round | Mode | Requests | Achieved RPS | `p50` (ms) | `p99` (ms) | "
                f"`p99.9` (ms) | RFC 5481 PDV `p99` (ms) | RFC 3393 IPDV `p99` (ms) | "
                f"BPF CPU% ({core_label}) | RingBuf Drops |"
            ),
            "| :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for round_row in pillar3_report["ababab_rounds"]:
        lines.append(
            f"| `R{md_safe(round_row['round'])}` | **`{md_safe(round_row['mode'])}`** | "
            f"`{round_row['total_ok']:,}` | `{round_row['achieved_rps']:,.1f}` | "
            f"`{round_row['intended_p50_ms']:.3f}` | `{round_row['intended_p99_ms']:.3f}` | "
            f"`{round_row['intended_p999_ms']:.3f}` | "
            f"`{round_row['rfc5481_pdv_p99_ms']:.3f}` | "
            f"`{round_row['rfc8239_ipdv_p99_ms']:.3f}` | "
            f"`{round_row['bpf_cpu_pct_all_cores']:.3f}%` | `{round_row['ringbuf_drops']}` |"
        )
    lines.extend(["", "---", ""])
    return lines


def render_pillar3_section(
    report: SlaReport,
    anchors: dict[str, str],
    render_context: dict[str, Any],
    md_safe: Callable[[Any], str],
) -> list[str]:
    pillar3_report = report["pillar3_openloop_sla"]
    core_label = render_context["core_label"]
    ringbuf_label = render_context["ringbuf_label"]
    lines = [
        (
            "## 4. Pillar 3 — Open-Loop (Coordinated Omission Corrected) "
            "Zero-Drop RPS & ABABAB `Δp99.9`"
        ),
        "",
        (
            f"- **Methodology ([`run_pillar3_openloop_sla`]({anchors['bench_p3']}))**: "
            f"Open-loop C pacer against [`drop_cnt_map`]({anchors['common_drop']})."
        ),
        "",
        (
            f"### 4.1 Stepped Open-Loop Zero-Drop RPS Sweep "
            f"(`{ringbuf_label}` RingBuf, All "
            f"{render_context['pillar3_total_programs']} BPF Hooks Attached)"
        ),
        "",
        (
            f"| Target RPS | Achieved RPS | `p50` (ms) | `p99` (ms) | `p99.9` (ms) | "
            f"RFC 5481 PDV `p99` (ms) | BPF CPU% ({core_label}) | BPF CPU% (1-core) | "
            f"`drop_cnt_map` | RSS (MiB) |"
        ),
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for tier in pillar3_report["sweep_tiers"]:
        lines.append(
            f"| `{tier['target_rps']:,}` | `{tier['achieved_rps']:,.1f}` | "
            f"`{tier['intended_p50_ms']:.3f}` | `{tier['intended_p99_ms']:.3f}` | "
            f"`{tier['intended_p999_ms']:.3f}` | `{tier['rfc5481_pdv_p99_ms']:.3f}` | "
            f"`{tier['bpf_cpu_pct_all_cores']:.3f}%` | "
            f"`{tier['bpf_cpu_pct_single_core']:.3f}%` | "
            f"**`{tier['ringbuf_drops']}`** | `{tier['daemon_vm_rss_kb'] / 1024:.2f}` |"
        )
    lines.extend(
        [
            "",
            (
                f"- **Maximum Zero-Drop RPS**: **`{pillar3_report['max_zero_drop_rps']:,} RPS`** "
                f"(`drop_cnt_map == 0`, `errors == 0`, `dropped_samples == 0`).  "
            ),
            (
                f"- **Rated SLA Tier Selected for ABABAB**: "
                f"**`{pillar3_report['rated_sla_rps']:,} RPS`**."
            ),
            "",
        ]
    )
    lines.extend(_render_pillar3_ababab_section(pillar3_report, core_label, md_safe))
    return lines


def render_footer_section(
    report: SlaReport,
    render_context: dict[str, Any],
    md_safe: Callable[[Any], str],
) -> list[str]:
    env = report["environment"]
    guard = report["sysctl_guard"]
    return [
        "## 5. Reproducibility, Cleanup Guarantee & Scope Boundaries",
        "",
        (
            f"1. **Reproduce on `{render_context['host_label']}` from macOS host**: "
            f"`kray bench --remote`"
        ),
        (
            f"2. **Kernel Hygiene Proof**: Pre-run "
            f"`kernel.bpf_stats_enabled = {md_safe(guard['pre_run_bpf_stats_enabled'])}` ➔ "
            f"restored post-run **`{md_safe(guard['post_run_bpf_stats_enabled'])}`**."
        ),
        (
            f"3. **Explicit Limits**: Measurements are captured on a "
            f"{render_context['ncpus']}-vCPU {render_context['arch_label']} host "
            f"(`{md_safe(env['kernel_release'])}`, loopback `XDP_FLAGS_SKB_MODE`)."
        ),
        "",
    ]
