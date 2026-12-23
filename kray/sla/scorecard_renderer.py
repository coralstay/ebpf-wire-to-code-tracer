# ---
# title: kray.sla.scorecard_renderer
# description: SLA 벤치마크 JSON 리포트를 순수 메모리 연산으로 결정론적 Markdown 성적표로 렌더링하는 모듈
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 scorecard_renderer.py는 '54 progs', '4-core', '4 MiB', '4-vCPU ARM64 VM', 사전 수정
#   누락치(54 missed / maxactive=10), 그리고 memlock > 256 MiB에서도 무조건 '| PASS |'를 하드코딩했고,
#   렌더링마다 로컬 파일 5개를 동기 읽기해 머신 종속 file:///Users/... 경로를 박아 넣었다.
#   또한 리포트 보간 필드의 Markdown 표/링크 메타문자(\r,\n,|,`,[,],(,))와 base_url/anchors의
#   비허용 스킴(javascript: 등) 주입(CWE-79/CWE-116, RFC 3986 §3.1)을 근본 차단한다.
#   참고: OWASP ASVS v5.0 V5.3.2, MITRE CWE-79/CWE-116, RFC 3986 §3.1, 굳코드 배드코드,
#   엔터프라이즈 애플리케이션 아키텍처 패턴(Separated Presentation), The Hard Parts, ISO/IEC/IEEE 42010.
# [동작] 입력: SlaReport dict 및 선택적 anchors/base_url → 처리: RFC 3986 §3.1 스킴 검증('',http,https)
#   및 Markdown 메타문자 정제 후 디스크 I/O 없이 PASS/WARN/FAIL 판정 동적 계산 → 출력: 결정론적 Markdown.
# [확인] test_unit_transport_and_sla.py, test_property_and_regression.py, test_advanced_quality.py 통과.
# [한계] 리포트 최상위 키(environment, pillar1_*, pillar2_*, pillar3_*, sysctl_guard) 존재를 전제한다.

"""Pure, zero-I/O Markdown scorecard renderer for SLA benchmark reports."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from kray.abi.constants import ROOT_DIR
from kray.sla.openloop_stats import SlaReport

__all__ = [
    "CANONICAL_REPO_ROOT",
    "DEFAULT_JSON_REL",
    "DEFAULT_MD_REL",
    "build_default_anchors",
    "render_markdown_scorecard",
]

CANONICAL_REPO_ROOT = str(ROOT_DIR)
DEFAULT_JSON_REL = "docs/audit_and_verification/bpf_sla_benchmark_report.json"
DEFAULT_MD_REL = (
    "docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md"
)
_MEMLOCK_TARGET_MIB = 256.0

_DEFAULT_ANCHOR_PATHS: dict[str, str] = {
    "daemon_rb": "daemon/tracer_daemon.c",
    "daemon_attach": "daemon/tracer_daemon.c",
    "sweeper_kret": "daemon/daemon_sweeper.h",
    "common_rb": "progs/kray_common.h",
    "common_drop": "progs/kray_common.h",
    "bench_p1": "kray/sla/pillars.py",
    "bench_p2": "kray/sla/pillars.py",
    "bench_p3": "kray/sla/pillars.py",
    "harness": "kray/sla/runner.py",
    "adr": "docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md",
    "json": DEFAULT_JSON_REL,
}

_ABABAB_TABLE_ROWS: tuple[tuple[str, str], ...] = (
    ("Intended Latency `p50`", "intended_p50_ms"),
    ("Intended Latency `p95`", "intended_p95_ms"),
    ("Intended Latency `p99`", "intended_p99_ms"),
    ("Intended Latency `p99.9`", "intended_p999_ms"),
    ("Service Latency `p50`", "service_p50_ms"),
    ("Service Latency `p99`", "service_p99_ms"),
    ("Service Latency `p99.9`", "service_p999_ms"),
    ("IETF RFC 5481 PDV `p50` (`lat - min`)", "rfc5481_pdv_p50_ms"),
    ("IETF RFC 5481 PDV `p99` (`lat - min`)", "rfc5481_pdv_p99_ms"),
    ("IETF RFC 5481 PDV `p99.9` (`lat - min`)", "rfc5481_pdv_p999_ms"),
    ("IETF RFC 3393 / RFC 5481 IPDV Mean (`|lat_i - lat_{i-1}|`)", "rfc8239_ipdv_mean_ms"),
    ("IETF RFC 3393 / RFC 5481 IPDV `p99` (`|lat_i - lat_{i-1}|`)", "rfc8239_ipdv_p99_ms"),
)


_MD_META_TABLE = str.maketrans({"|": "/", "`": "'", "[": "{", "]": "}", "(": "{", ")": "}"})
_ALLOWED_LINK_SCHEMES = frozenset({"", "http", "https"})


def _md_safe(value: Any) -> str:
    """Sanitize interpolated report fields against Markdown table/link/newline forgery."""
    raw = str(value)
    cleaned = "".join(" " if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in raw)
    return cleaned.translate(_MD_META_TABLE)


def _validate_link_url(raw_url: str, *, field_name: str) -> str:
    if not isinstance(raw_url, str):
        raise TypeError(f"{field_name} must be a string")
    cleaned = raw_url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() or ch in ("(", ")", "<", ">", '"', "'") for ch in cleaned):
        raise ValueError(f"Unsafe characters in {field_name}: {raw_url!r}")
    scheme = urlsplit(cleaned).scheme.lower()
    if scheme not in _ALLOWED_LINK_SCHEMES:
        raise ValueError(f"Disallowed URL scheme in {field_name}: {scheme!r}")
    return cleaned


def build_default_anchors(base_url: str = "") -> dict[str, str]:
    """Build portable relative or validated base_url-prefixed link anchors without disk I/O."""  # ---- 1
    cleaned_base = _validate_link_url(base_url, field_name="base_url").rstrip("/")
    if not cleaned_base:
        return dict(_DEFAULT_ANCHOR_PATHS)
    return {key: f"{cleaned_base}/{rel_path}" for key, rel_path in _DEFAULT_ANCHOR_PATHS.items()}


def _format_pct_delta(percent_delta: float | None) -> str:
    return "N/A" if percent_delta is None else f"{percent_delta:+.2f}%"


def _format_ringbuf_label(ringbuf: dict[str, Any]) -> str:
    max_entries_bytes = int(ringbuf.get("max_entries_bytes", 0))
    if max_entries_bytes <= 0:
        return "0 MiB"
    mib = max_entries_bytes / 1_048_576.0
    if abs(mib - round(mib)) < 1e-6:
        return f"{round(mib)} MiB"
    return f"{mib:.2f} MiB"


def _format_arch_label(raw_arch: str) -> str:
    lowered = str(raw_arch).lower()
    if lowered in ("aarch64", "arm64"):
        return "ARM64"
    return str(raw_arch)


def _derive_report_context(report: SlaReport) -> dict[str, Any]:
    env = report["environment"]
    pillar1_report = report["pillar1_bpf_profiling"]
    pillar3_report = report["pillar3_openloop_sla"]
    pillar1_prog_stats = pillar1_report["prog_stats"]
    pillar3_snapshot = pillar3_report.get("rated_on_prog_snapshot") or {}
    ncpus = int(env.get("ncpus", pillar1_prog_stats.get("ncpus", 1)))
    pillar1_total_programs = int(pillar1_prog_stats["total_progs"])
    pillar3_total_programs = int(pillar3_snapshot.get("total_progs", pillar1_total_programs))
    return {
        "ncpus": ncpus,
        "core_label": f"{ncpus}-core",
        "arch_label": _md_safe(_format_arch_label(str(env.get("arch", "unknown")))),
        "host_label": _md_safe(env.get("hostname", "target")),
        "pillar1_total_programs": pillar1_total_programs,
        "pillar3_total_programs": pillar3_total_programs,
        "ringbuf_label": _format_ringbuf_label(pillar1_report.get("ringbuf") or {}),
    }


def _extract_pillar2_verdict_fields(
    pillar2_report: dict[str, Any],
) -> tuple[dict[str, Any], int, int]:
    pre_baseline = pillar2_report.get("pre_fix_observed_baseline") or {}
    pillar2_runs = pillar2_report.get("post_fix_runs") or []
    pillar2_max_run = (
        pillar2_runs[-1]
        if pillar2_runs
        else {
            "concurrent_blocking_sockets": 0,
            "configured_maxactive": 0,
            "total_delta_nmissed": 0,
            "bpftool_crosscheck": {"kretprobe__tcp_recvmsg_delta": 0},
            "leftover_kprobe_events_after_exit": 0,
        }
    )
    return (
        pillar2_max_run,
        int(pre_baseline.get("silent_missed_returns", 0)),
        int(pre_baseline.get("default_maxactive", 0)),
    )


def _format_ababab_display_status(
    has_valid_ababab: bool,
    pillar3_summary: dict[str, Any],
) -> str:
    if not has_valid_ababab:
        return "FAIL"
    service_p999_delta_pct = float(
        pillar3_summary.get("deltas", {}).get("service_p999_ms", {}).get("delta_median_pct", 0.0)
    )
    if service_p999_delta_pct >= 20.0:
        return "MEASURED (Overhead Warning)"
    return "PASS"


def _compute_executive_verdicts(report: SlaReport) -> dict[str, Any]:
    pillar1_report = report["pillar1_bpf_profiling"]
    pillar2_report = report["pillar2_kretprobe_nmissed"]
    pillar3_report = report["pillar3_openloop_sla"]
    guard = report["sysctl_guard"]
    pillar3_summary = pillar3_report["ababab_summary"]
    pillar2_max_run, pre_missed, pre_maxactive = _extract_pillar2_verdict_fields(pillar2_report)
    memlock_mib = float(pillar1_report["total_bpf_memlock_mib"])
    daemon_rss_mib = float(pillar1_report["daemon_mem"]["vm_rss_kb"]) / 1024.0
    has_valid_ababab = all(
        (
            int(pillar3_summary.get("total_on_requests", 0)) > 0,
            int(pillar3_summary.get("on_total_errors", 0)) == 0,
            int(pillar3_summary.get("on_total_dropped_samples", 0)) == 0,
        )
    )
    pre_stats = guard.get("pre_run_bpf_stats_enabled", 0)
    post_stats = guard["post_run_bpf_stats_enabled"]
    hygiene_ok = (
        (post_stats == 0 or post_stats == pre_stats)
        and pillar2_max_run["leftover_kprobe_events_after_exit"] == 0
    )
    pillar1_cpu_all = pillar1_report["prog_stats"]["total_bpf_cpu_pct_all_cores"]
    ababab_display_status = _format_ababab_display_status(has_valid_ababab, pillar3_summary)
    return {
        "pillar2_max_run": pillar2_max_run,
        "pre_missed": pre_missed,
        "pre_maxactive": pre_maxactive,
        "memlock_mib": memlock_mib,
        "memlock_status": "PASS" if memlock_mib < _MEMLOCK_TARGET_MIB else "FAIL",  # ---- 2
        "daemon_rss_mib": daemon_rss_mib,
        "daemon_mem_status": "PASS" if daemon_rss_mib < _MEMLOCK_TARGET_MIB else "WARN",
        "ababab_status": "PASS" if has_valid_ababab else "FAIL",
        "ababab_display_status": ababab_display_status,
        "hygiene_status": "PASS" if hygiene_ok else "FAIL",
        "pillar3_cpu_status": "PASS" if pillar3_summary["sla_bpf_cpu_under_3pct"] else "WARN",
        "pillar1_cpu_status": "PASS" if pillar1_cpu_all < 3.0 else "WARN",
        "pillar2_status": "PASS" if pillar2_report["all_zero_nmissed"] else "FAIL",
        "zero_drop_status": "PASS" if pillar3_summary["sla_zero_drop"] else "FAIL",
    }


def _render_executive_cpu_mem_rows(
    report: SlaReport,
    render_context: dict[str, Any],
    verdicts: dict[str, Any],
) -> list[str]:
    pillar1_report = report["pillar1_bpf_profiling"]
    pillar3_report = report["pillar3_openloop_sla"]
    pillar1_prog_stats = pillar1_report["prog_stats"]
    pillar3_summary = pillar3_report["ababab_summary"]
    core_label = render_context["core_label"]
    ringbuf_label = render_context["ringbuf_label"]
    total_map_mib = pillar1_report["total_map_bytes_memlock"] / 1048576
    total_prog_mib = pillar1_prog_stats["total_prog_bytes_memlock"] / 1048576
    ringbuf_mib = pillar1_report["ringbuf"]["bytes_memlock"] / 1048576
    return [
        (
            f"| **BPF Runtime CPU (Rated SLA)** | `kernel.bpf_stats_enabled=1` "
            f"(`{render_context['pillar3_total_programs']}` progs @ "
            f"`{pillar3_report['rated_sla_rps']} RPS`) | `< 3.0%` | "
            f"**`{pillar3_summary['on_bpf_cpu_pct_all_cores_mean']:.3f}%`** ({core_label} total) / "
            f"`{pillar3_summary['on_bpf_cpu_pct_single_core_mean']:.3f}%` (1-core equiv.) | "
            f"{verdicts['pillar3_cpu_status']} |"
        ),
        (
            f"| **BPF Runtime CPU (Full 7L `mock_server`)** | `kernel.bpf_stats_enabled=1` "
            f"(`{render_context['pillar1_total_programs']}` progs @ "
            f"`{pillar1_report['load_summary']['achieved_rps']:.1f} RPS`) | `< 3.0%` | "
            f"**`{pillar1_prog_stats['total_bpf_cpu_pct_all_cores']:.3f}%`** "
            f"({core_label} total) / "
            f"`{pillar1_prog_stats['total_bpf_cpu_pct_single_core']:.3f}%` (1-core equiv.) | "
            f"{verdicts['pillar1_cpu_status']} |"
        ),
        (
            f"| **Kernel Locked Memory (`bytes_memlock`)** | `bpftool -j map show` + `prog show` "
            f"(`{ringbuf_label}` RingBuf) | `<< 256 MiB` | "
            f"**`{verdicts['memlock_mib']:.2f} MiB`** (`{pillar1_report['map_count']}` maps "
            f"`{total_map_mib:.2f} MiB` + `{render_context['pillar1_total_programs']}` progs "
            f"`{total_prog_mib:.2f} MiB`; RingBuf `{ringbuf_mib:.2f} MiB`) | "
            f"{verdicts['memlock_status']} |"
        ),
        (
            f"| **Daemon Userspace Memory** | `/proc/<pid>/status` (`VmRSS` / `VmSize`) | "
            f"Low footprint | **`{verdicts['daemon_rss_mib']:.2f} MiB` RSS** "
            f"(`{pillar1_report['daemon_mem']['vm_rss_kb']} kB` RSS / "
            f"`{pillar1_report['daemon_mem']['vm_size_kb']} kB` VmSize) | "
            f"{verdicts['daemon_mem_status']} |"
        ),
    ]


def _render_executive_sla_rows(
    report: SlaReport,
    anchors: dict[str, str],
    render_context: dict[str, Any],
    verdicts: dict[str, Any],
) -> list[str]:
    pillar3_report = report["pillar3_openloop_sla"]
    guard = report["sysctl_guard"]
    pillar3_summary = pillar3_report["ababab_summary"]
    pillar3_deltas = pillar3_summary["deltas"]
    pillar2_max_run = verdicts["pillar2_max_run"]
    ringbuf_label = render_context["ringbuf_label"]
    p999_delta = pillar3_deltas["intended_p999_ms"]
    pdv99_delta = pillar3_deltas["rfc5481_pdv_p99_ms"]
    return [
        (
            f"| **`kretprobe` Pool Exhaustion (`nmissed`)** | "
            f"`{pillar2_max_run['concurrent_blocking_sockets']}` concurrent blocking "
            f"`tcp_recvmsg` sockets | `nmissed == 0` | Before fix: "
            f"**`{verdicts['pre_missed']}` missed** (`maxactive={verdicts['pre_maxactive']}`); "
            f"After [`kray_attach_kernel_program`]({anchors['sweeper_kret']}) "
            f"(`r{pillar2_max_run['configured_maxactive']}`): "
            f"**`{pillar2_max_run['total_delta_nmissed']}` missed** "
            f"(`entry==ret=={pillar2_max_run['bpftool_crosscheck']['kretprobe__tcp_recvmsg_delta']}`)"
            f" | {verdicts['pillar2_status']} |"
        ),
        (
            f"| **Open-Loop Zero-Drop RPS Ceiling** | `drop_cnt_map[0] == 0` "
            f"(`{ringbuf_label}` RingBuf) | Empirical max | "
            f"**`{pillar3_report['max_zero_drop_rps']} RPS`** max zero-drop "
            f"(Rated SLA tier: **`{pillar3_report['rated_sla_rps']} RPS`**, "
            f"ABABAB drops: **`{pillar3_summary['on_total_ringbuf_drops']}`**) | "
            f"{verdicts['zero_drop_status']} |"
        ),
        (
            f"| **ABABAB Tail Latency (`Δp99.9`)** | Open-Loop Coordinated Omission Corrected "
            f"(`6` rounds) | Measured | Intended OFF `{pillar3_summary['off']['intended_p999_ms']['median']:.3f} ms` "
            f"➔ ON `{pillar3_summary['on']['intended_p999_ms']['median']:.3f} ms` "
            f"(**`{p999_delta['delta_median_ms']:+.3f} ms`**, "
            f"`{_format_pct_delta(p999_delta['delta_median_pct'])}`); "
            f"Service `p99.9` `{_format_pct_delta(float(pillar3_summary['deltas'].get('service_p999_ms', {}).get('delta_median_pct', 0.0)))}` | "
            f"{verdicts.get('ababab_display_status', verdicts['ababab_status'])} |"
        ),
        (
            f"| **IETF RFC 5481 PDV (`p99` / `p99.9`)** | `latency_i - min(latency)` "
            f"(ABABAB median) | Measured | `p99`: "
            f"`{pillar3_summary['off']['rfc5481_pdv_p99_ms']['median']:.3f}` ➔ "
            f"`{pillar3_summary['on']['rfc5481_pdv_p99_ms']['median']:.3f} ms` "
            f"(`{pdv99_delta['delta_median_ms']:+.3f} ms`); `p99.9`: "
            f"`{pillar3_summary['off']['rfc5481_pdv_p999_ms']['median']:.3f}` ➔ "
            f"`{pillar3_summary['on']['rfc5481_pdv_p999_ms']['median']:.3f} ms` | "
            f"{verdicts.get('ababab_display_status', verdicts['ababab_status'])} |"
        ),
        (
            f"| **Post-Run Kernel Hygiene** | `sysctl -n kernel.bpf_stats_enabled` & "
            f"`kprobe_events` | `0` & empty | "
            f"`kernel.bpf_stats_enabled = {_md_safe(guard['post_run_bpf_stats_enabled'])}`, "
            f"leftover `kprobe_events = {pillar2_max_run['leftover_kprobe_events_after_exit']}` | "
            f"{verdicts['hygiene_status']} |"
        ),
    ]


def _render_executive_section(
    report: SlaReport,
    anchors: dict[str, str],
    render_context: dict[str, Any],
) -> list[str]:
    env = report["environment"]
    verdicts = _compute_executive_verdicts(report)
    header_lines = [
        "# Linux Standard BPF Profiling & Open-Loop Zero-Drop SLA Benchmark Scorecard (`DRAFT-2`)",
        "",
        f"> **Measured Timestamp (UTC)**: `{_md_safe(env['timestamp_utc'])}`  ",
        (
            f"> **Target Real Kernel**: `{_md_safe(env['kernel_release'])}` (`{_md_safe(env['arch'])}`, "
            f"`{render_context['ncpus']} vCPU`, `{_md_safe(env['mem_total_gib'])} GiB RAM`, "
            f"`bpf_jit_enable={_md_safe(env['bpf_jit_enable'])}`)  "
        ),
        (
            f"> **Toolchain**: `{_md_safe(env['bpftool_version'])}` (`{_md_safe(env['libbpf_version'])}`), "
            f"`{_md_safe(env['clang_version'])}`, `Python {_md_safe(env['python_version'])}`  "
        ),
        (
            f"> **Reproducible Harness**: [runner.py]({anchors['harness']}) (`kray bench`) | "
            f"**Raw JSON**: [bpf_sla_benchmark_report.json]({anchors['json']}) | "
            f"**ADR**: [04_adr_track_c_always_on_roadmap_and_boundaries.md]({anchors['adr']})"
        ),
        "",
        "---",
        "",
        "## 1. Executive SLA Verdict (실커널 판정 요약)",
        "",
        (
            f"| SLA Dimension | Standard / Metric | Target / Gate | "
            f"Measured Result (`{render_context['host_label']}`) | Status |"
        ),
        "| :--- | :--- | :---: | :--- | :---: |",
    ]
    return [
        *header_lines,
        *_render_executive_cpu_mem_rows(report, render_context, verdicts),
        *_render_executive_sla_rows(report, anchors, render_context, verdicts),
        "",
        "---",
        "",
    ]


def _render_pillar1_rated_hooks(
    pillar3_report: dict[str, Any],
    core_label: str,
) -> list[str]:
    pillar3_rated_programs = (
        pillar3_report.get("rated_on_prog_snapshot") or {}
    ).get("programs", [])
    pillar3_rated_active_programs = [
        row for row in pillar3_rated_programs if row["delta_run_cnt"] > 0
    ]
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
            f"| `{_md_safe(row['name'])}` | `{_md_safe(row['type'])}` | `{row['delta_run_cnt']:,}` | "
            f"`{row['delta_run_time_ns']:,}` | **`{row['avg_run_ns']:.1f}`** | "
            f"`{row['cpu_pct_all_cores']:.4f}%` | `{row['cpu_pct_single_core']:.4f}%` |"
        )
    lines.append("")
    return lines


def _render_pillar1_maps_table(
    pillar1_report: dict[str, Any],
    anchors: dict[str, str],
    ringbuf_label: str,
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
            f"| `{_md_safe(map_entry['name'])}` | `{_md_safe(map_entry['type'])}` | "
            f"`{map_entry['max_entries']:,}` | `{map_entry['bytes_memlock']:,}` | "
            f"`{map_entry['bytes_memlock'] / 1048576:.3f}` |"
        )
    lines.extend(["", "---", ""])
    return lines


def _render_pillar1_section(
    report: SlaReport,
    anchors: dict[str, str],
    render_context: dict[str, Any],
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
            f"`{_md_safe(pillar1_report['target'])}` (`{render_context['pillar1_total_programs']}` loaded, "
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
            f"| `{_md_safe(row['name'])}` | `{_md_safe(row['type'])}` | `{row['delta_run_cnt']:,}` | "
            f"`{row['delta_run_time_ns']:,}` | **`{row['avg_run_ns']:.1f}`** | "
            f"`{row['cpu_pct_all_cores']:.4f}%` | `{row['xlated_insns']:,}` | "
            f"`{row['bytes_jited']:,}` |"
        )
    lines.append("")
    lines.extend(_render_pillar1_rated_hooks(pillar3_report, core_label))
    lines.extend(_render_pillar1_maps_table(pillar1_report, anchors, ringbuf_label))
    return lines


def _render_pillar2_section(
    report: SlaReport,
    anchors: dict[str, str],
) -> list[str]:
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
            f"| `R{_md_safe(round_row['round'])}` | **`{_md_safe(round_row['mode'])}`** | "
            f"`{round_row['total_ok']:,}` | `{round_row['achieved_rps']:,.1f}` | "
            f"`{round_row['intended_p50_ms']:.3f}` | `{round_row['intended_p99_ms']:.3f}` | "
            f"`{round_row['intended_p999_ms']:.3f}` | "
            f"`{round_row['rfc5481_pdv_p99_ms']:.3f}` | "
            f"`{round_row['rfc8239_ipdv_p99_ms']:.3f}` | "
            f"`{round_row['bpf_cpu_pct_all_cores']:.3f}%` | `{round_row['ringbuf_drops']}` |"
        )
    lines.extend(["", "---", ""])
    return lines


def _render_pillar3_section(
    report: SlaReport,
    anchors: dict[str, str],
    render_context: dict[str, Any],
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
    lines.extend(_render_pillar3_ababab_section(pillar3_report, core_label))
    return lines


def _render_footer_section(report: SlaReport, render_context: dict[str, Any]) -> list[str]:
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
            f"`kernel.bpf_stats_enabled = {_md_safe(guard['pre_run_bpf_stats_enabled'])}` ➔ "
            f"restored post-run **`{_md_safe(guard['post_run_bpf_stats_enabled'])}`**."
        ),
        (
            f"3. **Explicit Limits**: Measurements are captured on a "
            f"{render_context['ncpus']}-vCPU {render_context['arch_label']} host "
            f"(`{_md_safe(env['kernel_release'])}`, loopback `XDP_FLAGS_SKB_MODE`)."
        ),
        "",
    ]


def render_markdown_scorecard(
    report: SlaReport,
    *,
    anchors: dict[str, str] | None = None,
    base_url: str = "",
) -> str:
    """Generate the deterministic Markdown SLA scorecard purely from report data."""
    resolved_anchors = build_default_anchors(base_url)
    if anchors is not None:
        for key, raw_anchor in anchors.items():
            resolved_anchors[key] = _validate_link_url(raw_anchor, field_name=f"anchors[{key!r}]")
    render_context = _derive_report_context(report)
    lines: list[str] = []
    lines.extend(_render_executive_section(report, resolved_anchors, render_context))
    lines.extend(_render_pillar1_section(report, resolved_anchors, render_context))
    lines.extend(_render_pillar2_section(report, resolved_anchors))
    lines.extend(_render_pillar3_section(report, resolved_anchors, render_context))
    lines.extend(_render_footer_section(report, render_context))
    return "\n".join(lines)


# ======== 노트 ========
# 1 순수 프레젠테이션 앵커 주입(디스크 읽기·머신 절대경로 제거)
#   설명: 렌더러 내부에서 로컬 저장소 소스를 동기 읽기해 file:///Users/... 경로를 박아 넣던 부작용을
#   제거하고 상대 경로 또는 호출자 주입 anchors/base_url을 사용한다.
#   관련: kray/sla/runner.py, kray_sla_benchmark.py, backlog/drafts/draft-2, test_property_and_regression.py
#   개념: 엔터프라이즈 애플리케이션 아키텍처 패턴(Separated Presentation), ISO/IEC/IEEE 42010
# 2 리포트 데이터 기반 동적 판정 및 환경 메트릭 계산
#   설명: 하드코딩된 '54 progs', '4-core', '4 MiB', '4-vCPU ARM64 VM', 무조건 '| PASS |'를 제거하고
#   report에서 계산된 ncpus·total_progs·ringbuf·memlock(<256 MiB)·ABABAB 유효성으로 판정한다.
#   관련: kray/sla/openloop_stats.py, kray/sla/pillars.py, test_advanced_quality.py
#   개념: 소프트웨어 아키텍처 The Hard Parts(Connascence of Meaning)
