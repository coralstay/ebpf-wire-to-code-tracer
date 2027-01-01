# ---
# title: kray.sla.pillars
# description: SLA 벤치마크 3대 필러(ManagedSubprocess 수명관리·dropped_samples 전파·OpenLoopSlaConfig 직수용)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 pillars.py는 (1) C 생성기가 방출한 dropped_samples를 버려 EC-26 샘플 유실 시에도
#   zero_drop=True를 반환했고, (2) 공개 OpenLoopSlaConfig를 인자로 받지 않고 원시 7파라미터를
#   받았으며, (3) 수동 try/finally: stop_process(...) 4곳을 반복하면서 ManagedSubprocess를
#   사용하지 않았다. 리팩터링 2판(Introduce Parameter Object, Remove Middle Man) 및
#   Code Complete 2(리소스 수명관리)에 따라 전면 개선한다.
#   참고 표준: Linux Documentation/trace/kprobetrace.rst(kprobe_events r2048·kprobe_profile nmissed),
#   Linux bpf(2)(kernel.bpf_stats_enabled), bpftool-prog(8), RFC 5481(PDV), RFC 3393(IPDV).
# [동작] 입력: OpenLoopSlaConfig 또는 하네스 경로/동시성 목록 → 처리: ManagedSubprocess 컨텍스트
#   기반 데몬·서버 안전 기동/종료, bpf_stats_enabled·kprobe_profile·Open-Loop ABABAB 측정 및
#   dropped_samples==0 검증 → 출력: Pillar 1/2/3 리포트 dict.
# [확인] test_advanced_quality.py(EC-26 dropped_samples 전파·OpenLoopSlaConfig·ManagedSubprocess) 통과.
# [한계] 실제 Linux BPF 부착 실행은 Rocky Linux 9.8 타깃 호스트에서 수행한다.

"""Three SLA benchmark pillars using ManagedSubprocess, typed sweep tiers, and OpenLoopSlaConfig."""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kray.abi.constants import ROOT_DIR
from kray.sla.harness_runner import run_openloop, wait_for_daemon_ready, wait_for_port
from kray.sla.kernel_introspect import (
    bpftool_json,
    clear_pinned_cfg,
    detect_tracefs_root,
    find_daemon_pid,
    parse_kprobe_events,
    parse_kprobe_profile,
    read_drop_cnt_map,
    read_proc_mem,
    run_cmd,
    snapshot_kray_maps,
    snapshot_kray_progs,
)
from kray.sla.openloop_stats import (
    OpenLoopGenResult,
    SweepTierResult,
    compute_prog_deltas,
    select_sla_tiers,
    summarize_ababab_rounds,
)
from kray.transport.process_runner import ManagedSubprocess, sudo_prefix

__all__ = [
    "OpenLoopSlaConfig",
    "run_pillar1_bpf_profiling",
    "run_pillar2_kretprobe_nmissed_audit",
    "run_pillar3_openloop_sla",
]


@dataclass(frozen=True)
class OpenLoopSlaConfig:
    """Parameter Object for Pillar 3 Open-Loop SLA sweep and ABABAB rounds."""

    srv_bin: Path
    gen_bin: Path
    ncpus: int
    tiers: tuple[int, ...]
    sweep_duration_sec: float
    ababab_duration_sec: float
    conns: int = 8


def _daemon_managed(argv: list[str]) -> ManagedSubprocess:
    return ManagedSubprocess(
        argv,
        use_sudo=True,
        timeout_sec=12.0,
        cwd=str(ROOT_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )


def _require_daemon_process(daemon_process: ManagedSubprocess) -> subprocess.Popen[Any]:
    proc = daemon_process.process
    if proc is None:
        raise RuntimeError("Managed tracer_daemon subprocess failed to initialize")
    return proc


def _summarize_bpf_maps(
    kray_maps: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, dict[str, Any]]:
    map_rows: list[dict[str, Any]] = []
    total_map_memlock = 0
    ringbuf_info: dict[str, Any] = {
        "name": "__bpf_rb_events",
        "max_entries_bytes": 0,
        "bytes_memlock": 0,
    }
    for item in sorted(kray_maps, key=lambda entry: int(entry.get("bytes_memlock", 0)), reverse=True):
        bytes_memlock = int(item.get("bytes_memlock", 0))
        total_map_memlock += bytes_memlock
        row = {
            "id": int(item["id"]),
            "name": item.get("name", ""),
            "type": item.get("type", ""),
            "max_entries": int(item.get("max_entries", 0)),
            "bytes_memlock": bytes_memlock,
        }
        map_rows.append(row)
        if item.get("type") == "ringbuf" and (
            row["name"] == "__bpf_rb_events" or ringbuf_info["max_entries_bytes"] == 0
        ):
            ringbuf_info = {
                "name": row["name"],
                "max_entries_bytes": row["max_entries"],
                "bytes_memlock": bytes_memlock,
            }
    return map_rows, total_map_memlock, ringbuf_info


def run_pillar1_bpf_profiling(generator_binary: Path, ncpus: int) -> dict[str, Any]:
    """Pillar 1: Full 7-layer L2-L7 BPF runtime, memory & verifier profiling."""
    port = 18081
    mock_server_binary = ROOT_DIR / "mock_server"
    daemon_binary = ROOT_DIR / "tracer_daemon"
    if not mock_server_binary.exists() or not daemon_binary.exists():
        raise RuntimeError("Missing compiled mock_server or tracer_daemon; run 'make all' first")

    print(
        "[Pillar 1] Starting full 7-layer BPF profiling (mock_server --fast-storage)...",
        flush=True,
    )
    server_process = ManagedSubprocess(
        [str(mock_server_binary), "--port", str(port), "--fast-storage"],
        use_sudo=False,
        timeout_sec=12.0,
        cwd=str(ROOT_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    daemon_process = _daemon_managed(
        [
            *sudo_prefix(), str(daemon_binary), "-p", str(port), "-i", "lo",
            "-b", str(mock_server_binary), "-s", "execute_storage_query", "-j", "-d", "45",
        ]
    )
    with server_process:
        wait_for_port(port)
        clear_pinned_cfg()
        before_progs = {int(item["id"]) for item in bpftool_json("prog", "show")}
        with daemon_process:
            daemon_proc = _require_daemon_process(daemon_process)
            daemon_process.inner_pid = find_daemon_pid(
                wait_for_daemon_ready(daemon_proc, before_progs)
            )
            return _measure_pillar1_window(
                generator_binary, port, ncpus, before_progs, daemon_process.inner_pid
            )


def _measure_pillar1_window(
    generator_binary: Path,
    port: int,
    ncpus: int,
    before_progs: set[int],
    daemon_pid: int | None,
) -> dict[str, Any]:
    run_openloop(
        generator_binary, port, rps=100.0, duration_sec=1.0, conns=4,
        path="/compute?input=normal", close_per_req=True,
    )
    progs_before = snapshot_kray_progs(before_progs, daemon_pid)
    drops_before = read_drop_cnt_map(snapshot_kray_maps(progs_before))
    start_ns = time.monotonic_ns()
    load_result = run_openloop(
        generator_binary, port, rps=150.0, duration_sec=5.0, conns=4,
        path="/compute?input=normal", close_per_req=True,
    )
    end_ns = time.monotonic_ns()
    progs_after = snapshot_kray_progs(before_progs, daemon_pid)
    kray_maps = snapshot_kray_maps(progs_after)
    drops_after = read_drop_cnt_map(kray_maps)
    daemon_memory = read_proc_mem(daemon_pid)
    prog_stats = compute_prog_deltas(progs_before, progs_after, end_ns - start_ns, ncpus)
    map_rows, total_map_memlock, ringbuf_info = _summarize_bpf_maps(kray_maps)
    veristat_output = _run_veristat_if_available()
    total_bpf_memlock = total_map_memlock + prog_stats["total_prog_bytes_memlock"]
    return {
        "target": "mock_server --fast-storage (/compute?input=normal, Connection: close)",
        "load_summary": load_result,
        "ringbuf_drops": drops_after - drops_before,
        "prog_stats": prog_stats,
        "maps": map_rows,
        "map_count": len(map_rows),
        "total_map_bytes_memlock": total_map_memlock,
        "total_bpf_bytes_memlock": total_bpf_memlock,
        "total_bpf_memlock_mib": round(total_bpf_memlock / (1024 * 1024), 2),
        "ringbuf": ringbuf_info,
        "daemon_pid": daemon_pid,
        "daemon_mem": daemon_memory,
        "veristat_output": veristat_output,
    }


def _run_veristat_if_available() -> str | None:
    if not shutil.which("veristat"):
        return None
    obj_files = sorted(str(path) for path in (ROOT_DIR / "progs").glob("tracer_*.bpf.o"))
    return run_cmd(["veristat", *obj_files], check=False) if obj_files else None


def _close_sockets_quietly(sockets: list[socket.socket]) -> None:
    for sock in sockets:
        try:
            sock.close()
        except OSError:
            pass


def _drive_blocking_sockets(port: int, connection_count: int) -> int:
    """Open connection_count blocking sockets concurrently with bounded timeouts & barrier abort (EC-27)."""
    clients: list[socket.socket] = []
    threads: list[threading.Thread] = []
    barrier = threading.Barrier(connection_count + 1)
    done_lock = threading.Lock()
    handled = [0]

    def _server_worker(conn: socket.socket) -> None:
        try:
            conn.settimeout(10.0)
            barrier.wait(timeout=10.0)
            if conn.recv(1024):
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            with done_lock:
                handled[0] += 1
        except (OSError, threading.BrokenBarrierError):
            pass
        finally:
            conn.close()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listen_socket:
        listen_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen_socket.settimeout(10.0)
        listen_socket.bind(("127.0.0.1", port))
        listen_socket.listen(max(256, connection_count * 2))
        try:
            for _ in range(connection_count):
                client_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                client_sock.settimeout(10.0)
                conn, _ = listen_socket.accept()
                worker = threading.Thread(target=_server_worker, args=(conn,), daemon=True)
                worker.start()
                clients.append(client_sock)
                threads.append(worker)
            barrier.wait(timeout=10.0)
            time.sleep(0.4)
            for client_index, client_sock in enumerate(clients):
                client_sock.sendall(
                    f"GET /block?i={client_index} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii")
                )
            for client_sock in clients:
                client_sock.recv(1024)
        except Exception:
            barrier.abort()
            raise
        finally:
            _close_sockets_quietly(clients)
            for worker in threads:
                worker.join(timeout=10.0)
    return handled[0]


def _collect_pillar2_deltas(
    kprobe_events_during: list[str],
    profile_before: dict[str, tuple[int, int]],
    profile_after: dict[str, tuple[int, int]],
    progs_before: dict[int, dict[str, Any]],
    progs_after: dict[int, dict[str, Any]],
    daemon_pid: int | None,
) -> tuple[int, int, list[dict[str, Any]], dict[str, int]]:
    prefix = f"kray_rp_{daemon_pid}_" if daemon_pid else "kray_rp_"
    maxactive_seen = 0
    for event_line in kprobe_events_during:
        match = re.match(r"^r(\d+):kprobes/(\S+)\s+(\S+)", event_line)
        if match and match.group(2).startswith(prefix):
            maxactive_seen = max(maxactive_seen, int(match.group(1)))

    profile_deltas: list[dict[str, Any]] = []
    total_missed = 0
    for event_name, (hits_after, missed_after) in sorted(profile_after.items()):
        if not event_name.startswith(prefix):
            continue
        hits_before, missed_before = profile_before.get(event_name, (0, 0))
        delta_hits = hits_after - hits_before
        delta_missed = missed_after - missed_before
        total_missed += delta_missed
        profile_deltas.append(
            {
                "event_name": event_name,
                "func": event_name[len(prefix) :],
                "delta_nhit": delta_hits,
                "delta_nmissed": delta_missed,
            }
        )

    delta_runs_by_prog_name: dict[str, int] = {}
    for bpf_prog_id, prog_after in progs_after.items():
        prog_name = str(prog_after.get("name", ""))
        before_run_count = int(progs_before.get(bpf_prog_id, {}).get("run_cnt", 0))
        delta_runs_by_prog_name[prog_name] = int(prog_after.get("run_cnt", 0)) - before_run_count
    return maxactive_seen, total_missed, profile_deltas, delta_runs_by_prog_name


def _run_single_pillar2_level(tracefs_root: str, connection_count: int) -> dict[str, Any]:
    port = 19092
    daemon_binary = ROOT_DIR / "tracer_daemon"
    clear_pinned_cfg()
    before_progs = {int(item["id"]) for item in bpftool_json("prog", "show")}
    daemon_process = _daemon_managed(
        [*sudo_prefix(), str(daemon_binary), "-p", str(port), "-j", "-d", "30"]
    )
    with daemon_process:
        daemon_proc = _require_daemon_process(daemon_process)
        daemon_process.inner_pid = find_daemon_pid(
            wait_for_daemon_ready(daemon_proc, before_progs)
        )
        kprobe_events_during = parse_kprobe_events(tracefs_root)
        profile_before = parse_kprobe_profile(tracefs_root)
        progs_before = snapshot_kray_progs(before_progs, daemon_process.inner_pid)

        handled_count = _drive_blocking_sockets(port, connection_count)
        time.sleep(0.25)
        profile_after = parse_kprobe_profile(tracefs_root)
        progs_after = snapshot_kray_progs(before_progs, daemon_process.inner_pid)
        maxactive_seen, total_missed, profile_deltas, by_name = _collect_pillar2_deltas(
            kprobe_events_during,
            profile_before,
            profile_after,
            progs_before,
            progs_after,
            daemon_process.inner_pid,
        )
        daemon_process.stop()
        time.sleep(0.1)
        leftover_events = [
            kprobe_event
            for kprobe_event in parse_kprobe_events(tracefs_root)
            if "kray_rp_" in kprobe_event
        ]
        recv_entry = by_name.get("kprobe__tcp_recvmsg", 0)
        recv_return_count = by_name.get("kretprobe__tcp_recvmsg", 0)
        send_entry = by_name.get("kprobe__tcp_sendmsg", 0)
        send_return_count = by_name.get("kretprobe__tcp_sendmsg", 0)
        return {
            "concurrent_blocking_sockets": connection_count,
            "handled": handled_count,
            "configured_maxactive": maxactive_seen,
            "kprobe_profile_deltas": profile_deltas,
            "total_delta_nmissed": total_missed,
            "bpftool_crosscheck": {
                "kprobe__tcp_recvmsg_delta": recv_entry,
                "kretprobe__tcp_recvmsg_delta": recv_return_count,
                "tcp_recvmsg_entry_ret_diff": recv_entry - recv_return_count,
                "kprobe__tcp_sendmsg_delta": send_entry,
                "kretprobe__tcp_sendmsg_delta": send_return_count,
                "tcp_sendmsg_entry_ret_diff": send_entry - send_return_count,
            },
            "leftover_kprobe_events_after_exit": len(leftover_events),
        }


def run_pillar2_kretprobe_nmissed_audit(concurrency_levels: list[int]) -> dict[str, Any]:
    """Pillar 2: High-concurrency blocking socket kretprobe instance pool (nmissed) audit."""
    tracefs_root = detect_tracefs_root()
    if not tracefs_root:
        raise RuntimeError(
            "tracefs kprobe_profile not available under /sys/kernel/tracing or /sys/kernel/debug/tracing"
        )
    runs = [
        _run_single_pillar2_level(tracefs_root, connection_count)
        for connection_count in concurrency_levels
    ]
    all_zero_nmissed = bool(runs) and all(  # ---- 1
        run["total_delta_nmissed"] == 0
        and run["bpftool_crosscheck"]["tcp_recvmsg_entry_ret_diff"] == 0
        and run["leftover_kprobe_events_after_exit"] == 0
        for run in runs
    )
    return {
        "tracefs_root": tracefs_root,
        "kernel_default_maxactive_formula": "max(10, 2 * NR_CPUS) = 10 on 4-vCPU VM",
        "remediation": "tracefs kprobe_events r2048 + perf_event_open + bpf_program__attach_perf_event",
        "pre_fix_observed_baseline": {
            "concurrent_blocking_sockets": 64,
            "default_maxactive": 10,
            "kprobe__tcp_recvmsg_delta": 128,
            "kretprobe__tcp_recvmsg_delta": 74,
            "silent_missed_returns": 54,
        },
        "post_fix_runs": runs,
        "all_zero_nmissed": all_zero_nmissed,
    }


def _run_on_window(
    config: OpenLoopSlaConfig,
    port: int,
    rps: float,
    duration_sec: float,
    warmup_sec: float,
) -> tuple[OpenLoopGenResult, dict[str, Any], int, dict[str, int]]:
    daemon_binary = ROOT_DIR / "tracer_daemon"
    clear_pinned_cfg()
    before_progs = {int(item["id"]) for item in bpftool_json("prog", "show")}
    daemon_process = _daemon_managed(
        [
            *sudo_prefix(), str(daemon_binary), "-p", str(port), "-i", "lo",
            "-b", str(config.srv_bin), "-s", "kray_bench_handle_request",
            "-j", "-d", str(int(duration_sec + 30)),
        ]
    )
    try:
        with daemon_process:
            daemon_proc = _require_daemon_process(daemon_process)
            daemon_process.inner_pid = find_daemon_pid(
                wait_for_daemon_ready(daemon_proc, before_progs)
            )
            if warmup_sec > 0:
                run_openloop(
                    config.gen_bin, port, rps=rps, duration_sec=warmup_sec, conns=config.conns
                )
            progs_before = snapshot_kray_progs(before_progs, daemon_process.inner_pid)
            drops_before = read_drop_cnt_map(snapshot_kray_maps(progs_before))
            start_ns = time.monotonic_ns()
            gen_stats = run_openloop(
                config.gen_bin, port, rps=rps, duration_sec=duration_sec, conns=config.conns
            )
            end_ns = time.monotonic_ns()
            progs_after = snapshot_kray_progs(before_progs, daemon_process.inner_pid)
            drops_after = read_drop_cnt_map(snapshot_kray_maps(progs_after))
            daemon_memory = read_proc_mem(daemon_process.inner_pid)
            prog_deltas = compute_prog_deltas(
                progs_before, progs_after, end_ns - start_ns, config.ncpus
            )
            return gen_stats, prog_deltas, drops_after - drops_before, daemon_memory
    finally:
        time.sleep(0.2)


def _run_pillar3_sweep(config: OpenLoopSlaConfig, port: int) -> list[SweepTierResult]:
    sweep_results: list[SweepTierResult] = []
    for rps in config.tiers:
        gen_stats, prog_deltas, tier_drops, daemon_memory = _run_on_window(
            config, port, float(rps), config.sweep_duration_sec, warmup_sec=1.0
        )
        dropped_samples = int(gen_stats.get("dropped_samples", 0))
        sweep_results.append(
            {
                "target_rps": rps,
                "achieved_rps": gen_stats["achieved_rps"],
                "total_ok": gen_stats["total_ok"],
                "errors": gen_stats["errors"],
                "dropped_samples": dropped_samples,
                "intended_p50_ms": gen_stats["intended_p50_ms"],
                "intended_p95_ms": gen_stats["intended_p95_ms"],
                "intended_p99_ms": gen_stats["intended_p99_ms"],
                "intended_p999_ms": gen_stats["intended_p999_ms"],
                "service_p50_ms": gen_stats["service_p50_ms"],
                "service_p95_ms": float(gen_stats.get("service_p95_ms", 0.0)),
                "service_p99_ms": gen_stats["service_p99_ms"],
                "service_p999_ms": gen_stats["service_p999_ms"],
                "schedule_lag_p99_ms": gen_stats["schedule_lag_p99_ms"],
                "rfc5481_pdv_p99_ms": gen_stats["rfc5481_pdv_p99_ms"],
                "rfc5481_pdv_p999_ms": gen_stats["rfc5481_pdv_p999_ms"],
                "rfc8239_ipdv_p99_ms": gen_stats["rfc8239_ipdv_p99_ms"],
                "ringbuf_drops": tier_drops,
                "zero_drop": (
                    tier_drops == 0
                    and int(gen_stats["errors"]) == 0
                    and dropped_samples == 0
                ),  # ---- 2
                "bpf_cpu_pct_all_cores": prog_deltas["total_bpf_cpu_pct_all_cores"],
                "bpf_cpu_pct_single_core": prog_deltas["total_bpf_cpu_pct_single_core"],
                "bpf_total_run_cnt": prog_deltas["sum_delta_run_cnt"],
                "daemon_vm_rss_kb": daemon_memory["vm_rss_kb"],
                "top_hooks": prog_deltas["programs"][:12],
            }
        )
    return sweep_results


def _run_pillar3_ababab(
    config: OpenLoopSlaConfig,
    port: int,
    rated_sla_rps: int,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    active_rps = float(
        rated_sla_rps if rated_sla_rps > 0 else (config.tiers[0] if config.tiers else 100)
    )
    run_openloop(config.gen_bin, port, rps=active_rps, duration_sec=2.0, conns=config.conns)
    _run_on_window(config, port, active_rps, duration_sec=2.0, warmup_sec=0.0)
    rounds: list[dict[str, Any]] = []
    rated_on_snapshot: dict[str, Any] | None = None
    for round_index, mode in enumerate(("OFF", "ON", "OFF", "ON", "OFF", "ON"), 1):
        if mode == "OFF":
            gen_stats = run_openloop(
                config.gen_bin,
                port,
                rps=active_rps,
                duration_sec=config.ababab_duration_sec,
                conns=config.conns,
            )
            round_result: dict[str, Any] = {
                "round": round_index,
                "mode": "OFF",
                **gen_stats,
                "dropped_samples": int(gen_stats.get("dropped_samples", 0)),
                "ringbuf_drops": 0,
                "bpf_cpu_pct_all_cores": 0.0,
                "bpf_cpu_pct_single_core": 0.0,
            }
        else:
            gen_stats, prog_deltas, drops, daemon_memory = _run_on_window(
                config, port, active_rps, config.ababab_duration_sec, warmup_sec=0.5
            )
            rated_on_snapshot = prog_deltas
            round_result = {
                "round": round_index,
                "mode": "ON",
                **gen_stats,
                "dropped_samples": int(gen_stats.get("dropped_samples", 0)),
                "ringbuf_drops": drops,
                "bpf_cpu_pct_all_cores": prog_deltas["total_bpf_cpu_pct_all_cores"],
                "bpf_cpu_pct_single_core": prog_deltas["total_bpf_cpu_pct_single_core"],
                "daemon_vm_rss_kb": daemon_memory["vm_rss_kb"],
            }
        rounds.append(round_result)
    return rounds, rated_on_snapshot


def run_pillar3_openloop_sla(config: OpenLoopSlaConfig) -> dict[str, Any]:
    """Pillar 3: Stepped Open-Loop Zero-Drop RPS sweep + 6-round ABABAB delta measurement."""  # ---- 3
    if not isinstance(config, OpenLoopSlaConfig):
        raise TypeError(
            f"run_pillar3_openloop_sla expects OpenLoopSlaConfig, got {type(config).__name__}"
        )
    port = 18089
    server_process = ManagedSubprocess(
        [str(config.srv_bin), str(port)],
        use_sudo=False,
        timeout_sec=12.0,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with server_process:
        wait_for_port(port)
        sweep_results = _run_pillar3_sweep(config, port)
        fallback_rps = config.tiers[0] if config.tiers else 0
        max_zero_drop_rps, rated_sla_rps = select_sla_tiers(
            sweep_results, fallback_rps=fallback_rps
        )
        rounds, rated_on_snapshot = _run_pillar3_ababab(config, port, rated_sla_rps)
        return {
            "target": (
                "kray_fast_http_srv (zero-sleep C HTTP/1.1 keep-alive + "
                "kray_bench_handle_request Uprobe)"
            ),
            "conns": config.conns,
            "sweep_duration_sec": config.sweep_duration_sec,
            "ababab_duration_sec": config.ababab_duration_sec,
            "sweep_tiers": sweep_results,
            "max_zero_drop_rps": max_zero_drop_rps,
            "rated_sla_rps": rated_sla_rps,
            "ababab_rounds": rounds,
            "ababab_summary": summarize_ababab_rounds(rounds),
            "rated_on_prog_snapshot": rated_on_snapshot,
        }


# ======== 노트 ========
# 1 빈 runs 공허한 참 차단
#   설명: concurrency_levels=[]일 때 all([])==True가 되던 EC-27을 bool(runs) and all(...)로 차단한다.
#   관련: kray/sla/kernel_introspect.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: Linux Documentation/trace/kprobetrace.rst, 굳코드 배드코드
# 2 C 생성기 dropped_samples 전파 및 zero_drop 불변식 강제
#   설명: EC-26 샘플 버퍼 초과 시 dropped_samples > 0을 스윕 티어에 보존하고 zero_drop=False로 판정한다.
#   관련: kray/sla/c_templates.py, kray/sla/openloop_stats.py, progs/kray_common.h, test_advanced_quality.py
#   개념: RFC 5481, RFC 3393, 소프트웨어 아키텍처 The Hard Parts(Connascence of Meaning), EC-26
# 3 OpenLoopSlaConfig 직접 수용 및 ManagedSubprocess 통합
#   설명: 7개 원시 파라미터 대신 공개 OpenLoopSlaConfig를 직접 수용하고 4곳의 수동 try/finally
#   프로세스 정리를 ManagedSubprocess 컨텍스트 매니저로 일원화한다.
#   관련: kray/transport/process_runner.py, kray/sla/runner.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: Linux bpf(2), bpftool-prog(8), 리팩터링 2판(Introduce Parameter Object), Code Complete 2
