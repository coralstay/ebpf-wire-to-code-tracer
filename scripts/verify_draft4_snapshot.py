#!/usr/bin/env python3
# ---
# title: scripts.verify_draft4_snapshot
# description: Rocky Linux 9.8 실커널에서 DRAFT-4 R_net·R_tail·R_verdict 기준선 대 장애 주입 실측 검증기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] DRAFT-4 완료 기준(#2, #3)은 정상 트래픽 기준선(R_net=0%, R_tail=0%)과 인위적 지연 및
#   패킷 손실 주입(tc netem loss + 지연)에서 R_net·R_tail·R_verdict가 모두 0% 초과로 재현되고
#   단일 정적 JSON 스냅샷으로 출력됨을 실커널에서 확인해야 한다.
#   참고: backlog/drafts/draft-4, tc-netem(8), kray/runtime/slo_snapshot.py.
# [동작] 입력: --daemon 경로 및 선택적 --out JSON 경로 -> 처리: 1) 정상 루프백 HTTP 서버 기준선 수집,
#   2) tc netem loss + L5 수신 대기 지연 주입 수집 및 finally 원복 -> 출력: 통과 요약 및 JSON 스냅샷.
# [확인] Rocky Linux 9.8 UTM VM에서 sudo python3 -B scripts/verify_draft4_snapshot.py 실행.
# [한계] root 권한(CAP_NET_ADMIN·CAP_BPF)과 tc netem 커널 모듈(sch_netem)이 있는 Linux에서만 실행된다.

"""Live Linux kernel verification for DRAFT-4 R_net, R_tail, and R_verdict JSON snapshots."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from kray.runtime.slo_snapshot import build_slo_snapshot_from_jsonl


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
        probe_sock.bind(("127.0.0.1", 0))
        return int(probe_sock.getsockname()[1])


def _run_http_server(
    listen_sock: socket.socket,
    stop_event: threading.Event,
    *,
    recv_delay_sec: float,
) -> None:
    listen_sock.settimeout(0.2)
    response_bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
    while not stop_event.is_set():
        try:
            conn_sock, _ = listen_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn_sock:
            conn_sock.settimeout(2.0)
            if recv_delay_sec > 0.0:
                time.sleep(recv_delay_sec)
            try:
                _ = conn_sock.recv(1024)
                conn_sock.sendall(response_bytes)
            except OSError:
                pass


def _send_http_burst(port: int, count: int) -> int:
    completed = 0
    request_bytes = b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    for _ in range(count):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as client_sock:
                client_sock.sendall(request_bytes)
                _ = client_sock.recv(1024)
                completed += 1
        except OSError:
            pass
        time.sleep(0.03)
    return completed


def _wait_daemon_pinned_ready(proc: subprocess.Popen[str], max_wait_sec: float = 15.0) -> None:
    pinned_cfg = Path("/sys/fs/bpf/kray_runtime_config_map")
    deadline = time.monotonic() + max_wait_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        if pinned_cfg.exists():
            time.sleep(1.5)
            return
        time.sleep(0.1)


def _capture_phase(
    daemon_path: str,
    *,
    request_count: int,
    recv_delay_sec: float,
    duration_sec: int,
    tau5_dwell_ns: int,
    tau6_runq_ns: int,
    extra_meta: dict[str, Any],
) -> tuple[dict[str, Any], int]:
    port = _find_free_port()
    listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen_sock.bind(("127.0.0.1", port))
    listen_sock.listen(64)

    stop_event = threading.Event()
    server_thread = threading.Thread(
        target=_run_http_server,
        args=(listen_sock, stop_event),
        kwargs={"recv_delay_sec": recv_delay_sec},
        daemon=True,
    )
    server_thread.start()

    Path("/sys/fs/bpf/kray_runtime_config_map").unlink(missing_ok=True)
    daemon_cmd = [daemon_path, "-p", str(port), "-d", str(duration_sec), "-j"]
    proc = subprocess.Popen(
        daemon_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_daemon_pinned_ready(proc)
        completed = _send_http_burst(port, request_count)
        stdout_text, _stderr_text = proc.communicate(timeout=duration_sec + 20)
    finally:
        stop_event.set()
        listen_sock.close()
        server_thread.join(timeout=2.0)

    snapshot = build_slo_snapshot_from_jsonl(
        stdout_text,
        profile_name="spring-postgres",
        tau5_dwell_ns=tau5_dwell_ns,
        tau6_runq_ns=tau6_runq_ns,
        host_label=socket.gethostname(),
        extra_metadata={**extra_meta, "completed_requests": completed, "port": port},
    )
    return snapshot, completed


def _apply_netem_loss() -> bool:
    tc_bin = shutil.which("tc")
    if not tc_bin:
        return False
    res = subprocess.run(
        [tc_bin, "qdisc", "replace", "dev", "lo", "root", "netem", "delay", "10ms", "loss", "25%"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def _clear_netem_loss() -> None:
    tc_bin = shutil.which("tc")
    if tc_bin:
        subprocess.run(
            [tc_bin, "qdisc", "del", "dev", "lo", "root"],
            capture_output=True,
            text=True,
            check=False,
        )


def _validate_results(
    baseline_snap: dict[str, Any],
    fault_snap: dict[str, Any],
    *,
    netem_applied: bool,
) -> list[str]:
    failures: list[str] = []
    base_rates = baseline_snap["rates"]
    fault_rates = fault_snap["rates"]

    if base_rates["counts"]["observed_requests"] < 5:
        failures.append(f"Baseline captured too few requests: {base_rates['counts']['observed_requests']}")
    if base_rates["r_net_pct"] != 0.0:
        failures.append(f"Expected baseline R_net == 0.0, got {base_rates['r_net_pct']}")
    if base_rates["r_tail_pct"] != 0.0:
        failures.append(f"Expected baseline R_tail == 0.0, got {base_rates['r_tail_pct']}")
    if base_rates["verdict_status"] != "OK":
        failures.append(f"Expected baseline verdict OK, got {base_rates['verdict_status']}")

    if fault_rates["r_tail_pct"] <= 0.0:
        failures.append(f"Expected injected fault R_tail > 0, got {fault_rates['r_tail_pct']}")
    if netem_applied and fault_rates["r_net_pct"] <= 0.0:
        failures.append(f"Expected netem fault R_net > 0, got {fault_rates['r_net_pct']}")
    if fault_rates["r_verdict_pct"] <= 0.0:
        failures.append(f"Expected injected fault R_verdict > 0, got {fault_rates['r_verdict_pct']}")
    if fault_rates["verdict_status"] != "DEGRADED":
        failures.append(f"Expected fault verdict DEGRADED, got {fault_rates['verdict_status']}")
    return failures


def main(argv: list[str] | None = None) -> int:
    """Run live DRAFT-4 baseline and fault-injection verification on Linux."""
    parser = argparse.ArgumentParser(description="Verify DRAFT-4 R_net/R_tail/R_verdict live on Linux")
    parser.add_argument("--daemon", default="./tracer_daemon", help="Path to tracer_daemon binary")
    parser.add_argument("--out", default="", help="Optional path to write verification report JSON")
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        sys.stderr.write("Error: verify_draft4_snapshot.py requires root (CAP_BPF + CAP_NET_ADMIN)\n")
        return 1

    baseline_snap, _ = _capture_phase(
        args.daemon,
        request_count=8,
        recv_delay_sec=0.0,
        duration_sec=4,
        tau5_dwell_ns=15_000_000,
        tau6_runq_ns=10_000_000,
        extra_meta={"phase": "baseline"},
    )

    netem_applied = _apply_netem_loss()
    try:
        fault_snap, _ = _capture_phase(
            args.daemon,
            request_count=12,
            recv_delay_sec=0.025,
            duration_sec=10,
            tau5_dwell_ns=15_000_000,
            tau6_runq_ns=10_000_000,
            extra_meta={"phase": "fault_injected", "netem_applied": netem_applied},
        )
    finally:
        if netem_applied:
            _clear_netem_loss()

    failures = _validate_results(baseline_snap, fault_snap, netem_applied=netem_applied)
    report = {
        "status": "PASS" if not failures else "FAIL",
        "netem_applied": netem_applied,
        "failures": failures,
        "baseline_snapshot": baseline_snap,
        "fault_snapshot": fault_snap,
    }
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
