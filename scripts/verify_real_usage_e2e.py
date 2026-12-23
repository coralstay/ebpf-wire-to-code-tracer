#!/usr/bin/env python3
# ---
# title: scripts.verify_real_usage_e2e
# description: 논목(Non-Mock) 실사용 eBPF 커널·CLI E2E 검증 및 VHS/script 터미널 녹화 게이트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 기존 단위·모의(mock_server) 테스트만으로는 실제 Node.js/JVM/Python/C 서비스 대상
#   실사용 CLI 옵션 충돌(rc=64), Always-On 인그레스 튜플 역전, Keep-Alive 분할 쓰기 백필 누락,
#   정상 종료 SKB_DROP_REASON_QUEUE_PURGE 오탐, 애플리케이션 지연의 L5 오판 결함을 놓쳤다.
#   mock_server를 일절 쓰지 않고 실서비스(Node.js·JVM OpenJDK·Python·네이티브 C) 대상 실커널 E2E와
#   vhs + script 터미널 녹화를 자동 검증한다(dev-toolchain decision-26, POSIX.1-2024, BSD <sysexits.h>).
# [동작] 입력: 대상 Linux SSH 호스트(--host), 출력 디렉터리(--out-dir), 녹화 옵션(--record-vhs) →
#   처리: Gate 1(doctor)·Gate 2(Node.js Keep-Alive 분할 쓰기 Always-On)·Gate 3(JVM OpenJDK HttpServer Always-On)·
#   Gate 4(Python HTTP + kray agent live)·Gate 5(컴파일된 C 네이티브 L7 Uprobe 상관)·
#   Gate 6(프로덕션 CLI 규약 및 커널 누수 0건) 및 선택적 VHS 녹화(.gif/.txt) 실행 → 출력: JSON 검증 리포트 및 종료 코드(0=전량 통과).
# [확인] Rocky Linux 9.8 aarch64(ebpf-wire-to-code-tracer 가상 머신) 대상 실커널 실행, script PTY 트랜스크립트, VHS 녹화,
#   ruff check 및 source-header lint로 검증.
# [한계] 대상 Linux 호스트에 passwordless sudo, BTF(/sys/kernel/btf/vmlinux), node, java/javac, python3, gcc가 필요하며
#   시각적 GIF 녹화에는 로컬 호스트의 vhs(Charmbracelet VHS) 바이너리가 필요하다. M:N 유저 코루틴 다중화는 보류 경계로 유지한다.

"""Zero-mock real-usage eBPF E2E verification and VHS/script terminal recording gate."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray.transport.ssh_transport import build_ssh_prefix, validate_ssh_host

EX_OK = 0
EX_USAGE = 64
NODE_PORT = 18189
PY_PORT = 18190
C_PORT = 18191
JVM_PORT = 18192

_JVM_HTTP_SERVER = r"""
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

public class KrayE2eJvmSrv {
    public static void main(String[] args) throws Exception {
        int port = (args.length > 0) ? Integer.parseInt(args[0]) : 18192;
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 32);
        srv.createContext("/", ex -> {
            if (ex.getRequestURI().getPath().contains("slow")) {
                try { Thread.sleep(35); } catch (InterruptedException ignored) {}
            }
            byte[] b = "kray-jvm-real-ok\n".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "text/plain");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        });
        srv.setExecutor(Executors.newFixedThreadPool(4));
        srv.start();
    }
}
"""

_NATIVE_C_SERVER = r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((noinline)) int real_app_compute(int req_num) {
    usleep(12000);
    return req_num * 3 + 7;
}

int main(int argc, char **argv) {
    int port = (argc > 1) ? atoi(argv[1]) : 18191;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return 1;
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;
    if (listen(srv, 16) != 0) return 3;
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nkray-native-ok";
    char buf[1024];
    for (int i = 0; i < 6; i++) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) break;
        ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            volatile int res = real_app_compute(i + 1);
            (void)res;
            (void)send(cfd, resp, strlen(resp), 0);
        }
        close(cfd);
    }
    close(srv);
    return 0;
}
"""

_NODE_KEEPALIVE_JS = (
    "const http=require('http');"
    "const srv=http.createServer((req,res)=>{"
    "res.writeHead(200,{'Content-Type':'text/plain','Connection':'keep-alive'});"
    "res.write('chunk1-');"
    "setTimeout(()=>res.end('chunk2'),35);"
    "});"
    "srv.listen(__PORT__,'127.0.0.1');"
)

_PY_HTTP_SERVER = (
    "import http.server,time\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    " def do_GET(self):\n"
    "  time.sleep(0.025)\n"
    "  b=b'kray-py-real-ok'\n"
    "  self.send_response(200);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)\n"
    " def log_message(self,*a): pass\n"
    "http.server.ThreadingHTTPServer(('127.0.0.1',__PORT__),H).serve_forever()"
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "")


def _kray_argv() -> list[str]:
    return [sys.executable, str(ROOT_DIR / "bin" / "kray")]


def _run_ssh(host: str, remote_cmd: str, *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    argv = [*build_ssh_prefix(host), remote_cmd]
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def _run_script_recorded(
    argv: list[str],
    transcript_path: Path,
    *,
    env: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> tuple[int, str]:
    """Run CLI command inside a real PTY via /usr/bin/script (falling back if absent)."""
    script_bin = shutil.which("script")
    if script_bin and sys.platform == "darwin":
        cmd = [script_bin, "-q", str(transcript_path), *argv]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
        raw = transcript_path.read_text(encoding="utf-8", errors="replace") if transcript_path.exists() else proc.stdout
        return proc.returncode, _strip_ansi(raw)
    proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    combined = f"{proc.stdout}\n{proc.stderr}"
    transcript_path.write_text(combined, encoding="utf-8")
    return proc.returncode, _strip_ansi(combined)


def _start_remote_bg(host: str, shell_cmd: str) -> subprocess.Popen[str]:
    argv = [*build_ssh_prefix(host), shell_cmd]
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _stop_proc(proc: subprocess.Popen[str] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            stream.close()


def _drive_remote_curl(host: str, urls: list[str], delay_sec: float = 1.6) -> None:
    time.sleep(min(delay_sec, 0.8))
    joined = " ".join(f"'{u}'" for u in urls)
    wait_and_curl = (
        "for _i in $(seq 1 40); do sudo -n test -e /sys/fs/bpf/kray_runtime_config_map && break; sleep 0.15; done; "
        f"sleep 0.2; curl -s --max-time 6 {joined} >/dev/null 2>&1 || true"
    )
    _run_ssh(host, wait_and_curl, timeout=25.0)


def _gate_1_doctor(host: str, out_dir: Path) -> dict[str, Any]:
    rc, raw = _run_script_recorded(
        [*_kray_argv(), "doctor", "--host", host, "--json"],
        out_dir / "01_doctor.transcript.txt",
        timeout=25.0,
    )
    doc = json.loads(raw.strip())
    if rc != 0 or not doc.get("ready"):
        raise RuntimeError(f"Gate 1 doctor failed (rc={rc}): {doc}")
    checks = {item["name"]: item for item in doc.get("checks", [])}
    if not checks.get("kernel_btf", {}).get("ok") or not checks.get("kray_daemon", {}).get("ok"):
        raise RuntimeError(f"Gate 1 required kernel checks not OK: {checks}")
    return {"gate": "doctor", "passed": True, "daemon": checks["kray_daemon"]["detail"]}


def _gate_2_node_keepalive_splitwrite(host: str, out_dir: Path) -> dict[str, Any]:
    js_src = _NODE_KEEPALIVE_JS.replace("__PORT__", str(NODE_PORT))
    srv_cmd = f"NODE_BIN=$(command -v node || echo /usr/local/bin/node); exec \"$NODE_BIN\" -e {json.dumps(js_src)}"
    srv = _start_remote_bg(host, srv_cmd)
    try:
        time.sleep(0.7)
        _run_ssh(host, f"curl -s --max-time 3 http://127.0.0.1:{NODE_PORT}/warmup >/dev/null 2>&1 || true", timeout=10.0)
        driver = threading.Thread(
            target=_drive_remote_curl,
            args=(host, [f"http://127.0.0.1:{NODE_PORT}/a", f"http://127.0.0.1:{NODE_PORT}/b"], 1.8),
            daemon=True,
        )
        driver.start()
        rc, text = _run_script_recorded(
            [*_kray_argv(), "--host", host, "trace", "--always-on", "-p", str(NODE_PORT), "-m", "10000", "-d", "4"],
            out_dir / "02_node_keepalive.transcript.txt",
            timeout=35.0,
        )
        driver.join(timeout=15.0)
    finally:
        _run_ssh(host, f"pkill -f '[l]isten\\({NODE_PORT}' 2>/dev/null || true", timeout=10.0)
        _stop_proc(srv)

    if rc != 0:
        raise RuntimeError(f"Gate 2 Node.js trace failed (rc={rc}):\n{text}")
    for required in (
        "Interface: none (tracepoint-only; pass -i <dev> for XDP)",
        "SKB Drops: 0",
        "[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)",
        "L5:SOCKET_RECV",
        "L5:SOCKET_SEND",
    ):
        if required not in text:
            raise RuntimeError(f"Gate 2 missing expected token {required!r}:\n{text}")

    # Verify every ingress backfill line preserves client -> server (:18189) direction
    ingress_lines = [
        ln for ln in text.splitlines()
        if any(tag in ln for tag in ("L2:NIC_INGRESS", "L3:KERNEL_IP", "L4:KERNEL_TCP", "L5:SOCKET_RECV", "L5:SYSCALL_MEM"))
    ]
    bad_dir = [ln for ln in ingress_lines if f"127.0.0.1:{NODE_PORT} ->" in ln]
    if not ingress_lines or bad_dir:
        raise RuntimeError(f"Gate 2 reversed ingress tuple detected: {bad_dir}\nAll ingress:\n{ingress_lines}")
    return {
        "gate": "node_keepalive_splitwrite",
        "passed": True,
        "ingress_events": len(ingress_lines),
        "skb_drops": 0,
    }


def _wait_remote_http_ready(host: str, port: int, attempts: int = 16) -> None:
    for _ in range(attempts):
        chk = _run_ssh(host, f"curl -s --max-time 2 http://127.0.0.1:{port}/fast >/dev/null", timeout=10.0)
        if chk.returncode == 0:
            return
        time.sleep(0.35)
    raise RuntimeError(f"Remote HTTP server on port {port} did not become ready in time")


def _assert_always_on_transcript(label: str, text: str, port: int) -> int:
    for token in (
        "SKB Drops: 0",
        "[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)",
        "KERNEL IN-BAND LOG2 LATENCY HISTOGRAM",
    ):
        if token not in text:
            raise RuntimeError(f"{label} transcript missing {token!r}:\n{text}")
    ingress_lines = [
        ln for ln in text.splitlines()
        if any(tag in ln for tag in ("L2:NIC_INGRESS", "L3:KERNEL_IP", "L4:KERNEL_TCP", "L5:SOCKET_RECV"))
    ]
    bad_dir = [ln for ln in ingress_lines if f"127.0.0.1:{port} ->" in ln]
    if not ingress_lines or bad_dir:
        raise RuntimeError(f"{label} reversed ingress tuple detected: {bad_dir}")
    return len(ingress_lines)


def _gate_jvm_http_always_on(host: str, out_dir: Path) -> dict[str, Any]:
    remote_java = "/tmp/KrayE2eJvmSrv.java"
    ver_res = _run_ssh(host, "java -version 2>&1 | head -n 1", timeout=10.0)
    jvm_version = (ver_res.stdout or ver_res.stderr).strip() or "OpenJDK"
    comp = _run_ssh(host, f"cat <<'EOF' > {remote_java}\n{_JVM_HTTP_SERVER}\nEOF\njavac -d /tmp {remote_java}", timeout=40.0)
    if comp.returncode != 0:
        raise RuntimeError(f"Gate JVM javac compile failed: {comp.stderr}")
    srv = _start_remote_bg(host, f"exec java -cp /tmp KrayE2eJvmSrv {JVM_PORT}")
    try:
        _wait_remote_http_ready(host, JVM_PORT)
        driver = threading.Thread(
            target=_drive_remote_curl,
            args=(host, [f"http://127.0.0.1:{JVM_PORT}/fast", f"http://127.0.0.1:{JVM_PORT}/slow"], 1.8),
            daemon=True,
        )
        driver.start()
        rc, text = _run_script_recorded(
            [*_kray_argv(), "--host", host, "trace", "--always-on", "-p", str(JVM_PORT), "-m", "10000", "-d", "4"],
            out_dir / "02b_jvm_always_on.transcript.txt",
            timeout=45.0,
        )
        driver.join(timeout=15.0)
    finally:
        _run_ssh(host, f"pkill -f '[K]rayE2eJvmSrv {JVM_PORT}' 2>/dev/null || true; rm -f {remote_java} /tmp/KrayE2eJvmSrv.class", timeout=10.0)
        _stop_proc(srv)

    if rc != 0:
        raise RuntimeError(f"Gate JVM Always-On failed (rc={rc}):\n{text}")
    ingress_cnt = _assert_always_on_transcript("Gate JVM", text, JVM_PORT)
    return {"gate": "jvm_openjdk_http_always_on", "passed": True, "jvm": jvm_version, "ingress_events": ingress_cnt, "skb_drops": 0}


def _gate_3_python_http_agent_live(host: str, out_dir: Path) -> dict[str, Any]:
    py_src = _PY_HTTP_SERVER.replace("__PORT__", str(PY_PORT))
    srv = _start_remote_bg(host, f"exec python3 -c {shlex.quote(py_src)}")
    ai_json = out_dir / "agent_live_ai.json"
    html_out = out_dir / "agent_live_dash.html"
    out_prefix = out_dir / "agent_live_trace"
    try:
        time.sleep(0.7)
        driver = threading.Thread(
            target=_drive_remote_curl,
            args=(host, [f"http://127.0.0.1:{PY_PORT}/real1", f"http://127.0.0.1:{PY_PORT}/real2"], 1.5),
            daemon=True,
        )
        driver.start()
        env = {**os.environ, "KRAY_HOST": host, "PYTHONDONTWRITEBYTECODE": "1"}
        rc, text = _run_script_recorded(
            [
                *_kray_argv(),
                "agent",
                "--mode",
                "live",
                "--port",
                str(PY_PORT),
                "--iface",
                "lo",
                "--out",
                str(out_prefix),
                "--ai-report",
                str(ai_json),
                "--html-out",
                str(html_out),
            ],
            out_dir / "03_agent_live.transcript.txt",
            env=env,
            timeout=45.0,
        )
        driver.join(timeout=15.0)
    finally:
        _run_ssh(host, f"pkill -f '[1]27.0.0.1.*{PY_PORT}' 2>/dev/null || true", timeout=10.0)
        _stop_proc(srv)

    if rc != 0 or not ai_json.is_file() or not html_out.is_file():
        raise RuntimeError(f"Gate 3 kray agent --mode live failed (rc={rc}):\n{text}")
    diag = json.loads(ai_json.read_text(encoding="utf-8"))
    html_txt = html_out.read_text(encoding="utf-8")
    if float(diag.get("total_rtt_ms", 0)) <= 0 or not diag.get("hop_timeline"):
        raise RuntimeError(f"Gate 3 invalid ai_diagnosis.json: {diag}")
    for token in ("<svg", "filterLayer(", "kray-api-token"):
        if token not in html_txt:
            raise RuntimeError(f"Gate 3 dashboard HTML missing {token!r}")
    return {
        "gate": "python_http_agent_live",
        "passed": True,
        "total_rtt_ms": diag["total_rtt_ms"],
        "hops": len(diag["hop_timeline"]),
    }


def _is_valid_req_id(record: dict[str, Any]) -> bool:
    return record.get("req_id") not in (None, "0x0")


def _is_uprobe_entry(record: dict[str, Any]) -> bool:
    return record.get("layer_type") == 4 and record.get("is_ret") == 0


def _is_positive_uprobe_exit(record: dict[str, Any]) -> bool:
    return record.get("layer_type") == 4 and record.get("is_ret") == 1 and int(record.get("duration_ns", 0)) > 0


def _is_net_record_with_req(record: dict[str, Any]) -> bool:
    return record.get("layer_type") in (2, 3) and _is_valid_req_id(record)


def _is_off_cpu_sched_event(record: dict[str, Any]) -> bool:
    return record.get("osi") == 6 and int(record.get("duration_ns", 0)) >= 8_000_000 and _is_valid_req_id(record)


def _collect_matching_req_ids(records: list[dict[str, Any]], predicate: Any) -> set[str]:
    return {r["req_id"] for r in records if predicate(r) and _is_valid_req_id(r)}


def _verify_native_uprobe_jsonl(stdout_text: str) -> tuple[int, list[str]]:
    records = [json.loads(line) for line in stdout_text.splitlines() if line.strip()]
    has_uprobe_entry = any(_is_uprobe_entry(r) for r in records)
    uprobe_ids = _collect_matching_req_ids(records, _is_positive_uprobe_exit)
    if not has_uprobe_entry or not uprobe_ids:
        raise RuntimeError(f"Gate 4 missing L7 Uprobe entry/exit events (records={len(records)})")
    net_ids = _collect_matching_req_ids(records, _is_net_record_with_req)
    off_cpu_ids = _collect_matching_req_ids(records, _is_off_cpu_sched_event)
    shared_ids = sorted(uprobe_ids & net_ids & off_cpu_ids)
    if not shared_ids:
        raise RuntimeError(
            f"Gate 4 L7 Uprobe On-CPU/Off-CPU separation or net correlation missing: "
            f"uprobe={uprobe_ids}, net={net_ids}, off_cpu={off_cpu_ids}"
        )
    return len(records), shared_ids


def _gate_4_native_c_uprobe(host: str, out_dir: Path) -> dict[str, Any]:
    remote_c = "/tmp/kray_e2e_native_srv.c"
    remote_bin = "/tmp/kray_e2e_native_srv"
    compile_cmd = (
        f"cat <<'EOF' > {remote_c}\n{_NATIVE_C_SERVER}\nEOF\n"
        f"gcc -O0 -g -fno-inline -fno-omit-frame-pointer {remote_c} -o {remote_bin}"
    )
    comp = _run_ssh(host, compile_cmd, timeout=30.0)
    if comp.returncode != 0:
        raise RuntimeError(f"Gate 4 C target compile failed: {comp.stderr}")

    srv = _start_remote_bg(host, f"exec {remote_bin} {C_PORT}")
    try:
        time.sleep(0.5)
        driver = threading.Thread(
            target=_drive_remote_curl,
            args=(host, [f"http://127.0.0.1:{C_PORT}/uprobe1", f"http://127.0.0.1:{C_PORT}/uprobe2"], 1.8),
            daemon=True,
        )
        driver.start()
        proc = subprocess.run(
            [*_kray_argv(), "--host", host, "trace", "-p", str(C_PORT), "-b", remote_bin, "-s", "real_app_compute", "-j", "-d", "4"],
            capture_output=True,
            text=True,
            timeout=35.0,
            check=False,
        )
        driver.join(timeout=15.0)
    finally:
        _run_ssh(host, f"pkill -f '[k]ray_e2e_native_srv {C_PORT}' 2>/dev/null || true", timeout=10.0)
        _run_ssh(host, f"rm -f {remote_c} {remote_bin}", timeout=10.0)
        _stop_proc(srv)

    (out_dir / "04_native_uprobe.jsonl").write_text(proc.stdout, encoding="utf-8")
    if proc.returncode != 0:
        raise RuntimeError(f"Gate 4 native Uprobe trace failed (rc={proc.returncode}): {proc.stderr}")
    event_count, shared_req_ids = _verify_native_uprobe_jsonl(proc.stdout)
    return {
        "gate": "native_c_uprobe",
        "passed": True,
        "jsonl_events": event_count,
        "correlated_req_ids": shared_req_ids,
    }


def _gate_5_cli_contract_and_zero_leaks(host: str, out_dir: Path) -> dict[str, Any]:
    ver_proc = subprocess.run([*_kray_argv(), "--version"], capture_output=True, text=True, timeout=10.0, check=False)
    if ver_proc.returncode != 0 or "License: GPL-2.0-only" not in ver_proc.stdout:
        raise RuntimeError(f"Gate 5 version/license check failed: {ver_proc.stdout}")

    bad_proc = subprocess.run(
        [*_kray_argv(), "trace", "-p", str(NODE_PORT), "--proto", "tcp"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if bad_proc.returncode != EX_USAGE or "--demo" not in bad_proc.stderr:
        raise RuntimeError(f"Gate 5 EX_USAGE guard failed (rc={bad_proc.returncode}): {bad_proc.stderr}")

    leak_cmd = (
        "python3 -c \""
        "import json,os,subprocess;"
        "daemons=subprocess.run(['pgrep','-x','kray-daemon|tracer_daemon'],capture_output=True,text=True).stdout.strip().splitlines();"
        "pin=os.path.exists('/sys/fs/bpf/kray_runtime_config_map');"
        "kp=subprocess.run(['sudo','-n','cat','/sys/kernel/tracing/kprobe_events'],capture_output=True,text=True).stdout;"
        "up=subprocess.run(['sudo','-n','cat','/sys/kernel/tracing/uprobe_events'],capture_output=True,text=True).stdout;"
        "kray_kp=[l for l in kp.splitlines() if 'kray' in l];"
        "kray_up=[l for l in up.splitlines() if 'kray' in l];"
        "print(json.dumps({'daemons':len(daemons),'pinned_map':pin,'kprobe_leaks':len(kray_kp),'uprobe_leaks':len(kray_up)}))"
        "\""
    )
    leak_res = _run_ssh(host, leak_cmd, timeout=15.0)
    if leak_res.returncode != 0:
        raise RuntimeError(f"Gate 5 leak probe failed: {leak_res.stderr}")
    leaks = json.loads(leak_res.stdout.strip().splitlines()[-1])
    (out_dir / "05_leak_check.json").write_text(json.dumps(leaks, indent=2) + "\n", encoding="utf-8")
    if leaks["daemons"] != 0 or leaks["pinned_map"] or leaks["kprobe_leaks"] != 0 or leaks["uprobe_leaks"] != 0:
        raise RuntimeError(f"Gate 5 kernel/process leak detected: {leaks}")
    return {"gate": "cli_contract_and_zero_leaks", "passed": True, "leaks": leaks}


def _run_vhs_recording(host: str, out_dir: Path) -> dict[str, Any]:
    vhs_bin = shutil.which("vhs")
    if not vhs_bin:
        return {"recorded": False, "reason": "vhs binary not installed"}
    template_path = ROOT_DIR / "tests" / "e2e_tapes" / "real_usage_ebpf.tape"
    gif_path = (out_dir / "kray_real_usage.gif").resolve()
    txt_path = (out_dir / "kray_real_usage.txt").resolve()
    rendered_tape = out_dir / "rendered_real_usage.tape"
    tape_src = (
        template_path.read_text(encoding="utf-8")
        .replace("__OUT_BASE__", gif_path.stem)
        .replace("__HOST__", host)
        .replace("__NODE_PORT__", str(NODE_PORT))
    )
    rendered_tape.write_text(tape_src, encoding="utf-8")

    js_src = _NODE_KEEPALIVE_JS.replace("__PORT__", str(NODE_PORT))
    srv = _start_remote_bg(host, f"NODE_BIN=$(command -v node || echo /usr/local/bin/node); exec \"$NODE_BIN\" -e {json.dumps(js_src)}")
    env = {
        **os.environ,
        "PATH": f"{ROOT_DIR / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
    }
    try:
        time.sleep(0.7)

        def _drive_during_vhs() -> None:
            for wait_s in (7.5, 2.0, 2.0):
                time.sleep(wait_s)
                _run_ssh(
                    host,
                    f"curl -s --max-time 4 'http://127.0.0.1:{NODE_PORT}/vhs1' 'http://127.0.0.1:{NODE_PORT}/vhs2' >/dev/null 2>&1 || true",
                    timeout=15.0,
                )

        driver = threading.Thread(target=_drive_during_vhs, daemon=True)
        driver.start()
        proc = subprocess.run(
            [vhs_bin, str(rendered_tape)],
            cwd=str(out_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=90.0,
            check=False,
        )
        driver.join(timeout=15.0)
    finally:
        _run_ssh(host, f"pkill -f 'listen\\({NODE_PORT}' 2>/dev/null || true", timeout=10.0)
        _stop_proc(srv)

    if proc.returncode != 0 or not gif_path.is_file() or not txt_path.is_file():
        raise RuntimeError(f"VHS recording failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}")
    vhs_txt = txt_path.read_text(encoding="utf-8", errors="replace")
    for token in ("License: GPL-2.0-only", "Status: READY", "L7 (App Processing Gap: recv->send)"):
        if token not in vhs_txt:
            raise RuntimeError(f"VHS transcript missing expected real-usage token {token!r}:\n{vhs_txt}")
    return {
        "recorded": True,
        "gif": str(gif_path),
        "gif_bytes": gif_path.stat().st_size,
        "txt": str(txt_path),
    }


def main(argv: list[str] | None = None) -> int:
    """Execute all 6 non-mock real-usage eBPF gates and optional VHS terminal recording."""
    parser = argparse.ArgumentParser(description="Zero-mock real-usage eBPF E2E and VHS recording gate for kray")
    parser.add_argument("--host", default=os.environ.get("KRAY_HOST", "ebpf-wire-to-code-tracer"), help="Target Linux SSH host")
    parser.add_argument("--out-dir", default=None, help="Output directory for transcripts, JSON report, and VHS GIF")
    parser.add_argument("--record-vhs", action="store_true", help="Record declarative VHS terminal GIF + TXT session")
    args = parser.parse_args(argv)

    host = validate_ssh_host(args.host)
    out_dir = Path(args.out_dir).resolve() if args.out_dir else Path(tempfile.mkdtemp(prefix="kray_real_e2e_"))
    out_dir.mkdir(parents=True, exist_ok=True)

    gates: list[dict[str, Any]] = []
    for label, fn in (
        ("Gate 1/6: kray doctor --host", _gate_1_doctor),
        ("Gate 2/6: Node.js Keep-Alive split-write Always-On", _gate_2_node_keepalive_splitwrite),
        ("Gate 3/6: JVM (OpenJDK) HttpServer Thread-Pool Always-On", _gate_jvm_http_always_on),
        ("Gate 4/6: Python HTTP server + kray agent --mode live", _gate_3_python_http_agent_live),
        ("Gate 5/6: Native C target + L7 Uprobe correlation", _gate_4_native_c_uprobe),
        ("Gate 6/6: Production CLI contract + zero kernel leaks", _gate_5_cli_contract_and_zero_leaks),
    ):
        print(f"[*] {label} ...", flush=True)
        res = fn(host, out_dir)
        gates.append(res)
        print(f"[PASS] {label} -> {json.dumps(res)}", flush=True)

    vhs_res: dict[str, Any] = {"recorded": False}
    if args.record_vhs:
        print("[*] Recording declarative VHS real-usage terminal session ...", flush=True)
        vhs_res = _run_vhs_recording(host, out_dir)
        print(f"[PASS] VHS recording -> {json.dumps(vhs_res)}", flush=True)

    report = {"host": host, "out_dir": str(out_dir), "all_passed": True, "gates": gates, "vhs": vhs_res}
    report_path = out_dir / "real_usage_e2e_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[+] ALL REAL-USAGE NON-MOCK E2E GATES PASSED -> {report_path}", flush=True)
    return EX_OK


if __name__ == "__main__":
    sys.exit(main())
