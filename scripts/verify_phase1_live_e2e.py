#!/usr/bin/env python3
# ---
# title: scripts.verify_phase1_live_e2e
# description: Rocky Linux 9.8 실커널 ADR-02 Phase 1 Tier 3(Python·Node·Java·컨테이너 NSpid·Keep-Alive) 및 Tier 4(RST 혼돈) 검증기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] ADR-02 Phase 1의 M:N 소켓 우선 귀속(교차 오염 0건), MULTIPLEXED_TID 승격, 꼬리 사용자 스택
#   캡처 및 /tmp/perf-<pid>.map(컨테이너 NSpid 포함) 해석, TCP RST 누수 방지를 실제 Linux 커널과
#   실제 3대 런타임(Python asyncio, Node.js v24 libuv, OpenJDK 25)에서 검증한다.
#   참고: docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md (T3-01..T3-08, T4-01).
# [동작] 입력: --daemon 경로 및 선택적 --out 보고서 경로 -> 처리: 8개 실커널 시나리오를 순차 실행하고
#   tracer_daemon -j JSONL을 파싱해 단언 -> 출력: 항목별 PASS/FAIL/SKIP 요약 JSON.
# [확인] Rocky Linux 9.8 UTM VM에서 sudo python3 -B scripts/verify_phase1_live_e2e.py 실행.
# [한계] root 권한(CAP_BPF·CAP_SYS_ADMIN)이 있는 Linux 커널에서만 실행되며, 미설치 런타임은 사유와 함께 SKIP한다.

"""Live Linux kernel Tier 3 & Tier 4 verification suite for ADR-02 Phase 1."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from kray.runtime.capture_parser import parse_live_jsonl_stream


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_daemon_pinned_ready(proc: subprocess.Popen[str], min_wait_sec: float, max_wait_sec: float = 15.0) -> None:
    pinned_cfg = Path("/sys/fs/bpf/kray_runtime_config_map")
    deadline = time.monotonic() + max_wait_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        if pinned_cfg.exists():
            time.sleep(0.25)
            return
        time.sleep(0.1)
    time.sleep(min_wait_sec)


def _run_daemon_with_workload(
    daemon_path: str,
    daemon_args: list[str],
    workload_fn: Any,
    *,
    warmup_sec: float = 1.6,
    timeout_sec: int = 30,
) -> tuple[list[dict[str, Any]], str]:
    Path("/sys/fs/bpf/kray_runtime_config_map").unlink(missing_ok=True)
    proc = subprocess.Popen(
        [daemon_path, *daemon_args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_daemon_pinned_ready(proc, warmup_sec)
        workload_fn()
        stdout_text, stderr_text = proc.communicate(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        proc.terminate()
        stdout_text, stderr_text = proc.communicate(timeout=5)
    records, _events, _malformed, _hist = parse_live_jsonl_stream(stdout_text)
    return records, stderr_text


def _count_cross_bleed(records: list[dict[str, Any]], server_port: int) -> int:
    rx_req_by_client: dict[int, set[str]] = {}
    tx_req_by_client: dict[int, set[str]] = {}
    for rec in records:
        req_id = str(rec.get("req_id", "0x0"))
        if req_id in ("0x0", "0", ""):
            continue
        sport = int(rec.get("src_port", 0))
        dport = int(rec.get("dst_port", 0))
        ltype = int(rec.get("layer_type", 0))
        if dport == server_port and ltype == 3:
            rx_req_by_client.setdefault(sport, set()).add(req_id)
        elif sport == server_port and ltype == 5:
            tx_req_by_client.setdefault(dport, set()).add(req_id)
    bleed = 0
    for cli_port, tx_ids in tx_req_by_client.items():
        rx_ids = rx_req_by_client.get(cli_port)
        if rx_ids and not tx_ids.issubset(rx_ids):
            bleed += 1
    return bleed


def _run_t3_01_python_asyncio_mn(daemon_path: str) -> dict[str, Any]:
    port = _free_port()
    server_code = (
        "import asyncio, sys\n"
        "async def handle(r, w):\n"
        "  await r.read(256)\n"
        "  await asyncio.sleep(0.15)\n"
        "  w.write(b'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nOK')\n"
        "  await w.drain()\n"
        "  w.close()\n"
        "async def main():\n"
        f"  srv = await asyncio.start_server(handle, '127.0.0.1', {port})\n"
        "  async with srv:\n"
        "    await asyncio.sleep(8)\n"
        "asyncio.run(main())\n"
    )
    srv_proc = subprocess.Popen([sys.executable, "-c", server_code])
    try:
        time.sleep(0.4)

        def _send_concurrent() -> None:
            async def _one() -> None:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(b"GET /mn HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await writer.drain()
                await reader.read(128)
                writer.close()

            async def _batch() -> None:
                await asyncio.gather(*[_one() for _ in range(12)])

            asyncio.run(_batch())

        records, _ = _run_daemon_with_workload(
            daemon_path, ["-p", str(port), "-t", str(srv_proc.pid), "-d", "5", "-j"], _send_concurrent,
        )
    finally:
        srv_proc.terminate()
        srv_proc.wait(timeout=5)

    bleed = _count_cross_bleed(records, port)
    mux_records = [r for r in records if r.get("attribution_mode") == "MULTIPLEXED_TID"]
    max_socks = max((int(r.get("inflight_socks", 0)) for r in mux_records), default=0)
    passed = bleed == 0 and len(mux_records) > 0 and max_socks >= 2
    return {
        "id": "T3-01", "status": "PASS" if passed else "FAIL",
        "events": len(records), "bleed": bleed, "mux_events": len(mux_records), "max_inflight_socks": max_socks,
    }


def _run_t3_02_sequential_control(daemon_path: str) -> dict[str, Any]:
    port = _free_port()
    stop_ev = threading.Event()
    listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen.bind(("127.0.0.1", port))
    listen.listen(16)
    listen.settimeout(0.2)

    def _serve() -> None:
        while not stop_ev.is_set():
            try:
                conn, _ = listen.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                _ = conn.recv(512)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")

    thr = threading.Thread(target=_serve, daemon=True)
    thr.start()
    try:
        def _send_seq() -> None:
            for _ in range(5):
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as cli:
                    cli.sendall(b"GET /seq HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    _ = cli.recv(128)
                time.sleep(0.05)

        records, _ = _run_daemon_with_workload(
            daemon_path, ["-p", str(port), "-d", "4", "-j"], _send_seq,
        )
    finally:
        stop_ev.set()
        listen.close()
        thr.join(timeout=2.0)

    exact = [r for r in records if r.get("attribution_mode") == "EXACT_1_TO_1"]
    false_mux = [r for r in records if r.get("attribution_mode") == "MULTIPLEXED_TID"]
    passed = len(exact) > 0 and len(false_mux) == 0
    return {
        "id": "T3-02", "status": "PASS" if passed else "FAIL",
        "exact_events": len(exact), "false_mux_events": len(false_mux),
    }


def _run_t3_03_native_tail_user_stack(daemon_path: str) -> dict[str, Any]:
    gcc_bin = shutil.which("gcc") or shutil.which("clang")
    if not gcc_bin:
        return {"id": "T3-03", "status": "SKIP", "reason": "No C compiler installed"}
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp_dir:
        src_path = Path(tmp_dir) / "tail_srv.c"
        bin_path = Path(tmp_dir) / "tail_srv"
        src_path.write_text(
            "#include <arpa/inet.h>\n#include <stdio.h>\n#include <string.h>\n"
            "#include <sys/socket.h>\n#include <unistd.h>\n"
            "__attribute__((noinline)) void kray_slow_leaf(int fd, int slow) {\n"
            "  char b[128]; if (slow) usleep(30000); recv(fd, b, sizeof(b), 0);\n"
            "  const char *r = \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nOK\";\n"
            "  send(fd, r, strlen(r), 0);\n}\n"
            "int main(void) {\n"
            "  int s = socket(AF_INET, SOCK_STREAM, 0); int o = 1;\n"
            "  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &o, sizeof(o));\n"
            f"  struct sockaddr_in a = {{.sin_family=AF_INET, .sin_port=htons({port}), .sin_addr.s_addr=htonl(INADDR_LOOPBACK)}};\n"
            "  bind(s, (struct sockaddr *)&a, sizeof(a)); listen(s, 16);\n"
            "  char p[64]; snprintf(p, sizeof(p), \"/tmp/perf-%d.map\", getpid());\n"
            "  FILE *f = fopen(p, \"w\");\n"
            "  if (f) { fprintf(f, \"%lx 400 kray_slow_leaf_perfmap\\n\", (unsigned long)&kray_slow_leaf); fclose(f); }\n"
            "  for (int i = 0; i < 6; i++) { int c = accept(s, NULL, NULL); if (c < 0) break; kray_slow_leaf(c, i == 5); close(c); }\n"
            "  return 0;\n}\n",
            encoding="utf-8",
        )
        subprocess.run([gcc_bin, "-O0", "-fno-omit-frame-pointer", str(src_path), "-o", str(bin_path)], check=True)
        srv = subprocess.Popen([str(bin_path)])
        perf_file = Path(f"/tmp/perf-{srv.pid}.map")
        try:
            time.sleep(0.3)

            def _send_reqs() -> None:
                for _ in range(6):
                    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as cli:
                        cli.sendall(b"GET /tail HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        _ = cli.recv(128)

            records, _ = _run_daemon_with_workload(
                daemon_path,
                ["-p", str(port), "-t", str(srv.pid), "--always-on", "-m", "10000", "--capture-stack", "-d", "4", "-j"],
                _send_reqs,
            )
        finally:
            srv.terminate()
            srv.wait(timeout=5)
            perf_file.unlink(missing_ok=True)

    stacks = [r["user_stack"] for r in records if isinstance(r.get("user_stack"), list) and r["user_stack"]]
    passed = len(stacks) >= 1
    return {
        "id": "T3-03", "status": "PASS" if passed else "FAIL",
        "stack_events": len(stacks), "sample_frames": stacks[0][:4] if stacks else [],
    }


def _run_t3_05_nodejs_libuv_mn(daemon_path: str) -> dict[str, Any]:
    node_bin = shutil.which("node") or (
        "/usr/local/bin/node" if Path("/usr/local/bin/node").is_file() else None
    )
    if not node_bin:
        return {"id": "T3-05", "status": "SKIP", "reason": "node not installed"}
    port = _free_port()
    js_code = (
        "const http = require('http');\n"
        "function krayNodeHandler(req, res) {\n"
        "  setTimeout(() => { res.writeHead(200, {'Content-Length': 2}); res.end('OK'); }, 120);\n"
        "}\n"
        f"const srv = http.createServer(krayNodeHandler).listen({port}, '127.0.0.1');\n"
        "setTimeout(() => srv.close(), 25000);\n"
    )
    node_proc = subprocess.Popen(
        [node_bin, "--perf-basic-prof-only-functions", "--interpreted-frames-native-stack", "-e", js_code],
    )
    perf_file = Path(f"/tmp/perf-{node_proc.pid}.map")
    try:
        time.sleep(0.6)

        def _send_concurrent() -> None:
            async def _one() -> None:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(b"GET /node HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                await writer.drain()
                await reader.read(256)
                writer.close()

            async def _batch() -> None:
                await asyncio.gather(*[_one() for _ in range(10)])

            asyncio.run(_batch())

        records, _ = _run_daemon_with_workload(
            daemon_path,
            ["-p", str(port), "-t", str(node_proc.pid), "-m", "5000", "--capture-stack", "-d", "5", "-j"],
            _send_concurrent,
        )
    finally:
        node_proc.terminate()
        node_proc.wait(timeout=5)
        perf_file.unlink(missing_ok=True)

    bleed = _count_cross_bleed(records, port)
    mux_records = [r for r in records if r.get("attribution_mode") == "MULTIPLEXED_TID"]
    passed = bleed == 0 and len(mux_records) > 0
    return {
        "id": "T3-05", "status": "PASS" if passed else "FAIL",
        "events": len(records), "bleed": bleed, "mux_events": len(mux_records),
    }


def _run_t3_06_java_nio_mn(daemon_path: str) -> dict[str, Any]:
    javac_bin = shutil.which("javac")
    java_bin = shutil.which("java")
    if not (javac_bin and java_bin):
        return {"id": "T3-06", "status": "SKIP", "reason": "java/javac not installed"}
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp_dir:
        src = Path(tmp_dir) / "KrayNioSrv.java"
        src.write_text(
            "import java.net.*; import java.nio.*; import java.nio.channels.*; import java.util.*;\n"
            "public class KrayNioSrv {\n"
            "  public static void main(String[] args) throws Exception {\n"
            "    Selector sel = Selector.open();\n"
            "    ServerSocketChannel srv = ServerSocketChannel.open();\n"
            "    srv.configureBlocking(false);\n"
            f"    srv.bind(new InetSocketAddress(\"127.0.0.1\", {port}));\n"
            "    srv.register(sel, SelectionKey.OP_ACCEPT);\n"
            "    List<SocketChannel> pending = new ArrayList<>();\n"
            "    long deadline = System.currentTimeMillis() + 8000;\n"
            "    ByteBuffer resp = ByteBuffer.wrap(\"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nOK\".getBytes());\n"
            "    while (System.currentTimeMillis() < deadline) {\n"
            "      sel.select(120);\n"
            "      for (Iterator<SelectionKey> it = sel.selectedKeys().iterator(); it.hasNext();) {\n"
            "        SelectionKey k = it.next(); it.remove();\n"
            "        if (k.isAcceptable()) {\n"
            "          SocketChannel ch = srv.accept();\n"
            "          if (ch != null) { ch.configureBlocking(false); ch.register(sel, SelectionKey.OP_READ); }\n"
            "        } else if (k.isReadable()) {\n"
            "          SocketChannel ch = (SocketChannel) k.channel();\n"
            "          ByteBuffer buf = ByteBuffer.allocate(256);\n"
            "          if (ch.read(buf) > 0) { pending.add(ch); k.interestOps(0); }\n"
            "        }\n"
            "      }\n"
            "      if (pending.size() >= 6) {\n"
            "        Thread.sleep(60);\n"
            "        for (SocketChannel ch : pending) { resp.rewind(); ch.write(resp); ch.close(); }\n"
            "        pending.clear();\n"
            "      }\n"
            "    }\n"
            "  }\n}\n",
            encoding="utf-8",
        )
        subprocess.run([javac_bin, str(src)], check=True)
        jvm = subprocess.Popen([java_bin, "-XX:+PreserveFramePointer", "-cp", tmp_dir, "KrayNioSrv"])
        try:
            time.sleep(0.8)

            def _send_concurrent() -> None:
                async def _one() -> None:
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    writer.write(b"GET /jvm HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    await writer.drain()
                    await reader.read(256)
                    writer.close()

                async def _batch() -> None:
                    await asyncio.gather(*[_one() for _ in range(8)])

                asyncio.run(_batch())

            records, _ = _run_daemon_with_workload(
                daemon_path, ["-p", str(port), "-t", str(jvm.pid), "-d", "5", "-j"], _send_concurrent,
            )
        finally:
            jvm.terminate()
            jvm.wait(timeout=5)

    bleed = _count_cross_bleed(records, port)
    mux_records = [r for r in records if r.get("attribution_mode") == "MULTIPLEXED_TID"]
    passed = bleed == 0 and len(mux_records) > 0
    return {
        "id": "T3-06", "status": "PASS" if passed else "FAIL",
        "events": len(records), "bleed": bleed, "mux_events": len(mux_records),
    }


def _run_t3_07_container_nspid_perfmap() -> dict[str, Any]:
    unshare_bin = shutil.which("unshare")
    if not unshare_bin:
        return {"id": "T3-07", "status": "SKIP", "reason": "unshare not installed"}
    from kray.symbolicator.perf_map import (
        load_perf_map_file,
        lookup_perf_map_entries,
        resolve_perf_map_candidates,
    )

    child_cmd = [
        unshare_bin, "--pid", "--mount", "--fork", "--mount-proc",
        sys.executable, "-c",
        (
            "import os, time\n"
            "os.system('mount -t tmpfs tmpfs /tmp')\n"
            "with open(f'/tmp/perf-{os.getpid()}.map', 'w') as f:\n"
            "  f.write('7f500000 100 container_ns_fn\\n')\n"
            "print(os.getpid(), flush=True)\n"
            "time.sleep(3)\n"
        ),
    ]
    proc = subprocess.Popen(child_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    resolved_sym = None
    ns_pid_val = ""
    try:
        ns_pid_val = (proc.stdout.readline() if proc.stdout else "").strip()
        # Find the python child PID inside the unshare PID namespace
        children_file = Path(f"/proc/{proc.pid}/task/{proc.pid}/children")
        child_pid = proc.pid
        if children_file.is_file():
            child_tokens = children_file.read_text(encoding="utf-8").split()
            if child_tokens:
                child_pid = int(child_tokens[0])
        candidates = resolve_perf_map_candidates(child_pid)
        for cand in candidates:
            entries = load_perf_map_file(cand)
            sym = lookup_perf_map_entries(entries, 0x7F500020)
            if sym:
                resolved_sym = sym
                break
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    passed = resolved_sym == "container_ns_fn"
    return {
        "id": "T3-07", "status": "PASS" if passed else "FAIL",
        "inner_ns_pid": ns_pid_val, "resolved_symbol": resolved_sym,
    }


def _serve_mock_db_loop(db_sock: socket.socket, stop_ev: threading.Event) -> None:
    while not stop_ev.is_set():
        try:
            conn, _ = db_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            _ = conn.recv(256)
            conn.sendall(b"ROW_OK")


def _serve_keepalive_with_db(srv_sock: socket.socket, db_port: int, stop_ev: threading.Event) -> None:
    while not stop_ev.is_set():
        try:
            conn, _ = srv_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(2.0)
            for _ in range(4):
                data = conn.recv(512)
                if not data:
                    break
                with socket.create_connection(("127.0.0.1", db_port), timeout=2.0) as db_cli:
                    db_cli.sendall(b"SELECT 1")
                    _ = db_cli.recv(64)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\n")
                conn.sendall(b"BODY")


def _run_t3_08_keepalive_split_outbound_db(daemon_path: str) -> dict[str, Any]:
    srv_port = _free_port()
    db_port = _free_port()
    stop_ev = threading.Event()

    db_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    db_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    db_sock.bind(("127.0.0.1", db_port))
    db_sock.listen(16)
    db_sock.settimeout(0.2)

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", srv_port))
    srv_sock.listen(16)
    srv_sock.settimeout(0.2)

    t_db = threading.Thread(target=_serve_mock_db_loop, args=(db_sock, stop_ev), daemon=True)
    t_srv = threading.Thread(target=_serve_keepalive_with_db, args=(srv_sock, db_port, stop_ev), daemon=True)
    t_db.start()
    t_srv.start()
    try:
        def _send_keepalive() -> None:
            with socket.create_connection(("127.0.0.1", srv_port), timeout=2.0) as cli:
                for _ in range(4):
                    cli.sendall(b"GET /ka HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
                    _ = cli.recv(512)
                    time.sleep(0.05)

        records, _ = _run_daemon_with_workload(
            daemon_path, ["-p", str(srv_port), "-d", "5", "-j"], _send_keepalive,
        )
    finally:
        stop_ev.set()
        srv_sock.close()
        db_sock.close()
        t_srv.join(timeout=2.0)
        t_db.join(timeout=2.0)

    distinct_reqs = {str(r.get("req_id")) for r in records if str(r.get("req_id", "0x0")) != "0x0"}
    false_mux = [r for r in records if r.get("attribution_mode") == "MULTIPLEXED_TID"]
    passed = len(distinct_reqs) >= 4 and len(false_mux) == 0
    return {
        "id": "T3-08", "status": "PASS" if passed else "FAIL",
        "distinct_reqs": len(distinct_reqs), "false_mux": len(false_mux),
    }


def _run_t4_01_abrupt_rst_chaos(daemon_path: str) -> dict[str, Any]:
    port = _free_port()
    server_code = (
        "import asyncio\n"
        "async def handle(r, w):\n"
        "  try:\n"
        "    data = await r.read(256)\n"
        "    delay = 0.25 if b'/slow' in data else 0.01\n"
        "    await asyncio.sleep(delay)\n"
        "    w.write(b'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nOK')\n"
        "    await w.drain()\n"
        "  except Exception:\n"
        "    pass\n"
        "  finally:\n"
        "    w.close()\n"
        "async def main():\n"
        f"  srv = await asyncio.start_server(handle, '127.0.0.1', {port})\n"
        "  async with srv:\n"
        "    await asyncio.sleep(9)\n"
        "asyncio.run(main())\n"
    )
    srv_proc = subprocess.Popen([sys.executable, "-c", server_code])
    final_port_box: list[int] = []
    try:
        time.sleep(0.4)

        def _rst_then_seq() -> None:
            rst_socks: list[socket.socket] = []
            for _ in range(4):
                sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                sock.sendall(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
                rst_socks.append(sock)
            time.sleep(0.05)
            for sock in rst_socks:
                sock.close()
            time.sleep(0.45)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as clean:
                final_port_box.append(int(clean.getsockname()[1]))
                clean.sendall(b"GET /clean HTTP/1.1\r\nHost: localhost\r\n\r\n")
                _ = clean.recv(128)

        records, _ = _run_daemon_with_workload(
            daemon_path, ["-p", str(port), "-t", str(srv_proc.pid), "-d", "6", "-j"], _rst_then_seq,
        )
    finally:
        srv_proc.terminate()
        srv_proc.wait(timeout=5)

    clean_port = final_port_box[0] if final_port_box else -1
    clean_recs = [
        r for r in records
        if int(r.get("src_port", 0)) == clean_port or int(r.get("dst_port", 0)) == clean_port
    ]
    clean_modes = {str(r.get("attribution_mode", "")) for r in clean_recs if r.get("attribution_mode")}
    passed = "EXACT_1_TO_1" in clean_modes and "MULTIPLEXED_TID" not in clean_modes
    return {
        "id": "T4-01", "status": "PASS" if passed else "FAIL",
        "clean_port": clean_port, "clean_modes": sorted(clean_modes),
    }


def main(argv: list[str] | None = None) -> int:
    """Execute Tier 3 & Tier 4 live ADR-02 Phase 1 kernel verification scenarios."""
    parser = argparse.ArgumentParser(description="Live Rocky Linux 9.8 ADR-02 Phase 1 E2E Verifier")
    parser.add_argument("--daemon", default="./tracer_daemon", help="Path to tracer_daemon binary")
    parser.add_argument("--out", default="", help="Optional output JSON report path")
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        sys.stderr.write("Error: verify_phase1_live_e2e.py requires root (CAP_BPF + CAP_SYS_ADMIN)\n")
        return 1

    results = [
        _run_t3_01_python_asyncio_mn(args.daemon),
        _run_t3_02_sequential_control(args.daemon),
        _run_t3_03_native_tail_user_stack(args.daemon),
        _run_t3_05_nodejs_libuv_mn(args.daemon),
        _run_t3_06_java_nio_mn(args.daemon),
        _run_t3_07_container_nspid_perfmap(),
        _run_t3_08_keepalive_split_outbound_db(args.daemon),
        _run_t4_01_abrupt_rst_chaos(args.daemon),
    ]
    failed = [item for item in results if item["status"] == "FAIL"]
    report = {
        "status": "PASS" if not failed else "FAIL",
        "passed": sum(1 for item in results if item["status"] == "PASS"),
        "skipped": sum(1 for item in results if item["status"] == "SKIP"),
        "failed": len(failed),
        "results": results,
    }
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
