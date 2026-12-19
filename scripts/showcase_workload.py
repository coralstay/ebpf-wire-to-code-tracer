#!/usr/bin/env python3
# ---
# title: scripts.showcase_workload
# description: 실커널 VHS 녹화 및 쇼케이스 실측 샘플 수집용 비모의(Non-Mock) 원격 워크로드(Node.js · JVM · Python · Native C) 제어기
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 선언형 VHS 녹화 스크립트(tapes/*.tape)가 모의 서버(mock_server) 없이 실제 Node.js·JVM(OpenJDK)·Python·네이티브 C
#   서버를 원격 리눅스 커널(ebpf-wire-to-code-tracer 가상 머신)에 기동·호출·정리할 수 있도록 재현 가능한 단일 Python 제어기를 제공한다.
# [동작] 입력: start-node|stop-node|start-jvm|stop-jvm|start-c|stop-c|start-py|stop-py 서브커맨드와 --host/--port →
#   처리: SSH로 원격 실제 서버 기동, 지정 지연 후 실제 curl 요청 송신, 종료 시 원격 프로세스 및 /tmp 임시 파일 정리 →
#   출력: EX_OK(0) 또는 비정상 시 비0 종료 코드.
# [확인] tapes/*.tape 녹화 및 vhs validate, scripts/build_site.py --check --strict, ruff check, source-header lint.
# [한계] 대상 호스트(--host)에 passwordless SSH, node, java/javac, python3, gcc, curl이 준비되어 있어야 한다.

"""Non-mock remote workload helper for real-kernel VHS showcase recordings."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray import resolve_target_host
from kray.transport.ssh_transport import build_ssh_prefix, validate_ssh_host

_NODE_SERVER = """
const http = require('http');
const srv = http.createServer((req, res) => {
  const delay = req.url.includes('slow') ? 35 : 0;
  setTimeout(() => {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'keep-alive' });
    res.write('chunk1-');
    setTimeout(() => res.end('chunk2-ok\\n'), 2);
  }, delay);
});
srv.keepAliveTimeout = 10000;
srv.listen(__PORT__, '127.0.0.1');
"""

_JVM_SERVER = r"""
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

public class KrayJvmServer {
    public static void main(String[] args) throws Exception {
        int port = (args.length > 0) ? Integer.parseInt(args[0]) : 18204;
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 32);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if (path.contains("slow")) {
                try { Thread.sleep(35); } catch (InterruptedException ignored) {}
            }
            byte[] body = "real-jvm-ok\n".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();
    }
}
"""

_PY_SERVER = """
import http.server, socketserver, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(0.025)
        body = b'real-python-ok\\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(('127.0.0.1', __PORT__), H) as httpd:
    httpd.serve_forever()
"""

_NATIVE_C_SERVER = r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((noinline))
long real_app_compute(int iters) {
    volatile long acc = 0;
    for (int i = 0; i < iters; i++) {
        acc += (i * 7) ^ 0x5a;
    }
    usleep(14000);
    return acc;
}

int main(int argc, char **argv) {
    int port = (argc > 1) ? atoi(argv[1]) : 18202;
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
        return 1;
    }
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nuprobe-ok";
    char buf[512];
    for (;;) {
        int c = accept(fd, NULL, NULL);
        if (c < 0) continue;
        (void)read(c, buf, sizeof(buf));
        (void)real_app_compute(120000);
        (void)write(c, resp, strlen(resp));
        close(c);
    }
}
"""


def _ssh_run(host: str, cmd: str, timeout: float = 45.0) -> int:
    safe_host = validate_ssh_host(host)
    ssh_prefix = build_ssh_prefix(safe_host)
    proc = subprocess.run(
        [*ssh_prefix, cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0 and proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    return proc.returncode


def _wait_kray_ready(delay: float) -> str:
    clamped = max(0.0, min(float(delay), 30.0))
    return (
        "i=0; while [ $i -lt 160 ]; do "
        "sudo -n test -e /sys/fs/bpf/kray_runtime_config_map && break; "
        f"sleep 0.25; i=$((i+1)); done; sleep {clamped:.2f}"
    )


def _wait_ready_shell(port: int, tries: int, sleep_sec: float) -> str:
    seq = " ".join(str(i) for i in range(1, tries + 1))
    return (
        f"ready=0; for _w in {seq}; do "
        f"if curl -sS --max-time 2 http://127.0.0.1:{port}/fast >/dev/null 2>&1; then ready=1; break; fi; "
        f"sleep {sleep_sec}; done; [ \"$ready\" -eq 1 ]"
    )


def _spawn_detached_py(server_argv: list[str], pid_path: str, curl_seq: str) -> str:
    watch_pid = f"{pid_path}.watch"
    return (
        "python3 - <<'PYEOF'\n"
        "import shutil, subprocess\n"
        f"argv = {server_argv!r}\n"
        "if argv and argv[0] == 'node':\n"
        "    argv = [shutil.which('node') or '/usr/local/bin/node', *argv[1:]]\n"
        "p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, "
        "stderr=subprocess.DEVNULL, start_new_session=True)\n"
        f"open({pid_path!r}, 'w').write(str(p.pid))\n"
        f"w = subprocess.Popen(['sh', '-c', {curl_seq!r}], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, "
        "stderr=subprocess.DEVNULL, start_new_session=True)\n"
        f"open({watch_pid!r}, 'w').write(str(w.pid))\n"
        "PYEOF"
    )


def _stop_pids_cmd(pid_path: str, extra_files: str = "", proc_token: str = "") -> str:
    watch_pid = f"{pid_path}.watch"
    tail = f" {extra_files}" if extra_files else ""
    kill_stale = ""
    if proc_token:
        kill_stale = (
            "\npython3 - <<'PYKILL'\n"
            "import os, signal, time\n"
            f"tok = {proc_token!r}\n"
            "skip = {os.getpid(), os.getppid()}\n"
            "victims = []\n"
            "for d in os.listdir('/proc'):\n"
            "    if not d.isdigit():\n"
            "        continue\n"
            "    pid = int(d)\n"
            "    if pid in skip:\n"
            "        continue\n"
            "    try:\n"
            "        raw = open(f'/proc/{pid}/cmdline', 'rb').read()\n"
            "    except OSError:\n"
            "        continue\n"
            "    parts = [p.decode('utf-8', 'ignore') for p in raw.split(b'\\x00') if p]\n"
            "    if not parts:\n"
            "        continue\n"
            "    exe = os.path.basename(parts[0])\n"
            "    if exe in ('sh', 'bash', 'zsh', 'sshd', 'python3') and 'PYKILL' in ' '.join(parts):\n"
            "        continue\n"
            "    if exe in ('sh', 'bash', 'zsh', 'sshd'):\n"
            "        continue\n"
            "    if tok in ' '.join(parts):\n"
            "        victims.append(pid)\n"
            "        try:\n"
            "            os.kill(pid, signal.SIGTERM)\n"
            "        except OSError:\n"
            "            pass\n"
            "if victims:\n"
            "    time.sleep(0.15)\n"
            "    for pid in victims:\n"
            "        try:\n"
            "            os.kill(pid, signal.SIGKILL)\n"
            "        except OSError:\n"
            "            pass\n"
            "PYKILL\n"
        )
    return (
        f"for pf in {watch_pid} {pid_path}; do "
        'if [ -f "$pf" ]; then kill $(cat "$pf") 2>/dev/null || true; fi; '
        "done"
        f"{kill_stale}\n"
        f"rm -f {watch_pid} {pid_path}{tail}"
    )


def _start_node(host: str, port: int, delay: float) -> int:
    js_path = f"/tmp/kray_vhs_node_{port}.js"
    pid_path = f"/tmp/kray_vhs_node_{port}.pid"
    src = _NODE_SERVER.replace("__PORT__", str(port))
    curl_seq = (
        f"{_wait_kray_ready(delay)}; "
        f"curl -sS --http1.1 http://127.0.0.1:{port}/fast http://127.0.0.1:{port}/fast http://127.0.0.1:{port}/slow >/dev/null; "
        f"sleep 0.4; "
        f"curl -sS --http1.1 http://127.0.0.1:{port}/fast2 http://127.0.0.1:{port}/slow2 >/dev/null"
    )
    cmd = (
        f"{_stop_pids_cmd(pid_path, js_path, js_path)}\n"
        f"cat <<'EOF' > {js_path}\n{src}\nEOF\n"
        f"{_spawn_detached_py(['node', js_path], pid_path, curl_seq)}\n"
        f"{_wait_ready_shell(port, 10, 0.2)}"
    )
    return _ssh_run(host, cmd)


def _stop_node(host: str, port: int) -> int:
    pid_path = f"/tmp/kray_vhs_node_{port}.pid"
    js_path = f"/tmp/kray_vhs_node_{port}.js"
    return _ssh_run(host, _stop_pids_cmd(pid_path, js_path, js_path))


def _start_c(host: str, port: int, delay: float) -> int:
    src_path = "/tmp/kray_vhs_c_app.c"
    bin_path = "/tmp/kray_vhs_c_app"
    pid_path = f"/tmp/kray_vhs_c_{port}.pid"
    curl_seq = (
        f"{_wait_kray_ready(delay)}; "
        f"curl -sS http://127.0.0.1:{port}/u1 >/dev/null; "
        f"sleep 0.5; "
        f"curl -sS http://127.0.0.1:{port}/u2 >/dev/null"
    )
    cmd = (
        f"{_stop_pids_cmd(pid_path, f'{bin_path} {src_path}', f'{bin_path} {port}')}\n"
        f"cat <<'EOF' > {src_path}\n{_NATIVE_C_SERVER}\nEOF\n"
        f"gcc -O0 -g -fno-inline -fno-omit-frame-pointer {src_path} -o {bin_path}\n"
        f"{_spawn_detached_py([bin_path, str(port)], pid_path, curl_seq)}\n"
        f"{_wait_ready_shell(port, 10, 0.2)}"
    )
    return _ssh_run(host, cmd, timeout=30.0)


def _stop_c(host: str, port: int) -> int:
    pid_path = f"/tmp/kray_vhs_c_{port}.pid"
    return _ssh_run(host, _stop_pids_cmd(pid_path, "/tmp/kray_vhs_c_app /tmp/kray_vhs_c_app.c", f"/tmp/kray_vhs_c_app {port}"))


def _start_jvm(host: str, port: int, delay: float) -> int:
    java_path = "/tmp/KrayJvmServer.java"
    pid_path = f"/tmp/kray_vhs_jvm_{port}.pid"
    curl_seq = (
        f"{_wait_kray_ready(delay)}; "
        f"curl -sS --http1.1 http://127.0.0.1:{port}/fast http://127.0.0.1:{port}/fast http://127.0.0.1:{port}/slow >/dev/null; "
        f"sleep 0.4; "
        f"curl -sS --http1.1 http://127.0.0.1:{port}/fast2 http://127.0.0.1:{port}/slow2 >/dev/null"
    )
    cmd = (
        f"{_stop_pids_cmd(pid_path, '/tmp/KrayJvmServer.java /tmp/KrayJvmServer.class', f'KrayJvmServer {port}')}\n"
        f"cat <<'EOF' > {java_path}\n{_JVM_SERVER}\nEOF\n"
        f"javac -d /tmp {java_path}\n"
        f"{_spawn_detached_py(['java', '-cp', '/tmp', 'KrayJvmServer', str(port)], pid_path, curl_seq)}\n"
        f"{_wait_ready_shell(port, 14, 0.25)}"
    )
    return _ssh_run(host, cmd, timeout=45.0)


def _stop_jvm(host: str, port: int) -> int:
    pid_path = f"/tmp/kray_vhs_jvm_{port}.pid"
    return _ssh_run(host, _stop_pids_cmd(pid_path, "/tmp/KrayJvmServer.java /tmp/KrayJvmServer.class", f"KrayJvmServer {port}"))


def _start_py(host: str, port: int, delay: float) -> int:
    py_path = f"/tmp/kray_vhs_py_{port}.py"
    pid_path = f"/tmp/kray_vhs_py_{port}.pid"
    src = _PY_SERVER.replace("__PORT__", str(port))
    curl_seq = (
        f"{_wait_kray_ready(delay)}; "
        f"curl -sS http://127.0.0.1:{port}/r1 >/dev/null; "
        f"sleep 0.5; "
        f"curl -sS http://127.0.0.1:{port}/r2 >/dev/null"
    )
    cmd = (
        f"{_stop_pids_cmd(pid_path, py_path, py_path)}\n"
        f"cat <<'EOF' > {py_path}\n{src}\nEOF\n"
        f"{_spawn_detached_py(['python3', py_path], pid_path, curl_seq)}\n"
        f"{_wait_ready_shell(port, 10, 0.2)}"
    )
    return _ssh_run(host, cmd)


def _stop_py(host: str, port: int) -> int:
    pid_path = f"/tmp/kray_vhs_py_{port}.pid"
    py_path = f"/tmp/kray_vhs_py_{port}.py"
    return _ssh_run(host, _stop_pids_cmd(pid_path, py_path, py_path))


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch non-mock remote workload start/stop actions."""
    parser = argparse.ArgumentParser(description="Manage non-mock remote workloads for VHS showcase tapes.")
    parser.add_argument(
        "action",
        choices=["start-node", "stop-node", "start-jvm", "stop-jvm", "start-c", "stop-c", "start-py", "stop-py"],
    )
    parser.add_argument("--host", default=resolve_target_host())
    parser.add_argument("--port", type=int, default=18201)
    parser.add_argument("--delay", type=float, default=0.5)
    args = parser.parse_args(argv)
    if not (1 <= args.port <= 65535):
        parser.error(f"--port must be between 1 and 65535, got {args.port}")
    try:
        safe_host = validate_ssh_host(args.host)
    except ValueError as exc:
        parser.error(str(exc))

    dispatch = {
        "start-node": lambda: _start_node(safe_host, args.port, args.delay),
        "stop-node": lambda: _stop_node(safe_host, args.port),
        "start-jvm": lambda: _start_jvm(safe_host, args.port, args.delay),
        "stop-jvm": lambda: _stop_jvm(safe_host, args.port),
        "start-c": lambda: _start_c(safe_host, args.port, args.delay),
        "stop-c": lambda: _stop_c(safe_host, args.port),
        "start-py": lambda: _start_py(safe_host, args.port, args.delay),
        "stop-py": lambda: _stop_py(safe_host, args.port),
    }
    rc = dispatch[args.action]()
    if rc != 0:
        print(json.dumps({"action": args.action, "status": "failed", "rc": rc}), file=sys.stderr)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
