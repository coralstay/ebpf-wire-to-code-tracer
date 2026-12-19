#!/usr/bin/env python3
# ---
# title: scripts.showcase_workload
# description: 실커널 VHS 녹화 및 쇼케이스 실측 샘플 수집용 비모의(Non-Mock) 원격 워크로드(Node.js · Python · Native C) 제어기
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 선언형 VHS 녹화 스크립트(tapes/*.tape)가 모의 서버(mock_server) 없이 실제 Node.js·Python·네이티브 C
#   서버를 원격 리눅스 커널(ebpf-vm)에 기동·호출·정리할 수 있도록 재현 가능한 단일 Python 제어기를 제공한다.
# [동작] 입력: start-node|stop-node|start-c|stop-c|start-py|stop-py 서브커맨드와 --host/--port →
#   처리: SSH로 원격 실제 서버 기동, 지정 지연 후 실제 curl 요청 송신, 종료 시 원격 프로세스 및 /tmp 임시 파일 정리 →
#   출력: EX_OK(0) 또는 비정상 시 비0 종료 코드.
# [확인] tapes/*.tape 녹화 및 vhs validate, scripts/build_site.py --check --strict, ruff check, source-header lint.
# [한계] 대상 호스트(--host)에 passwordless SSH, node, python3, gcc, curl이 준비되어 있어야 한다.

"""Non-mock remote workload helper for real-kernel VHS showcase recordings."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence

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
    proc = subprocess.run(
        [
            "ssh",
            "-n",
            "-o",
            "BatchMode=yes",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPath=/tmp/kray_vhs_cm_%r_%h_%p.sock",
            "-o",
            "ControlPersist=300",
            host,
            cmd,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0 and proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    return proc.returncode


_WAIT_KRAY_READY = (
    "i=0; while [ $i -lt 160 ]; do "
    "sudo -n test -e /sys/fs/bpf/kray_runtime_config_map && break; "
    "sleep 0.25; i=$((i+1)); done; sleep 0.5"
)


def _spawn_detached_py(server_argv: list[str], pid_path: str, curl_seq: str) -> str:
    return (
        "python3 - <<'PYEOF'\n"
        "import subprocess\n"
        f"p = subprocess.Popen({server_argv!r}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, "
        "stderr=subprocess.DEVNULL, start_new_session=True)\n"
        f"open({pid_path!r}, 'w').write(str(p.pid))\n"
        f"subprocess.Popen(['sh', '-c', {curl_seq!r}], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, "
        "stderr=subprocess.DEVNULL, start_new_session=True)\n"
        "PYEOF"
    )


def _start_node(host: str, port: int, delay: float) -> int:
    del delay
    js_path = f"/tmp/kray_vhs_node_{port}.js"
    pid_path = f"/tmp/kray_vhs_node_{port}.pid"
    src = _NODE_SERVER.replace("__PORT__", str(port))
    curl_seq = (
        f"sleep 0.4; curl -sS http://127.0.0.1:{port}/fast >/dev/null 2>&1 || true; "
        f"{_WAIT_KRAY_READY}; "
        f"curl -sS --http1.1 http://127.0.0.1:{port}/fast http://127.0.0.1:{port}/fast http://127.0.0.1:{port}/slow >/dev/null; "
        f"sleep 0.4; "
        f"curl -sS --http1.1 http://127.0.0.1:{port}/fast2 http://127.0.0.1:{port}/slow2 >/dev/null"
    )
    cmd = f"cat <<'EOF' > {js_path}\n{src}\nEOF\n{_spawn_detached_py(['node', js_path], pid_path, curl_seq)}"
    return _ssh_run(host, cmd)


def _stop_node(host: str, port: int) -> int:
    pid_path = f"/tmp/kray_vhs_node_{port}.pid"
    js_path = f"/tmp/kray_vhs_node_{port}.js"
    cmd = f"if [ -f {pid_path} ]; then kill $(cat {pid_path}) 2>/dev/null || true; fi; rm -f {pid_path} {js_path}"
    return _ssh_run(host, cmd)


def _start_c(host: str, port: int, delay: float) -> int:
    del delay
    src_path = "/tmp/kray_vhs_c_app.c"
    bin_path = "/tmp/kray_vhs_c_app"
    pid_path = f"/tmp/kray_vhs_c_{port}.pid"
    curl_seq = (
        f"{_WAIT_KRAY_READY}; "
        f"curl -sS http://127.0.0.1:{port}/u1 >/dev/null; "
        f"sleep 0.5; "
        f"curl -sS http://127.0.0.1:{port}/u2 >/dev/null"
    )
    cmd = (
        f"cat <<'EOF' > {src_path}\n{_NATIVE_C_SERVER}\nEOF\n"
        f"gcc -O0 -g -fno-inline -fno-omit-frame-pointer {src_path} -o {bin_path}\n"
        f"{_spawn_detached_py([bin_path, str(port)], pid_path, curl_seq)}"
    )
    return _ssh_run(host, cmd, timeout=30.0)


def _stop_c(host: str, port: int) -> int:
    pid_path = f"/tmp/kray_vhs_c_{port}.pid"
    cmd = (
        f"if [ -f {pid_path} ]; then kill $(cat {pid_path}) 2>/dev/null || true; fi; "
        f"rm -f {pid_path} /tmp/kray_vhs_c_app /tmp/kray_vhs_c_app.c"
    )
    return _ssh_run(host, cmd)


def _start_py(host: str, port: int, delay: float) -> int:
    del delay
    py_path = f"/tmp/kray_vhs_py_{port}.py"
    pid_path = f"/tmp/kray_vhs_py_{port}.pid"
    src = _PY_SERVER.replace("__PORT__", str(port))
    curl_seq = (
        f"{_WAIT_KRAY_READY}; "
        f"curl -sS http://127.0.0.1:{port}/r1 >/dev/null; "
        f"sleep 0.5; "
        f"curl -sS http://127.0.0.1:{port}/r2 >/dev/null"
    )
    cmd = f"cat <<'EOF' > {py_path}\n{src}\nEOF\n{_spawn_detached_py(['python3', py_path], pid_path, curl_seq)}"
    return _ssh_run(host, cmd)


def _stop_py(host: str, port: int) -> int:
    pid_path = f"/tmp/kray_vhs_py_{port}.pid"
    py_path = f"/tmp/kray_vhs_py_{port}.py"
    cmd = f"if [ -f {pid_path} ]; then kill $(cat {pid_path}) 2>/dev/null || true; fi; rm -f {pid_path} {py_path}"
    return _ssh_run(host, cmd)


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch non-mock remote workload start/stop actions."""
    parser = argparse.ArgumentParser(description="Manage non-mock remote workloads for VHS showcase tapes.")
    parser.add_argument("action", choices=["start-node", "stop-node", "start-c", "stop-c", "start-py", "stop-py"])
    parser.add_argument("--host", default="ebpf-vm")
    parser.add_argument("--port", type=int, default=18201)
    parser.add_argument("--delay", type=float, default=1.8)
    args = parser.parse_args(argv)

    dispatch = {
        "start-node": lambda: _start_node(args.host, args.port, args.delay),
        "stop-node": lambda: _stop_node(args.host, args.port),
        "start-c": lambda: _start_c(args.host, args.port, args.delay),
        "stop-c": lambda: _stop_c(args.host, args.port),
        "start-py": lambda: _start_py(args.host, args.port, args.delay),
        "stop-py": lambda: _stop_py(args.host, args.port),
    }
    rc = dispatch[args.action]()
    if rc != 0:
        print(json.dumps({"action": args.action, "status": "failed", "rc": rc}), file=sys.stderr)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
