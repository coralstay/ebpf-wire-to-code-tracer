# ---
# title: kray.sla.harness_runner
# description: SLA 벤치마크 C 하네스(fast_http_srv·openloop_gen) 컴파일·실행 및 준비 대기 어댑터
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 bpf_introspect.py에 커널 상태 조회와 C 하네스 빌드/부하 생성 및 준비 대기 책임이
#   혼재되어 26개 함수·15개 임포트(FF-06 상한)의 비대 어댑터가 되었다. 또한 run_openloop() 경로
#   미검증(HTTP CRLF 주입·CWE-113 및 512B 스택 초과 읽기·CWE-125)과 compile_c_harnesses()의
#   .c 심볼릭 링크 덮어쓰기(CWE-59)를 방어적 검증 및 O_CREAT|O_EXCL|O_NOFOLLOW(0o600)로 차단한다.
#   참고 도서: 리팩터링 2판(Extract Module), 클린 소프트웨어(SRP/ISP), 굳코드 배드코드.
#   참고 표준: RFC 3986 §3.3, RFC 9112 §3.2, OWASP ASVS v5.0, MITRE CWE-59/CWE-113/CWE-125,
#   ISO/IEC 25010:2023, Linux bpf(2), bpftool-prog(8), RFC 8259(JSON).
# [동작] 입력: 빌드 디렉터리·포트·RPS·실행 시간·HTTP 경로 → 처리: 0o700 빌드 디렉터리 검증 및
#   O_EXCL|O_NOFOLLOW(0o600) C 소스 생성·컴파일, RFC 3986 경로 화이트리스트 검증 및 Open-Loop
#   생성기 JSON 파싱 → 출력: OpenLoopGenResult 딕셔너리.
# [확인] test_unit_transport_and_sla.py, test_advanced_quality.py 통과.
# [한계] 실제 C 하네스 컴파일과 BPF 부착 대기는 gcc 및 Linux 커널 환경에서 실행된다.

"""C SLA harness compiler, open-loop generator runner, and readiness wait helpers."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from kray.sla.c_templates import FAST_HTTP_SERVER_C, OPENLOOP_GEN_C
from kray.sla.kernel_introspect import (
    PINNED_CONFIG_PATH,
    bpftool_json,
    path_exists_privileged,
    run_command,
)
from kray.sla.openloop_stats import OpenLoopGenResult
from kray.transport.cache_store import is_verified_private_dir

__all__ = [
    "compile_c_harnesses",
    "run_openloop",
    "wait_for_daemon_ready",
    "wait_for_port",
]

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_OPENLOOP_PATH_RE = re.compile(r"^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,384}$")


def wait_for_port(port: int, timeout_sec: float = 5.0) -> None:
    """Poll 127.0.0.1:port until a listening TCP server accepts a connection."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Server did not become ready on 127.0.0.1:{port} within {timeout_sec}s")


def wait_for_daemon_ready(
    daemon: subprocess.Popen[str],
    before_prog_ids: set[int],
    timeout_sec: float = 15.0,
) -> list[dict[str, Any]]:
    """Wait until tracer_daemon pins its config map after attaching all BPF hooks."""  # ---- 1
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            stderr_out = daemon.stderr.read() if daemon.stderr else ""
            raise RuntimeError(f"tracer_daemon exited early (rc={daemon.returncode}): {stderr_out}")
        if path_exists_privileged(PINNED_CONFIG_PATH):
            progs = bpftool_json("prog", "show")
            kray_progs = [prog for prog in progs if prog.get("id") not in before_prog_ids]
            if kray_progs:
                return kray_progs
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for tracer_daemon BPF attachment readiness")


def _write_c_source_exclusive(source_path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
    fd = os.open(str(source_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def _validate_openloop_path(path: str) -> str:
    if not isinstance(path, str) or not _OPENLOOP_PATH_RE.match(path):
        raise ValueError(f"Invalid open-loop HTTP path (RFC 3986 allowlist violated): {path!r}")
    return path


def compile_c_harnesses(build_dir: Path) -> tuple[Path, Path]:
    """Compile kray_fast_http_srv and kray_openloop_gen C harnesses in a verified 0o700 dir."""
    if not is_verified_private_dir(build_dir):
        raise PermissionError(f"Refusing to compile C harnesses in unverified directory: {build_dir}")
    server_source = build_dir / "kray_fast_http_srv.c"
    server_binary = build_dir / "kray_fast_http_srv"
    generator_source = build_dir / "kray_openloop_gen.c"
    generator_binary = build_dir / "kray_openloop_gen"
    _write_c_source_exclusive(server_source, FAST_HTTP_SERVER_C)
    _write_c_source_exclusive(generator_source, OPENLOOP_GEN_C)
    run_command(
        [
            "gcc", "-O2", "-g", "-fno-omit-frame-pointer", "-Wall", "-Werror", "-pthread",
            str(server_source), "-o", str(server_binary),
        ]
    )
    run_command(
        [
            "gcc", "-O2", "-Wall", "-Werror", "-pthread",
            str(generator_source), "-lm", "-o", str(generator_binary),
        ]
    )
    return server_binary, generator_binary


def run_openloop(
    generator_binary: Path,
    port: int,
    rps: float,
    duration_sec: float,
    conns: int = 32,
    path: str = "/bench",
    *,
    close_per_req: bool = False,
) -> OpenLoopGenResult:
    """Run the compiled C open-loop load generator and decode its JSON telemetry."""  # ---- 2
    import math

    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid open-loop target port: {port!r}")
    if not isinstance(conns, int) or isinstance(conns, bool) or not (1 <= conns <= 256):
        raise ValueError(f"Invalid open-loop connection count: {conns!r}")
    rps_f = float(rps)
    dur_f = float(duration_sec)
    if not math.isfinite(rps_f) or not (0.0 < rps_f <= 1_000_000.0):
        raise ValueError(f"Invalid open-loop RPS (must be finite in (0, 1e6]): {rps!r}")
    if not math.isfinite(dur_f) or not (0.0 < dur_f <= 3600.0):
        raise ValueError(f"Invalid open-loop duration_sec (must be finite in (0, 3600]): {duration_sec!r}")
    safe_path = _validate_openloop_path(path)
    command_argv = [
        str(generator_binary),
        "--port",
        str(port),
        "--rps",
        f"{rps_f:.2f}",
        "--duration",
        f"{dur_f:.2f}",
        "--conns",
        str(conns),
        "--path",
        safe_path,
    ]
    if close_per_req:
        command_argv.append("--close")
    command_stdout = run_command(command_argv, timeout=dur_f + 30.0)
    return json.loads(command_stdout.strip())


# ======== 노트 ========
# 1 데몬 BPF 부착 준비 상태 폴링
#   설명: 고정 sleep 대신 PINNED_CONFIG_PATH 생성과 bpftool prog show 신규 프로그램 ID 등장을 확인해 레이스 조건을 방지한다.
#   관련: kray/sla/pillars.py, kray/sla/kernel_introspect.py, backlog/drafts/draft-2
#   개념: Linux bpf(2), bpftool-prog(8), 동기화 폴링
# 2 Open-Loop 부하생성기 키워드 전용 close_per_req 플래그
#   설명: 불리언 위치 인자 함정(FBT002)을 차단하고 shell=False execve로 C 생성기 JSON 출력을 파싱한다.
#   관련: kray/sla/c_templates.py, kray/sla/pillars.py, test_advanced_quality.py
#   개념: 굳코드 배드코드(Ch.3 Boolean Trap), RFC 8259
