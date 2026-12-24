# ---
# title: kray.cli.remote_batch_handlers
# description: 100개 배치 검증의 비-트레이스 전략 핸들러 및 슬로우 컨슈머 프로브
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] remote_verify_ops.py에서 비-트레이스 시나리오(proto, selftest, agent, remote_action)
#   전략 핸들러와 슬로우 컨슈머 소켓 프로브를 분리해 모듈 임포트 팬아웃(FF-06 <= 15)과
#   파일 크기를 낮춘다.
# [동작] 입력: catalog_100 시나리오 딕셔너리와 서버 프로세스 홀더 → 처리: 종류별 서브프로세스
#   실행 및 출력 검증 → 출력: 종료 코드(0 성공, 1 실패).
# [확인] test_advanced_quality.py(FF-01..FF-06), test_round5_security_regressions.py 통과.
# [한계] selftest 및 live agent 경로는 Rocky Linux 9.8 aarch64 게스트에서만 전체 실행된다.

"""Non-trace batch scenario handlers and slow-consumer socket probe."""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kray.cli.trace_args import validate_probe_target_path
from kray.transport.process_runner import stop_process_safely

ServerHolder = list["subprocess.Popen[bytes] | None"]
NonTraceHandler = Callable[
    [dict[str, Any], ServerHolder],
    tuple[subprocess.CompletedProcess[str], bool, str],
]


def send_slow_consumer_probe(custom_url: str) -> None:
    """Issue a small-RCVBUF TCP request to exercise kernel send-buffer backpressure."""
    request_target = validate_probe_target_path(custom_url)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as slow_socket:
            slow_socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            slow_socket.settimeout(2.0)
            slow_socket.connect(("127.0.0.1", 8080))
            slow_socket.sendall(
                f"GET {request_target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode()
            )
            time.sleep(0.025)
            while slow_socket.recv(65536):
                pass
    except OSError:
        pass


def handle_batch_proto(
    item: dict[str, Any],
    _server_holder: ServerHolder,
) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    run_result = subprocess.run(
        [sys.executable, "-m", "kray", "proto", *item["proto_args"]],
        capture_output=True,
        text=True,
        check=False,
    )
    passed = (
        run_result.returncode == 0
        and "UNKNOWN_RAW_FRAME_PAYLOAD" not in run_result.stdout
        and len(run_result.stdout) >= 100
    )
    return run_result, passed, f"dissected={len(run_result.stdout)}B"


def handle_batch_selftest(
    item: dict[str, Any],
    _server_holder: ServerHolder,
) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    run_result = subprocess.run(
        ["sudo", "./test_progs", item["selftest_arg"]],
        capture_output=True,
        text=True,
        check=False,
    )
    stdout_text = run_result.stdout
    has_zero_fail = (
        (", 0/" in stdout_text and "FAILED" in stdout_text)
        and "0/7 PASSED" not in stdout_text
        and "0/1 PASSED" not in stdout_text
    )
    passed = run_result.returncode == 0 and "PASSED" in stdout_text and has_zero_fail
    return run_result, passed, f"kernel_selftest={item['selftest_arg']}"


def rewrite_agent_args_isolated(raw_args: list[str], temp_dir: Path) -> list[str]:
    agent_args = list(raw_args)
    if "--mode" in agent_args:
        mode_index = agent_args.index("--mode")
        if mode_index + 1 < len(agent_args):
            agent_args[mode_index + 1] = "live"
    elif "--discover-ports" not in agent_args:
        agent_args.extend(["--mode", "live"])
    if "--compare" in agent_args:
        compare_index = agent_args.index("--compare")
        if compare_index + 2 < len(agent_args):
            agent_args[compare_index + 1] = str(temp_dir / "ai_diagnosis.json")
            agent_args[compare_index + 2] = str(temp_dir / "ai_diagnosis_patched.json")
        if "--generate-patched" not in agent_args:
            agent_args.append("--generate-patched")
    if "--discover-ports" not in agent_args:
        agent_args.extend([
            "--out", str(temp_dir / "trace_output"),
            "--ai-report", str(temp_dir / "ai_diagnosis.json"),
            "--html-out", str(temp_dir / "trace_dashboard.html"),
        ])
    if "--binary" not in agent_args and Path("./mock_server").is_file():
        agent_args.extend(["--binary", "./mock_server"])
    if "--lib" not in agent_args and Path("./libcrypto_mock.so").is_file():
        agent_args.extend(["--lib", "./libcrypto_mock.so"])
    return agent_args


def handle_batch_agent(
    item: dict[str, Any],
    _server_holder: ServerHolder,
) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    with tempfile.TemporaryDirectory(prefix="kray_batch_agent_") as temp_name:
        temp_dir = Path(temp_name)
        agent_args = rewrite_agent_args_isolated(list(item["agent_args"]), temp_dir)
        daemon_env = f"KRAY_DAEMON={(Path.cwd() / 'tracer_daemon').resolve()}"
        try:
            run_result = subprocess.run(
                ["sudo", "env", daemon_env, sys.executable, "-m", "kray", "agent", *agent_args],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        finally:
            subprocess.run(
                ["sudo", "rm", "-rf", "--", str(temp_dir)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    passed = run_result.returncode == 0 and bool(run_result.stdout.strip())
    tag = "port_scan_ok" if "--discover-ports" in agent_args else "ai_agent_live_ok"
    return run_result, passed, tag


def handle_batch_remote_action(
    item: dict[str, Any],
    server_holder: ServerHolder,
) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    action_name = item["remote_action"]
    action_arg = "verify-claims" if action_name == "claims" else action_name
    if action_name == "test-verdict-and-max-events":
        stop_process_safely(server_holder[0])
        server_holder[0] = None
    try:
        run_result = subprocess.run(
            [sys.executable, "kray/remote_target.py", action_arg],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
    finally:
        if action_name == "test-verdict-and-max-events":
            server_holder[0] = subprocess.Popen(
                ["./mock_server", "8080"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.3)
    return run_result, run_result.returncode == 0, f"empirical_action={action_name}"


NON_TRACE_HANDLERS: dict[str, NonTraceHandler] = {
    "proto": handle_batch_proto,
    "selftest": handle_batch_selftest,
    "agent": handle_batch_agent,
    "remote_action": handle_batch_remote_action,
}  # ---- 1


def run_batch_non_trace_item(item: dict[str, Any], server_holder: ServerHolder) -> int:
    scenario_id, kind, layer, title = item["id"], item["kind"], item["layer"], item["title"]
    handler = NON_TRACE_HANDLERS.get(kind)
    if handler is None:
        sys.stderr.write(f"[FAIL] Scenario #{scenario_id:03d}: unsupported scenario kind '{kind}'\n")
        return 1
    run_result, passed, tag = handler(item, server_holder)
    missing_stdout = any(req not in run_result.stdout for req in item.get("expect_stdout", []))
    if not passed or missing_stdout:
        sys.stderr.write(
            f"[FAIL] Scenario #{scenario_id:03d}: {kind} failed\n{run_result.stdout}\n{run_result.stderr or ''}\n"
        )
        return 1
    print(f"[PASS #{scenario_id:03d}/100] [{layer:10s}] {title} -> ({tag}, rc=0)", flush=True)
    return 0


# ======== 노트 ========
# 1 종류별 전략 핸들러 디스패치 테이블
#   설명: 4분기 조건문을 kind 키 기반 전략 함수 맵으로 유지해 순환복잡도(FF-03)를 낮추고 시나리오 유형 확장 시 개방-폐쇄 원칙(OCP)을 만족한다.
#   개념: 리팩터링 2판(Replace Conditional with Dispatch Map) · 클린 소프트웨어(OCP)
