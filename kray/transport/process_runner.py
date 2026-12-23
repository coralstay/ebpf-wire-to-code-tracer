# ---
# title: kray.transport.process_runner
# description: PID 단위 안전한 자식 프로세스 수명 관리 컨텍스트 매니저 및 종료 유틸리티
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 stop_process_safely(use_sudo=False, inner_pid=...)가 내부 PID 생존 확인에 무조건
#   sudo -n kill -0(pid_alive_priv)을 호출해 비권한 경로에 sudo 의존을 누출했고, ManagedSubprocess와
#   stop_process_safely가 종료 후 process.stdin/stdout/stderr 파이프를 닫지 않아 ResourceWarning(FD 누수)을
#   유발했다. 또한 pid<=0(브로드캐스트 kill -1/0)과 미검증 signal_name, kill '--' 구분자 누락이
#   존재해 권한 하에서 호스트 전체 프로세스 시그널 전송(CWE-20/CWE-88)이 가능했다.
#   참고: MITRE CWE-20/CWE-88/CWE-78, NIST SP 800-218 SSDF PW.2, POSIX kill(2)/kill(1),
#   Python 3 subprocess.Popen.__exit__, 굳코드 배드코드 Ch.4, Code Complete 2 Ch.8/10, Fluent Python.
# [동작] 입력: subprocess.Popen·sudo 여부·내부 PID → 처리: 양의 정수 PID(bool 제외)·허용 시그널
#   화이트리스트({'INT','TERM','KILL'}) 검증 및 `kill -SIG -- <pid>` 강제, SIGINT/SIGTERM 단계적 종료,
#   타임아웃 시 SIGKILL 회수 및 finally 파이프 스트림 close() 수행 → 출력: 안전한 프로세스 종료.
# [확인] test_unit_transport_and_sla.py, test_advanced_quality.py 통과.
# [한계] sudo가 비밀번호 프롬프트를 요구하는 비대화형 환경에서는 sudo -n 호출이 실패할 수 있다.

"""Managed subprocess lifecycle context manager and safe PID-scoped termination."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from typing import Self

__all__ = [
    "ManagedSubprocess",
    "is_valid_positive_pid",
    "pid_alive",
    "pid_alive_priv",
    "stop_process_safely",
    "sudo_prefix",
]

_ALLOWED_SIGNALS = frozenset({"INT", "TERM", "KILL"})


def is_valid_positive_pid(pid: object) -> bool:
    """Return True iff pid is a strictly positive int (excluding bool, 0, and negative PIDs)."""
    return isinstance(pid, int) and not isinstance(pid, bool) and pid > 0


def sudo_prefix() -> list[str]:
    """Return ['sudo', '-n'] when not already running as euid 0."""
    return [] if os.geteuid() == 0 else ["sudo", "-n"]


def pid_alive_priv(pid: int) -> bool:
    """Check whether a strictly positive possibly privileged PID exists using kill -0 --."""
    if not is_valid_positive_pid(pid):
        return False
    try:
        probe_result = subprocess.run(
            [*sudo_prefix(), "kill", "-0", "--", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
        return probe_result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def pid_alive(pid: int, *, use_sudo: bool = False) -> bool:
    """Check strictly positive process liveness without invoking sudo when use_sudo is False."""  # ---- 1
    if not is_valid_positive_pid(pid):
        return False
    if use_sudo:
        return pid_alive_priv(pid)
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _signal_pid(pid: int, signal_name: str, *, use_sudo: bool) -> None:
    if not is_valid_positive_pid(pid):
        raise ValueError(f"PID must be a strictly positive integer, got {pid!r}")
    if not isinstance(signal_name, str) or signal_name not in _ALLOWED_SIGNALS:
        raise ValueError(f"Unsupported signal_name: {signal_name!r}")
    if use_sudo:
        try:
            subprocess.run(
                [*sudo_prefix(), "kill", f"-{signal_name}", "--", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        return
    signal_value = getattr(signal, f"SIG{signal_name}")
    try:
        os.kill(pid, signal_value)
    except OSError:
        pass


def _close_process_streams(process: subprocess.Popen[Any]) -> None:
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is None:
            continue
        try:
            stream.close()
        except OSError:
            pass


def _has_distinct_inner_pid(process: subprocess.Popen[Any], inner_pid: int | None) -> bool:
    return is_valid_positive_pid(inner_pid) and inner_pid != process.pid


def _force_kill_process(
    process: subprocess.Popen[Any],
    *,
    use_sudo: bool,
    inner_pid: int | None,
) -> None:
    if _has_distinct_inner_pid(process, inner_pid) and inner_pid is not None:
        _signal_pid(inner_pid, "KILL", use_sudo=use_sudo)
    if is_valid_positive_pid(process.pid):
        _signal_pid(process.pid, "KILL", use_sudo=use_sudo)
    try:
        process.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def _wait_and_kill_inner_pid(inner_pid: int, *, use_sudo: bool, grace_sec: float) -> None:
    if not pid_alive(inner_pid, use_sudo=use_sudo):
        return
    grace_deadline = time.monotonic() + min(1.0, max(0.0, float(grace_sec)))
    while time.monotonic() < grace_deadline and pid_alive(inner_pid, use_sudo=use_sudo):
        time.sleep(0.05)
    if pid_alive(inner_pid, use_sudo=use_sudo):
        _signal_pid(inner_pid, "KILL", use_sudo=use_sudo)


def stop_process_safely(
    process: subprocess.Popen[Any] | None,
    *,
    use_sudo: bool = False,
    inner_pid: int | None = None,
    timeout_sec: float = 5.0,
) -> None:
    """Gracefully stop a subprocess, optional sudo inner PID, and close pipe FDs (EC-27/30)."""  # ---- 2
    if process is None:
        return
    has_inner = _has_distinct_inner_pid(process, inner_pid)
    try:
        if has_inner and inner_pid is not None:
            _signal_pid(inner_pid, "INT", use_sudo=use_sudo)
        if process.poll() is None and is_valid_positive_pid(process.pid):
            _signal_pid(process.pid, "INT" if use_sudo else "TERM", use_sudo=use_sudo)
            try:
                process.wait(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                _force_kill_process(process, use_sudo=use_sudo, inner_pid=inner_pid)
        if has_inner and inner_pid is not None:
            _wait_and_kill_inner_pid(inner_pid, use_sudo=use_sudo, grace_sec=timeout_sec)
    finally:
        _close_process_streams(process)


class ManagedSubprocess:
    """Context manager guaranteeing PID-scoped cleanup on normal exit, error, or signal."""

    def __init__(
        self,
        argv: list[str],
        *,
        use_sudo: bool = False,
        timeout_sec: float = 5.0,
        **popen_kwargs: Any,
    ) -> None:
        """Store subprocess launch configuration for deferred context entry."""
        self._argv = list(argv)
        self._use_sudo = use_sudo
        self._timeout_sec = timeout_sec
        self._popen_kwargs = popen_kwargs
        self.process: subprocess.Popen[Any] | None = None
        self.inner_pid: int | None = None

    def stop(self) -> None:
        """Idempotently stop the managed process and close open pipe streams."""
        stop_process_safely(
            self.process,
            use_sudo=self._use_sudo,
            inner_pid=self.inner_pid,
            timeout_sec=self._timeout_sec,
        )
        self.process = None
        self.inner_pid = None

    def __enter__(self) -> Self:
        """Start the configured subprocess and return this lifecycle guard."""
        self.process = subprocess.Popen(self._argv, **self._popen_kwargs)
        return self

    def __exit__(self, _exc_type: object, _exc_value: object, _exc_tb: object) -> None:
        """Terminate the managed subprocess and close its pipe streams on context exit."""
        self.stop()


# ======== 노트 ========
# 1 use_sudo 인식 PID 생존 검사
#   설명: use_sudo=False일 때 os.kill(pid, 0)으로 직접 확인해 비권한 경로에서 불필요한 `sudo -n kill -0` 호출을 제거한다.
#   관련: kray/sla/pillars.py, test_advanced_quality.py
#   개념: POSIX kill(2), 클린 소프트웨어(LSP/SRP)
# 2 PID 단위 안전 종료 및 파이프 FD 회수
#   설명: sudo 래퍼와 내부 데몬 PID를 함께 종료하고 finally에서 stdin/stdout/stderr 파이프를 닫아 ResourceWarning과 잔류 데몬(EC-27, EC-30)을 제거한다.
#   관련: kray/sla/pillars.py, kray/cli/remote_trace_ops.py, test_advanced_quality.py
#   개념: Python subprocess.Popen.__exit__, Code Complete 2(Ch.8/10 리소스 생명주기), 굳코드 배드코드(Ch.4)
