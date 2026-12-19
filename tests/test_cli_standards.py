#!/usr/bin/env python3
# ---
# title: test_cli_standards
# description: Michael Kerrisk TLPI·POSIX CLI 규약 및 tracer_daemon 종료 코드(EX_OK/EX_USAGE/EX_NOPERM) 검증
# authors: [coralstay]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] tracer_daemon의 POSIX 옵션 파싱, 비권한 EX_NOPERM 차단, BSD sysexits.h 종료 코드 규약을
#   자동 검증한다(POSIX IEEE Std 1003.1-2024, Michael Kerrisk TLPI, BSD <sysexits.h>).
# [동작] 입력: tracer_daemon CLI 인자 → 처리: Linux 로컬 또는 원격 VM 실행 후 종료 코드·출력 단언 →
#   출력: unittest 결과.
# [확인] Rocky Linux 9.8 aarch64 VM 대상 test_cli_standards.py 실행으로 검증.
# [한계] macOS 호스트 오프라인 샌드박스에서는 원격 SSH 대상(ebpf-wire-to-code-tracer) 접속이 필요하다.

"""
================================================================================
test_cli_standards.py — Michael Kerrisk TLPI & POSIX CLI Standards Verification
================================================================================
Authoritative References:
  - Michael Kerrisk, "The Linux Programming Interface", Chapter 56, 63, Appendix B
  - POSIX IEEE Std 1003.1-2017 Utility Guidelines 1..13
  - BSD <sysexits.h> Process Status Standards (EX_OK, EX_USAGE, EX_NOPERM)
  - Specification Document: [cli-argument-standards-and-conventions.md](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/README.md)
Target Architecture: Rocky Linux 9.8 aarch64 (5.14.0-687.10.1.el9_8.0.1.aarch64)
================================================================================
"""

import os
import shlex
import subprocess
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

EX_OK = 0
EX_USAGE = 64
EX_UNAVAILABLE = 69
EX_SOFTWARE = 70
EX_OSERR = 71
EX_NOPERM = 77

SSH_TARGET = os.getenv("KRAY_HOST", "ebpf-wire-to-code-tracer")
REMOTE_DIR = os.getenv("KRAY_DIR", "ebpf-wire-to-code-tracer")


DAEMON_TIMEOUT_S = 20.0


def _drop_to_invoking_user(bin_path: str) -> None:
    """When run as root/sudo, drop to SUDO_UID/SUDO_GID or binary owner (non-root) so preflight EX_NOPERM is tested."""
    uid = int(os.environ.get("SUDO_UID") or 0)
    gid = int(os.environ.get("SUDO_GID") or 0)
    if uid <= 0:
        st = os.stat(bin_path)
        uid = st.st_uid if st.st_uid > 0 else 65534
        gid = st.st_gid if st.st_gid > 0 else 65534
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)


def run_daemon_remote(args_str: str) -> subprocess.CompletedProcess:
    """Execute tracer_daemon locally on Linux or on remote target VM without a shell and capture stdout/stderr."""
    local_bin = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tracer_daemon")
    preexec = None
    if sys.platform.startswith("linux") and os.path.exists(local_bin):
        cmd = [local_bin, *shlex.split(args_str)]
        if os.geteuid() == 0:
            preexec = lambda: _drop_to_invoking_user(local_bin)
    else:
        from kray.transport.ssh_transport import build_ssh_control_opts
        remote_bin = f"{REMOTE_DIR}/tracer_daemon"
        cmd = ["ssh", "-q", "-o", "LogLevel=QUIET", *build_ssh_control_opts(), SSH_TARGET, remote_bin, *shlex.split(args_str)]
    res = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        preexec_fn=preexec,
        timeout=DAEMON_TIMEOUT_S,
        check=False,
    )
    # Filter any SSH transport warnings if present
    clean_stderr = "\n".join(
        line for line in res.stderr.splitlines()
        if not line.startswith("**") and "post-quantum" not in line and "openssh.com" not in line
    ).strip()
    res.stderr = clean_stderr
    return res


class TestCliStandards(unittest.TestCase):
    """Test suite validating Michael Kerrisk TLPI CLI Standards."""

    def test_01_help_synopsis_stdout_and_ex_ok(self):
        """Verify -h and --help print to stdout, produce 0 bytes on stderr, and return EX_OK (0)."""
        for flag in ["-h", "--help"]:
            res = run_daemon_remote(flag)
            self.assertEqual(res.returncode, EX_OK, f"Expected EX_OK (0) for {flag}, got {res.returncode}")
            self.assertIn("Usage:", res.stdout, f"{flag} stdout must contain usage synopsis")
            self.assertIn("Options:", res.stdout, f"{flag} stdout must contain options documentation")
            self.assertIn("--ringbuf-mb", res.stdout, f"{flag} stdout must document --ringbuf-mb")
            self.assertIn("--always-on", res.stdout, f"{flag} stdout must document --always-on")
            self.assertEqual(len(res.stderr.strip()), 0, f"{flag} stderr must be empty, got: {res.stderr}")

    def test_02_version_stdout_and_ex_ok(self):
        """Verify -V and --version print to stdout and return EX_OK (0)."""
        for flag in ["-V", "--version"]:
            res = run_daemon_remote(flag)
            self.assertEqual(res.returncode, EX_OK, f"Expected EX_OK (0) for {flag}, got {res.returncode}")
            self.assertIn("tracer_daemon v", res.stdout, f"{flag} stdout must contain version string")
            self.assertEqual(len(res.stderr.strip()), 0, f"{flag} stderr must be empty, got: {res.stderr}")

    def test_03_missing_required_arguments_ex_usage(self):
        """Verify options requiring arguments return EX_USAGE (64) when missing."""
        flags_requiring_args = ["-p", "-t", "-L", "-i", "-b", "-o", "--ringbuf-mb"]
        for flag in flags_requiring_args:
            res = run_daemon_remote(flag)
            self.assertEqual(res.returncode, EX_USAGE, f"Expected EX_USAGE (64) for missing arg on {flag}, got {res.returncode}")
            self.assertIn("requires an argument", res.stderr, f"Missing argument error must be printed on stderr for {flag}")
            self.assertEqual(len(res.stdout.strip()), 0, f"stdout must be empty on missing argument error for {flag}")

    def test_04_unrecognized_options_ex_usage(self):
        """Verify unrecognized flags return EX_USAGE (64) and print error to stderr."""
        invalid_flags = ["-z", "-X", "--non-existent-option", "-9"]
        for flag in invalid_flags:
            res = run_daemon_remote(flag)
            self.assertEqual(res.returncode, EX_USAGE, f"Expected EX_USAGE (64) for invalid flag {flag}, got {res.returncode}")
            self.assertIn("unrecognized option", res.stderr, f"Unrecognized option error must be printed on stderr for {flag}")
            self.assertEqual(len(res.stdout.strip()), 0, f"stdout must be empty on unrecognized option error for {flag}")

    def test_05_out_of_range_port_values_ex_usage(self):
        """Verify out-of-range ports return EX_USAGE (64)."""
        for bad_port in ["-1", "65536", "99999", "abc"]:
            res = run_daemon_remote(f"-p {bad_port}")
            self.assertEqual(res.returncode, EX_USAGE, f"Expected EX_USAGE for port {bad_port}, got {res.returncode}")
            self.assertIn("invalid port value", res.stderr)
            self.assertEqual(len(res.stdout.strip()), 0)

    def test_06_out_of_range_layer_values_ex_usage(self):
        """Verify out-of-range layers and invalid --ringbuf-mb values return EX_USAGE (64)."""
        for bad_layer in ["0", "1", "8", "99", "invalid"]:
            res = run_daemon_remote(f"-L {bad_layer}")
            self.assertEqual(res.returncode, EX_USAGE, f"Expected EX_USAGE for layer {bad_layer}, got {res.returncode}")
            self.assertIn("invalid layer", res.stderr)
            self.assertEqual(len(res.stdout.strip()), 0)
        for bad_rb in ["0", "-1", "-2", "3", "5", "6", "512", "4abc", "abc"]:
            res = run_daemon_remote(f"--ringbuf-mb {bad_rb}")
            self.assertEqual(res.returncode, EX_USAGE, f"Expected EX_USAGE for --ringbuf-mb {bad_rb}, got {res.returncode}")
            self.assertIn("invalid ringbuf-mb value", res.stderr)
            self.assertEqual(len(res.stdout.strip()), 0)

    def test_07_valid_layer_names_parse_cleanly(self):
        """Verify named layers and valid power-of-2 --ringbuf-mb values parse cleanly."""
        for layer_name in ["l2", "xdp", "l3", "ip", "l4", "tcp", "l5", "socket", "l6", "sched", "l7", "uprobe"]:
            res = run_daemon_remote(f"-L {layer_name}")
            # Non-root user should advance to preflight check and return EX_NOPERM (77)
            self.assertEqual(res.returncode, EX_NOPERM, f"Layer {layer_name} should parse cleanly and fail at preflight (EX_NOPERM)")
        for valid_rb in ["1", "2", "4", "8"]:
            res = run_daemon_remote(f"--ringbuf-mb {valid_rb}")
            self.assertEqual(res.returncode, EX_NOPERM, f"--ringbuf-mb {valid_rb} should parse cleanly and fail at preflight (EX_NOPERM)")
        for ao_args in ["--always-on", "--always-on -m 25000"]:
            res = run_daemon_remote(ao_args)
            self.assertEqual(res.returncode, EX_NOPERM, f"{ao_args} should parse cleanly and fail at preflight (EX_NOPERM)")

    def test_08_option_clustering_and_stream_separation(self):
        """Verify short option clustering (-jv) and absolute stream separation."""
        res = run_daemon_remote("-jv")
        # Should cluster -j (json) and -v (verbose) and reach preflight privilege check -> EX_NOPERM (77)
        self.assertEqual(res.returncode, EX_NOPERM)
        # JSON error must be on stderr, stdout must have 0 bytes
        self.assertEqual(len(res.stdout.strip()), 0, f"stdout must have zero bytes, got: {res.stdout}")
        self.assertIn('"error":"EPERM"', res.stderr, "stderr must contain structured JSON error")

    def test_09_end_of_options_delimiter(self):
        """Verify '--' terminates option processing and treats subsequent arguments as operands."""
        # '-- -p' means -p is an operand, not a flag missing an argument
        res = run_daemon_remote("-- -p")
        # Should not fail with EX_USAGE for missing argument; advances to preflight -> EX_NOPERM
        self.assertEqual(res.returncode, EX_NOPERM, f"Expected EX_NOPERM when -p is preceded by '--', got {res.returncode}")


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestCliStandards)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
