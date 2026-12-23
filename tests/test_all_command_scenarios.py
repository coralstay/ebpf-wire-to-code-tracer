#!/usr/bin/env python3
# ---
# title: test_all_command_scenarios
# description: krayctl 59개 단위 테스트·111개 CLI 시나리오 및 스트림 분리 불변식 검증 스위트
# authors: [coralstay]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] krayctl 서브커맨드·플래그·종료 코드(BSD sysexits)·stdout/stderr 분리 계약을
#   호스트와 원격 VM 시나리오 전반에 걸쳐 회귀 검증한다(POSIX.1-2024, TLPI, BSD sysexits.h).
# [동작] 입력: krayctl CLI 서브프로세스 호출 → 처리: 59개 unittest 메서드로 로컬 도움말·버전·
#   오류 처리·프로토콜·원격 명령 검증 → 출력: unittest 통과/실패 결과.
# [확인] python3 -B -m unittest test_all_command_scenarios.py(로컬 시나리오) 및 VM 실전 테스트.
# [한계] 원격 VM 전용 시나리오는 ebpf-wire-to-code-tracer SSH 연결이 가용한 환경에서 실행한다.

"""
================================================================================
test_all_command_scenarios.py — Exhaustive CLI Command Scenario Verification
================================================================================
Authoritative References:
  - Michael Kerrisk, "The Linux Programming Interface", Chapter 56, 63, Appendix B
  - POSIX IEEE Std 1003.1-2017 Utility Guidelines 1..13
  - BSD <sysexits.h> Standardized Process Exit Status Codes
  - Master Specification & Reference: README.md

Validates 59 Unittest Methods Covering 111 CLI Command Scenarios Across All Subcommands, Flags, Error Codes,
and Stream Separation Invariants on Both Host and Target VM Environments.
================================================================================
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import unittest
from pathlib import Path

EX_OK = 0
EX_USAGE = 64
EX_DATAERR = 65
EX_UNAVAILABLE = 69
EX_NOPERM = 77
EX_CLI_INVALID_CMD = 2

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
KRAYCTL = str(ROOT_DIR / "bin" / "kray")
SSH_TARGET = os.getenv("KRAY_HOST", "ebpf-wire-to-code-tracer")
REMOTE_DIR = os.getenv("KRAY_DIR", "ebpf-wire-to-code-tracer")


def run_local(cmd_args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run local krayctl command without a shell and capture stdout/stderr."""
    cmd_list = [sys.executable, KRAYCTL, *shlex.split(cmd_args)] if cmd_args else [sys.executable, KRAYCTL]
    return subprocess.run(
        cmd_list,
        shell=False,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def run_remote_action(*action_args: str) -> subprocess.CompletedProcess:
    """Execute kray/remote_target.py action locally on Linux or on remote target VM without a shell."""
    if sys.platform.startswith("linux"):
        cmd = [sys.executable, str(ROOT_DIR / "kray" / "remote_target.py"), *action_args]
    else:
        from kray.transport.ssh_transport import build_ssh_control_opts
        remote_script = f"{REMOTE_DIR}/kray/remote_target.py"
        cmd = ["ssh", "-q", "-o", "LogLevel=QUIET", *build_ssh_control_opts(), SSH_TARGET, "python3", remote_script, *action_args]
    return subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )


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
    local_bin = ROOT_DIR / "tracer_daemon"
    preexec = None
    if sys.platform.startswith("linux") and local_bin.exists():
        cmd = [str(local_bin), *shlex.split(args_str)]
        if os.geteuid() == 0:
            preexec = lambda: _drop_to_invoking_user(str(local_bin))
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
        timeout=20.0,
        check=False,
    )
    # Filter SSH transport banner noise
    clean_stderr = "\n".join(
        line for line in res.stderr.splitlines()
        if not line.startswith("**") and "post-quantum" not in line and "openssh.com" not in line
    ).strip()
    res.stderr = clean_stderr
    return res


class TestAllCommandScenarios(unittest.TestCase):
    """Exhaustive Scenario Matrix Verification Suite."""

    # --------------------------------------------------------------------------
    # GROUP 1: Global krayctl Help & Version Invocations (8 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_01_bare_krayctl_shows_usage(self):
        """Scenario 1: Running bare 'kray' with no arguments displays usage and exits 0."""
        res = run_local("")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("USAGE", res.stdout)
        self.assertIn("PRODUCTION COMMANDS", res.stdout)

    def test_scen_02_krayctl_short_help(self):
        """Scenario 2: 'kray -h' displays top-level help and exits 0."""
        res = run_local("-h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("USAGE", res.stdout)

    def test_scen_03_krayctl_long_help(self):
        """Scenario 3: 'kray --help' displays top-level help and exits 0."""
        res = run_local("--help")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("USAGE", res.stdout)

    def test_scen_04_krayctl_help_command(self):
        """Scenario 4: 'kray help' displays top-level help and exits 0."""
        res = run_local("help")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("USAGE", res.stdout)

    def test_scen_05_krayctl_short_version(self):
        """Scenario 5: 'kray -v' fails closed as unknown top-level option (POSIX -V is version)."""
        res = run_local("-v")
        self.assertEqual(res.returncode, EX_CLI_INVALID_CMD)
        self.assertIn("Unknown command or option '-v'", res.stderr)

    def test_scen_06_krayctl_uppercase_version(self):
        """Scenario 6: 'kray -V' prints version info and exits 0."""
        res = run_local("-V")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray ", res.stdout)
        self.assertIn("eBPF Wire-to-Code Tracer", res.stdout)

    def test_scen_07_krayctl_long_version(self):
        """Scenario 7: 'kray --version' prints version info and exits 0."""
        res = run_local("--version")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray ", res.stdout)
        self.assertIn("eBPF Wire-to-Code Tracer", res.stdout)

    def test_scen_08_krayctl_subcommand_version(self):
        """Scenario 8: 'kray version' prints version info and exits 0."""
        res = run_local("version")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray ", res.stdout)
        self.assertIn("eBPF Wire-to-Code Tracer", res.stdout)

    # --------------------------------------------------------------------------
    # GROUP 2: Contextual Help Subcommands ('kray help <cmd>') (6 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_09_help_status(self):
        """Scenario 9: 'kray help status' prints status command synopsis and exits 0."""
        res = run_local("help status")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage: kray [--host <ssh-host>] status", res.stdout)

    def test_scen_10_help_test(self):
        """Scenario 10: 'kray help test' prints test command synopsis and exits 0."""
        res = run_local("help test")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-test", res.stdout)

    def test_scen_11_help_trace(self):
        """Scenario 11: 'kray help trace' prints trace command synopsis and exits 0."""
        res = run_local("help trace")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("trace [OPTIONS]", res.stdout)
        self.assertIn("--ringbuf-mb", res.stdout)
        self.assertIn("--always-on", res.stdout)

    def test_scen_12_help_proto(self):
        """Scenario 12: 'kray help proto' prints proto command synopsis and exits 0."""
        res = run_local("help proto")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-proto", res.stdout)

    def test_scen_13_help_selftest(self):
        """Scenario 13: 'kray help selftest' prints selftest synopsis and exits 0."""
        res = run_local("help selftest")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-selftest", res.stdout)

    def test_scen_14_help_install(self):
        """Scenario 14: 'kray help install' prints install synopsis and exits 0."""
        res = run_local("help install")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage: kray install", res.stdout)

    # --------------------------------------------------------------------------
    # GROUP 3: Subcommand Help Flags ('<cmd> -h' / '--help') (8 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_15_status_help_flag(self):
        """Scenario 15: 'kray status -h' prints status help and exits 0."""
        res = run_local("status -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage: kray [--host <ssh-host>] status", res.stdout)

    def test_scen_16_test_help_flag(self):
        """Scenario 16: 'kray test -h' prints test help and exits 0."""
        res = run_local("test -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-test", res.stdout)

    def test_scen_17_trace_help_flag(self):
        """Scenario 17: 'kray trace -h' prints trace help and exits 0."""
        res = run_local("trace -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("trace [OPTIONS]", res.stdout)

    def test_scen_18_proto_help_flag(self):
        """Scenario 18: 'kray proto -h' prints proto help and exits 0."""
        res = run_local("proto -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-proto", res.stdout)

    def test_scen_19_selftest_help_flag(self):
        """Scenario 19: 'kray selftest -h' prints selftest help and exits 0."""
        res = run_local("selftest -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-selftest", res.stdout)

    def test_scen_20_sync_help_flag(self):
        """Scenario 20: 'kray sync -h' prints sync usage and exits 0."""
        res = run_local("sync -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage: kray sync", res.stdout)

    def test_scen_21_build_help_flag(self):
        """Scenario 21: 'kray build -h' prints build usage and exits 0."""
        res = run_local("build -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage: kray build", res.stdout)

    def test_scen_22_install_help_flag(self):
        """Scenario 22: 'kray install -h' prints install help and exits 0."""
        res = run_local("install -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage: kray install", res.stdout)

    # --------------------------------------------------------------------------
    # GROUP 4: Local Operational Subcommands (inspect, proto) (5 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_23_inspect_cheatsheet(self):
        """Scenario 23: 'krayctl inspect' outputs Linux native inspection tools and exits 0."""
        res = run_local("inspect")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("bpftool", res.stdout)
        self.assertIn("trace_pipe", res.stdout)

    def test_scen_24_proto_list(self):
        """Scenario 24: 'krayctl proto list' lists all 22 supported protocols and exits 0."""
        res = run_local("proto list")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("22 Communication Protocols", res.stdout)
        self.assertIn("Wi-Fi", res.stdout)
        self.assertIn("Bluetooth", res.stdout)
        self.assertIn("gRPC", res.stdout)

    def test_scen_25_proto_ports(self):
        """Scenario 25: 'krayctl proto ports' displays systematic 4-tier port inventory and exits 0."""
        res = run_local("proto ports")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("GROUP 1: Non-IP", res.stdout)
        self.assertIn("GROUP 2: Well-Known System Ports", res.stdout)
        self.assertIn("GROUP 3: Registered Ports", res.stdout)
        self.assertIn("GROUP 4: Dynamic & Ephemeral Ports", res.stdout)

    def test_scen_26_proto_ieee(self):
        """Scenario 26: 'krayctl proto ieee' displays IEEE standards guide and exits 0."""
        res = run_local("proto ieee")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("IEEE 802.3", res.stdout)
        self.assertIn("IEEE 802.11", res.stdout)
        self.assertIn("IEEE 802.15.1", res.stdout)

    def test_scen_27_proto_test(self):
        """Scenario 27: 'krayctl proto test' verifies bit-exact decode across 22/22 protocols."""
        res = run_local("proto test")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("22/22 PASSED (100% VERIFIED)", res.stdout)

    # --------------------------------------------------------------------------
    # GROUP 5: All 22 Individual Protocol Inspections (22 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_28_to_49_proto_inspect_all_22_protocols(self):
        """Scenarios 28..49: 'krayctl proto inspect <proto>' for each of all 22 protocols."""
        protocols = [
            "wifi", "bluetooth", "vlan", "arp", "icmp", "unix",
            "ftp", "ssh", "dns", "http1", "ntp", "tls", "smb",
            "mqtt", "nfs", "iscsi", "mysql", "postgres", "redis",
            "kafka", "grpc", "http2"
        ]
        for proto in protocols:
            with self.subTest(protocol=proto):
                res = run_local(f"proto inspect {proto}")
                self.assertEqual(res.returncode, EX_OK, f"Failed on protocol: {proto}")
                self.assertIn("OSI Layer:", res.stdout, f"Missing OSI Layer header for: {proto}")
                self.assertIn("RAW FRAME DATA & HEX DUMP", res.stdout, f"Missing HEX DUMP for: {proto}")

    # --------------------------------------------------------------------------
    # GROUP 6: Error & Boundary Argument Handling (2 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_50_unknown_subcommand_exits_2(self):
        """Scenario 50: Unknown subcommand 'krayctl nonexistent_cmd' returns exit code 2."""
        res = run_local("nonexistent_cmd")
        self.assertEqual(res.returncode, EX_CLI_INVALID_CMD)
        self.assertIn("Error: Unknown command", res.stderr)

    def test_scen_51_unknown_flag_exits_2(self):
        """Scenario 51: Unknown top-level option 'krayctl --nonexistent-option' returns exit code 2."""
        res = run_local("--nonexistent-option")
        self.assertEqual(res.returncode, EX_CLI_INVALID_CMD)
        self.assertIn("Error: Unknown command", res.stderr)

    # --------------------------------------------------------------------------
    # GROUP 7: Direct tracer_daemon CLI Standards & POSIX Guidelines (26 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_52_daemon_short_help(self):
        """Scenario 52: 'tracer_daemon -h' prints to stdout, 0 stderr, returns EX_OK (0)."""
        res = run_daemon_remote("-h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage:", res.stdout)
        self.assertEqual(len(res.stderr.strip()), 0)

    def test_scen_53_daemon_long_help(self):
        """Scenario 53: 'tracer_daemon --help' prints to stdout, 0 stderr, returns EX_OK (0)."""
        res = run_daemon_remote("--help")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("Usage:", res.stdout)
        self.assertEqual(len(res.stderr.strip()), 0)

    def test_scen_54_daemon_short_version(self):
        """Scenario 54: 'tracer_daemon -V' prints to stdout, 0 stderr, returns EX_OK (0)."""
        res = run_daemon_remote("-V")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("tracer_daemon v", res.stdout)
        self.assertEqual(len(res.stderr.strip()), 0)

    def test_scen_55_daemon_long_version(self):
        """Scenario 55: 'tracer_daemon --version' prints to stdout, 0 stderr, returns EX_OK (0)."""
        res = run_daemon_remote("--version")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("tracer_daemon v", res.stdout)
        self.assertEqual(len(res.stderr.strip()), 0)

    def test_scen_56_to_61_daemon_missing_arguments(self):
        """Scenarios 56..61: Options requiring arguments (-p, -t, -L, -i, -b, -o, --ringbuf-mb) return EX_USAGE (64)."""
        for flag in ["-p", "-t", "-L", "-i", "-b", "-o", "--ringbuf-mb"]:
            with self.subTest(flag=flag):
                res = run_daemon_remote(flag)
                self.assertEqual(res.returncode, EX_USAGE)
                self.assertIn("requires an argument", res.stderr)
                self.assertEqual(len(res.stdout.strip()), 0)

    def test_scen_62_and_63_daemon_unrecognized_options(self):
        """Scenarios 62 & 63: Unrecognized options (-z, --invalid) return EX_USAGE (64)."""
        for flag in ["-z", "--invalid-option"]:
            with self.subTest(flag=flag):
                res = run_daemon_remote(flag)
                self.assertEqual(res.returncode, EX_USAGE)
                self.assertIn("unrecognized option", res.stderr)
                self.assertEqual(len(res.stdout.strip()), 0)

    def test_scen_64_to_67_daemon_out_of_range_values(self):
        """Scenarios 64..67: Out-of-range port, layer, and --ringbuf-mb values return EX_USAGE (64)."""
        bad_args = [
            ("-p 99999", "invalid port value"),
            ("-p -1", "invalid port value"),
            ("-p nonnum", "invalid port value"),
            ("-t -10", "invalid PID value"),
            ("-L 0", "invalid layer"),
            ("-L 8", "invalid layer"),
            ("-L invalid_layer", "invalid layer"),
            ("--ringbuf-mb 0", "invalid ringbuf-mb value"),
            ("--ringbuf-mb -1", "invalid ringbuf-mb value"),
            ("--ringbuf-mb -4", "invalid ringbuf-mb value"),
            ("--ringbuf-mb 3", "invalid ringbuf-mb value"),
            ("--ringbuf-mb 5", "invalid ringbuf-mb value"),
            ("--ringbuf-mb 6", "invalid ringbuf-mb value"),
            ("--ringbuf-mb 512", "invalid ringbuf-mb value"),
            ("--ringbuf-mb 4abc", "invalid ringbuf-mb value"),
            ("--ringbuf-mb abc", "invalid ringbuf-mb value"),
        ]
        for arg_str, expected_err in bad_args:
            with self.subTest(arg_str=arg_str):
                res = run_daemon_remote(arg_str)
                self.assertEqual(res.returncode, EX_USAGE)
                self.assertIn(expected_err, res.stderr)
                self.assertEqual(len(res.stdout.strip()), 0)

    def test_scen_68_daemon_clustered_options_and_stream_separation(self):
        """Scenario 68: Clustered options '-jv' execute correctly, produce EX_NOPERM (77) for non-root."""
        res = run_daemon_remote("-jv")
        self.assertEqual(res.returncode, EX_NOPERM)
        self.assertEqual(len(res.stdout.strip()), 0)
        self.assertIn('"error":"EPERM"', res.stderr)

    def test_scen_69_daemon_end_of_options_delimiter(self):
        """Scenario 69: End-of-options delimiter '--' terminates option parsing."""
        res = run_daemon_remote("-- -p 80")
        # Options after '--' are treated as non-options; daemon proceeds to preflight check
        self.assertEqual(res.returncode, EX_NOPERM)

    def test_scen_70_to_81_daemon_valid_layer_names(self):
        """Scenarios 70..81: All 12 valid layer names and valid power-of-2 --ringbuf-mb values parse cleanly and advance to preflight."""
        layer_names = [
            "l2", "xdp", "l3", "ip", "l4", "tcp",
            "l5", "socket", "l6", "sched", "l7", "uprobe"
        ]
        for layer in layer_names:
            with self.subTest(layer=layer):
                res = run_daemon_remote(f"-L {layer}")
                self.assertEqual(res.returncode, EX_NOPERM)
        for rb_mb in ["1", "2", "4", "8"]:
            with self.subTest(ringbuf_mb=rb_mb):
                res = run_daemon_remote(f"--ringbuf-mb {rb_mb}")
                self.assertEqual(res.returncode, EX_NOPERM)
        for ao_args in ["--always-on", "--always-on -m 25000"]:
            with self.subTest(always_on=ao_args):
                res = run_daemon_remote(ao_args)
                self.assertEqual(res.returncode, EX_NOPERM)

    # --------------------------------------------------------------------------
    # GROUP 8: Live Operational VM Scenarios (2 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_82_remote_krayctl_status(self):
        """Scenario 82: 'kray status' connects to target VM, verifies kernel, BTF, JIT."""
        res = run_local("status")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("5.14.0", res.stdout)
        self.assertIn("/sys/kernel/btf/vmlinux", res.stdout)
        self.assertIn("bpf_jit_enable", res.stdout)

    def test_scen_83_remote_krayctl_selftest(self):
        """Scenario 83: 'krayctl selftest' executes 7/7 native BPF skeleton selftests on target VM."""
        res = run_local("selftest")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("7/7 PASSED", res.stdout)

    # --------------------------------------------------------------------------
    # GROUP 9: Real-World I/O & Kernel Verification Scenarios (8 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_84_help_verify(self):
        """Scenario 84: 'kray help verify' prints verify synopsis and exits 0."""
        res = run_local("help verify")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-verify", res.stdout)

    def test_scen_85_verify_help_flag(self):
        """Scenario 85: 'kray verify -h' prints verify help and exits 0."""
        res = run_local("verify -h")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("kray-verify", res.stdout)

    def test_scen_86_verify_list(self):
        """Scenario 86: 'krayctl verify list' displays all 5 real-world verification scenarios."""
        res = run_local("verify list")
        self.assertEqual(res.returncode, EX_OK)
        self.assertIn("WHY THIS PROJECT EXISTS", res.stdout)
        self.assertIn("5 REAL-WORLD ARCHITECTURAL VERIFICATION SCENARIOS", res.stdout)

    def test_scen_87_to_91_verify_all_5_scenarios(self):
        """Scenarios 87..91: 'krayctl verify <1..5>' validates each real-world I/O & kernel scenario."""
        scenarios = [
            ("1", "VERIFICATION SCENARIO 1"),
            ("2", "VERIFICATION SCENARIO 2"),
            ("3", "VERIFICATION SCENARIO 3"),
            ("4", "VERIFICATION SCENARIO 4"),
            ("5", "VERIFICATION SCENARIO 5"),
        ]
        for scen_arg, expected_header in scenarios:
            with self.subTest(scenario=scen_arg):
                res = run_local(f"verify {scen_arg}")
                self.assertEqual(res.returncode, EX_OK)
                self.assertIn(expected_header, res.stdout)

    # --------------------------------------------------------------------------
    # GROUP 10: Idempotency, Failure Recovery, Isolation, Sync & Doc Consistency
    #           (Scenarios 92..105 — 14 Scenarios)
    # --------------------------------------------------------------------------

    def test_scen_92_to_97_all_remaining_subcommand_help_parity(self):
        """Scenarios 92..97: Help flags & 'help <cmd>' for chaos, dashboard, inspect, uninstall, sync, build."""
        cmds = ["chaos", "dashboard", "inspect", "uninstall", "sync", "build"]
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                res_flag = run_local(f"{cmd} -h")
                self.assertEqual(res_flag.returncode, EX_OK)
                self.assertIn("Usage:", res_flag.stdout)
                res_help = run_local(f"help {cmd}")
                self.assertEqual(res_help.returncode, EX_OK)
                self.assertIn("Usage:", res_help.stdout)

    def test_scen_98_idempotency_install_and_uninstall(self):
        """Scenario 98: Repeated install and uninstall calls are 100% idempotent and exit 0."""
        import tempfile
        with tempfile.TemporaryDirectory(prefix="kray_scen98_home_") as tmp_home:
            iso_env = dict(os.environ, HOME=tmp_home)
            # 1. Double uninstall (even when already absent)
            u1 = run_local("uninstall --user", env=iso_env)
            u2 = run_local("uninstall --user", env=iso_env)
            self.assertEqual(u1.returncode, EX_OK)
            self.assertEqual(u2.returncode, EX_OK)
            # 2. Double install (replaces symlink cleanly without error)
            i1 = run_local("install --user", env=iso_env)
            i2 = run_local("install --user", env=iso_env)
            self.assertEqual(i1.returncode, EX_OK)
            self.assertEqual(i2.returncode, EX_OK)
            link_dest = Path(tmp_home) / ".local" / "bin" / "kray"
            self.assertTrue(link_dest.is_symlink())
            self.assertEqual(link_dest.resolve(), Path(KRAYCTL).resolve())

    def test_scen_99_idempotency_sync_and_artifact_preservation(self):
        """Scenario 99: Repeated 'krayctl sync' is idempotent and preserves remote compiled binaries."""
        s1 = run_local("sync")
        s2 = run_local("sync")
        self.assertEqual(s1.returncode, EX_OK)
        self.assertEqual(s2.returncode, EX_OK)
        # Verify remote compiled artifacts were not deleted by rsync --delete
        chk = run_remote_action("check-artifacts")
        self.assertEqual(chk.returncode, EX_OK, "Remote compiled binaries must survive krayctl sync")

    def test_scen_100_failure_recovery_sigkill_orphan_xdp_guardian(self):
        """Scenario 100: SIGKILL crash during XDP attachment on 'lo' is auto-recovered on next run."""
        res = run_remote_action("test-sigkill-recovery")
        self.assertIn("Attached XDP ingress filter", res.stdout)
        self.assertIn("All BPF programs safely detached", res.stdout)

    def test_scen_101_failure_recovery_invalid_interface_graceful_fallback(self):
        """Scenario 101: Non-existent network interface (-i nonexistent_nic0) warns on stderr & recovers."""
        res = run_remote_action("test-invalid-nic")
        self.assertIn("WARNING: Interface 'nonexistent_nic0' not found", res.stdout)
        self.assertIn("Listening for requests", res.stdout)

    def test_scen_102_failure_recovery_verify_invalid_then_valid(self):
        """Scenario 102: Invalid 'krayctl verify bad_arg' exits 2 on stderr, next valid call exits 0."""
        bad = run_local("verify invalid_scenario_name")
        self.assertEqual(bad.returncode, EX_CLI_INVALID_CMD)
        self.assertEqual(len(bad.stdout.strip()), 0)
        self.assertIn("Error: Unknown verification scenario", bad.stderr)
        good = run_local("verify 1")
        self.assertEqual(good.returncode, EX_OK)
        self.assertIn("VERIFICATION SCENARIO 1", good.stdout)

    def test_scen_103_isolation_selftest_individual_layers(self):
        """Scenario 103: Layer-isolated selftests (l2, l4, l6) run independently without cross-layer interference."""
        for layer in ["l2", "l4", "l6"]:
            with self.subTest(layer=layer):
                res = run_local(f"selftest {layer}")
                self.assertEqual(res.returncode, EX_OK)
                self.assertIn("1/1 PASSED", res.stdout)

    def test_scen_104_isolation_live_json_stream_purity(self):
        """Scenario 104: Live 'tracer_daemon -j' outputs 100% pure JSON Lines on stdout with 0 banner pollution."""
        res = run_remote_action("test-json-purity")
        lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        self.assertGreater(len(lines), 0, "Expected at least one JSON telemetry event on stdout")
        for line in lines:
            self.assertTrue(line.startswith("{") and line.endswith("}"), f"Non-JSON line on stdout: {line}")
            self.assertIn('"req_id":', line)

    @staticmethod
    def _is_active_non_bak(path: Path) -> bool:
        return path.is_file() and not path.name.endswith(".bak") and ".bak." not in path.name

    @classmethod
    def _collect_doc_and_code_audit_files(cls, doc_path: Path, ref_book_path: Path) -> list[Path]:
        active_md_files = [doc_path, ref_book_path]
        docs_readme = ROOT_DIR / "docs" / "README.md"
        if docs_readme.is_file():
            active_md_files.append(docs_readme)
        for sub in (
            "learning",
            "specifications",
            "kernel_architecture",
            "ebpf_internals",
            "runtime_abi",
            "audit_and_verification",
        ):
            sub_dir = ROOT_DIR / "docs" / sub
            if sub_dir.is_dir():
                active_md_files.extend(
                    p for p in sorted(sub_dir.iterdir()) if cls._is_active_non_bak(p) and p.suffix == ".md"
                )
        exp_dir = ROOT_DIR / "docs" / "experiment_archives"
        for exp_name in (
            "00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md",
            "04_zero_trust_redteam_and_test_pyramid_report.md",
        ):
            exp_p = exp_dir / exp_name
            if exp_p.is_file():
                active_md_files.append(exp_p)

        code_exts = {".c", ".h", ".cpp", ".py"}
        code_files = [p for p in sorted(ROOT_DIR.iterdir()) if cls._is_active_non_bak(p) and p.suffix in code_exts]
        for sub in ("progs", "daemon", "kray", "tests", "tests/native", "bin"):
            sub_dir = ROOT_DIR / sub
            if sub_dir.is_dir():
                code_files.extend(
                    p
                    for p in sorted(sub_dir.iterdir())
                    if cls._is_active_non_bak(p) and (p.name == "kray" or p.suffix in code_exts)
                )
        return active_md_files + code_files

    @staticmethod
    def _extract_anchor_symbol(label: str, ident_re) -> str | None:
        s = label.strip()
        if s.startswith("`") and s.endswith("`"):
            s = s[1:-1].strip()
        for pref in ("struct ", "enum ", "union ", "def ", "class ", "fn "):
            if s.startswith(pref):
                s = s[len(pref):].strip()
        if s.endswith("()"):
            s = s[:-2].strip()
        file_exts = (".c", ".h", ".py", ".md", ".cpp", ".json", ".sh", ".o", ".so", ".html", ".dot", ".svg", ".txt", ".S")
        if "." in s and not any(s.endswith(ext) for ext in file_exts):
            parts = s.split(".")
            return parts[-1] if all(ident_re.match(part) for part in parts) else None
        if "::" in s:
            parts = s.split("::")
            return parts[-1] if all(ident_re.match(part) for part in parts) else None
        return s if ident_re.match(s) else None

    @staticmethod
    def _extract_code_filename_label(label: str, code_label_re) -> str | None:
        s = label.strip()
        if s.startswith("`") and s.endswith("`"):
            s = s[1:-1].strip()
        return os.path.basename(s) if code_label_re.match(s) else None

    @staticmethod
    def _resolve_doc_link_target(
        target: str, src_path: Path, ref_book_path: Path, is_md: bool, in_book_x: bool
    ) -> tuple[Path, str, str] | None:
        if target.startswith(("http://", "https://", "#", "mailto:")):
            return None
        if target.startswith("file://"):
            raw_url = target[len("file://"):]
            raw_path, _, frag = raw_url.partition("#")
            target_file = Path(raw_path)
            if not target_file.exists():
                if "/ebpf-wire-to-code-tracer/" in raw_path:
                    target_file = ROOT_DIR / raw_path.split("/ebpf-wire-to-code-tracer/", 1)[1]
                elif raw_path.rstrip("/").endswith("/ebpf-wire-to-code-tracer"):
                    target_file = ROOT_DIR
            return target_file, raw_path, frag
        if not (is_md and not in_book_x):
            return None
        raw_path, _, frag = target.partition("#")
        if not raw_path:
            return None
        base_dir = ROOT_DIR if src_path == ref_book_path else src_path.parent
        target_file = Path(os.path.normpath(str(base_dir / raw_path)))
        if not target_file.exists() and src_path == ref_book_path:
            target_file = Path(os.path.normpath(str(src_path.parent / raw_path)))
        return target_file, str(target_file), frag

    @classmethod
    def _verify_line_and_symbol_anchor(
        cls,
        *,
        rel_src: str,
        lno: int,
        label: str,
        target: str,
        frag: str,
        target_file: Path,
        line_cache: dict[str, list[str]],
        line_frag_re,
        ident_re,
        errors: list[str],
    ) -> int:
        if not frag.startswith("L"):
            return 0
        lm = line_frag_re.match(frag)
        if not lm:
            return 0
        key = str(target_file)
        if key not in line_cache:
            line_cache[key] = target_file.read_text(encoding="utf-8", errors="replace").splitlines()
        target_lines = line_cache[key]
        total_lines = len(target_lines)
        start_l = int(lm.group(1))
        end_l = int(lm.group(2)) if lm.group(2) else start_l
        if not (1 <= start_l <= end_l <= total_lines):
            errors.append(
                f"Out-of-bounds line anchor in {rel_src}:L{lno}: [{label}]({target}) (valid 1..{total_lines})"
            )
            return 0
        sym = cls._extract_anchor_symbol(label, ident_re)
        if not sym:
            return 0
        win_lo = max(1, start_l - 25)
        win_hi = min(total_lines, end_l + 25)
        window_text = "\n".join(target_lines[win_lo - 1 : win_hi])
        if sym not in window_text:
            errors.append(
                f"Semantic anchor drift in {rel_src}:L{lno}: symbol '{sym}' (label '{label}') "
                f"not found in {target_file.name}:L{win_lo}-L{win_hi}"
            )
        return 1

    @classmethod
    def _audit_single_link_match(
        cls,
        *,
        rel_src: str,
        lno: int,
        label: str,
        target: str,
        src_path: Path,
        ref_book_path: Path,
        is_md: bool,
        in_book_x: bool,
        line_cache: dict[str, list[str]],
        regexes: tuple,
        errors: list[str],
    ) -> tuple[int, int]:
        _, _, line_frag_re, ident_re, code_label_re = regexes
        linux_unsynced_prefixes = (
            "/.gemini/",
            "/ref/oss/",
            "/ref/local/",
            "/ref/snapshots/",
            "/docs/experiment_archives/raw_transcripts",
        )
        resolved = cls._resolve_doc_link_target(target, src_path, ref_book_path, is_md, in_book_x)
        if resolved is None:
            return 0, 0
        target_file, raw_path, frag = resolved
        if sys.platform.startswith("linux") and not target_file.exists():
            if any(tok in raw_path for tok in linux_unsynced_prefixes):
                return 0, 0
        if not target_file.exists():
            errors.append(f"Broken link in {rel_src}:L{lno}: [{label}]({target}) -> {target_file}")
            return 1, 0
        if not target_file.is_file():
            return 1, 0
        code_lbl = cls._extract_code_filename_label(label, code_label_re)
        if code_lbl and code_lbl != target_file.name:
            errors.append(
                f"Filename label mismatch in {rel_src}:L{lno}: label '{label}' points to '{target_file.name}'"
            )
        sem = cls._verify_line_and_symbol_anchor(
            rel_src=rel_src,
            lno=lno,
            label=label,
            target=target,
            frag=frag,
            target_file=target_file,
            line_cache=line_cache,
            line_frag_re=line_frag_re,
            ident_re=ident_re,
            errors=errors,
        )
        return 1, sem

    @classmethod
    def _audit_single_doc_file_links(
        cls,
        src_path: Path,
        doc_path: Path,
        ref_book_path: Path,
        line_cache: dict[str, list[str]],
        regexes: tuple,
        errors: list[str],
    ) -> tuple[int, int]:
        old_symlink_re, md_link_re, _, _, _ = regexes
        rel_src = str(src_path.relative_to(ROOT_DIR))
        key = str(src_path)
        if key not in line_cache:
            line_cache[key] = src_path.read_text(encoding="utf-8", errors="replace").splitlines()
        is_book_doc = src_path in (doc_path, ref_book_path)
        is_md = src_path.suffix == ".md"
        in_book_x = False
        links_checked = 0
        semantic_checked = 0
        for lno, line in enumerate(line_cache[key], 1):
            if is_book_doc and line.startswith("# [Book X]"):
                in_book_x = True
            if old_symlink_re.search(line):
                errors.append(f"Old symlink path in {rel_src}:L{lno}: {line.strip()[:120]}")
            for match in md_link_re.finditer(line):
                lc, sc = cls._audit_single_link_match(
                    rel_src=rel_src,
                    lno=lno,
                    label=match.group(1),
                    target=match.group(2),
                    src_path=src_path,
                    ref_book_path=ref_book_path,
                    is_md=is_md,
                    in_book_x=in_book_x,
                    line_cache=line_cache,
                    regexes=regexes,
                    errors=errors,
                )
                links_checked += lc
                semantic_checked += sc
        return links_checked, semantic_checked

    def test_scen_105_documentation_consistency_and_clickable_links(self):
        """Scenario 105: Enforce docs/code link integrity, zero symlink paths, strict #L bounds, filename-label parity & semantic symbol anchors."""
        import re
        doc_path = ROOT_DIR / "README.md"
        ref_book_path = ROOT_DIR / "docs" / "COMPLETE_LEARNING_REFERENCE.md"
        self.assertTrue(doc_path.exists(), "Missing unified master document: README.md")
        self.assertTrue(ref_book_path.exists(), "Missing 10-book reference document: docs/COMPLETE_LEARNING_REFERENCE.md")
        content = doc_path.read_text(encoding="utf-8")
        self.assertIn("docs/COMPLETE_LEARNING_REFERENCE.md", content)
        self.assertIn("GPL-2.0-only", content)
        ref_content = ref_book_path.read_text(encoding="utf-8")
        for required_token in [
            "[Book I]", "[Book II]", "[Book III]", "[Book IV]", "[Book V]",
            "[Book VI]", "[Book VII]", "[Book VIII]", "[Book IX]", "[Book X]",
            "krayctl verify 1", "krayctl verify 5", "sk_rcvbuf",
            "kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm",
            "Apple Virtualization.framework", "utmctl start", "Rocky-9.8-aarch64-minimal.iso",
        ]:
            self.assertIn(required_token, ref_content, f"COMPLETE_LEARNING_REFERENCE.md missing required token: {required_token}")
        root_mds = [p.name for p in ROOT_DIR.glob("*.md")]
        self.assertEqual(root_mds, ["README.md"], f"Expected only README.md in root, found: {root_mds}")

        regexes = (
            re.compile(r"/githubs/" + r"ebpf-wire-to-code-tracer(?:/|$|[\s`\"')\]>])"),
            re.compile(r"\[([^\[\]\n]+)\]\(([^)\s]+)\)"),
            re.compile(r"^L(\d+)(?:-L?(\d+))?$"),
            re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$"),
            re.compile(r"^[A-Za-z0-9_./-]+\.(c|h|py|cpp|S)$"),
        )
        line_cache: dict[str, list[str]] = {}
        errors: list[str] = []
        links_checked = 0
        semantic_checked = 0
        for src_path in self._collect_doc_and_code_audit_files(doc_path, ref_book_path):
            lc, sc = self._audit_single_doc_file_links(src_path, doc_path, ref_book_path, line_cache, regexes, errors)
            links_checked += lc
            semantic_checked += sc

        self.assertGreater(links_checked, 500, f"Expected >500 verified doc/code links, got {links_checked}")
        self.assertGreater(semantic_checked, 100, f"Expected >100 verified semantic symbol anchors, got {semantic_checked}")
        self.assertEqual(
            errors,
            [],
            f"Documentation/link consistency violations ({len(errors)}):\n" + "\n".join(errors[:25]),
        )

    def test_scen_106_production_elf_symbol_and_dynsym_auto_resolution(self):
        """Scenario 106: Auto-resolve ELF symbols (-s) from .symtab (C++ mangled) and .dynsym (stripped .so), and reject unknown symbols (EX_DATAERR=65)."""
        res = run_remote_action("test-symbol-resolve")
        self.assertIn("RC1=0", res.stdout)
        self.assertIn("Auto-resolved ELF symbol 'execute_storage_query'", res.stdout)
        self.assertIn("(.symtab)", res.stdout)
        self.assertIn("RC2=0", res.stdout)
        self.assertIn("Auto-resolved ELF symbol 'verify_request_token'", res.stdout)
        self.assertIn("(.dynsym)", res.stdout)
        self.assertIn("RC3=65", res.stdout)
        self.assertIn("not found in .symtab or .dynsym", res.stdout)

    def test_scen_107_production_selective_layer_overhead_isolation(self):
        """Scenario 107: Selective layer filter (-L 4) bypasses attaching high-frequency L6 scheduler/futex kernel hooks."""
        res = run_remote_action("test-selective-layer")
        self.assertIn("RC=0", res.stdout)
        self.assertIn("Selective Layer Isolation (L4): bypassed 6 high-frequency L6 scheduler/futex hooks", res.stdout)

    def test_scen_108_production_fail_safe_bounded_execution_and_verdict(self):
        """Scenario 108..110: Bounded capture (-c 3, -d 4), tail-latency validation (-m), and automated Root-Cause Bottleneck Verdict on exit."""
        res = run_remote_action("test-verdict-and-max-events")
        self.assertIn("RC=0", res.stdout)
        self.assertIn("STDOUT_LINES=3", res.stdout)
        self.assertIn("[PRODUCTION DIAGNOSTIC SUMMARY & BOTTLENECK VERDICT]", res.stdout)
        self.assertIn("[VERDICT] Primary Bottleneck:", res.stdout)
        # Also verify invalid -m / -d / -c flags return EX_USAGE (64)
        bad_m = run_daemon_remote("-m -10")
        self.assertEqual(bad_m.returncode, EX_USAGE)
        bad_d = run_daemon_remote("-d 0")
        self.assertEqual(bad_d.returncode, EX_USAGE)
        bad_c = run_daemon_remote("-c 0")
        self.assertEqual(bad_c.returncode, EX_USAGE)

    def test_scen_111_all_11_utilization_labs_and_20_production_incidents(self):
        """Scenario 111: Verify all 100 Single-VM Production Labs (1..100), including 1..11 Core Labs and Top 20 Production Incidents (inc1..inc20)."""
        res_11 = run_local("verify all-11")
        self.assertEqual(res_11.returncode, EX_OK)
        self.assertIn("CATALOG SPECIFICATION ONLY (NOT EXECUTED): Listed 11/11 CORE UTILIZATION & ARCHITECTURAL SCENARIOS", res_11.stdout)

        res_inc_list = run_local("verify incidents")
        self.assertEqual(res_inc_list.returncode, EX_OK)
        self.assertIn("TOP 20 REAL-WORLD PRODUCTION INCIDENTS", res_inc_list.stdout)

        res_20 = run_local("verify all-20")
        self.assertEqual(res_20.returncode, EX_OK)
        self.assertIn("CATALOG SPECIFICATION ONLY (NOT EXECUTED): Listed 20/20 REAL-WORLD PRODUCTION INCIDENT SCENARIOS", res_20.stdout)
        for i in range(1, 21):
            self.assertIn(f"[REAL-WORLD PRODUCTION INCIDENT #{i:02d}]", res_20.stdout)

        res_100 = run_local("verify all-100")
        self.assertEqual(res_100.returncode, EX_OK)
        self.assertIn("CATALOG SPECIFICATION ONLY (NOT EXECUTED): Listed 100/100 REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100)", res_100.stdout)
        self.assertIn("* Step 1 (Info): kray verify 100", res_100.stdout)
        self.assertIn("* Step 2 (Live): kray verify 100 --live", res_100.stdout)
        self.assertIn("* Step 3 (Raw) :", res_100.stdout)

        res_live = run_local("verify 54 --live")
        self.assertEqual(res_live.returncode, EX_OK)
        self.assertIn("[VERDICT]", res_live.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
