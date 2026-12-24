# ---
# title: test_round5_security_regressions
# description: Round 5 보안·신뢰성 감사 및 후속 결함 20건(F01~F20)에 대한 결정론적·격리 회귀 테스트 스위트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Round 5 독립 보안·신뢰성 검증에서 OpenSSH/rsync/sudo 인자 주입(CWE-88), 원격 명령 주입(CWE-78),
#   ReDoS AST 우회(CWE-1333), 임시파일·심볼릭 링크·0644/0777 권한 결함(CWE-59/367/377/732),
#   음수/0 PID 브로드캐스트 시그널, SysctlGuard fail-open(CWE-636), HTTP CRLF/SSRF/CSRF/DNS 리바인딩
#   (CWE-113/346/352/918), 프로토콜 평문 자격증명 유출·ANSI 이스케이프 주입·혼합 LF 스머글링(CWE-532/117/444),
#   DWARF 경로 탈출·디스크 캐시 고갈(CWE-22/400), JSON-RPC 타입 강제 변환 및 파일 존재 오라클 등 19건이 보고되었다.
#   참고: OWASP ASVS v5.0, NIST SP 800-218 SSDF PW.1/PW.2/PW.6/PW.7, MITRE CWE-20/22/59/78/79/88/113/117/
#   125/346/352/367/377/400/444/532/636/732/918/1333, RFC 3986, RFC 8259, RFC 9110, RFC 9112, JSON-RPC 2.0,
#   WHATWG HTML §13.1.2.6, POSIX.1-2024 XBD §12.2, 굳코드 배드코드, 실용주의 프로그래머, 데이터 중심 어플리케이션 설계.
# [동작] 입력: 결함 19건의 실제 재현 공격 벡터 → 처리: 네트워크·외부 파일 시스템 영향 없이 격리 TemporaryDirectory 및
#   모킹 경계에서 각 방어 불변식(fail-closed, 허용목록, O_NOFOLLOW, 0600/0700, '--', shlex.quote, 마스킹)을 검증 →
#   출력: unittest/pytest 전수 통과 결과.
# [확인] python3 -B -m unittest test_round5_security_regressions.py, pytest -p no:cacheprovider,
#   ruff check test_round5_security_regressions.py, source-header lint --strict 통과.
# [한계] 실제 OpenSSH/sudo/Linux 커널 실행은 격리 모킹으로 검증하며, 라이브 VM 실행 테스트는 별도 E2E에서 수행한다.

"""Round 5 security and reliability audit regression suite covering findings F01-F19."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray import host_ops
from kray.cli import (
    agent_cli,
    daemon_locator,
    doctor,
    kray_main,
    kray_trace,
    remote_trace_ops,
    remote_verify_ops,
    trace_args,
)
from kray.gateway import mcp_server, rest_server, state_store
from kray.proto import dissect_frame, format_frame_tree, format_hexdump
from kray.render import dashboard_html, graphviz_renderer
from kray.runtime import bpf_map_ops, comparison, remote_vm_capture
from kray.sla import (
    c_templates,
    harness_runner,
    kernel_introspect,
    openloop_stats,
    scorecard_renderer,
)
from kray.sla import runner as sla_runner
from kray.symbolicator import disassembler, elf_parser, source_extractor
from kray.transport import (
    cache_store,
    cli_policy,
    process_runner,
    safe_regex,
    ssh_transport,
)


def _minimal_dash_diag() -> dict[str, Any]:
    return {
        "req_id": "0x1",
        "total_rtt_ms": 5.0,
        "drop_count": 0,
        "bottleneck_summary": {"primary_suspect": "fn", "duration_ms": 2.0, "pct_of_rtt": 40.0},
        "source_code_evidence": {},
        "stripped_assembly_evidence": {},
        "hop_timeline": [],
        "network_layer_diagnostics": {
            "target_kernel": "5.14",
            "requested_layer_filter": "all",
            "requested_proto_filter": "all",
            "pre_compute_total_ms": 1.0,
            "layers": {},
        },
    }


def _minimal_sla_report(hostname: str, kernel: str) -> dict[str, Any]:
    metric_row = {
        "total_ok": 100,
        "errors": 0,
        "dropped_samples": 0,
        "ringbuf_drops": 0,
        "achieved_rps": 1000.0,
        "intended_p50_ms": 0.2,
        "intended_p99_ms": 0.4,
        "intended_p999_ms": 0.5,
        "service_p99_ms": 0.3,
        "schedule_lag_p99_ms": 0.05,
        "rfc5481_pdv_p99_ms": 0.1,
        "rfc8239_ipdv_p99_ms": 0.1,
        "bpf_cpu_pct_all_cores": 0.5,
        "bpf_cpu_pct_single_core": 2.0,
        "daemon_vm_rss_kb": 4096,
    }
    rounds = [{**metric_row, "round": idx + 1, "mode": "ON" if idx % 2 else "OFF"} for idx in range(6)]
    return {
        "generated_at_utc": "2026-12-12T00:00:00Z",
        "environment": {
            "timestamp_utc": "2026-12-12T00:00:00Z",
            "hostname": hostname,
            "kernel_release": kernel,
            "arch": "aarch64",
            "ncpus": 4,
            "mem_total_gib": 16.0,
            "bpf_jit_enable": 1,
            "bpftool_version": "bpftool v7.4",
            "libbpf_version": "libbpf v1.4",
            "clang_version": "clang 18",
            "python_version": "3.12.0",
            "veristat_available": True,
        },
        "sysctl_guard": {"pre_run_bpf_stats_enabled": 0, "post_run_bpf_stats_enabled": 0, "restored_to_zero": True},
        "pillar1_bpf_profiling": {
            "target": "mock_server",
            "load_summary": {"achieved_rps": 100.0, "total_ok": 100},
            "ringbuf_drops": 0,
            "ringbuf": {"name": "__bpf_rb_events", "max_entries_bytes": 4 * 1048576, "bytes_memlock": 4 * 1048576},
            "map_count": 1,
            "total_map_bytes_memlock": 4 * 1048576,
            "total_bpf_memlock_mib": 12.5,
            "maps": [],
            "daemon_mem": {"vm_rss_kb": 4096, "vm_size_kb": 8192},
            "prog_stats": {
                "total_progs": 1,
                "active_progs": 0,
                "wall_sec": 1.0,
                "total_xlated_insns": 10,
                "total_bytes_xlated": 80,
                "total_bytes_jited": 10,
                "total_prog_bytes_memlock": 4096,
                "total_bpf_cpu_pct_all_cores": 0.0,
                "total_bpf_cpu_pct_single_core": 0.0,
                "programs": [],
            },
        },
        "pillar2_kretprobe_nmissed": {
            "pre_fix_observed_baseline": {
                "concurrent_blocking_sockets": 64,
                "default_maxactive": 10,
                "silent_missed_returns": 54,
            },
            "post_fix_runs": [],
            "all_zero_nmissed": True,
        },
        "pillar3_openloop_sla": {
            "max_zero_drop_rps": 1000,
            "rated_sla_rps": 1000,
            "rated_on_prog_snapshot": None,
            "sweep_tiers": [],
            "ababab_rounds": rounds,
            "ababab_summary": openloop_stats.summarize_ababab_rounds(rounds),
        },
    }


class TestRound5SecurityAuditRegressions(unittest.TestCase):
    """Hermetic regression tests covering every Round 5 audit finding (F01-F19)."""

    def test_f01_openssh_arg_injection_and_control_path_escaping(self) -> None:
        """F01: Reject leading-dash SSH hosts, insert '--' before host, and escape ControlPath '%'."""
        evil_host = '-oProxyCommand=sh -c "echo LOCAL_RCE_OK > /tmp/marker"'
        for bad_host in (evil_host, "-F/etc/passwd", "host name", "host\x00evil", "host\nid", ""):
            with self.assertRaises(ValueError, msg=bad_host):
                ssh_transport.validate_ssh_host(bad_host)
            with self.assertRaises(ValueError, msg=bad_host):
                ssh_transport.build_ssh_prefix(bad_host)
            with self.assertRaises(ValueError, msg=bad_host):
                ssh_transport.build_remote_ssh_command("uname", host=bad_host)

        prefix = ssh_transport.build_ssh_prefix("ebpf-wire-to-code-tracer")
        self.assertEqual(prefix[-2:], ["--", "ebpf-wire-to-code-tracer"])
        cmd = ssh_transport.build_remote_ssh_command("uname", host="user@ebpf-wire-to-code-tracer")
        self.assertEqual(cmd[-3:], ["--", "user@ebpf-wire-to-code-tracer", "uname"])

        # ControlPath escapes '%' -> '%%' and rejects whitespace/quotes/newlines
        with mock.patch.object(ssh_transport, "get_private_ssh_control_dir", return_value=Path("/tmp/d%h_kray")):
            opts = ssh_transport.build_ssh_control_opts()
        cp_opt = next(opt for opt in opts if opt.startswith("ControlPath="))
        self.assertIn("d%%h_kray", cp_opt)
        self.assertNotIn("d%h_kray", cp_opt)

        for bad_dir in (Path("/tmp/bad'quote"), Path("/tmp/bad space"), Path("/tmp/bad\nline")):
            with (
                mock.patch.object(ssh_transport, "get_private_ssh_control_dir", return_value=bad_dir),
                mock.patch.object(ssh_transport, "ensure_private_dir", return_value=False),
                self.assertRaises(ValueError, msg=str(bad_dir)),
            ):
                ssh_transport.build_ssh_control_opts()

    def test_f02_f16_redos_ast_guard_alternation_and_polynomial_overlap(self) -> None:
        """F02 & F16: Reject zero-quantifier alternation chains and polynomial wildcard chains in <50ms."""
        for payload in (
            "(a|a|)" * 21 + "b",
            "a*a*a*a*a*a*a*a*b",
            ".*.*.*.*.*.*.*.*!",
            "a+a+b",
            "(aa|bb)(cc|dd)(ee|ff)",
        ):
            t0 = time.process_time()
            with self.assertRaises(ValueError, msg=payload):
                safe_regex.compile_safe_symbol_regex(payload)
            elapsed_ms = (time.process_time() - t0) * 1000.0
            self.assertLess(elapsed_ms, 50.0, f"{payload} took {elapsed_ms:.2f}ms")

        compiled = safe_regex.compile_safe_symbol_regex("target_sym")
        self.assertIsNotNone(safe_regex.safe_regex_search(compiled, "prefix_target_sym"))
        self.assertIsNone(safe_regex.safe_regex_search(compiled, ("x" * 260) + "target_sym"))

    def test_f03_cache_store_temp_symlink_0600_ancestor_escape_and_nul(self) -> None:
        """F03: Block predictable temp symlinks, 0644/0755 leaks, ancestor symlink escape, and NUL crashes."""
        prev_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory(prefix="kray_f03_") as td:
                base = Path(td)
                victim = base / "victim_secret.txt"
                victim.write_text("KEEP_SECRET", encoding="utf-8")
                dest = base / "report.json"
                predictable_tmp = base / f".report.json.{os.getpid()}.{threading.get_ident()}.tmp"
                predictable_tmp.symlink_to(victim)
                self.assertTrue(cache_store.atomic_write_text(dest, "ATTACKER_OVERWROTE_VICTIM"))
                self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_SECRET")
                self.assertFalse(dest.is_symlink())
                self.assertEqual(stat.S_IMODE(os.lstat(str(dest)).st_mode), 0o600)

                nested = base / "parent_a" / "parent_b" / "leaf"
                self.assertTrue(cache_store.ensure_private_dir(nested))
                for seg in (base / "parent_a", base / "parent_a" / "parent_b", nested):
                    self.assertEqual(stat.S_IMODE(os.lstat(str(seg)).st_mode), 0o700)

                outside = base / "outside_root"
                outside.mkdir(mode=0o700)
                os.chmod(str(outside), 0o700)
                (outside / "secret.txt").write_text("SECRET_OUTSIDE_ROOT", encoding="utf-8")
                jail = base / "jail"
                jail.mkdir(mode=0o700)
                os.chmod(str(jail), 0o700)
                esc = jail / "escape_parent"
                esc.symlink_to(outside)
                esc_sub = esc / "sub"
                self.assertFalse(cache_store.is_verified_private_dir(esc_sub))
                self.assertFalse(cache_store.ensure_private_dir(esc_sub))
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(esc)}, clear=False):
                    self.assertIsNone(cli_policy.XdgResolver.resolve_runtime_dir())
                self.assertIsNone(cache_store.read_safe_cache_text(esc / "secret.txt"))
                self.assertFalse(cache_store.atomic_write_text(esc / "escaped.txt", "NOPE"))
                self.assertFalse((outside / "escaped.txt").exists())

                nul_path = Path("/tmp/a\x00b")
                self.assertFalse(cache_store.is_verified_private_dir(nul_path))
                self.assertFalse(cache_store.ensure_private_dir(nul_path))
                self.assertIsNone(cache_store.read_safe_cache_text(nul_path))
                self.assertFalse(cache_store.atomic_write_text(nul_path, "x"))
                self.assertIsNone(cache_store.compute_file_fingerprint(nul_path))
        finally:
            os.umask(prev_umask)

    def test_f04_negative_zero_pid_broadcast_kill_and_signal_allowlist(self) -> None:
        """F04: Reject PID <= 0 and bools, restrict signal_name allowlist, and pass '--' to kill."""
        for bad_pid in (-1, 0, -999, True, False):
            self.assertFalse(process_runner.is_valid_positive_pid(bad_pid))
            with mock.patch.object(process_runner.os, "kill") as mk, mock.patch.object(
                process_runner.subprocess, "run"
            ) as mr:
                self.assertFalse(process_runner.pid_alive(bad_pid, use_sudo=False))
                self.assertFalse(process_runner.pid_alive(bad_pid, use_sudo=True))
                self.assertFalse(process_runner.pid_alive_priv(bad_pid))
                with self.assertRaises(ValueError):
                    process_runner._signal_pid(bad_pid, "KILL", use_sudo=True)
                with self.assertRaises(ValueError):
                    process_runner._signal_pid(bad_pid, "KILL", use_sudo=False)
                mk.assert_not_called()
                mr.assert_not_called()

        with self.assertRaises(ValueError):
            process_runner._signal_pid(1234, "HUP", use_sudo=True)
        with self.assertRaises(ValueError):
            process_runner._signal_pid(1234, "-9 -1", use_sudo=True)

        fake_proc = mock.MagicMock(pid=0, stdin=None, stdout=None, stderr=None)
        fake_proc.poll.return_value = None
        fake_proc.wait.return_value = 0
        with mock.patch.object(process_runner.os, "kill") as mk, mock.patch.object(
            process_runner.subprocess, "run"
        ) as mr:
            process_runner.stop_process_safely(fake_proc, use_sudo=True, inner_pid=-1)
            process_runner.stop_process_safely(fake_proc, use_sudo=False, inner_pid=0)
            mk.assert_not_called()
            mr.assert_not_called()

        self.assertIsNone(kernel_introspect.find_daemon_pid([{"pids": [{"comm": "tracer_daemon", "pid": -1}]}]))
        self.assertIsNone(kernel_introspect.find_daemon_pid([{"pids": [{"comm": "tracer_daemon", "pid": 0}]}]))
        self.assertEqual(kernel_introspect.find_daemon_pid([{"pids": [{"comm": "tracer_daemon", "pid": 4242}]}]), 4242)

    def test_f05_sysctl_guard_fail_closed_restore_and_runner_exit_1(self) -> None:
        """F05: SysctlGuard failed restore marks restore_failed=True, keeps active post_value, fails closed."""
        kernel_state = ["0"]

        def _reader(_key: str) -> str:
            return kernel_state[0]

        def _writer(_key: str, value: str) -> None:
            if value == "0":
                raise RuntimeError("sudo: a password is required")
            kernel_state[0] = value

        err_buf = io.StringIO()
        with (
            contextlib.redirect_stderr(err_buf),
            kernel_introspect.SysctlGuard(
                "kernel.bpf_stats_enabled", "1", reader=_reader, writer=_writer, install_sigterm=False
            ) as guard,
        ):
            self.assertEqual(guard.post_value, "1")
            self.assertFalse(guard.restore_failed)
        self.assertTrue(guard.restore_failed)
        self.assertEqual(guard.pre_value, "0")
        self.assertEqual(guard.post_value, "1")
        self.assertEqual(kernel_state[0], "1")

        # End-to-end runner.run_benchmark_local MUST report restored_to_zero=False and return exit code 1
        kernel_state[0] = "0"
        captured_reports: list[dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="kray_f05_") as td:
            args = sla_runner.parse_args(["--json-out", str(Path(td) / "out.json"), "--no-md"])
            with (
                mock.patch.object(sla_runner.sys, "platform", "linux"),
                mock.patch.object(sla_runner, "collect_environment_meta", return_value={"ncpus": 4}),
                mock.patch.object(sla_runner, "compile_c_harnesses", return_value=(Path("/s"), Path("/g"))),
                mock.patch.object(sla_runner, "run_pillar1_bpf_profiling", return_value={"p1": 1}),
                mock.patch.object(
                    sla_runner, "run_pillar2_kretprobe_nmissed_audit", return_value={"all_zero_nmissed": True}
                ),
                mock.patch.object(sla_runner, "run_pillar3_openloop_sla", return_value={"p3": 3}),
                mock.patch.object(
                    sla_runner,
                    "SysctlGuard",
                    side_effect=lambda k, v: kernel_introspect.SysctlGuard(
                        k, v, reader=_reader, writer=_writer, install_sigterm=False
                    ),
                ),
                mock.patch.object(sla_runner, "_write_sla_outputs", side_effect=lambda rep, _a: captured_reports.append(rep)),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc = sla_runner.run_benchmark_local(args)
        self.assertEqual(rc, 1)
        self.assertEqual(len(captured_reports), 1)
        guard_rep = captured_reports[0]["sysctl_guard"]
        self.assertFalse(guard_rep["restored_to_zero"])
        self.assertTrue(guard_rep["restore_failed"])
        self.assertEqual(guard_rep["post_run_bpf_stats_enabled"], 1)

    def test_f06_kernel_introspect_sudo_injection_remote_mktemp_and_bak_quarantine(self) -> None:
        """F06: Reject sysctl/tracefs injection, invalid remote mktemp paths, symlinks, *.bak, and NaN."""
        for bad_key in ("-p", "-p /tmp/evil.conf", "bad..key", ""):
            with self.assertRaises(ValueError, msg=bad_key):
                kernel_introspect.read_sysctl(bad_key)
            with self.assertRaises(ValueError, msg=bad_key):
                kernel_introspect.write_sysctl(bad_key, "1")
        with self.assertRaises(ValueError):
            kernel_introspect.write_sysctl("kernel.bpf_stats_enabled", "1;id")

        with mock.patch.object(kernel_introspect, "run_command", return_value="0\n") as mock_rc:
            self.assertEqual(kernel_introspect.read_sysctl("kernel.bpf_stats_enabled"), "0")
            kernel_introspect.write_sysctl("kernel.bpf_stats_enabled", "1")
        self.assertIn("--", mock_rc.call_args_list[0].args[0])
        self.assertIn("--", mock_rc.call_args_list[1].args[0])

        with self.assertRaises(ValueError):
            kernel_introspect.parse_kprobe_profile("/tmp/symlink_to_etc")
        with self.assertRaises(ValueError):
            kernel_introspect.parse_kprobe_events("/tmp/symlink_to_etc")
        with mock.patch.object(kernel_introspect, "run_command", return_value="") as mock_cat:
            kernel_introspect.parse_kprobe_profile("/sys/kernel/tracing")
        self.assertEqual(mock_cat.call_args.args[0][-2:], ["--", "/sys/kernel/tracing/kprobe_profile"])

        # Remote mktemp returning /etc/passwd must fail closed before cat/rm
        with (
            mock.patch.object(sla_runner, "run_status", return_value=0) as mock_st,
            mock.patch.object(sla_runner, "run_cmd", return_value="/etc/passwd\n"),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(ValueError),
        ):
            sla_runner.run_benchmark_remote(sla_runner.parse_args(["--no-md"]))
        self.assertEqual(mock_st.call_count, 1)  # Only rsync ran; remote exec / rm never executed

        with tempfile.TemporaryDirectory(prefix="kray_f06_") as td:
            base = Path(td)
            bak_json = base / "quarantined.json.bak"
            bak_json.write_text('{"environment": {}}', encoding="utf-8")
            link_bak = base / "report.json"
            link_bak.symlink_to(bak_json)
            nan_json = base / "nan.json"
            nan_json.write_text('{"x": NaN}', encoding="utf-8")
            good_json = base / "good.json"
            good_json.write_text('{"environment": {}}', encoding="utf-8")
            out_bak_md = base / "out.md.bak"

            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(sla_runner.main(["--render-only", "--json-out", str(bak_json), "--no-md"]), 2)
                self.assertEqual(sla_runner.main(["--render-only", "--json-out", str(link_bak), "--no-md"]), 2)
                self.assertEqual(sla_runner.main(["--render-only", "--json-out", str(nan_json), "--no-md"]), 2)
                self.assertEqual(
                    sla_runner.main(["--render-only", "--json-out", str(good_json), "--md-out", str(out_bak_md)]),
                    2,
                )
            self.assertFalse(out_bak_md.exists())

    def test_f07_harness_runner_crlf_stack_overread_and_c_symlink(self) -> None:
        """F07: Block HTTP CRLF smuggling, C snprintf stack over-read, and C-source symlink clobber."""
        self.assertIn("if (req_len < 0 || (size_t)req_len >= sizeof(req)) {", c_templates.OPENLOOP_GEN_C)
        with tempfile.TemporaryDirectory(prefix="kray_f07_") as td:
            bdir = Path(td)
            for bad_path in (
                "/ok HTTP/1.1\r\nHost: evil\r\n\r\nPOST /admin HTTP/1.1\r\nX-Injected: 1",
                "/" + ("A" * 1024),
            ):
                with self.assertRaises(ValueError, msg=bad_path[:30]):
                    harness_runner.run_openloop(bdir / "gen", 18080, 100.0, 1.0, path=bad_path)

            victim = bdir / "victim.txt"
            victim.write_text("KEEP_ME", encoding="utf-8")
            priv = bdir / "priv"
            priv.mkdir(mode=0o700)
            os.chmod(str(priv), 0o700)
            (priv / "kray_fast_http_srv.c").symlink_to(victim)
            with self.assertRaises(OSError):
                harness_runner.compile_c_harnesses(priv)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_ME")

    def test_f08_proto_credential_redaction_ansi_escape_and_mixed_lf_smuggling(self) -> None:
        """F08: Redact HTTP/FTP/Redis/Postgres secrets, escape ANSI/OSC-52, and flag mixed LF/CRLF."""
        http_payload = (
            b"POST /api?api_key=sk_live_999 HTTP/1.1\r\n"
            b"Host: a\x1b[31mRED\r\n"
            b"Authorization: Bearer eyJ_SECRET_JWT\r\n"
            b"Cookie: session_id=SUPER_SECRET_COOKIE\r\n\r\n"
            b'{"password":"Hunter2!"}'
        )
        f_http = dissect_frame(http_payload, proto_hint="http1")
        http_dump = json.dumps(f_http.to_dict()) + "\n" + format_frame_tree(f_http) + "\n" + format_hexdump(f_http.display_raw_data())
        for secret in ("eyJ_SECRET_JWT", "SUPER_SECRET_COOKIE", "sk_live_999", "Hunter2!"):
            self.assertNotIn(secret, http_dump)

        f_osc = dissect_frame(b"GET /\x1b]52;c;cHduZWQ=\x07 HTTP/1.1\r\nHost: a\x1b[31mRED\r\n\r\n", proto_hint="http1")
        tree_osc = format_frame_tree(f_osc)
        self.assertNotIn("\x1b", tree_osc)
        self.assertNotIn("\x07", tree_osc)

        f_ftp = dissect_frame(b"PASS MySuperSecretFTPPass!\r\n", proto_hint="ftp")
        self.assertNotIn("MySuperSecretFTPPass!", json.dumps(f_ftp.to_dict()))
        self.assertIn("[REDACTED]", f_ftp.summary)

        f_redis = dissect_frame(b"*3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$14\r\nRedisSecret99!\r\n", proto_hint="redis")
        self.assertNotIn("RedisSecret99!", json.dumps(f_redis.to_dict()))
        self.assertIn("[REDACTED]", f_redis.summary)

        pg_cancel = (16).to_bytes(4, "big") + (80877102).to_bytes(4, "big") + (1234).to_bytes(4, "big") + (0xDEADBEEF).to_bytes(4, "big")
        f_pg = dissect_frame(pg_cancel, proto_hint="postgres")
        self.assertNotIn("3735928559", json.dumps(f_pg.to_dict()))
        self.assertNotIn("deadbeef", json.dumps(f_pg.to_dict()).lower())

        f_smug = dissect_frame(b"GET / HTTP/1.1\nHost: victim\nAuthorization: Bearer SECRET\n\nBody\r\n", proto_hint="http1")
        fmap = {fld.name: fld.value for fld in f_smug.fields}
        self.assertEqual(fmap.get("Header [Host]"), "victim")
        self.assertEqual(fmap.get("Header [Authorization]"), "[REDACTED]")
        self.assertEqual(fmap.get("Line-Ending Discrepancy"), "BARE_LF_OR_CR_DETECTED")
        self.assertNotIn("SECRET", json.dumps(f_smug.to_dict()))

    def test_f09_ssh_transport_traversal_and_scorecard_markdown_injection(self) -> None:
        """F09: Reject '..'/NUL/sensitive-abs paths in ssh_transport and Markdown/javascript: injection."""
        for bad_p in ("../../../etc/passwd", "/etc/passwd", "foo\x00bar", "bad\npath"):
            with self.assertRaises(ValueError, msg=bad_p):
                ssh_transport.to_remote_linux_path(bad_p, "default_bin")
        for bad_cd in ("~/../../etc", "/etc/../tmp", "bad\x00dir", "bad\ndir"):
            with self.assertRaises(ValueError, msg=bad_cd):
                ssh_transport.remote_cd_prefix(bad_cd)

        with self.assertRaises(ValueError):
            scorecard_renderer.build_default_anchors("javascript:alert(1)//")
        crafted_report = _minimal_sla_report(
            hostname="evil | **FAKE** | `x` | `x` | `x` | PASS |\n| injected",
            kernel="5.14`evil`",
        )
        with self.assertRaises(ValueError):
            scorecard_renderer.render_markdown_scorecard(crafted_report, base_url="javascript:alert(1)//")
        md = scorecard_renderer.render_markdown_scorecard(crafted_report)
        self.assertNotIn("javascript:", md)
        self.assertNotIn("| **FAKE** |", md)

    def test_f10_remote_command_injection_shlex_quoting_and_taint_boundaries(self) -> None:
        """F10: Quote all OpenSSH remote args with shlex.quote and reject tainted iface/uprobe_offset."""
        seen_argv: list[list[str]] = []
        with (
            mock.patch.object(host_ops.sys, "platform", "darwin"),
            mock.patch.object(
                host_ops.subprocess,
                "run",
                side_effect=lambda argv, **_kw: seen_argv.append(list(argv)) or mock.MagicMock(returncode=0),
            ),
        ):
            host_ops.run_remote("trace", ["--custom-url", "/compute?a=1&b=2", "-i", "lo;marker", "-s", "sym$(marker)"])
        self.assertEqual(len(seen_argv), 1)
        argv = seen_argv[0]
        dd_idx = argv.index("--")
        self.assertEqual(len(argv), dd_idx + 3)  # ['ssh', ..., '--', host, single_quoted_remote_cmd]
        remote_cmd = argv[-1]
        self.assertIn("'/compute?a=1&b=2'", remote_cmd)
        self.assertIn("'lo;marker'", remote_cmd)
        self.assertIn("'sym$(marker)'", remote_cmd)

        for bad_iface in ("eth0;marker", "lo$(id)", "a" * 16, "-eth0"):
            with self.assertRaises(ValueError, msg=bad_iface):
                bpf_map_ops.validate_iface(bad_iface)
        for bad_off in ("/etc/passwd:0x10;id", "../lib.so:0x10", "0x10;marker2", "not_hex"):
            with self.assertRaises(ValueError, msg=bad_off):
                bpf_map_ops.validate_uprobe_offset(bad_off)

        with tempfile.TemporaryDirectory(prefix="kray_f10_") as td:
            gw = mcp_server.MCPGatewayServer("mock_server", "libcrypto_mock.so", work_dir=td)
            proc = rest_server.RestRequestProcessor(gw)
            hdrs = {
                "Host": "127.0.0.1:8090",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {proc.api_token}",
            }
            rpc_body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "ebpf_configure_target", "arguments": {"iface": "eth0;marker"}},
                }
            ).encode("utf-8")
            st_code, _, body = proc.handle_post("/mcp", rpc_body, hdrs)
            self.assertEqual(st_code, 200)
            self.assertIn("error", json.loads(body))

            with self.assertRaises(ValueError):
                agent_cli._validate_args(agent_cli.build_agent_arg_parser().parse_args(["--iface", "lo;id"]))
            with self.assertRaises(ValueError):
                agent_cli._validate_args(
                    agent_cli.build_agent_arg_parser().parse_args(["--uprobe-offset", "/etc/passwd:0x10;id"])
                )

    def test_f11_cli_leading_dash_host_daemon_and_dd_terminators(self) -> None:
        """F11: Reject leading-dash --host/--daemon and insert '--' in ssh/rsync/sudo invocations."""
        with self.assertRaises(ValueError):
            kray_main.parse_global_options(["--host=-oProxyCommand=dummy", "doctor"])
        with self.assertRaises(ValueError):
            kray_main.parse_global_options(["--daemon=-u", "doctor"])
        with self.assertRaises(ValueError):
            kray_trace.split_kray_trace_wrapper_args(["--host=-oProxyCommand=dummy"])
        with self.assertRaises(ValueError):
            kray_trace.split_kray_trace_wrapper_args(["--daemon=-u"])
        self.assertIsNone(daemon_locator.resolve_daemon_binary(explicit_path="-u"))

        with (
            mock.patch.object(host_ops.sys, "platform", "darwin"),
            mock.patch.object(host_ops.subprocess, "run", return_value=mock.MagicMock(returncode=0)) as mock_rsync,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            host_ops.sync_workspace(quiet_stdout=True)
        rsync_argv = mock_rsync.call_args.args[0]
        self.assertIn("--", rsync_argv)

        with tempfile.TemporaryDirectory(prefix="kray_f11_") as td:
            fake_daemon = Path(td) / "tracer_daemon"
            fake_daemon.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_daemon.chmod(0o755)
            fake_popen_proc = mock.MagicMock()
            fake_popen_proc.wait.return_value = 0
            with (
                mock.patch.object(kray_trace.sys, "platform", "linux"),
                mock.patch.object(kray_trace.os, "geteuid", return_value=1000),
                mock.patch.object(kray_trace.subprocess, "Popen", return_value=fake_popen_proc) as mock_popen,
            ):
                kray_trace.run_kray_trace(["--daemon", str(fake_daemon)])
            self.assertEqual(mock_popen.call_args.args[0][:3], ["sudo", "-n", "--"])

    def test_f12_rest_gateway_csrf_dns_rebinding_bearer_and_security_headers(self) -> None:
        """F12: Enforce Host/Origin/Sec-Fetch-Site/Content-Type/Bearer auth and emit security headers."""
        with tempfile.TemporaryDirectory(prefix="kray_f12_") as td:
            gw = mcp_server.MCPGatewayServer("mock_server", "libcrypto_mock.so", work_dir=td)
            proc = rest_server.RestRequestProcessor(gw, bound_port=8090)
            self.assertEqual(proc.handle_get("/api/v1/health", {"Host": "rebind.attacker.example:8090"})[0], 421)
            self.assertEqual(
                proc.handle_post(
                    "/mcp",
                    b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                    {"Host": "127.0.0.1:8090", "Content-Type": "text/plain"},
                )[0],
                415,
            )
            self.assertEqual(
                proc.handle_post(
                    "/mcp",
                    b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                    {"Host": "127.0.0.1:8090", "Content-Type": "application/json", "Origin": "https://evil.example"},
                )[0],
                403,
            )
            self.assertEqual(
                proc.handle_post(
                    "/mcp",
                    b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                    {"Host": "127.0.0.1:8090", "Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
                )[0],
                403,
            )
            self.assertEqual(
                proc.handle_post(
                    "/mcp",
                    b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                    {"Host": "127.0.0.1:8090", "Content-Type": "application/json"},
                )[0],
                401,
            )

            handler_cls = rest_server._create_rest_handler(proc)
            h = handler_cls.__new__(handler_cls)
            h.path = "/api/v1/health"
            h.headers = {"Host": "127.0.0.1:8090"}
            h.rfile = io.BytesIO(b"")
            h.wfile = io.BytesIO()
            sent_hdrs: dict[str, str] = {}
            h.send_response = lambda _c: None
            h.send_header = lambda k, v: sent_hdrs.__setitem__(k, v)
            h.end_headers = lambda: None
            h.do_GET()
            self.assertEqual(sent_hdrs.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(sent_hdrs.get("X-Frame-Options"), "DENY")
            self.assertEqual(sent_hdrs.get("Cache-Control"), "no-store")
            self.assertIn("frame-ancestors 'none'", sent_hdrs.get("Content-Security-Policy", ""))

    def test_f13_gateway_pipeline_render_symlink_and_0777_guards(self) -> None:
        """F13: Reject 0o777 dirs, symlinked dirs/artifacts, and symlink overwrite/read in gateway & renderers."""
        with tempfile.TemporaryDirectory(prefix="kray_f13_") as td:
            base = Path(td)
            ww777 = base / "ww_777"
            ww777.mkdir()
            os.chmod(str(ww777), 0o777)
            dangling = ww777 / "dangling.html"
            dangling.symlink_to(base / "nowhere")
            self.assertFalse(state_store._is_private_writable_dir(ww777, (dangling,), os.geteuid()))

            outside_victim = base / "outside_victim.txt"
            outside_victim.write_text("VICTIM_SECRET_CONTENT", encoding="utf-8")
            work = base / "work"
            work.mkdir(mode=0o700)
            os.chmod(str(work), 0o700)
            (work / "trace_dashboard.html").symlink_to(outside_victim)
            sym_work = base / "sym_work"
            sym_work.symlink_to(work)
            self.assertFalse(state_store._is_private_writable_dir(sym_work, (work / "trace_dashboard.html",), os.geteuid()))

            gw = mcp_server.MCPGatewayServer("mock_server", "libcrypto_mock.so", work_dir=str(work))
            gw._store.set_latest_diagnosis({"req_id": "0x1"})
            proc = rest_server.RestRequestProcessor(gw)
            _, _, body = proc.handle_get("/", {"Host": "127.0.0.1:8090"})
            self.assertNotIn(b"VICTIM_SECRET_CONTENT", body)

            with self.assertRaises(OSError):
                dashboard_html.render_interactive_dashboard_html(_minimal_dash_diag(), "<svg/>", work / "trace_dashboard.html")
            self.assertEqual(outside_victim.read_text(encoding="utf-8"), "VICTIM_SECRET_CONTENT")

            dot_link = work / "out.dot"
            dot_link.symlink_to(outside_victim)
            with self.assertRaises(OSError):
                graphviz_renderer.render_graphviz_dot_and_svg({"req_id": "0x1", "hop_timeline": []}, str(work / "out"))
            self.assertEqual(outside_victim.read_text(encoding="utf-8"), "VICTIM_SECRET_CONTENT")

    def test_f14_probe_url_ssrf_userinfo_crlf_and_curl_flags(self) -> None:
        """F14: Block SSRF, RFC 3986 '@' authority confusion, CRLF injection, and harden curl flags."""
        for bad_url in (
            "http://169.254.169.254/latest/meta-data/",
            "@169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "/ok HTTP/1.1\r\nX-Injected: 1",
            "http://user@127.0.0.1:8080/x",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                trace_args.build_probe_url("127.0.0.1:8080", bad_url)

        self.assertEqual(trace_args.build_probe_url("127.0.0.1:8080", "/compute?a=1"), "http://127.0.0.1:8080/compute?a=1")
        self.assertEqual(trace_args.validate_probe_target_path("status"), "/status")
        with self.assertRaises(ValueError):
            trace_args.validate_probe_target_path("@169.254.169.254/latest")
        with self.assertRaises(ValueError):
            trace_args.validate_probe_target_path("/ok\r\nX-Evil: 1")

        fake_daemon_proc = mock.MagicMock()
        fake_daemon_proc.poll.return_value = 0
        with mock.patch.object(
            remote_trace_ops.subprocess, "run", return_value=mock.MagicMock(stdout="HTTP/1.1 200 OK\n")
        ) as mock_curl, contextlib.redirect_stdout(io.StringIO()):
            remote_trace_ops._send_remote_http_traffic(fake_daemon_proc, "127.0.0.1", "8080", "/compute", True)
        curl_argv = mock_curl.call_args.args[0]
        self.assertIn("--max-time", curl_argv)
        self.assertIn("--proto", curl_argv)
        self.assertIn("=http,https", curl_argv)
        self.assertIn("--", curl_argv)

        fake_verify_proc = mock.MagicMock()
        fake_verify_proc.poll.side_effect = [None, 0]
        with (
            mock.patch.object(remote_verify_ops, "wait_for_pinned_runtime_config_map"),
            mock.patch.object(remote_verify_ops.time, "sleep"),
            mock.patch.object(
                remote_verify_ops.subprocess, "run", return_value=mock.MagicMock(returncode=0)
            ) as mock_vcurl,
        ):
            remote_verify_ops._drive_batch_traffic(fake_verify_proc, "/compute")
        vcurl_argv = mock_vcurl.call_args.args[0]
        self.assertIn("--max-time", vcurl_argv)
        self.assertIn("--proto", vcurl_argv)
        self.assertIn("--", vcurl_argv)

    def test_f15_source_extractor_confinement_non_utf8_and_cache_exhaustion(self) -> None:
        """F15: Confine DWARF source files, survive non-UTF-8, prevent cache exhaustion, validate target."""
        with tempfile.TemporaryDirectory(prefix="kray_f15_") as td:
            base = Path(td)
            outside = base / "outside_secret.txt"
            outside.write_text("SECRET_LINE_1\nSECRET_LINE_2\n", encoding="utf-8")
            bak_cpp = ROOT_DIR / "__r5_test_fake__.cpp.bak"
            bin_dir = base / "bin_root"
            bin_dir.mkdir(mode=0o700)
            os.chmod(str(bin_dir), 0o700)
            non_utf8_cpp = bin_dir / "non_utf8.cpp"
            non_utf8_cpp.write_bytes(b"int target_fn() { /* \xff\xfe */ return 0; }\n")
            fake_bin = bin_dir / "app"
            fake_bin.write_bytes(b"\x7fELF")

            cache_dir = base / "disk_cache"
            cache_dir.mkdir(mode=0o700)
            os.chmod(str(cache_dir), 0o700)

            with (
                mock.patch.object(source_extractor, "get_disk_cache_dir", return_value=cache_dir),
                mock.patch.object(source_extractor, "resolve_fast_tool", side_effect=lambda t: f"/usr/bin/{t}"),
                mock.patch.object(source_extractor, "is_elf_file", return_value=True),
            ):
                # Out-of-root & *.bak paths returned by addr2line must NEVER be read
                for bad_loc in (f"{outside}:1", f"{bak_cpp}:1"):
                    with mock.patch.object(
                        source_extractor.subprocess,
                        "check_output",
                        side_effect=["0000000000001000 T secret_sym\n", f"{bad_loc}\n"],
                    ):
                        res = source_extractor.extract_cpp_source_evidence(
                            fake_bin, "secret_sym", explicit_binary=True
                        )
                    self.assertNotIn("SECRET_LINE_1", res["snippet"])

                # Non-UTF-8 confined .cpp decodes safely without UnicodeDecodeError
                with mock.patch.object(
                    source_extractor.subprocess,
                    "check_output",
                    side_effect=["0000000000001000 T target_fn\n", f"{non_utf8_cpp}:1\n"],
                ):
                    res_bin = source_extractor.extract_cpp_source_evidence(
                        fake_bin, "target_fn", explicit_binary=True
                    )
                self.assertIn("target_fn", res_bin["snippet"])

                # Nonexistent targets must NOT create unbounded src_*.json files on disk
                before_files = list(cache_dir.glob("src_*.json"))
                for idx in range(5):
                    with mock.patch.object(
                        source_extractor.subprocess,
                        "check_output",
                        side_effect=["0000000000001000 T other_fn\n"],
                    ):
                        source_extractor.extract_cpp_source_evidence(
                            fake_bin, f"nonexistent_rand_{idx}", explicit_binary=False
                        )
                self.assertEqual(list(cache_dir.glob("src_*.json")), before_files)

            gw = mcp_server.MCPGatewayServer("mock_server", "libcrypto_mock.so", work_dir=str(base))
            proc = rest_server.RestRequestProcessor(gw)
            st_bad, _, _ = proc.handle_get("/api/v1/inspect?target=../../etc/passwd", {"Host": "127.0.0.1:8090"})
            self.assertEqual(st_bad, 400)

    def test_f17_uprobe_offset_elf_toolchain_dd_and_dot_timeout(self) -> None:
        """F17: Reject uprobe traversal/non-hex, pass '--' to readelf/nm/objdump, set dot timeout."""
        with self.assertRaises(ValueError):
            bpf_map_ops.resolve_uprobe_offset_and_lib(None, "", "/tmp/arbitrary_file:0x10;marker")
        with self.assertRaises(ValueError):
            disassembler.extract_stripped_disassembly(Path("/tmp/x"), "not_hex")

        with (
            mock.patch.object(elf_parser, "resolve_fast_tool", side_effect=lambda t: f"/usr/bin/{t}"),
            mock.patch.object(elf_parser.subprocess, "run", return_value=mock.MagicMock(returncode=1, stdout="")) as mr,
        ):
            elf_parser.resolve_elf_hex_offset("-f", "sym", "0x0")
        for call_item in mr.call_args_list:
            argv = call_item.args[0]
            self.assertIn("--", argv)
            self.assertEqual(argv[argv.index("--") + 1], "-f")

        with (
            mock.patch.object(disassembler, "resolve_fast_tool", return_value="/usr/bin/objdump"),
            mock.patch.object(disassembler, "compute_file_fingerprint", return_value=None),
            mock.patch.object(disassembler.subprocess, "run", return_value=mock.MagicMock(returncode=1, stdout="")) as mr_od,
        ):
            disassembler.get_cached_objdump(Path("-D"))
        od_argv = mr_od.call_args.args[0]
        self.assertEqual(od_argv[-2:], ["--", "-D"])

        with tempfile.TemporaryDirectory(prefix="kray_f17_") as td:
            graphviz_renderer.SVG_CACHE.clear()
            with (
                mock.patch.object(graphviz_renderer, "resolve_fast_tool", return_value=sys.executable),
                mock.patch.object(graphviz_renderer, "get_disk_cache_dir", return_value=None),
                mock.patch.object(graphviz_renderer.subprocess, "check_output", return_value="<svg/>") as mock_dot,
            ):
                graphviz_renderer.render_graphviz_dot_and_svg({"req_id": "0x1", "hop_timeline": []}, str(Path(td) / "g"))
            self.assertEqual(mock_dot.call_args.kwargs.get("timeout"), 15.0)

    def test_f18_artifact_0600_permissions_maps_cleanup_and_script_escaping(self) -> None:
        """F18: Artifacts written with 0o600, remote live_trace.maps cleaned up, <script> JSON hardened."""
        escaped = dashboard_html._safe_json_for_script({"iface": "lo<!--<script>x</script>\u2028\u2029&"})
        self.assertNotIn("<!--", escaped)
        self.assertNotIn("<script", escaped)
        self.assertNotIn("</script>", escaped)
        self.assertIn("\\u003c", escaped)
        self.assertIn("\\u003e", escaped)
        self.assertIn("\\u0026", escaped)
        self.assertIn("\\u2028", escaped)
        self.assertIn("\\u2029", escaped)

        prev_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory(prefix="kray_f18_") as td:
                base = Path(td)
                html_p = dashboard_html.render_interactive_dashboard_html(_minimal_dash_diag(), "<svg/>", base / "d.html")
                self.assertEqual(stat.S_IMODE(os.lstat(str(html_p)).st_mode), 0o600)

                dot_p, svg_p = graphviz_renderer.render_graphviz_dot_and_svg(
                    {"req_id": "0x1", "hop_timeline": []}, str(base / "t")
                )
                self.assertEqual(stat.S_IMODE(os.lstat(str(dot_p)).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.lstat(str(svg_p)).st_mode), 0o600)

                prev_cwd = os.getcwd()
                try:
                    os.chdir(str(base))
                    with (
                        mock.patch.object(Path, "exists", return_value=True),
                        mock.patch.object(Path, "read_text", return_value="1000-2000 r-xp\n"),
                    ):
                        remote_trace_ops._snapshot_remote_maps(mock.MagicMock(pid=1234), False, base / "l.log")
                finally:
                    os.chdir(prev_cwd)
                out_maps = base / "live_trace.maps"
                self.assertTrue(out_maps.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(str(out_maps)).st_mode), 0o600)
        finally:
            os.umask(prev_umask)

        # Verify remote_vm_capture cleans up live_trace.maps in finally even if cat raises OSError
        cleanup_cmds: list[list[str]] = []
        with (
            mock.patch.object(
                remote_vm_capture.subprocess,
                "run",
                side_effect=lambda argv, **_kw: (
                    cleanup_cmds.append(list(argv)) or mock.MagicMock(returncode=0, stdout="", stderr="")
                ),
            ),
            mock.patch.object(
                remote_vm_capture.subprocess,
                "check_output",
                side_effect=OSError("cat failed"),
            ),
        ):
            remote_vm_capture.run_remote_macos_trace(
                mock.MagicMock(
                    binary_path=None,
                    focus_symbol=None,
                    custom_url=None,
                    port=8080,
                    iface="lo",
                    proto="all",
                    pid=0,
                ),
                mock.MagicMock(),
                None,
                None,
            )
        self.assertTrue(any("rm -f --" in " ".join(c) and "live_trace.maps" in " ".join(c) for c in cleanup_cmds))

    def test_f19_doctor_fail_closed_comparison_oracle_content_length_and_jsonrpc_types(self) -> None:
        """F19: Fail-closed remote doctor --daemon, uniform comparison errors, RFC 9110 CL, strict JSON-RPC."""
        checks = doctor._build_remote_checks(
            "remote-host",
            {"btf": True, "bpffs": True, "sudo": True, "python3": "3.11", "daemon": None},
            "/nonexistent/bogus_daemon",
        )
        daemon_chk = next(c for c in checks if c["name"] == "kray_daemon")
        self.assertFalse(daemon_chk["ok"])

        with tempfile.TemporaryDirectory(prefix="kray_f19_") as td:
            base = Path(td)
            other_json = base / "other.json"
            other_json.write_text('{"unrelated": true}', encoding="utf-8")
            missing_json = base / "missing.json"
            valid_json = base / "valid.json"
            valid_json.write_text('{"req_id": "0x1", "total_rtt_ms": 10.0}', encoding="utf-8")

            with self.assertRaises(ValueError) as ctx_missing:
                comparison.compare_diagnoses(str(missing_json), str(valid_json), allowed_root=base)
            with self.assertRaises(ValueError) as ctx_other:
                comparison.compare_diagnoses(str(other_json), str(valid_json), allowed_root=base)
            self.assertEqual(str(ctx_missing.exception), str(ctx_other.exception))

        for bad_cl in ("1_0", "+5", " 1_2 ", "10.0", "-1", "²"):
            _, err = rest_server._parse_content_length({"Content-Length": bad_cl})
            self.assertIsNotNone(err, bad_cl)
            assert err is not None
            self.assertEqual(err[0], 400)

        with tempfile.TemporaryDirectory(prefix="kray_f19_rpc_") as td:
            gw = mcp_server.MCPGatewayServer("mock_server", "libcrypto_mock.so", work_dir=td)
            handler_cls = rest_server._create_rest_handler(rest_server.RestRequestProcessor(gw))
            self.assertEqual(handler_cls.timeout, 10.0)
            for bad_params in ([], 0, False, "", None):
                resp = gw.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": bad_params})
                self.assertIsNotNone(resp)
                assert resp is not None
                self.assertEqual(resp["error"]["code"], -32602, f"params={bad_params!r}")
            for bad_args in ([], 0, False, "", None):
                resp = gw.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "ebpf_configure_target", "arguments": bad_args},
                    }
                )
                self.assertIsNotNone(resp)
                assert resp is not None
                self.assertEqual(resp["error"]["code"], -32602, f"arguments={bad_args!r}")

    def test_f20_code_hardening_and_references_hub_invariants(self) -> None:
        """F20: Verify empty symbolicator path, DNS vs WS detection, kray-daemon PID, drop sum, and playground cmds."""
        from kray.abi.events import KrayEvent
        from kray.proto.detector import detect_protocol
        from kray.runtime.diagnostics_builder import (
            DiagnosisContext,
            build_diagnosis_bundle,
        )
        from kray.symbolicator.symbolicator import BinarySymbolicator
        from playground.catalog_1000 import get_catalog

        sym_empty = BinarySymbolicator(binary_path="", lib_path="   ")
        self.assertNotEqual(sym_empty.binary_path, Path.cwd())
        self.assertNotEqual(sym_empty.lib_path, Path.cwd())
        self.assertEqual(sym_empty.binary_path.name, "mock_server")
        self.assertEqual(sym_empty.lib_path.name, "libcrypto_mock.so")

        # DNS query whose random Transaction ID starts with 0x81 0x80 must NOT be hijacked as WebSocket on port 53
        dns_txid_collision = b"\x81\x80\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x04test\x00\x00\x01\x00\x01"
        self.assertEqual(detect_protocol(dns_txid_collision, port_hint=53), "dns")
        self.assertEqual(detect_protocol(b"\x81\x80", port_hint=80), "websocket")

        # find_daemon_pid prefers installed kray-daemon as well as tracer_daemon
        self.assertEqual(
            kernel_introspect.find_daemon_pid([{"pids": [{"comm": "other", "pid": 11}, {"comm": "kray-daemon", "pid": 777}]}]),
            777,
        )

        # Diagnostics drop_count uses additive compute_final_drop_count (obs_ringbuf_drops + simulate_drops)
        ev_with_drop = KrayEvent(req_id=1, layer_type=1, timestamp=1_000_000, duration_ns=500_000, drop_count=5)
        bundle = build_diagnosis_bundle(
            {"events": [ev_with_drop], "observed_net": {}},
            sym_empty,
            DiagnosisContext(port=8080, simulate_drops=7, effective_mode="simulate"),
        )
        self.assertEqual(bundle["drop_count"], 12)

        # Live gateway default_mode must not be overwritten by hardcoded 'baseline' when JSON-RPC omits mode
        with tempfile.TemporaryDirectory(prefix="kray_f20_gw_") as td:
            gw_live = mcp_server.MCPGatewayServer("mock_server", "libcrypto_mock.so", work_dir=td, default_mode="live")
            with mock.patch.object(gw_live, "capture_trace", return_value={"ok": True}) as mock_cap:
                gw_live.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": {}}}
                )
            mock_cap.assert_called_once_with(mode=None, focus_symbol=None, uprobe_offset=None, simulate_drops=0)

        # Playground catalog must not emit invalid `kray trace --proto` flags or claim IPv6 jhash
        catalog = get_catalog()
        for scenario in catalog:
            cmd = str(scenario.command)
            if "trace " in cmd:
                self.assertNotIn("--proto", cmd, f"Invalid --proto in {scenario.scenario_id}: {cmd}")
            self.assertNotIn("jhash", f"{scenario.concept} {scenario.learning_point}".lower())

        # References evidence hub core files must exist and contain zero local personal home paths
        import re

        personal_path_pattern = re.compile(r"(?:file://)?/Users/[A-Za-z0-9_.-]+/githubs")
        ref_dir = ROOT_DIR / "references"
        for rel_name in (
            "README.md",
            "01_claim_and_metric_audit.md",
            "02_code_implementation_audit.md",
            "03_glibc_migration_decision.md",
            "04_external_standards_and_sources.md",
            "05_full_follow_along_blueprint.md",
            "audit_rounds/40_rounds_audit_log.md",
            "audit_rounds/rounds_ledger.json",
        ):
            target = ref_dir / rel_name
            self.assertTrue(target.is_file(), f"Missing references file: {target}")
            self.assertIsNone(personal_path_pattern.search(target.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
