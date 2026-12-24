# ---
# title: tests.test_audit_remediations
# description: P0~P3 취약점·기능·비기능 감사 항목 전수 회귀 테스트(명령 주입·XSS·CSRF·Tar Slip·FIFO·PIE·UBSan·역행 시계)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] 감사에서 적발된 보안(CWE-78/22/59/121/122/190/362/400/532)·기능(4 MiB PIE 오프셋,
#   역행 시계 u64 언더플로우, 포트 65535 일시정지, 프로토콜 자격증명 마스킹)·비기능 결함이
#   재발하지 않도록 실제 실행·컴파일·정화기 기반 회귀 게이트를 고정한다.
# [동작] 입력: 각 모듈의 경계·악성·비정상 입력 → 처리: 격리 임시 디렉터리 및 컴파일된 C 시뮬레이터/
#   정화기 실행 → 출력: unittest 단언 통과/실패.
# [확인] python3 -B -m unittest tests/test_audit_remediations.py -v 및 make test-offline 통과.
# [한계] 실제 Linux 커널 Verifier 적재 및 XDP 소유권 분리는 원격/로컬 Linux 호스트에서 별도 검증한다.

"""Comprehensive regression tests covering P0-P3 security, functional, and non-functional remediations."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray.abi.constants import LAYER_USER_FUNC
from kray.abi.events import make_event
from kray.correlator.request_correlator import RequestCorrelator
from kray.gateway.rest_server import RestRequestProcessor, start_background_rest_server
from kray.proto.dissectors_l7_data import dissect_mqtt, dissect_postgres, dissect_redis
from kray.proto.dissectors_l7_web import dissect_http1
from kray.proto.models import REDACTED_VALUE, DissectedField
from kray.sla.c_templates import FAST_HTTP_SERVER_C, OPENLOOP_GEN_C
from kray.sla.harness_runner import run_openloop
from kray.symbolicator import elf_parser
from kray.symbolicator.proc_maps import parse_proc_maps
from kray.symbolicator.source_extractor import extract_cpp_source_evidence
from kray.symbolicator.symbolicator import BinarySymbolicator
from kray.symbolicator.toolchain import is_elf_file
from kray.transport.cache_store import read_safe_text_file
from kray.transport.ssh_transport import (
    build_ssh_control_opts,
    remote_cd_prefix,
    to_remote_linux_path,
)
from playground.runner import validate_host_token
from playground.web_ui import handle_playground_request, render_playground_html
from scripts import build_site
from scripts.package_release import (
    build_release_archive,
    normalize_version,
    write_checksums_file,
)
from tests import test_verification_suite


class TestAuditRemediations(unittest.TestCase):
    """End-to-end regression suite for all P0, P1, P2, and P3 audit findings."""

    def test_p0_build_site_rejects_shell_injection_and_removes_zsh(self) -> None:
        src = (ROOT_DIR / "scripts" / "build_site.py").read_text(encoding="utf-8")
        self.assertNotIn('"zsh"', src)
        self.assertNotIn("'zsh'", src)
        with self.assertRaises(ValueError):
            build_site._capture_live_samples("good-host; id")
        with self.assertRaises(ValueError):
            build_site._capture_live_samples("-oProxyCommand=id")

    def test_p0_playground_security_guards_and_input_validation(self) -> None:
        with self.assertRaises(ValueError):
            validate_host_token("-v")
        with self.assertRaises(ValueError):
            validate_host_token("--help")

        tok = 'tok"</script><script>alert(1)</script>'
        rendered = render_playground_html(tok, 'host" onmouseover="x')
        self.assertNotIn('value="host" onmouseover="x"', rendered)
        self.assertIn("&quot;", rendered)
        self.assertNotIn("</script><script>alert(1)</script>", rendered)
        self.assertIn("&#39;", rendered)

        html_bytes = render_playground_html("valid-tok", "ebpf-wire-to-code-tracer").encode("utf-8")
        # DNS rebinding Host rejected
        st, _, _ = handle_playground_request(
            "GET", "/", {"Host": "evil.example:8765"}, b"", csrf_token="valid-tok", index_html_bytes=html_bytes
        )
        self.assertEqual(st, 421)
        # Cross-origin rejected
        st, _, _ = handle_playground_request(
            "POST",
            "/api/run",
            {"Host": "127.0.0.1:8765", "Origin": "https://evil.example", "Content-Type": "application/json", "X-Kray-Play-Token": "valid-tok"},
            b'{"scenario_id":"PLAY-0801"}',
            csrf_token="valid-tok",
            index_html_bytes=html_bytes,
        )
        self.assertEqual(st, 403)
        # Missing JSON Content-Type rejected
        st, _, _ = handle_playground_request(
            "POST",
            "/api/run",
            {"Host": "127.0.0.1:8765", "Content-Type": "text/plain", "X-Kray-Play-Token": "valid-tok"},
            b'{"scenario_id":"PLAY-0801"}',
            csrf_token="valid-tok",
            index_html_bytes=html_bytes,
        )
        self.assertEqual(st, 415)
        # Non-integer pagination and malformed JSON types return 400 (no 500 crash)
        for bad_q in ("/api/scenarios?offset=abc", "/api/scenarios?limit=xyz", "/api/scenarios?offset=-5"):
            st, _, _ = handle_playground_request(
                "GET", bad_q, {"Host": "127.0.0.1:8765"}, b"", csrf_token="valid-tok", index_html_bytes=html_bytes
            )
            self.assertEqual(st, 400, bad_q)
        for bad_body in (
            b"[1, 2, 3]",
            b'{"scenario_ids": 123}',
            b'{"scenario_id": "PLAY-0801", "live_host": 123}',
            b'{"scenario_id": true}',
        ):
            st, _, _ = handle_playground_request(
                "POST",
                "/api/run",
                {"Host": "127.0.0.1:8765", "Content-Type": "application/json", "X-Kray-Play-Token": "valid-tok"},
                bad_body,
                csrf_token="valid-tok",
                index_html_bytes=html_bytes,
            )
            self.assertEqual(st, 400, bad_body)

    def test_p0_rest_server_loopback_enforcement_and_no_token_leak(self) -> None:
        fake_gw = mock.MagicMock()
        with self.assertRaises(ValueError):
            start_background_rest_server("0.0.0.0", 0, fake_gw)

        with tempfile.TemporaryDirectory(prefix="kray_rest_notok_") as td:
            work = Path(td)
            (work / "trace_dashboard.html").write_text("<html>__KRAY_API_TOKEN__</html>", encoding="utf-8")
            fake_gw.last_work_dir = work
            fake_gw.html_out_path = None
            fake_gw.snapshot_diagnosis.return_value = {"req_id": "0x1"}
            proc = RestRequestProcessor(fake_gw)
            st, _, body = proc.handle_get("/", {"Host": "127.0.0.1:8090"})
            self.assertEqual(st, 200)
            self.assertNotIn(proc.api_token.encode("utf-8"), body)

    def test_p0_package_release_arch_whitelist_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kray_pkg_audit_") as td:
            out_dir = Path(td) / "dist"
            with self.assertRaises(ValueError):
                build_release_archive("v2.0.4", "darwin", "x/../../escaped", out_dir)
            with self.assertRaises(ValueError):
                normalize_version("v2.0.4;id")

            env_prev = os.environ.get("SOURCE_DATE_EPOCH")
            os.environ["SOURCE_DATE_EPOCH"] = "0"
            try:
                arc1, sha1 = build_release_archive("v2.0.4", "darwin", "universal", out_dir / "a")
                _arc2, sha2 = build_release_archive("v2.0.4", "darwin", "universal", out_dir / "b")
                self.assertEqual(sha1, sha2)
                with tarfile.open(arc1, "r:gz") as tf:
                    self.assertFalse(any(m.issym() or m.islnk() for m in tf.getmembers()))
            finally:
                if env_prev is None:
                    os.environ.pop("SOURCE_DATE_EPOCH", None)
                else:
                    os.environ["SOURCE_DATE_EPOCH"] = env_prev

    def test_p0_install_sh_blocks_symlink_tar_slip_and_bad_inputs(self) -> None:
        install_sh = (ROOT_DIR / "install.sh").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="kray_inst_sec_") as td:
            td_path = Path(td)
            evil_dir = td_path / "dist"
            evil_dir.mkdir()
            prefix_dir = td_path / "prefix"

            from scripts.package_release import detect_default_target

            target_os, target_arch = detect_default_target()
            arc_name = f"kray-v2.0.4-{target_os}-{target_arch}.tar.gz"
            evil_tar = evil_dir / arc_name
            with tarfile.open(evil_tar, "w:gz") as tf:
                sym = tarfile.TarInfo(name=f"kray-v2.0.4-{target_os}-{target_arch}/lib/kray/escape")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "/etc/hosts"
                tf.addfile(sym)
            write_checksums_file(evil_dir)

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": td,
                "KRAY_RELEASE_BASE_URL": f"file://{evil_dir}",
            }
            res = subprocess.run(
                ["/bin/sh", "-s", "--", "--version", "v2.0.4", "--prefix", str(prefix_dir)],
                input=install_sh,
                cwd="/tmp",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("unsafe path traversal", res.stderr)

            # Reject unsafe --prefix, --repo, and non-HTTPS remote URL
            for bad_args in (
                ["--prefix", "/"],
                ["--prefix", "relative/dir"],
                ["--prefix", "/tmp/$HOME"],
                ["--prefix", str(prefix_dir), "--repo", "a/b/c"],
                ["--prefix", str(prefix_dir), "--repo", "-bad/repo"],
            ):
                r_bad = subprocess.run(
                    ["/bin/sh", "-s", "--", *bad_args],
                    input=install_sh,
                    cwd="/tmp",
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": td},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r_bad.returncode, 0, bad_args)

    def test_p1_fifo_nonblocking_rejection_in_cache_and_toolchain(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kray_fifo_") as td:
            fifo_path = Path(td) / "trap.fifo"
            os.mkfifo(fifo_path)
            results: dict[str, object] = {}

            def _worker() -> None:
                results["cache"] = read_safe_text_file(fifo_path)
                results["elf"] = is_elf_file(fifo_path)

            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            t.join(timeout=1.5)
            self.assertFalse(t.is_alive(), "FIFO read hung instead of failing non-blocking")
            self.assertIsNone(results.get("cache"))
            self.assertFalse(results.get("elf"))

    def test_p1_ssh_transport_normpath_and_cd_terminator(self) -> None:
        for forbidden in ("//etc/passwd", "/./etc/passwd", "/", "/proc//self/environ"):
            with self.assertRaises(ValueError, msg=forbidden):
                to_remote_linux_path(forbidden, "default")
        self.assertTrue(remote_cd_prefix("-L").startswith("cd -- "))
        self.assertTrue(remote_cd_prefix("/opt/app").startswith("cd -- "))
        opts = build_ssh_control_opts()
        self.assertTrue(any("ControlPath=" in tok for tok in opts))

    def test_p1_elf_parser_pie_4mib_arm64_and_proc_maps_spaces(self) -> None:
        # 4 MiB+ PIE binary (sec_base == 0, text_ndx present) must NOT subtract 0x400000
        sections_pie = "  [14] .text PROGBITS 0000000000001000 001000 500000 00 AX 0 0 16\n"
        syms_arm64 = (
            "   1: 0000000000050000    64 FUNC    GLOBAL DEFAULT   14 early_func\n"
            "   2: 0000000000450000    64 FUNC    GLOBAL DEFAULT [STO_AARCH64_VARIANT_PCS]   14 late_func\n"
        )
        table: dict[tuple[str, int], str] = {}
        funcs = elf_parser.ingest_readelf_and_nm(table, "app", sections_pie, syms_arm64, "")
        self.assertEqual(table[("app", 0x50000)], "early_func")
        self.assertEqual(table[("app", 0x450000)], "late_func")
        self.assertEqual(len(funcs), 2)

        # proc_maps preserves spaces, strips (deleted), ignores inverted ranges
        maps_text = (
            "00400000-00410000 r-xp 00000000 08:01 123 /opt/My App/bin/server (deleted)\n"
            "00500000-00400000 r-xp 00000000 08:01 124 /opt/inverted/bin\n"
        )
        segs = parse_proc_maps(maps_text)
        self.assertEqual(len(segs), 1)
        self.assertEqual(segs[0]["module_path"], "/opt/My App/bin/server")
        self.assertEqual(segs[0]["module_name"], "server")

        # explicit_binary=True named mock_server must not fall back to repo mock_server.cpp
        with tempfile.TemporaryDirectory(prefix="kray_src_explicit_") as td:
            fake_bin = Path(td) / "mock_server"
            fake_bin.write_bytes(b"not-an-elf")
            ev = extract_cpp_source_evidence(fake_bin, "execute_storage_query", explicit_binary=True)
            self.assertEqual(ev["snippet"], "")

        # Lazy stripped_offset_hex avoids running objdump inside __init__
        with mock.patch("kray.symbolicator.symbolicator.discover_stripped_internal_offset") as m_disc:
            sym = BinarySymbolicator(None, None)
            m_disc.assert_not_called()
            _ = sym.stripped_offset_hex
            m_disc.assert_called_once()

    def test_p1_correlator_bounded_events_chronology_and_immutable_snapshot(self) -> None:
        with self.assertRaises(ValueError):
            RequestCorrelator(grace_window_ms=float("nan"))
        with self.assertRaises(ValueError):
            RequestCorrelator(grace_window_ms=-1.0)

        corr = RequestCorrelator(max_events_per_trace=32)
        corr.ingest(
            make_event(req_id=0x77, timestamp=2000, duration_ns=0, layer_type=6, is_return=1, call_depth=2)
        )
        for i in range(100):
            corr.ingest(
                make_event(
                    req_id=0x77, timestamp=3000 + i, duration_ns=0, layer_type=4, is_return=0, call_depth=0
                )
            )
        snap1 = corr.snapshot_completed_traces()
        self.assertEqual(len(snap1[0x77]), 32)
        self.assertGreater(corr.dropped_trace_events, 0)
        # Mutating returned snapshot must not mutate internal state
        snap1[0x77][0].ip = 0xDEADBEEF
        snap2 = corr.snapshot_completed_traces()
        self.assertNotEqual(snap2[0x77][0].ip, 0xDEADBEEF)

        # Shadow stack backfill requires matching call_depth
        c2 = RequestCorrelator()
        c2.ingest(
            make_event(
                req_id=0x88, timestamp=100, duration_ns=0, layer_type=LAYER_USER_FUNC, is_return=0, call_depth=0, ip=0xAAA
            )
        )
        c2.ingest(
            make_event(
                req_id=0x88, timestamp=200, duration_ns=0, layer_type=LAYER_USER_FUNC, is_return=1, call_depth=2, ip=0
            )
        )
        done = c2.flush_and_get_completed_traces()
        ret_ev = next(e for e in done[0x88] if int(e.is_return) == 1)
        self.assertEqual(int(ret_ev.ip), 0)

    def test_p1_c_templates_compile_and_reject_ub_under_sanitizers(self) -> None:
        compiler = shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            self.skipTest("No C compiler available")
        with tempfile.TemporaryDirectory(prefix="kray_ctpl_san_") as td:
            td_p = Path(td)
            srv_c = td_p / "srv.c"
            gen_c = td_p / "gen.c"
            srv_c.write_text(FAST_HTTP_SERVER_C, encoding="utf-8")
            gen_c.write_text(OPENLOOP_GEN_C, encoding="utf-8")
            san_flags = ["-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-pthread"]
            subprocess.run([compiler, *san_flags, str(srv_c), "-o", str(td_p / "srv")], check=True)
            subprocess.run([compiler, *san_flags, str(gen_c), "-lm", "-o", str(td_p / "gen")], check=True)
            for bad_args in (
                ["--rps", "nan"],
                ["--rps", "inf"],
                ["--rps", "1e25"],
                ["--duration", "1e20"],
                ["--port", "0"],
                ["--path", "/bad\r\ninject"],
            ):
                res = subprocess.run([str(td_p / "gen"), *bad_args], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 2, f"{bad_args} -> rc={res.returncode} stderr={res.stderr}")

        # Python caller run_openloop also rejects non-finite inputs
        with self.assertRaises(ValueError):
            run_openloop(Path("/bin/true"), 18089, float("nan"), 1.0)
        with self.assertRaises(ValueError):
            run_openloop(Path("/bin/true"), 0, 100.0, 1.0)

    def test_p1_kernel_sim_backwards_clock_ihl_bounds_and_port_65535(self) -> None:
        lib = test_verification_suite._get_kernel_sim_lib()
        lib.sim_reset_all()
        # Out-of-range ihl_words must fail cleanly (-1) without stack overflow
        rc_bad = lib.sim_tcp_v4_ingress_pipeline(
            0x0100007F, 0x0100007F, 40000, 8080, 130, 64, 0, 1, 1, 0, 1, 0, 1, 1
        )
        self.assertEqual(rc_bad, -1)

        # Backwards clock step must NEVER underflow u64 duration_ns
        lib.sim_reset_all()
        lib.sim_configure_runtime(0, 65535, 1, 1)
        lib.sim_set_clock_ns(5_000_000)
        lib.sim_set_clock_step_ns(-10_000)
        rc_ok = lib.sim_tcp_v4_ingress_pipeline(
            0x0100007F, 0x0100007F, 40000, 65535, 5, 64, 0, 1, 1, 0, 1, 0, 1, 1
        )
        self.assertEqual(rc_ok, 0)
        ev = test_verification_suite.SimKrayEvent()
        seen = 0
        while lib.sim_pop_event(ctypes.byref(ev)):
            seen += 1
            self.assertLess(int(ev.duration_ns), 1_000_000_000_000)
            self.assertEqual(int(ev.dst_port), 65535)
        self.assertGreaterEqual(seen, 3, "Port 65535 must work when capture_enabled=1")

        # Capture paused (capture_enabled=0) suppresses events across all ports
        lib.sim_reset_all()
        lib.sim_configure_runtime(0, 8080, 0, 2)
        lib.sim_tcp_v4_ingress_pipeline(
            0x0100007F, 0x0100007F, 40000, 8080, 5, 64, 0, 1, 1, 0, 1, 0, 1, 1
        )
        self.assertEqual(lib.sim_pending_events_count(), 0)

    def test_p3_protocol_credential_masking_and_field_control_char_escaping(self) -> None:
        # HTTP sensitive headers
        raw_http = (
            b"GET /api HTTP/1.1\r\n"
            b"Host: example.local\r\n"
            b"X-CSRF-Token: csrf_secret_123\r\n"
            b"X-Session-ID: sess_secret_456\r\n"
            b"X-Kray-Play-Token: play_secret_789\r\n\r\n"
        )
        http_d = dissect_http1(raw_http).to_dict()
        http_json = json.dumps(http_d)
        for leak in ("csrf_secret_123", "sess_secret_456", "play_secret_789"):
            self.assertNotIn(leak, http_json)

        # Redis HELLO AUTH, CONFIG SET requirepass, ACL SETUSER
        for cmd, secret in (
            (b"*5\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$9\r\nsuperpass\r\n", "superpass"),
            (b"*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$11\r\nrequirepass\r\n$9\r\nredis_sec\r\n", "redis_sec"),
            (b"*4\r\n$3\r\nACL\r\n$7\r\nSETUSER\r\n$5\r\nalice\r\n$9\r\n>acl_pass\r\n", "acl_pass"),
        ):
            r_dict = dissect_redis(cmd).to_dict()
            self.assertNotIn(secret, json.dumps(r_dict), cmd)

        # PostgreSQL PasswordMessage ('p')
        pg_pw = b"pg_secret_pw\x00"
        pg_pkt = b"p" + struct.pack("!I", 4 + len(pg_pw)) + pg_pw
        pg_dict = dissect_postgres(pg_pkt).to_dict()
        self.assertNotIn("pg_secret_pw", json.dumps(pg_dict))
        self.assertIn(REDACTED_VALUE, json.dumps(pg_dict))

        # MQTT CONNECT with Username & Password flags (0xC0)
        vh = b"\x00\x04MQTT\x04\xc0\x00\x3c"
        payload = b"\x00\x03cid\x00\x04user\x00\x0bmqtt_pw_xyz"
        body = vh + payload
        mqtt_pkt = bytes([0x10, len(body)]) + body
        mqtt_dict = dissect_mqtt(mqtt_pkt).to_dict()
        self.assertNotIn("mqtt_pw_xyz", json.dumps(mqtt_dict))

        # DissectedField.to_dict escapes control characters
        field = DissectedField("Hdr\x1b[31m", "val\x07\x1b[2J", description="desc\r\n")
        f_dict = field.to_dict()
        self.assertNotIn("\x1b", f_dict["name"])
        self.assertNotIn("\x1b", f_dict["value"])
        self.assertNotIn("\x07", f_dict["value"])

    def test_live_packet_display_dissection_redaction_and_formats(self) -> None:
        from kray.cli.kray_trace import _has_packets_flag, _render_packet_display_line
        from kray.proto.packet_display import (
            dissect_live_packet_sample,
            format_live_packet_display,
            parse_packet_sample_record,
        )
        from kray.render.dashboard_html import render_interactive_dashboard_html
        from kray.runtime.capture_parser import (
            parse_live_jsonl_stream,
            parse_live_packet_samples,
        )

        # 1) VLAN 100 + IPv4 + TCP + HTTP/1.1 with sensitive credentials
        http_payload = (
            b"GET /secret HTTP/1.1\r\n"
            b"Host: demo.local\r\n"
            b"Authorization: Bearer top_secret_tok_99\r\n"
            b"Cookie: sid=cookie_val_88\r\n\r\n"
        )
        tcp_hdr = struct.pack("!HHIIBBHHH", 42000, 8080, 1, 1, 0x50, 0x18, 65535, 0, 0)
        ip_tot = 20 + len(tcp_hdr) + len(http_payload)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_tot, 1, 0x4000, 64, 6, 0, b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01")
        eth_vlan = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x81\x00\x00\x64\x08\x00"
        wire_frame = eth_vlan + ip_hdr + tcp_hdr + http_payload

        sample_rec = {
            "type": "packet_sample",
            "req_id": "0xabc123",
            "ts": 1000,
            "dir": "IN",
            "encap": "eth",
            "proto": "TCP",
            "family": 2,
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "src_port": 42000,
            "dst_port": 8080,
            "orig_len": len(wire_frame),
            "cap_len": len(wire_frame),
            "hex": wire_frame.hex(),
        }
        dissected = dissect_live_packet_sample(sample_rec)
        self.assertIsNotNone(dissected)
        assert dissected is not None
        self.assertIn("VLAN", dissected["summary"])
        self.assertIn("HTTP/1.1", dissected["summary"])
        serialized = json.dumps(dissected)
        self.assertIn("ID=100", serialized)
        self.assertIn(REDACTED_VALUE, serialized)
        self.assertNotIn("top_secret_tok_99", serialized)
        self.assertNotIn("cookie_val_88", serialized)
        self.assertIn("****", dissected["redacted_hexdump"])
        rendered = format_live_packet_display(dissected, color=False)
        self.assertIn("[PKT IN ] [", rendered)
        self.assertNotIn("[PKT IN ] IN ", rendered)
        self.assertNotIn("[ · ", rendered)
        self.assertNotIn("top_secret_tok_99", rendered)
        self.assertNotIn("cookie_val_88", rendered)

        # 2) IPv6 Hop-by-Hop extension header + ICMPv6 canonicalization & ARP
        ipv6_hdr = struct.pack("!IHBB16s16s", 0x60000000, 16, 0, 64, b"\x00" * 15 + b"\x01", b"\x00" * 15 + b"\x01")
        hbh_ext = bytes([58, 0, 0, 0, 0, 0, 0, 0])
        icmp6_echo = struct.pack("!BBHHH", 128, 0, 0, 7, 1)
        icmp6_rec = {
            "type": "packet_sample",
            "req_id": "0x0",
            "ts": 2000,
            "dir": "IN",
            "encap": "ip",
            "proto": "ICMPv6",
            "family": 10,
            "src_ip": "::1",
            "dst_ip": "::1",
            "src_port": 0x8000,
            "dst_port": 7,
            "orig_len": len(ipv6_hdr + hbh_ext + icmp6_echo),
            "hex": (ipv6_hdr + hbh_ext + icmp6_echo).hex(),
        }
        icmp6_d = dissect_live_packet_sample(icmp6_rec)
        self.assertIsNotNone(icmp6_d)
        assert icmp6_d is not None
        self.assertEqual(icmp6_d["proto"], "ICMPv6")
        self.assertIn("ICMPv6", icmp6_d["summary"])

        # 3) Raw L7 Redis AUTH redaction in both fields and hexdump
        redis_auth = b"*2\r\n$4\r\nAUTH\r\n$11\r\nredis_pw_77\r\n"
        redis_d = dissect_live_packet_sample(
            {
                "type": "packet_sample",
                "req_id": "0x42",
                "dir": "OUT",
                "encap": "raw",
                "proto": "TCP",
                "src_port": 6379,
                "dst_port": 50000,
                "hex": redis_auth.hex(),
            }
        )
        self.assertIsNotNone(redis_d)
        assert redis_d is not None
        self.assertNotIn("redis_pw_77", json.dumps(redis_d))
        self.assertIn(REDACTED_VALUE, json.dumps(redis_d))
        self.assertIn("****", redis_d["redacted_hexdump"])

        # 4) Reject invalid hex / non-packet_sample
        self.assertIsNone(parse_packet_sample_record({"type": "event", "hex": "00"}))
        self.assertIsNone(parse_packet_sample_record({"type": "packet_sample", "hex": "zz"}))

        # 5) capture_parser skips packet_sample without counting malformed & parses samples cleanly
        stream_text = json.dumps(sample_rec) + "\n" + json.dumps(icmp6_rec) + "\n"
        raw_recs, parsed_events, malformed, hist = parse_live_jsonl_stream(stream_text)
        self.assertEqual(raw_recs, [])
        self.assertEqual(parsed_events, [])
        self.assertEqual(malformed, 0)
        self.assertIsNone(hist)
        parsed_samples = parse_live_packet_samples(stream_text)
        self.assertEqual(len(parsed_samples), 2)

        # 6) CLI flag parser & streaming renderer
        self.assertTrue(_has_packets_flag(["-P", "-p", "8080"]))
        self.assertTrue(_has_packets_flag(["--packets"]))
        self.assertTrue(_has_packets_flag(["-Pv"]))
        self.assertFalse(_has_packets_flag(["-p", "8080", "--", "-P"]))
        self.assertFalse(_has_packets_flag(["-p", "8080"]))
        import io
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            _render_packet_display_line(json.dumps(sample_rec) + "\n", use_color=False)
        self.assertIn("[PKT IN ]", buf.getvalue())
        self.assertNotIn("top_secret_tok_99", buf.getvalue())

        # 7) Dashboard Tab 4 renders captured_packets with XSS escaping
        with tempfile.TemporaryDirectory(prefix="kray_pkt_tab4_") as td:
            out_html = Path(td) / "dash.html"
            xss_pkt = dict(dissected)
            xss_pkt["summary"] = "<script>alert(1)</script>"
            diag = {
                "req_id": "0xabc123",
                "total_rtt_ms": 1.23,
                "network_layer_diagnostics": {"target_kernel": "Linux 5.14", "layers": {}},
                "bottleneck_summary": {"primary_suspect": "L7", "duration_ms": 1.0, "pct_of_rtt": 81.3},
                "source_code_evidence": {},
                "stripped_assembly_evidence": {},
                "hop_timeline": [],
                "captured_packets": [xss_pkt],
            }
            render_interactive_dashboard_html(diag, "<svg></svg>", out_html)
            html_txt = out_html.read_text(encoding="utf-8")
            self.assertIn('id="captured-packets-view"', html_txt)
            self.assertNotIn("<script>alert(1)</script>", html_txt)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_txt)

    def test_live_packet_capture_in_c_kernel_simulator(self) -> None:
        class SimKrayPktSample(ctypes.LittleEndianStructure):
            _fields_ = [
                ("magic", ctypes.c_uint32),
                ("orig_len", ctypes.c_uint16),
                ("cap_len", ctypes.c_uint16),
                ("req_id", ctypes.c_uint64),
                ("timestamp", ctypes.c_uint64),
                ("src_ip", ctypes.c_uint32),
                ("dst_ip", ctypes.c_uint32),
                ("src_port", ctypes.c_uint16),
                ("dst_port", ctypes.c_uint16),
                ("direction", ctypes.c_uint8),
                ("encap", ctypes.c_uint8),
                ("family", ctypes.c_uint8),
                ("proto", ctypes.c_uint8),
                ("data", ctypes.c_uint8 * 160),
            ]

        self.assertEqual(ctypes.sizeof(SimKrayPktSample), 200)
        lib = test_verification_suite._get_kernel_sim_lib()
        lib.sim_set_packet_capture.argtypes = [ctypes.c_uint8]
        lib.sim_pending_pkt_samples_count.restype = ctypes.c_uint32
        lib.sim_pop_pkt_sample.argtypes = [ctypes.POINTER(SimKrayPktSample)]
        lib.sim_pop_pkt_sample.restype = ctypes.c_int
        lib.sim_run_xdp_raw_frame.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        lib.sim_run_xdp_raw_frame.restype = ctypes.c_int

        payload = b"GET /sim-pkt HTTP/1.1\r\nHost: sim\r\n\r\n"
        tcp_hdr = struct.pack("!HHIIBBHHH", 51234, 8080, 1, 1, 0x50, 0x18, 65535, 0, 0)
        ip_tot = 20 + len(tcp_hdr) + len(payload)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_tot, 1, 0x4000, 64, 6, 0, b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01")
        eth_hdr = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00"
        frame = eth_hdr + ip_hdr + tcp_hdr + payload

        # Default (packet capture OFF): 0 packet samples emitted
        lib.sim_reset_all()
        lib.sim_configure_runtime(0, 8080, 1, 1)
        lib.sim_set_packet_capture(0)
        lib.sim_run_xdp_raw_frame(frame, len(frame))
        self.assertEqual(lib.sim_pending_pkt_samples_count(), 0)

        # Opt-in (packet capture ON): exact raw Ethernet+IP+TCP+HTTP bytes captured
        lib.sim_reset_all()
        lib.sim_configure_runtime(0, 8080, 1, 1)
        lib.sim_set_packet_capture(1)
        lib.sim_run_xdp_raw_frame(frame, len(frame))
        self.assertGreaterEqual(lib.sim_pending_pkt_samples_count(), 1)
        pkt = SimKrayPktSample()
        self.assertEqual(lib.sim_pop_pkt_sample(ctypes.byref(pkt)), 1)
        self.assertEqual(pkt.magic, 0x4B525054)
        self.assertEqual(pkt.direction, 0)
        self.assertEqual(pkt.encap, 1)
        self.assertEqual(pkt.cap_len, len(frame))
        self.assertEqual(bytes(pkt.data[: pkt.cap_len]), frame)


if __name__ == "__main__":
    unittest.main()
