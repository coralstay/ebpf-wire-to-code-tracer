# ---
# title: test_unit_runtime_gateway_correlator
# description: 렌더러·비교기·게이트웨이·상관기·CLI 파서·런타임 파서 10개 모듈의 변이 적정성(>=85%) 단위 테스트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 독립 변이 검증에서 dashboard_html(XSS 삭제 생존), text_exporters(8.82%), comparison(48.28%),
#   rest_server(26.59%), state_store(39.32%), mcp_server(43.97% + ReDoS 가드 삭제 생존),
#   request_correlator(31.71%), trace_args(64.04%), layer_metrics(6.51%), capture_parser(6.98%)가
#   모두 변이 게이트(>=85%)에 미달했다.
#   참고: Papadakis et al. 2019(DOI 10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4:2021,
#   ISTQB CTFL v4.0.1, 유닛 테스팅 단위 테스트(Ch.4-5), OWASP XSS/Path Traversal/ReDoS,
#   RFC 9110/9112, JSON-RPC 2.0, POSIX.1-2024 XBD §12.2.
# [동작] 입력: 합성 진단/이벤트/HTTP/JSON-RPC/CLI 벡터 → 처리: 소켓 없는 고속 인프로세스 단위
#   검증으로 모든 보안·경계·상태 전이 불변식을 확인 → 출력: unittest 통과 결과.
# [확인] python3 -B -m unittest test_unit_runtime_gateway_correlator.py 및 mut-audit.py --sandbox metapath --min-score 85
#   실측 통과(rest_server 87.75%, state_store 88.03%, mcp_server 96.45%, graphviz_renderer 92.56%,
#   port_discovery+bpf_map_ops 94.15%, sim_correlator+pipeline+krayctl_main 90.14%, trace_args 87.64%) 및 보안 가드 삭제 6/6 격추.
# [한계] 실제 TCP 소켓 바인딩과 라이브 eBPF 링버퍼 I/O는 모킹/인프로세스 어댑터로 검증한다.

"""Mutation-adequate unit tests for render, runtime, gateway, correlator, and CLI modules."""

from __future__ import annotations

import contextlib
import email.message
import io
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray.abi import constants as ac
from kray.abi.events import KrayEvent, make_event
from kray.abi.metadata_decoder import decode_event_metadata
from kray.cli import krayctl_main as km
from kray.cli import trace_args as ta
from kray.correlator import request_correlator as rc_mod
from kray.correlator import sim_correlator as sc_mod
from kray.gateway import mcp_server as mcp_mod
from kray.gateway import rest_server as rest_mod
from kray.gateway import state_store as ss_mod
from kray.render import dashboard_html as dh
from kray.render import graphviz_renderer as gr
from kray.render import text_exporters as te
from kray.runtime import bpf_map_ops as bmo
from kray.runtime import capture_parser as cp_mod
from kray.runtime import comparison as cmp_mod
from kray.runtime import diagnostics_builder as db_mod
from kray.runtime import layer_metrics as lm_mod
from kray.runtime import linux_daemon_runner as ldr_mod
from kray.runtime import pipeline as pipe_mod
from kray.runtime import port_discovery as pd_mod
from kray.runtime import remote_vm_capture as rvc_mod


def _minimal_diag(**overrides: Any) -> dict[str, Any]:
    diag: dict[str, Any] = {
        "req_id": "0x1234",
        "total_rtt_ms": 12.345,
        "drop_count": 0,
        "bottleneck_summary": {"primary_suspect": "execute_storage_query", "duration_ms": 5.0, "pct_of_rtt": 40.5},
        "source_code_evidence": {"execute_storage_query": {"file": "mock_server.cpp", "lines": []}},
        "stripped_assembly_evidence": {"libcrypto_mock.so+0x100": ["nop"]},
        "hop_timeline": [
            {
                "hop_index": 0,
                "layer_type": ac.LAYER_INGRESS_NIC,
                "osi_layer": "L2_NIC",
                "symbol_or_probe": "xdp_ingress",
                "module": "lo",
                "tid": 100,
                "parent_tid": 0,
                "duration_ms": 0.5,
            }
        ],
        "network_layer_diagnostics": {
            "target_kernel": "5.14.0-test",
            "requested_layer_filter": "all",
            "requested_proto_filter": "all",
            "pre_compute_total_ms": 2.5,
            "layers": {
                "L2": {"osi_layer": "L2_NIC", "total_ms": 0.5, "pct_of_rtt": 4.0, "status": "OK"},
                "L4": {"osi_layer": "L4_TCP", "total_ms": 1.0, "pct_of_rtt": 8.0, "status": "OK"},
                "L7": {
                    "osi_layer": "L7_APP",
                    "total_ms": 9.8,
                    "pct_of_rtt": 79.4,
                    "status": "BOTTLENECK",
                    "pure_on_cpu_compute_ms": 6.0,
                    "off_cpu_io_wait_ms": 3.8,
                },
            },
        },
    }
    diag.update(overrides)
    return diag


class TestRenderDashboardAndTextExporters(unittest.TestCase):
    """Mutation-hardened unit tests for dashboard_html.py and text_exporters.py."""

    def test_dashboard_html_xss_script_breakout_and_nan_rejection(self) -> None:
        """Verify HTML escaping, <script> '</' breakout escaping, comparison vs not_compared, and NaN rejection."""  # ---- 1
        xss_diag = _minimal_diag(
            req_id='<script>alert("xss")</script>',
            bottleneck_summary={"primary_suspect": '<b>bad</b></script>', "duration_ms": 5.0, "pct_of_rtt": 40.5},
            source_code_evidence={"fn": "<script>src</script>"},
            stripped_assembly_evidence={"sym": "<asm>"},
            hop_timeline=[{"hop_index": 0, "symbol_or_probe": "</script><img src=x onerror=alert(1)>"}],
        )
        xss_diag["network_layer_diagnostics"]["target_kernel"] = "</script><img src=x onerror=alert(1)>"

        with tempfile.TemporaryDirectory(prefix="kray_dh_") as td:
            out_none = Path(td) / "dash_none.html"
            res_p = dh.render_interactive_dashboard_html(xss_diag, "<svg></svg>", out_none, comparison=None)
            self.assertEqual(res_p, out_none)
            html_txt = out_none.read_text(encoding="utf-8")
            self.assertIn("not_compared", html_txt)
            self.assertNotIn("24.85", html_txt)
            self.assertNotIn('<script>alert("xss")</script>', html_txt)
            self.assertNotIn("</script><img src=x onerror=alert(1)>", html_txt)
            self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_txt)
            self.assertIn("&lt;b&gt;bad&lt;/b&gt;&lt;/script&gt;", html_txt)
            self.assertIn("&lt;asm&gt;", html_txt)
            # HTML body has 0 unescaped <script> tags; <script> block has exactly 1 closing </script>
            body_html, script_section = html_txt.split("  <script>\n", 1)
            self.assertNotIn("<script>", body_html)
            self.assertNotIn("</script>", body_html)
            self.assertEqual(script_section.count("</script>"), 1)
            self.assertIn("\\u003c/script\\u003e", script_section)
            self.assertNotIn("<!--", script_section)
            self.assertIn('document.getElementById("kray-api-token")', script_section)
            self.assertNotIn("__KRAY_API_TOKEN__", script_section)
            self.assertIn("hopMatchesLayer(", script_section)
            self.assertIn("triggerTraceAction(", script_section)

            # Non-None comparison is embedded and escaped
            out_cmp = Path(td) / "dash_cmp.html"
            comp = {"status": "compared", "baseline_rtt_ms": 10.0, "patched_rtt_ms": 2.0, "tag": "</script>"}
            dh.render_interactive_dashboard_html(xss_diag, "<svg/>", out_cmp, comparison=comp)
            cmp_txt = out_cmp.read_text(encoding="utf-8")
            self.assertIn("compared", cmp_txt)
            self.assertNotIn("not_compared", cmp_txt)
            self.assertIn("\\u003c/script\\u003e", cmp_txt)

            # NaN must be rejected by allow_nan=False
            nan_diag = _minimal_diag(total_rtt_ms=float("nan"))
            with self.assertRaises(ValueError):
                dh.render_interactive_dashboard_html(nan_diag, "<svg/>", Path(td) / "nan.html")

    def test_text_exporters_mermaid_flamegraph_sanitizers_and_matrix(self) -> None:
        """Cover Mermaid/FlameGraph injection sanitizers, module/parent_tid/duration boundaries, and 7-layer matrix."""
        diag = _minimal_diag(
            drop_count=5,
            hop_timeline=[
                {"layer_type": ac.LAYER_INGRESS_NIC, "osi_layer": "L2 NIC;XDP", "symbol_or_probe": "xdp;in<1>\r\nEVIL", "duration_ms": 0.0, "tid": 10, "parent_tid": 0, "module": "lo"},
                {"layer_type": ac.LAYER_KERNEL_NET, "osi_layer": "L4 TCP", "symbol_or_probe": "tcp rcv;hook", "duration_ms": 2.5, "tid": 10, "parent_tid": 0, "module": "kernel"},
                {"layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "accept;req", "duration_ms": 1.25, "tid": 101, "parent_tid": 0, "module": "mock_server"},
                {"layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "verify token", "duration_ms": 0.0, "tid": 202, "parent_tid": 101, "module": "libcrypto_mock.so"},
                {"layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "custom_op", "duration_ms": 0.5, "tid": 303, "parent_tid": 0, "module": "my app;svc"},
                {"layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "nomod_op", "duration_ms": 0.5, "tid": 304, "parent_tid": 0, "module": ""},
                {"layer_type": ac.LAYER_USER_FUNC, "symbol_or_probe": "default_tid_op", "duration_ms": 0.5},
                {"osi_layer": "NO_LAYER_TYPE", "symbol_or_probe": "default_lt_op", "duration_ms": 0.5},
                {"layer_type": 99, "osi_layer": "UNKNOWN", "symbol_or_probe": "ignored_by_mermaid", "duration_ms": 0.1},
            ],
        )
        mermaid = te.render_mermaid_sequence(diag)
        self.assertTrue(mermaid.startswith("sequenceDiagram"))
        self.assertIn("NIC->>KNET: xdp_in_1_EVIL (0.000 ms)", mermaid)
        self.assertIn("KNET->>GATE: tcp rcv_hook (2.500 ms)", mermaid)
        self.assertIn("APP->>APP: accept_req (1.250 ms)", mermaid)
        self.assertNotIn("default_lt_op", mermaid)
        self.assertNotIn("ignored_by_mermaid", mermaid)
        self.assertNotIn("default_lt_op", mermaid)

        folded = te.render_flamegraph_folded(diag).splitlines()
        self.assertEqual(folded[0], "L2_NIC_XDP;xdp_in<1>_EVIL 1")
        self.assertEqual(folded[1], "L4_TCP;tcp_rcv_hook 2500")
        self.assertEqual(folded[2], "mock_server_main;acceptor_tid_101;accept_req 1250")
        self.assertEqual(folded[3], "mock_server_main;worker_tid_202;verify_token 1")
        self.assertEqual(folded[4], "my_app_svc_main;acceptor_tid_303;custom_op 500")
        self.assertEqual(folded[5], "mock_server_main;acceptor_tid_304;nomod_op 500")
        self.assertEqual(folded[6], "mock_server_main;acceptor_tid_10420;default_tid_op 500")
        self.assertEqual(folded[7], "NO_LAYER_TYPE;default_lt_op 500")

        # print_seven_layer_matrix: drop_count > 0 + filtered layer vs omitted drop_count + all layers
        buf_drop = io.StringIO()
        diag["network_layer_diagnostics"]["requested_layer_filter"] = "L4"
        with contextlib.redirect_stdout(buf_drop):
            te.print_seven_layer_matrix(diag)
        out_drop = buf_drop.getvalue()
        self.assertIn("OVERFLOW DETECTED (Dropped Events: 5)", out_drop)
        self.assertIn("[L4     ]", out_drop)
        self.assertNotIn("[L2     ]", out_drop)

        buf_clean = io.StringIO()
        clean_diag = _minimal_diag(drop_count=0)
        clean_diag.pop("drop_count")
        with contextlib.redirect_stdout(buf_clean):
            te.print_seven_layer_matrix(clean_diag)
        out_clean = buf_clean.getvalue()
        self.assertIn("RingBuf Drops=0", out_clean)
        self.assertNotIn("OVERFLOW DETECTED", out_clean)
        self.assertIn("[L2     ]", out_clean)
        self.assertIn("[L7     ]", out_clean)


class TestRuntimeComparisonLayerMetricsAndCaptureParser(unittest.TestCase):
    """Mutation-hardened unit tests for comparison.py, layer_metrics.py, and capture_parser.py."""

    def test_comparison_cwe22_confinement_masking_and_boundaries(self) -> None:
        """Verify CWE-22 error masking, .json check, NUL/empty/non-str, NaN/Inf, and exact RTT boundaries."""
        with tempfile.TemporaryDirectory(prefix="kray_cmp_") as td:
            root = Path(td)
            # Invalid raw_path inputs
            for bad_raw in (123, "", "   ", "bad\x00.json"):
                with self.assertRaises(ValueError):
                    cmp_mod.validate_comparison_path(bad_raw, allowed_root=None)  # type: ignore[arg-type]

            # Unconfined allows arbitrary suffix; confined enforces containment and .json suffix
            self.assertEqual(cmp_mod.validate_comparison_path(str(root / "a.txt"), allowed_root=None), root / "a.txt")
            with self.assertRaises(ValueError) as ctx_out:
                cmp_mod.validate_comparison_path("/etc/passwd", allowed_root=root)
            self.assertIn("outside allowed workspace", str(ctx_out.exception))
            txt_inside = root / "note.txt"
            txt_inside.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_suf:
                cmp_mod.validate_comparison_path(str(txt_inside), allowed_root=root)
            self.assertIn(".json", str(ctx_suf.exception))

            # Confined error masking: missing or corrupt JSON inside allowed_root raises generic message
            missing_in = root / "missing_secret_name.json"
            corrupt_in = root / "corrupt_secret_name.json"
            corrupt_in.write_text("{bad json", encoding="utf-8")
            valid_a = root / "a.JSON"
            valid_a.write_text(json.dumps({"req_id": "r1", "total_rtt_ms": 10.0}), encoding="utf-8")
            for bad_f in (missing_in, corrupt_in):
                with self.assertRaises(ValueError) as ctx_mask:
                    cmp_mod.compare_diagnoses(str(bad_f), str(valid_a), allowed_root=root)
                self.assertEqual(str(ctx_mask.exception), "Unable to load diagnosis JSON from allowed workspace")
                self.assertNotIn("secret_name", str(ctx_mask.exception))

            # Unconfined propagates FileNotFoundError / JSONDecodeError directly
            with self.assertRaises(FileNotFoundError):
                cmp_mod.compare_diagnoses(str(missing_in), str(valid_a), allowed_root=None)
            with self.assertRaises(json.JSONDecodeError):
                cmp_mod.compare_diagnoses(str(corrupt_in), str(valid_a), allowed_root=None)

            # Schema validation: non-dict, missing total_rtt_ms alone, missing req_id alone
            for bad_payload in ("[1, 2]", json.dumps({"req_id": "r1"}), json.dumps({"total_rtt_ms": 1.0})):
                bad_j = root / "schema_bad.json"
                bad_j.write_text(bad_payload, encoding="utf-8")
                with self.assertRaises(ValueError):
                    cmp_mod.compare_diagnoses(str(bad_j), str(valid_a), allowed_root=root)

            # Single-sided NaN / Inf rejection
            nan_j = root / "nan.json"
            inf_j = root / "inf.json"
            nan_j.write_text('{"req_id": "r1", "total_rtt_ms": NaN}', encoding="utf-8")
            inf_j.write_text('{"req_id": "r2", "total_rtt_ms": Infinity}', encoding="utf-8")
            with self.assertRaises(ValueError):
                cmp_mod.compare_diagnoses(str(nan_j), str(valid_a), allowed_root=root)
            with self.assertRaises(ValueError):
                cmp_mod.compare_diagnoses(str(valid_a), str(inf_j), allowed_root=root)

            # Exact math boundaries: base=0.0, base=0.5 (50.0% -> False), 50.01% -> True + 3/2 decimal precision
            def _write_pair(b_val: float, p_val: float) -> dict[str, Any]:
                bf = root / "b.json"
                pf = root / "p.json"
                bf.write_text(json.dumps({"req_id": "B", "total_rtt_ms": b_val}), encoding="utf-8")
                pf.write_text(json.dumps({"req_id": "P", "total_rtt_ms": p_val}), encoding="utf-8")
                return cmp_mod.compare_diagnoses(str(bf), str(pf), allowed_root=root)

            r_zero = _write_pair(0.0, 1.0)
            self.assertEqual((r_zero["rtt_reduction_pct"], r_zero["bottleneck_resolved"]), (0.0, False))
            r_half = _write_pair(0.5, 0.25)
            self.assertEqual((r_half["rtt_delta_ms"], r_half["rtt_reduction_pct"], r_half["bottleneck_resolved"]), (0.25, 50.0, False))
            r_over = _write_pair(10.0, 4.999)
            self.assertEqual((r_over["rtt_delta_ms"], r_over["rtt_reduction_pct"], r_over["bottleneck_resolved"]), (5.001, 50.01, True))
            r_prec = _write_pair(3.0, 1.0)
            self.assertEqual(r_prec["rtt_reduction_pct"], 66.67)
            r_prec3 = _write_pair(1.23456, 0.11111)
            self.assertEqual(r_prec3["rtt_delta_ms"], 1.123)

    def test_layer_metrics_all_layers_flags_sched_and_byte_fallbacks(self) -> None:
        """Feed synthetic KrayEvents across every OSI layer/flag/fallback asserting exact integer ns counters."""
        hop_zero = lm_mod.HopSpec(1, "L2", "xdp", "lo", 1, 0, 1.0, 1.0, 0, False, 0).to_timeline_dict(0, 0.0)
        self.assertEqual(hop_zero["pct_of_rtt"], 0.0)
        hop_pos = lm_mod.HopSpec(1, "L2", "xdp", "lo", 1, 0, 1.0, 1.0, 0, False, 0).to_timeline_dict(1, 3.0)
        self.assertEqual(hop_pos["pct_of_rtt"], 33.33)

        # Full synthetic 7-layer event sequence through aggregate_layer_metrics
        events = [
            # L2 ingress: cpu=3, pkt_len=512, drop_count=2, src_port=54321 != 8080
            make_event(1, 1000, 111, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, ip=(3 << 32) | 512, pid=100, tid=100, src_port=54321, drop_count=2),
            # L3 ingress: skb_drop flag
            make_event(1, 1100, 222, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L3_IP, ip=(64 << 24) | (20 << 16) | 600, pid=100, tid=100, flags=ac.FLAG_SKB_DROP),
            # L4 ingress: retransmit flag
            make_event(1, 1200, 333, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L4_TCP, ip=1, pid=100, tid=100, flags=ac.FLAG_TCP_RETRANSMIT),
            # Socket entry
            make_event(1, 1300, 444, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L4_SOCKET, ip=256, pid=100, tid=100),
            # L5 syscall on acceptor tid (100): page_faults=2, copy_in=400
            make_event(1, 1400, 555, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L5_SYSCALL_MEM, ip=(2 << 32) | 400, pid=100, tid=100),
            # L5 block I/O on worker tid (105): page_faults=1
            make_event(1, 1500, 666, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L5_SYSCALL_MEM, ip=(1 << 32) | 800, pid=100, tid=105),
            # L6 pre-gate sched event (ts=1600 <= first_uprobe_ts=2000): prev_cpu=1 -> target_cpu=3, lock=700, runq=888, handoff
            make_event(1, 1600, 888, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L6_PRE_COMPUTE, ip=(700 << 16) | (1 << 8) | 3, pid=100, tid=105, parent_tid=100, flags=ac.FLAG_THREAD_HANDOFF),
            # First L7 uprobe entry at ts=2000 (preceded by ts=0 and is_return=1 which must be ignored)
            make_event(1, 0, 10, ac.LAYER_USER_FUNC, is_return=0, pid=100, tid=105),
            make_event(1, 1800, 10, ac.LAYER_USER_FUNC, is_return=1, pid=100, tid=105),
            make_event(1, 2000, 999, ac.LAYER_USER_FUNC, is_return=0, pid=100, tid=105),
            # Post-uprobe L6 sched without handoff flag (ts=2500 > 2000) -> MUST be skipped from pre-gate counters
            make_event(1, 2500, 9999, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L6_PRE_COMPUTE, ip=(9999 << 16) | (3 << 8) | 3, pid=100, tid=105),
            # USER_EXIT socket send entry (is_return=0) & return (is_return=1)
            make_event(1, 3000, 777, ac.LAYER_USER_EXIT, call_depth=ac.OSI_L4_SOCKET, is_return=0, ip=300, pid=100, tid=105),
            make_event(1, 3100, 888, ac.LAYER_USER_EXIT, call_depth=ac.OSI_L4_SOCKET, is_return=1, pid=100, tid=105),
            # Egress L4, L3, L2 (is_return=0 and is_return=1)
            make_event(1, 3200, 123, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L4_TCP, ip=400, pid=100, tid=105),
            make_event(1, 3300, 234, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L3_IP, ip=450, pid=100, tid=105),
            make_event(1, 3400, 345, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=0, ip=500, pid=100, tid=105),
            make_event(1, 3500, 456, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=1, ip=700, pid=100, tid=105, src_port=54321),
        ]
        lifecycle = [
            make_event(0, 100, 0, ac.LAYER_KERNEL_NET, flags=ac.FLAG_SKB_DROP),
            make_event(0, 200, 0, ac.LAYER_KERNEL_NET, flags=0),
        ]
        m = lm_mod.aggregate_layer_metrics({"events": events, "lifecycle_drop_events": lifecycle}, 100, 8080, "live")
        self.assertEqual(m.l2_in_ns, 111)
        self.assertEqual(m.l3_in_ns, 222)
        self.assertEqual(m.l4_in_ns, 333)
        self.assertEqual(m.sock_in_ns, 444)
        self.assertEqual(m.sys_in_ns, 555)
        self.assertEqual(m.storage_block_io_ns, 666)
        self.assertEqual(m.sched_runq_ns, 888)
        self.assertEqual(m.sched_lock_ns, 700)
        self.assertEqual(m.sys_out_ns, 777)
        self.assertEqual(m.sock_out_ns, 888)
        self.assertEqual(m.l4_out_ns, 123)
        self.assertEqual(m.l3_out_ns, 234)
        self.assertEqual(m.l2_out_ns, 345 + 456)
        self.assertEqual(m.qdisc_delay_ns, 456)
        self.assertEqual((m.obs_rx_cpu, m.obs_rx_bytes, m.obs_copy_in, m.obs_copy_out, m.obs_xmit_bytes, m.obs_tx_bytes), (3, 512, 400, 300, 700, 700))
        self.assertEqual((m.obs_page_faults, m.obs_prev_cpu, m.obs_target_cpu, m.obs_cpu_migrated, m.obs_sched_events), (3, 1, 3, True, 1))
        self.assertEqual((m.obs_skb_drops, m.obs_retransmits, m.obs_ringbuf_drops, m.obs_src_port), (2, 1, 2, 54321))
        self.assertIn((100, 105), m.obs_handoff_pairs)
        self.assertEqual(m.to_milliseconds(1_234_567), 1.235)
        self.assertEqual(m.ms(1_234_567), 1.235)

        # Fallback byte-count branches: L3/Socket rx fallback, copy_out > tx_bytes fallback, src_port == target_port ignored
        m_fb = lm_mod.LayerMetrics(effective_pid=100, effective_acceptor_tid=100, effective_worker_tid=105)
        ev_l3_only = make_event(2, 100, 10, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L3_IP, ip=250, src_port=8080)
        m_fb.record_event(ev_l3_only, decode_event_metadata(ev_l3_only), 0, 8080)
        self.assertEqual(m_fb.obs_rx_bytes, 250)
        self.assertEqual(m_fb.obs_src_port, 0)

        m_fb2 = lm_mod.LayerMetrics(effective_pid=100, effective_acceptor_tid=100, effective_worker_tid=105)
        ev_sock_in = make_event(2, 100, 10, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L4_SOCKET, ip=180)
        ev_sock_out = make_event(2, 200, 10, ac.LAYER_USER_EXIT, call_depth=ac.OSI_L4_SOCKET, is_return=0, ip=320)
        ev_l2_tx0 = make_event(2, 300, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=0, ip=100)
        for ev in (ev_sock_in, ev_sock_out, ev_l2_tx0):
            m_fb2.record_event(ev, decode_event_metadata(ev), 0, 8080)
        m_fb2.finalize([])
        self.assertEqual((m_fb2.obs_rx_bytes, m_fb2.obs_copy_in, m_fb2.obs_tx_bytes), (180, 180, 320))

        # Empty-meta & layer/depth mismatch checks kill meta.get(..., 0) defaults and compound branch mutants
        m_zero = lm_mod.LayerMetrics(effective_pid=100, effective_acceptor_tid=100, effective_worker_tid=105)
        for mismatch_ev in (
            make_event(3, 100, 10, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L3_IP, src_port=0),
            make_event(3, 100, 10, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L2_DATALINK, src_port=1),
            make_event(3, 100, 10, ac.LAYER_USER_EXIT, call_depth=ac.OSI_L2_DATALINK, src_port=0),
            make_event(3, 100, 10, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, src_port=0),
            make_event(3, 100, 10, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L3_IP, src_port=0),
            make_event(3, 100, 10, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L4_SOCKET, src_port=0),
            make_event(3, 100, 10, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L5_SYSCALL_MEM, tid=100, src_port=0),
            make_event(3, 100, 10, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L6_PRE_COMPUTE, tid=100, parent_tid=0, src_port=0),
            make_event(3, 100, 10, ac.LAYER_USER_EXIT, call_depth=ac.OSI_L4_SOCKET, is_return=0, src_port=0),
            make_event(3, 100, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=1, src_port=0),
            make_event(3, 100, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L4_TCP, src_port=0),
        ):
            m_zero.record_event(mismatch_ev, {}, 0, 8080)
        m_zero.finalize([])
        self.assertEqual(
            (
                m_zero.obs_rx_cpu,
                m_zero.obs_rx_bytes,
                m_zero.obs_copy_in,
                m_zero.obs_l5_copy_in,
                m_zero.obs_copy_out,
                m_zero.obs_xmit_bytes,
                m_zero.obs_tx_bytes,
                m_zero.obs_page_faults,
                m_zero.sched_runq_ns,
                m_zero.sched_lock_ns,
                m_zero.obs_prev_cpu,
                m_zero.obs_target_cpu,
                m_zero.obs_cpu_migrated,
                m_zero.obs_src_port,
                m_zero.l2_in_ns,
                m_zero.l3_in_ns,
                m_zero.l2_out_ns,
            ),
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, False, 1, 10, 10, 10),
        )

    def test_capture_parser_jsonl_network_summary_and_all_8_proto_filters(self) -> None:
        """Cover parse_live_jsonl_events, build_observed_network_summary (IPv4/IPv6/ARP/TTL/IHL/flags), and filter_live_proto."""
        rec1 = {"req_id": "0x10", "layer_type": 2, "osi": 4, "pid": 10, "tid": 11, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "TCP"}
        raw_stream = f"banner line\n{{truncated_only\nonly_close}}\n{json.dumps(rec1)}\n{{bad json}}\n{{\"req_id\": 1}}\n[1,2]\n"
        recs, evs, bad_cnt = cp_mod.parse_live_jsonl_events(raw_stream)
        self.assertEqual(len(recs), 2)
        self.assertEqual(len(evs), 2)
        self.assertEqual(bad_cnt, 1)
        self.assertIsInstance(evs[0], KrayEvent)
        self.assertEqual((evs[0].req_id, evs[0].layer_type, evs[0].call_depth, evs[0].pid, evs[0].tid), (0x10, 2, 4, 10, 11))

        # Zero-metadata event keeps ttl/ihl/rx/tx at exact 0 (kills meta.get(..., 0) mutants)
        net_empty = cp_mod.build_observed_network_summary(
            0x40,
            [
                make_event(0x40, 10, 1, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, ip=0),
                make_event(0x40, 20, 1, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L4_TCP, ip=0),
                make_event(0x40, 30, 1, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L4_TCP, ip=0),
            ],
            [{"req_id": "0x40"}],
        )
        self.assertEqual((net_empty["ttl"], net_empty["ihl_bytes"], net_empty["rx_pkt_bytes"], net_empty["tx_pkt_bytes"], net_empty["eth_proto"]), (0, 0, 0, 0, ""))

        # build_observed_network_summary: IPv4 + TTL + IHL + rx/tx bytes + deduplicated TCP flags + layer priority
        raw_records = [
            {"req_id": "0x99", "layer_type": 2, "osi": 4, "src_ip": "9.9.9.9", "dst_ip": "8.8.8.8", "proto": "UDP"},
            {"req_id": "0x10", "layer_type": 3, "osi": 5, "src_ip": "0.0.0.0", "dst_ip": "::", "proto": "SCHED"},
            {"req_id": "0x10", "layer_type": 2, "osi": 4, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "tcp"},
        ]
        trace_evs = [
            make_event(0x10, 100, 10, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, ip=512),
            make_event(0x10, 200, 10, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L4_TCP, ip=(64 << 24) | (20 << 16) | 500, flags=ac.FLAG_TCP_SYN | ac.FLAG_TCP_ACK),
            make_event(0x10, 250, 10, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L4_TCP, ip=(32 << 24) | (24 << 16) | 500, flags=ac.FLAG_TCP_SYN | ac.FLAG_TCP_PSH),
            make_event(0x10, 300, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L4_TCP, ip=(64 << 24) | (20 << 16) | 777),
        ]
        net_v4 = cp_mod.build_observed_network_summary(0x10, trace_evs, raw_records)
        self.assertEqual(net_v4["src_ip"], "10.0.0.1")
        self.assertEqual(net_v4["dst_ip"], "10.0.0.2")
        self.assertEqual(net_v4["proto"], "TCP")
        self.assertEqual(net_v4["eth_proto"], "0x0800 (IPv4)")
        self.assertEqual((net_v4["ttl"], net_v4["ihl_bytes"], net_v4["rx_pkt_bytes"], net_v4["tx_pkt_bytes"]), (64, 20, 512, 777))
        self.assertEqual(net_v4["tcp_flags"], ["SYN", "ACK", "PSH"])

        # IPv6 & ARP eth_proto classification + default IHL
        net_v6 = cp_mod.build_observed_network_summary(0x20, [], [{"req_id": "0x20", "layer_type": 2, "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "proto": "TCP"}])
        self.assertEqual((net_v6["eth_proto"], net_v6["ihl_bytes"]), ("0x86DD (IPv6)", 40))
        net_arp = cp_mod.build_observed_network_summary(0x30, [], [{"req_id": "0x30", "layer_type": 1, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "proto": "ARP"}])
        self.assertEqual(net_arp["eth_proto"], "0x0806 (ARP)")

        # filter_live_proto across all 8 protocols + pass-through + 0-match RuntimeError
        sample_recs = [
            {"proto": "UDP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
            {"proto": "TCP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2"},
            {"proto": "ICMP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
            {"proto": "ARP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
            {"proto": "UNIX", "src_ip": "unix:1", "dst_ip": "unix:2"},
            {"proto": "TLS", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
        ]
        sample_evs = [make_event(i + 1, 100, 10, 2) for i in range(len(sample_recs))]
        self.assertEqual(len(cp_mod.filter_live_proto(sample_recs, sample_evs, "all", 8080)[0]), 6)
        self.assertEqual(len(cp_mod.filter_live_proto([], [], "tcp", 8080)[0]), 0)
        self.assertEqual(len(cp_mod.filter_live_proto(sample_recs, sample_evs[:1], "tcp", 8080)[0]), 6)
        for proto_name, expected_cnt in (("udp", 1), ("tcp", 1), ("ipv6", 2), ("ipv4", 4), ("icmp", 1), ("arp", 1), ("unix", 1), ("tls", 2), ("custom_unknown", 6)):
            kept_r, kept_e = cp_mod.filter_live_proto(sample_recs, sample_evs, proto_name, 8080)
            self.assertEqual((len(kept_r), len(kept_e)), (expected_cnt, expected_cnt), proto_name)
        with self.assertRaises(RuntimeError) as ctx_zero:
            cp_mod.filter_live_proto([{"proto": "ARP", "src_ip": "", "dst_ip": ""}], [make_event(1, 1, 1, 1)], "udp", 9090)
        self.assertIn("9090", str(ctx_zero.exception))
        self.assertIn("udp", str(ctx_zero.exception))


class TestGatewayRestStateAndMcp(unittest.TestCase):
    """Mutation-hardened unit tests for rest_server.py, state_store.py, and mcp_server.py."""

    def test_rest_server_content_length_json_and_all_routes(self) -> None:
        """Cover _parse_content_length DoS guards, _decode_json_object 1MiB BVA, and all RestRequestProcessor routes."""  # ---- 2
        # _parse_content_length (literal 1_048_576 kills MAX_HTTP_BODY_BYTES constant mutations)
        self.assertEqual(rest_mod._parse_content_length({"Transfer-Encoding": "chunked"})[1][0], 411)  # type: ignore[index]
        # RFC 9112 §6.3: non-chunked Transfer-Encoding & conflicting duplicate Content-Length MUST be rejected (400)
        self.assertEqual(rest_mod._parse_content_length({"Transfer-Encoding": "gzip", "Content-Length": "10"})[1][0], 400)  # type: ignore[index]
        self.assertEqual(rest_mod._parse_content_length([("Content-Length", "2"), ("Content-Length", "9999999")])[1][0], 400)  # type: ignore[index]
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": "5, 10"})[1][0], 400)  # type: ignore[index]
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": "5, 5"}), (5, None))
        dup_msg = email.message.Message()
        dup_msg.add_header("Content-Length", "2")
        dup_msg.add_header("Content-Length", "9999999")
        self.assertEqual(rest_mod._parse_content_length(dup_msg)[1][0], 400)  # type: ignore[index]
        self.assertEqual(rest_mod._parse_content_length({}), (0, None))
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": ""}), (0, None))
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": "0"}), (0, None))
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": "abc"})[1][0], 400)  # type: ignore[index]
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": "-1"})[1][0], 400)  # type: ignore[index]
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": "1048576"}), (1_048_576, None))
        self.assertEqual(rest_mod._parse_content_length({"Content-Length": "1048577"})[1][0], 413)  # type: ignore[index]

        # RFC 8259 §6 allow_nan=False guard in _json_response
        with self.assertRaises(ValueError):
            rest_mod._json_response({"bad": float("nan")})

        # _decode_json_object
        exact_1m = (b" " * (1_048_576 - 2)) + b"{}"
        self.assertEqual(rest_mod._decode_json_object(exact_1m), ({}, None))
        self.assertEqual(rest_mod._decode_json_object(exact_1m + b" ")[1][0], 413)  # type: ignore[index]
        self.assertEqual(rest_mod._decode_json_object(b""), ({}, None))
        self.assertEqual(rest_mod._decode_json_object(b"\xff\xfe")[1][0], 400)  # type: ignore[index]
        self.assertEqual(rest_mod._decode_json_object(b"[1, 2]")[1][0], 400)  # type: ignore[index]

        # RestRequestProcessor routes with lightweight fake gateway
        with tempfile.TemporaryDirectory(prefix="kray_rest_") as td:
            work = Path(td)
            diag_payload = _minimal_diag()
            fake_gw = mock.MagicMock()
            fake_gw.last_work_dir = work
            fake_gw.html_out_path = None
            fake_gw.snapshot_runtime_cfg.return_value = {"target_pid": 0, "target_port": 8080}
            fake_gw.snapshot_diagnosis.side_effect = [None, diag_payload, diag_payload, diag_payload]
            fake_gw.capture_trace.return_value = diag_payload
            fake_gw.inspect_network_layers.return_value = {"requested_layer_filter": "l4", "requested_proto_filter": "tcp"}
            fake_gw.inspect_code_or_asm.return_value = {"target": "my_fn", "source": {"s": 1}, "assembly": {"a": 2}}
            fake_gw.configure_target.return_value = {"config_epoch": 1}
            fake_gw.compare_confined.return_value = {"bottleneck_resolved": True}
            fake_gw.handle_jsonrpc.side_effect = [None, {"jsonrpc": "2.0", "id": 1, "result": {}}]

            proc = rest_mod.RestRequestProcessor(fake_gw)
            get_hdrs = {"Host": "127.0.0.1:8090"}
            mut_hdrs = {
                "Host": "127.0.0.1:8090",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {proc.api_token}",
            }
            st_h, _, b_h = proc.handle_get("/api/v1/health", get_hdrs)
            self.assertEqual(st_h, 200)
            self.assertEqual(json.loads(b_h)["status"], "ok")

            st_t, _, b_t = proc.handle_get("/api/v1/traces/latest", get_hdrs)
            self.assertEqual(st_t, 200)
            self.assertEqual(json.loads(b_t)["req_id"], "0x1234")
            fake_gw.capture_trace.assert_called_once()

            st_nl, _, b_nl = proc.handle_get("/api/v1/network-layers?layer=L4&layer=L2&proto=tcp&proto=udp", get_hdrs)
            self.assertEqual(st_nl, 200)
            self.assertEqual(json.loads(b_nl)["requested_layer_filter"], "l4")
            fake_gw.inspect_network_layers.assert_called_with(layer="L4", proto="tcp")
            proc.handle_get("/api/v1/network-layers", get_hdrs)
            fake_gw.inspect_network_layers.assert_called_with(layer="all", proto="all")

            with mock.patch.object(rest_mod, "discover_ports_and_protocols", return_value={"ports": [8080]}):
                st_d, _, b_d = proc.handle_get("/api/v1/discovery", get_hdrs)
            self.assertEqual((st_d, json.loads(b_d)), (200, {"ports": [8080]}))

            st_i, _, b_i = proc.handle_get("/api/v1/inspect?target=my_fn&target=other_fn", get_hdrs)
            self.assertEqual(st_i, 200)
            fake_gw.inspect_code_or_asm.assert_called_with(target="my_fn")
            self.assertEqual(json.loads(b_i), {"target": "my_fn", "source_code_evidence": {"s": 1}, "stripped_assembly_evidence": {"a": 2}})
            proc.handle_get("/api/v1/inspect", get_hdrs)
            fake_gw.inspect_code_or_asm.assert_called_with(target="execute_storage_query")
            self.assertEqual(rest_mod._extract_header_values([("X-Other", "9"), ("Content-Length", "2")], "Content-Length"), ["2"])
            self.assertEqual(proc.handle_get("/api/v1/nope", get_hdrs)[0], 404)

            # Dashboard HTML fallbacks
            st_html, ct_html, b_html = proc.handle_get("/", get_hdrs)
            self.assertEqual((st_html, ct_html, b_html), (200, "text/html; charset=utf-8", b"<html><body>OK</body></html>"))
            alt_html = work / "alt.html"
            alt_html.write_bytes(b"<html>ALT</html>")
            fake_gw.html_out_path = alt_html
            self.assertEqual(proc.handle_get("/", get_hdrs)[2], b"<html>ALT</html>")
            (work / "trace_dashboard.html").write_bytes(b"<html>MAIN</html>")
            self.assertEqual(proc.handle_get("/", get_hdrs)[2], b"<html>MAIN</html>")
            fake_gw.snapshot_diagnosis.side_effect = None
            fake_gw.snapshot_diagnosis.return_value = {"req_id": "r2"}
            (work / "trace_dashboard.html").write_bytes(b"<html>__KRAY_API_TOKEN__</html>")
            served_body = proc.handle_get("/", get_hdrs)[2]
            self.assertEqual(served_body, b"<html>__KRAY_API_TOKEN__</html>")
            self.assertNotIn(proc.api_token.encode(), served_body)

            # PUT defaults, 413 oversized body (kills err-masking into 400), & errors
            self.assertEqual(proc.handle_put("/api/v1/other", b"{}", mut_hdrs)[0], 404)
            self.assertEqual(proc.handle_put("/api/v1/config", b"{bad", mut_hdrs)[0], 400)
            self.assertEqual(proc.handle_put("/api/v1/config", exact_1m + b" ", mut_hdrs)[0], 413)
            st_p, _, b_p = proc.handle_put("/api/v1/config", b"{}", mut_hdrs)
            self.assertEqual((st_p, json.loads(b_p)), (200, {"config_epoch": 1}))
            fake_gw.configure_target.assert_called_once_with(pid=0, port=8080, iface="lo", capture_enabled=True)
            fake_gw.configure_target.side_effect = ValueError("bad port")
            self.assertEqual(proc.handle_put("/api/v1/config", b"{}", mut_hdrs)[0], 400)

            # POST /traces (assert default simulate_drops=0 + 413 oversized body), /compare, /mcp, unknown
            self.assertEqual(proc.handle_post("/api/v1/traces", b"{bad", mut_hdrs)[0], 400)
            self.assertEqual(proc.handle_post("/api/v1/traces", exact_1m + b" ", mut_hdrs)[0], 413)
            fake_gw.capture_trace.reset_mock()
            self.assertEqual(proc.handle_post("/api/v1/traces", b"{}", mut_hdrs)[0], 200)
            fake_gw.capture_trace.assert_called_once_with(
                mode=None, focus_symbol=None, uprobe_offset=None, simulate_drops=0, defer_uncached_svg=True
            )
            fake_gw.capture_trace.side_effect = ValueError("bad rx")
            self.assertEqual(proc.handle_post("/api/v1/traces", b"{}", mut_hdrs)[0], 400)
            fake_gw.capture_trace.side_effect = RuntimeError("fail")
            self.assertEqual(proc.handle_post("/api/v1/traces", b"{}", mut_hdrs)[0], 500)

            self.assertEqual(proc.handle_post("/api/v1/compare", b'{"baseline_path":"a.json"}', mut_hdrs)[0], 400)
            self.assertEqual(proc.handle_post("/api/v1/compare", b'{"patched_path":"b.json"}', mut_hdrs)[0], 400)
            st_c, _, b_c = proc.handle_post("/api/v1/compare", b'{"baseline_path":"a.json","patched_path":"b.json"}', mut_hdrs)
            self.assertEqual((st_c, json.loads(b_c)), (200, {"bottleneck_resolved": True}))
            fake_gw.compare_confined.side_effect = ValueError("outside")
            self.assertEqual(proc.handle_post("/api/v1/compare", b'{"baseline_path":"a","patched_path":"b"}', mut_hdrs)[0], 400)

            self.assertEqual(proc.handle_post("/mcp", b'{"method":"notifications/initialized"}', mut_hdrs)[0], 204)
            self.assertEqual(proc.handle_post("/mcp", b'{"id":1,"method":"ping"}', mut_hdrs)[0], 200)
            self.assertEqual(proc.handle_post("/api/v1/unknown", b"{}", mut_hdrs)[0], 404)

            # In-process _create_rest_handler HTTP wire methods (no socket bind required)
            handler_cls = rest_mod._create_rest_handler(proc)

            def _make_handler(path: str, headers: dict[str, str], body: bytes = b"") -> Any:
                h = handler_cls.__new__(handler_cls)
                h.path = path
                h.headers = headers
                h.rfile = io.BytesIO(body)
                h.wfile = io.BytesIO()
                h.sent_status = 0
                h.sent_headers = []
                h.send_response = lambda code: setattr(h, "sent_status", code)
                h.send_header = lambda k, v: h.sent_headers.append((k, v))
                h.end_headers = lambda: None
                return h

            h_get = _make_handler("/api/v1/health", dict(get_hdrs))
            h_get.do_GET()
            self.assertEqual(h_get.sent_status, 200)
            self.assertIn(("Content-Type", "application/json"), h_get.sent_headers)
            self.assertIn(("X-Content-Type-Options", "nosniff"), h_get.sent_headers)
            self.assertIn(("X-Frame-Options", "DENY"), h_get.sent_headers)
            self.assertEqual(json.loads(h_get.wfile.getvalue())["status"], "ok")

            h_put_bad = _make_handler("/api/v1/config", {**mut_hdrs, "Content-Length": "-5"})
            h_put_bad.do_PUT()
            self.assertEqual(h_put_bad.sent_status, 400)
            h_put_411 = _make_handler("/api/v1/config", {**mut_hdrs, "Transfer-Encoding": "chunked"})
            h_put_411.do_PUT()
            self.assertEqual(h_put_411.sent_status, 411)
            h_put_413 = _make_handler("/api/v1/config", {**mut_hdrs, "Content-Length": "1048577"})
            h_put_413.do_PUT()
            self.assertEqual(h_put_413.sent_status, 413)
            h_put_dup = _make_handler("/api/v1/config", dup_msg)  # type: ignore[arg-type]
            h_put_dup.do_PUT()
            self.assertEqual(h_put_dup.sent_status, 400)

            # Non-empty body through do_PUT & do_POST kills `length > 0 -> not > 0` body-drop mutant
            fake_gw.configure_target.side_effect = None
            fake_gw.configure_target.reset_mock()
            put_body = b'{"port": 9999}'
            h_put_ok = _make_handler("/api/v1/config", {**mut_hdrs, "Content-Length": str(len(put_body))}, put_body)
            h_put_ok.do_PUT()
            self.assertEqual(h_put_ok.sent_status, 200)
            fake_gw.configure_target.assert_called_once_with(pid=0, port=9999, iface="lo", capture_enabled=True)
            # Content-Length: 1 with invalid 1-byte JSON must be read (kills length > 0 -> > 1)
            h_put_len1 = _make_handler("/api/v1/config", {**mut_hdrs, "Content-Length": "1"}, b"{")
            h_put_len1.do_PUT()
            self.assertEqual(h_put_len1.sent_status, 400)

            h_post_bad = _make_handler("/api/v1/traces", {**mut_hdrs, "Transfer-Encoding": "chunked"})
            h_post_bad.do_POST()
            self.assertEqual(h_post_bad.sent_status, 411)
            h_post_413 = _make_handler("/api/v1/traces", {**mut_hdrs, "Content-Length": "1048577"})
            h_post_413.do_POST()
            self.assertEqual(h_post_413.sent_status, 413)

            fake_gw.capture_trace.side_effect = None
            fake_gw.capture_trace.reset_mock()
            post_body = b'{"mode": "fast", "simulate_drops": 3}'
            h_post_ok = _make_handler("/api/v1/traces", {**mut_hdrs, "Content-Length": str(len(post_body))}, post_body)
            h_post_ok.do_POST()
            self.assertEqual(h_post_ok.sent_status, 200)
            fake_gw.capture_trace.assert_called_once_with(
                mode="fast", focus_symbol=None, uprobe_offset=None, simulate_drops=3, defer_uncached_svg=True
            )

            fake_gw.handle_jsonrpc.side_effect = [None]
            h_post_204 = _make_handler("/mcp", {**mut_hdrs, "Content-Length": "2"}, b"{}")
            h_post_204.do_POST()
            self.assertEqual(h_post_204.sent_status, 204)
            sent_204_names = {k for k, _ in h_post_204.sent_headers}
            self.assertNotIn("Content-Type", sent_204_names)
            self.assertNotIn("Content-Length", sent_204_names)
            self.assertIn("X-Content-Type-Options", sent_204_names)

            # Round 5 HTTP security guards: DNS rebinding Host, CSRF Origin/Sec-Fetch-Site, Content-Type 415, Bearer 401, strict Content-Length
            self.assertEqual(rest_mod._parse_content_length({"Content-Length": "1_0"})[1][0], 400)  # type: ignore[index]
            self.assertEqual(rest_mod._parse_content_length({"Content-Length": "+5"})[1][0], 400)  # type: ignore[index]
            proc_bound = rest_mod.RestRequestProcessor(fake_gw, bound_port=8090)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {})[0], 421)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "evil.example.com:8090"})[0], 421)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:9999"})[0], 421)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:abc"})[0], 421)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:8090", "Origin": "https://evil.com"})[0], 403)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:8090", "Origin": "null"})[0], 403)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:8090", "Origin": "http://127.0.0.1:9999"})[0], 403)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:8090", "Origin": "http://127.0.0.1:8090/path"})[0], 403)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:8090", "Origin": "http://127.0.0.1:8090"})[0], 200)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:8090", "Sec-Fetch-Site": "cross-site"})[0], 403)
            self.assertEqual(proc_bound.handle_get("/api/v1/health", {"Host": "127.0.0.1:8090", "Sec-Fetch-Site": "same-origin"})[0], 200)
            self.assertEqual(proc_bound.handle_post("/mcp", b"{}", {"Host": "127.0.0.1:8090", "Content-Type": "text/plain"})[0], 415)
            self.assertEqual(proc_bound.handle_post("/mcp", b"{}", {"Host": "127.0.0.1:8090", "Content-Type": "application/json"})[0], 401)
            self.assertEqual(
                proc_bound.handle_post(
                    "/mcp", b"{}", {"Host": "127.0.0.1:8090", "Content-Type": "application/json", "Authorization": "Bearer wrong"}
                )[0],
                401,
            )
            self.assertEqual(handler_cls.timeout, 10.0)
            # Symlinked trace_dashboard.html is never followed/leaked
            fake_gw.snapshot_diagnosis.side_effect = None
            fake_gw.snapshot_diagnosis.return_value = diag_payload
            outside_secret = Path(td) / "outside_secret.txt"
            outside_secret.write_text("SECRET_LEAK", encoding="utf-8")
            (work / "trace_dashboard.html").unlink()
            (work / "trace_dashboard.html").symlink_to(outside_secret)
            fake_gw.html_out_path = None
            self.assertNotIn(b"SECRET_LEAK", proc.handle_get("/", get_hdrs)[2])

            # wait_for_server_shutdown MUST block until SIGTERM fires (kills while not -> while)
            fake_srv = mock.MagicMock()
            sig_fired = [False]

            def _send_term() -> None:
                sig_fired[0] = True
                os.kill(os.getpid(), 15)

            t_sig = threading.Timer(0.03, _send_term)
            t_sig.start()
            try:
                rest_mod.wait_for_server_shutdown(fake_srv)
            finally:
                t_sig.cancel()
            self.assertTrue(sig_fired[0], "wait_for_server_shutdown returned before SIGTERM fired")
            fake_srv.shutdown.assert_called_once()
            fake_srv.server_close.assert_called_once()

    def test_state_store_security_guards_bva_wait_and_c_harness_sync(self) -> None:
        """Cover parse_strict_int BVA, sticky-world/root dir checks, wait_pending_render, NUL iface, and C sync."""
        self.assertEqual(ss_mod.parse_strict_int(0, "port", min_value=0, max_value=65535), 0)
        self.assertEqual(ss_mod.parse_strict_int(65535, "port", min_value=0, max_value=65535), 65535)
        self.assertEqual(ss_mod.parse_strict_int(" -1 ", "x"), -1)
        self.assertEqual(ss_mod.parse_strict_int(" 42 ", "x"), 42)
        for bad_val, exc_cls in ((True, TypeError), (1.5, TypeError), (None, TypeError), ("", ValueError), ("-", ValueError), ("+1", ValueError), ("-1a", ValueError)):
            with self.assertRaises(exc_cls):
                ss_mod.parse_strict_int(bad_val, "f")
        with self.assertRaises(ValueError):
            ss_mod.parse_strict_int(-1, "pid", min_value=0)
        with self.assertRaises(ValueError):
            ss_mod.parse_strict_int(65536, "port", min_value=0, max_value=65535)

        self.assertEqual(ss_mod.validate_capture_mode(None, "simulate"), "simulate")
        self.assertEqual(ss_mod.validate_capture_mode(" fast ", "simulate"), "fast")
        with self.assertRaises(TypeError):
            ss_mod.validate_capture_mode(123, "simulate")
        with self.assertRaises(ValueError):
            ss_mod.validate_capture_mode("bad_mode", "simulate")

        with tempfile.TemporaryDirectory(prefix="kray_ss_") as td:
            priv_dir = Path(td) / "priv"
            priv_dir.mkdir(mode=0o700)
            os.chmod(str(priv_dir), 0o700)
            store = ss_mod.RuntimeStateStore(work_dir=priv_dir)

            # Valid private work_dir returns candidate_dir itself (NOT XDG fallback)
            self.assertEqual(store.resolve_writable_work_dir("baseline"), priv_dir)
            self.assertEqual(store.resolve_artifact_path("html"), priv_dir / "trace_dashboard.html")
            self.assertEqual(store.resolve_artifact_path("svg"), priv_dir / "mcp_trace_baseline.svg")
            store.record_artifact_paths(str(priv_dir / "custom"), str(priv_dir / "c.html"))
            self.assertEqual(store.resolve_artifact_path("dot"), priv_dir / "custom.dot")

            # Existing owned writable artifact -> still accepted; unwritable, dir, NUL, or foreign-uid -> rejected
            art = priv_dir / "trace_dashboard.html"
            self.assertTrue(ss_mod._artifact_owned_and_writable(art, os.geteuid()))
            self.assertFalse(ss_mod._artifact_owned_and_writable(priv_dir, os.geteuid()))
            self.assertFalse(ss_mod._artifact_owned_and_writable(Path("/tmp/a\x00b"), os.geteuid()))
            art.write_text("ok", encoding="utf-8")
            self.assertTrue(ss_mod._artifact_owned_and_writable(art, os.geteuid()))
            self.assertFalse(ss_mod._artifact_owned_and_writable(art, os.geteuid() + 1))
            self.assertFalse(ss_mod._is_private_writable_dir(art, (), os.geteuid()))
            os.chmod(str(art), 0o444)
            try:
                self.assertFalse(ss_mod._is_private_writable_dir(priv_dir, (art,), os.geteuid()))
            finally:
                os.chmod(str(art), 0o600)

            # Sticky world-writable (0o1777), non-sticky 0o777, group-writable 0o720, world-writable 0o702, symlinked dir/artifacts rejected; 0o755 allowed
            sticky = Path(td) / "sticky"
            sticky.mkdir()
            os.chmod(str(sticky), 0o1777)
            self.assertFalse(ss_mod._is_private_writable_dir(sticky, (), os.geteuid()))
            for bad_mode in (0o777, 0o720, 0o702):
                bad_d = Path(td) / f"bad_{oct(bad_mode)}"
                bad_d.mkdir()
                os.chmod(str(bad_d), bad_mode)
                self.assertFalse(ss_mod._is_private_writable_dir(bad_d, (), os.geteuid()))
            ok_755 = Path(td) / "ok_755"
            ok_755.mkdir()
            os.chmod(str(ok_755), 0o755)
            self.assertTrue(ss_mod._is_private_writable_dir(ok_755, (), os.geteuid()))
            self.assertFalse(ss_mod._is_private_writable_dir(ok_755, (), os.geteuid() + 1))
            sym_dir = Path(td) / "sym_dir"
            sym_dir.symlink_to(priv_dir)
            self.assertFalse(ss_mod._is_private_writable_dir(sym_dir, (), os.geteuid()))
            dangling_art = priv_dir / "dangling_art.html"
            dangling_art.symlink_to(Path(td) / "no_such_target")
            self.assertFalse(ss_mod._artifact_owned_and_writable(dangling_art, os.geteuid()))
            self.assertFalse(ss_mod._is_private_writable_dir(priv_dir, (dangling_art,), os.geteuid()))
            dangling_art.unlink()
            with self.assertRaises(ValueError):
                ss_mod.RuntimeStateStore(work_dir=priv_dir, default_iface="eth0;marker")
            with self.assertRaises(ValueError):
                store.update_runtime_cfg(iface="eth0;marker")
            fake_stat = mock.MagicMock(st_mode=0o040700, st_uid=1000)
            with (
                mock.patch.object(ss_mod, "has_symlink_in_path", return_value=False),
                mock.patch.object(ss_mod.os, "lstat", return_value=fake_stat),
            ):
                self.assertFalse(ss_mod._is_private_writable_dir(priv_dir, (), 0))
            root_stat = mock.MagicMock(st_mode=0o040700, st_uid=0)
            with (
                mock.patch.object(ss_mod, "has_symlink_in_path", return_value=False),
                mock.patch.object(ss_mod.os, "lstat", return_value=root_stat),
                mock.patch.object(ss_mod.os, "access", return_value=True),
            ):
                self.assertTrue(ss_mod._is_private_writable_dir(priv_dir, (), 0))

            # Snapshots, fencing-token monotonicity (gen2 > gen1 kills +=1 -> +=0), wait_pending_render(None), & XDG fallback
            init_cfg = store.snapshot_runtime_cfg()
            self.assertEqual(
                (init_cfg["target_pid"], init_cfg["target_port"], init_cfg["iface"], init_cfg["capture_enabled"], init_cfg["config_epoch"]),
                (0, 8080, "lo", True, 0),
            )
            self.assertIsNone(store.snapshot_diagnosis())
            store.set_latest_diagnosis({"req_id": "x"})
            self.assertEqual(store.snapshot_diagnosis(), {"req_id": "x"})
            store.wait_pending_render(timeout=0.5)  # pending_render_event is None -> safe no-op (kills L178 and->or)
            gen1 = store.begin_render_generation()
            gen2 = store.begin_render_generation()
            self.assertGreater(gen2, gen1)
            self.assertFalse(store.commit_svg_if_current(gen1, "<svg>stale</svg>"))
            self.assertTrue(store.commit_svg_if_current(gen2, "<svg>ok</svg>"))
            self.assertFalse(store.commit_svg_if_current(gen2 - 1, "<svg>old</svg>"))
            self.assertEqual(store.snapshot_svg(), "<svg>ok</svg>")

            ev = threading.Event()
            stale_ev = threading.Event()
            store.register_pending_render(gen2 - 1, stale_ev)  # stale ignored
            self.assertIsNone(store.pending_render_event)
            store.register_pending_render(gen2, ev)
            self.assertIs(store.pending_render_event, ev)
            timer = threading.Timer(0.02, ev.set)
            timer.start()
            try:
                store.wait_pending_render(timeout=2.0)
                self.assertTrue(ev.is_set())
            finally:
                timer.cancel()

            # XDG fallback work_dir when candidate_dir is non-existent
            rt_dir = Path(td) / "xdg_rt"
            rt_dir.mkdir(mode=0o700)
            os.chmod(str(rt_dir), 0o700)
            ro_store = ss_mod.RuntimeStateStore(work_dir=Path(td) / "does_not_exist", default_iface="")
            self.assertEqual(ro_store.snapshot_runtime_cfg()["iface"], "lo")
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(rt_dir)}, clear=False):
                self.assertEqual(ro_store.resolve_writable_work_dir("baseline"), rt_dir / "kray")
            with mock.patch.object(ss_mod, "ensure_private_dir", return_value=False):
                mk_dir = ss_mod._resolve_xdg_fallback_work_dir(os.geteuid())
                self.assertTrue(mk_dir.is_dir())
                mk_dir.rmdir()

            # update_runtime_cfg validation (pid=-1, port=-1, port=65536) & C harness sync forwarding exact args
            with self.assertRaises(ValueError):
                store.update_runtime_cfg(pid=-1)
            with self.assertRaises(ValueError):
                store.update_runtime_cfg(port=-1)
            with self.assertRaises(ValueError):
                store.update_runtime_cfg(port=65536)
            for bad_iface in ("   ", "eth0\x00bad"):
                with self.assertRaises(ValueError):
                    store.update_runtime_cfg(iface=bad_iface)
            with self.assertRaises(TypeError):
                store.update_runtime_cfg(capture_enabled=1)  # type: ignore[arg-type]

            fake_lib = mock.MagicMock()
            with mock.patch.object(ss_mod, "get_c_harness_lib", return_value=fake_lib), mock.patch.object(
                ss_mod, "sync_linux_pinned_bpf_map"
            ):
                snap1 = store.update_runtime_cfg(pid=0, port=0, iface="eth0", capture_enabled=False)
                snap2 = store.update_runtime_cfg(pid=42, port=65535, iface="lo", capture_enabled=True)
            self.assertEqual(snap1["config_epoch"], 1)
            self.assertEqual(snap2["config_epoch"], 2)
            self.assertEqual(
                fake_lib.sim_configure_runtime.call_args_list,
                [mock.call(0, 0, 0, 1), mock.call(42, 65535, 1, 2)],
            )
            with mock.patch.object(ss_mod, "get_c_harness_lib", return_value=None):
                ss_mod._sync_c_harness_runtime_cfg(snap1)

    def test_mcp_server_redos_jsonrpc_config_and_capture_paths(self) -> None:
        """Cover focus_symbol ReDoS guard, JSON-RPC error codes, GatewayConfig/options, and capture_trace modes."""
        # _decode_jsonrpc_payload error codes
        self.assertEqual(mcp_mod._decode_jsonrpc_payload(b"\xff")[1]["error"]["code"], -32700)  # type: ignore[index]
        self.assertEqual(mcp_mod._decode_jsonrpc_payload("{bad")[1]["error"]["code"], -32700)  # type: ignore[index]
        for bad_req in ("[1,2]", {}, {"method": ""}, {"method": 123}, {"jsonrpc": "1.0", "id": 1, "method": "ping"}):
            self.assertEqual(mcp_mod._decode_jsonrpc_payload(bad_req)[1]["error"]["code"], -32600)  # type: ignore[index]
        p_ok, e_ok = mcp_mod._decode_jsonrpc_payload(b'{"jsonrpc":"2.0","id":9,"method":"ping"}')
        self.assertIsNone(e_ok)
        self.assertEqual(p_ok["id"], 9)  # type: ignore[index]

        with tempfile.TemporaryDirectory(prefix="kray_mcp_") as td:
            work = Path(td)
            # GatewayConfig defaults & non-'all' net_layer/proto preservation
            def_cfg = mcp_mod.GatewayConfig()
            self.assertEqual((def_cfg.default_port, def_cfg.default_pid), (8080, 0))
            gw_custom_net = mcp_mod.MCPGatewayServer(
                "/usr/bin/custom_bin", "", work_dir=td,
                config=mcp_mod.GatewayConfig(default_net_layer="l4", default_proto="tcp"),
            )
            self.assertEqual((gw_custom_net.default_net_layer, gw_custom_net.default_proto), ("l4", "tcp"))
            with (
                mock.patch.object(mcp_mod, "get_c_harness_lib", return_value=object()),
                mock.patch.object(mcp_mod, "BinarySymbolicator") as mock_warm_sym,
            ):
                gw_custom_net.warmup_local_runtime()
                mock_warm_sym.return_value.extract_cpp_source_evidence.assert_not_called()
                gw_empty_bin = mcp_mod.MCPGatewayServer("", "", work_dir=td)
                gw_empty_bin.warmup_local_runtime()
                mock_warm_sym.return_value.extract_cpp_source_evidence.assert_called_once_with("execute_storage_query")

            # config alone, options alone, and conflicts
            gw_cfg = mcp_mod.MCPGatewayServer("bin", "lib", work_dir=td, config=mcp_mod.GatewayConfig(default_mode="live", default_port=9090))
            self.assertEqual(gw_cfg.work_dir, Path(td))
            self.assertEqual((gw_cfg.default_mode, gw_cfg.snapshot_runtime_cfg()["target_port"]), ("live", 9090))
            gw_opt = mcp_mod.MCPGatewayServer("bin", "lib", work_dir=td, default_mode="bad_mode", default_port=9091, html_out_path=str(work / "h.html"))
            self.assertEqual((gw_opt.default_mode, gw_opt.snapshot_runtime_cfg()["target_port"]), ("simulate", 9091))
            self.assertEqual(gw_opt.html_out_path, work / "h.html")

            # capture_trace ReDoS rejection & negative drops must fail BEFORE execute_tracer_pipeline
            with mock.patch.object(mcp_mod, "execute_tracer_pipeline", side_effect=AssertionError("pipeline must not run")) as mock_blocked:
                with self.assertRaises(ValueError):
                    gw_opt.capture_trace(focus_symbol="(a+)+b")
                with self.assertRaises(ValueError):
                    gw_opt.capture_trace(simulate_drops=-1)
                redos_rpc = gw_opt.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": {"focus_symbol": "(a+)+b"}}}
                )
                self.assertEqual(redos_rpc["error"]["code"], -32602)  # type: ignore[index]
                mock_blocked.assert_not_called()

            captured_cfgs: list[Any] = []
            fake_diag = _minimal_diag()

            def _fake_exec(cfg: Any) -> dict[str, Any]:
                captured_cfgs.append(cfg)
                return fake_diag

            with mock.patch.object(mcp_mod, "execute_tracer_pipeline", side_effect=_fake_exec):
                ret_fast = gw_opt.capture_trace(mode="fast")
                self.assertEqual(ret_fast, fake_diag)
                ret_ovf0 = gw_opt.capture_trace(mode="overflow", simulate_drops=0)
                self.assertEqual(ret_ovf0, fake_diag)
                gw_opt.capture_trace(mode="overflow", simulate_drops=5)
                gw_opt.capture_trace(mode="live")
            self.assertEqual((captured_cfgs[0].fast_mode, captured_cfgs[0].mode, captured_cfgs[0].simulate_drops), (True, "simulate", 0))
            self.assertEqual((captured_cfgs[1].fast_mode, captured_cfgs[1].simulate_drops), (False, 128))
            self.assertEqual(captured_cfgs[2].simulate_drops, 5)
            self.assertEqual(captured_cfgs[3].mode, "live")

            # inspect_network_layers selected_layer, proto filter, unknown layer (no KeyError), and all
            nl_l4 = gw_opt.inspect_network_layers(layer="L4", proto="tcp")
            self.assertEqual(nl_l4["selected_layer"]["osi_layer"], "L4_TCP")
            self.assertEqual(nl_l4["requested_proto_filter"], "tcp")
            nl_unk = gw_opt.inspect_network_layers(layer="L99_UNKNOWN", proto="all")
            self.assertNotIn("selected_layer", nl_unk)
            nl_all = gw_opt.inspect_network_layers(layer="all", proto="all")
            self.assertNotIn("selected_layer", nl_all)

            # inspect_code_or_asm: stripped '+0x' target MUST NOT invoke BinarySymbolicator (kills L369 and->or)
            with mock.patch.object(mcp_mod, "BinarySymbolicator") as mock_sym_stripped:
                self.assertEqual(gw_opt.inspect_code_or_asm("libcrypto_mock.so+0x100")["target"], "libcrypto_mock.so+0x100")
                mock_sym_stripped.assert_not_called()
            with mock.patch.object(mcp_mod, "BinarySymbolicator") as mock_sym:
                mock_sym.return_value.extract_cpp_source_evidence.return_value = {"found": True}
                insp = gw_opt.inspect_code_or_asm("other_fn")
            self.assertEqual(insp["source"]["other_fn"], {"found": True})

            # compare_confined fallback to last_work_dir + last_work_dir getter check
            alt_dir = work / "alt"
            alt_dir.mkdir()
            b_j = alt_dir / "b.json"
            p_j = alt_dir / "p.json"
            b_j.write_text(json.dumps({"req_id": "1", "total_rtt_ms": 10.0}), encoding="utf-8")
            p_j.write_text(json.dumps({"req_id": "2", "total_rtt_ms": 2.0}), encoding="utf-8")
            gw_other = mcp_mod.MCPGatewayServer("bin", "lib", work_dir=str(work / "primary"))
            gw_other.last_work_dir = alt_dir
            self.assertEqual(gw_other.last_work_dir, alt_dir)
            self.assertTrue(gw_other.compare_confined(str(b_j), str(p_j))["bottleneck_resolved"])

            # RFC 8259 allow_nan=False guard in MCP tool JSON-RPC serialization (mcp_server.py:479)
            with (
                mock.patch.object(gw_opt, "_dispatch_tool", return_value={"nan_val": float("nan")}),
                self.assertRaises(ValueError),
            ):
                gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": {}}})

            # JSON-RPC routes: ping with id, notification, invalid params/args, ReDoS -32602, unknown tool/method, RuntimeError -32603
            self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 7, "method": "ping"}), {"jsonrpc": "2.0", "id": 7, "result": {}})
            self.assertIsNone(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "method": "ping"}))
            self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 8, "method": "ping", "params": [1]})["error"]["code"], -32602)  # type: ignore[index]
            self.assertIsNone(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "method": "ping", "params": [1]}))
            self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 9, "method": "bogus"})["error"]["code"], -32601)  # type: ignore[index]
            self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": [1]}})["error"]["code"], -32602)  # type: ignore[index]
            self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": {"focus_symbol": "(a+)+b"}}})["error"]["code"], -32602)  # type: ignore[index]
            self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "ebpf_compare_patches", "arguments": {"baseline_path": "a"}}})["error"]["code"], -32602)  # type: ignore[index]
            self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "unknown_tool", "arguments": {}}})["error"]["code"], -32601)  # type: ignore[index]
            with mock.patch.object(gw_opt, "capture_trace", side_effect=RuntimeError("boom")):
                self.assertEqual(gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": {}}})["error"]["code"], -32603)  # type: ignore[index]

            # Cover remaining JSON-RPC tools, initialize, tools/list, properties, and warmup_local_runtime
            self.assertEqual(gw_opt.runtime_cfg["target_port"], 9091)
            self.assertEqual(gw_opt.latest_diagnosis["req_id"], "0x1234")  # type: ignore[index]
            gw_opt.latest_svg = "<svg>v</svg>"
            self.assertEqual(gw_opt.latest_svg, "<svg>v</svg>")
            init_r = gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 20, "method": "initialize"})
            self.assertEqual(init_r["result"]["protocolVersion"], "2024-11-05")  # type: ignore[index]
            list_r = gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 21, "method": "tools/list"})
            self.assertEqual(len(list_r["result"]["tools"]), 6)  # type: ignore[index]
            with mock.patch.object(ss_mod, "get_c_harness_lib", return_value=None), mock.patch.object(
                ss_mod, "sync_linux_pinned_bpf_map"
            ):
                cfg_def_direct = gw_opt.configure_target()
                self.assertEqual((cfg_def_direct["target_pid"], cfg_def_direct["target_port"]), (0, 8080))
                cfg_def_rpc = gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 211, "method": "tools/call", "params": {"name": "ebpf_configure_target", "arguments": {}}})
                cfg_def_body = json.loads(cfg_def_rpc["result"]["content"][0]["text"])  # type: ignore[index]
                self.assertEqual((cfg_def_body["target_pid"], cfg_def_body["target_port"]), (0, 8080))
                cfg_r = gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "ebpf_configure_target", "arguments": {"pid": 5, "port": 8081}}})
                self.assertEqual(json.loads(cfg_r["result"]["content"][0]["text"])["target_port"], 8081)  # type: ignore[index]
            with mock.patch.object(gw_opt, "capture_trace", return_value={"ok": True}) as mock_cap_def:
                gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 221, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": {}}})
            mock_cap_def.assert_called_once_with(mode=None, focus_symbol=None, uprobe_offset=None, simulate_drops=0)
            nl_r = gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {"name": "ebpf_inspect_network_layers", "arguments": {"layer": "L4", "proto": "tcp"}}})
            self.assertIn("selected_layer", json.loads(nl_r["result"]["content"][0]["text"]))  # type: ignore[index]
            code_r = gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 24, "method": "tools/call", "params": {"name": "ebpf_inspect_code_or_asm", "arguments": {"target": "execute_storage_query"}}})
            self.assertEqual(json.loads(code_r["result"]["content"][0]["text"])["target"], "execute_storage_query")  # type: ignore[index]
            topo_r = gw_opt.handle_jsonrpc({"jsonrpc": "2.0", "id": 25, "method": "tools/call", "params": {"name": "ebpf_render_topology", "arguments": {"format": "svg"}}})
            self.assertEqual(json.loads(topo_r["result"]["content"][0]["text"])["svg_length"], len("<svg>v</svg>"))  # type: ignore[index]
            cmp_r = gw_other.handle_jsonrpc({"jsonrpc": "2.0", "id": 26, "method": "tools/call", "params": {"name": "ebpf_compare_patches", "arguments": {"baseline_path": str(b_j), "patched_path": str(p_j)}}})
            self.assertTrue(json.loads(cmp_r["result"]["content"][0]["text"])["bottleneck_resolved"])  # type: ignore[index]
            with mock.patch.object(mcp_mod, "get_c_harness_lib", return_value=object()), mock.patch.object(
                mcp_mod, "BinarySymbolicator"
            ) as mock_wsym:
                gw_opt_ms = mcp_mod.MCPGatewayServer("mock_server", "libcrypto_mock.so", work_dir=td)
                gw_opt_ms.warmup_local_runtime()
                mock_wsym.return_value.extract_cpp_source_evidence.assert_called_once_with("execute_storage_query")


class TestCorrelatorAndCliTraceArgs(unittest.TestCase):
    """Mutation-hardened unit tests for request_correlator.py and trace_args.py."""

    def test_request_correlator_shadow_stack_egress_ec17_and_expiry_boundaries(self) -> None:
        """Cover _backfill_shadow_stack, L2 egress trigger, EC-17 in-flight sampling, and exact expiry bounds."""
        # Default constructor bounds & sampling rate validation
        c_def = rc_mod.RequestCorrelator()
        self.assertEqual(
            (c_def.grace_window_ns, c_def.max_completed_traces, c_def.max_active_buffers, c_def.connection_lifecycle_events.maxlen, c_def.max_event_drop_count),
            (50_000_000, 4096, 4096, 4096, 0),
        )
        for bad_rate in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                rc_mod.RequestCorrelator(sampling_rate=bad_rate)

        # _backfill_shadow_stack: ip==0 & duration==0 backfilled; non-zero preserved; ts < entry_ts skipped
        ev_non_u = make_event(1, 100, 10, ac.LAYER_KERNEL_NET, tid=5)
        ev_orphan_ret = make_event(1, 150, 0, ac.LAYER_USER_FUNC, is_return=1, ip=0, tid=5)
        ev_e1 = make_event(1, 200, 0, ac.LAYER_USER_FUNC, is_return=0, ip=0xAAA, tid=5)
        ev_r1 = make_event(1, 500, 0, ac.LAYER_USER_FUNC, is_return=1, ip=0, tid=5)
        ev_e2 = make_event(1, 600, 0, ac.LAYER_USER_FUNC, is_return=0, ip=0xBBB, tid=5)
        ev_r2 = make_event(1, 550, 0, ac.LAYER_USER_FUNC, is_return=1, ip=0xCCC, tid=5)  # ts < entry, non-zero ip
        ev_e3 = make_event(1, 700, 0, ac.LAYER_USER_FUNC, is_return=0, ip=0xDDD, tid=5)
        ev_r3 = make_event(1, 900, 77, ac.LAYER_USER_FUNC, is_return=1, ip=0, tid=5)  # non-zero duration preserved
        rc_mod._backfill_shadow_stack([ev_non_u, ev_orphan_ret, ev_e1, ev_r1, ev_e2, ev_r2, ev_e3, ev_r3])
        self.assertEqual((ev_r1.ip, ev_r1.duration_ns), (0xAAA, 300))
        self.assertEqual((ev_r2.ip, ev_r2.duration_ns), (0xCCC, 0))
        self.assertEqual((ev_r3.ip, ev_r3.duration_ns), (0xDDD, 77))

        # L2 egress trigger: only LAYER_EGRESS_NIC + OSI_L2_DATALINK + is_return==1 finalizes immediately
        corr = rc_mod.RequestCorrelator(grace_window_ms=10.0, max_completed_traces=2, max_active_buffers=2)
        corr.ingest(make_event(0, 10, 0, ac.LAYER_KERNEL_NET, drop_count=3))
        self.assertEqual((len(corr.connection_lifecycle_events), corr.max_event_drop_count), (1, 3))

        corr.ingest(make_event(1, 1000, 10, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L2_DATALINK))
        corr.ingest(make_event(1, 1100, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L4_TCP, is_return=1))
        corr.ingest(make_event(1, 1200, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=0))
        self.assertEqual(corr.snapshot_completed_traces(), {})
        # EC-17: lowering sampling_rate to 0.0 retains in-flight req_id=1 AND rejects new req_id=99
        corr.set_sampling_rate(0.0)
        corr.ingest(make_event(99, 1250, 10, ac.LAYER_INGRESS_NIC))
        self.assertNotIn(99, corr._buffers)
        corr.ingest(make_event(1, 1300, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=1))
        self.assertEqual(len(corr.snapshot_completed_traces()[1]), 4)
        # Re-ingesting late event into already-completed req_id=1 preserves prev_events
        corr.ingest(make_event(1, 1400, 10, ac.LAYER_USER_EXIT))
        self.assertEqual(len(corr.snapshot_completed_traces()[1]), 5)

        # Exact max_active_buffers=2 eviction boundary & exact grace_window_ns / 4x orphan expiry boundaries
        corr.set_sampling_rate(1.0)
        corr.ingest(make_event(10, 1_000_000, 10, ac.LAYER_INGRESS_NIC))
        corr.ingest(make_event(10, 1_000_000, 10, ac.LAYER_USER_EXIT))
        corr.ingest(make_event(11, 2_000_000, 10, ac.LAYER_INGRESS_NIC))
        self.assertEqual(set(corr._buffers.keys()), {10, 11})
        corr.ingest(make_event(12, 3_000_000, 10, ac.LAYER_INGRESS_NIC))
        self.assertEqual(set(corr._buffers.keys()), {11, 12})  # req 10 evicted

        # Re-test exact exit grace window (10_000_000 ns) & orphan 4x grace window (40_000_000 ns)
        c_exp = rc_mod.RequestCorrelator(grace_window_ms=10.0, max_completed_traces=2, max_active_buffers=4)
        c_exp.ingest(make_event(20, 1000, 10, ac.LAYER_USER_EXIT))
        c_exp.ingest(make_event(21, 1000, 10, ac.LAYER_INGRESS_NIC))
        c_exp.flush_expired(current_ts_ns=1000 + 9_999_999)
        self.assertEqual(c_exp.snapshot_completed_traces(), {})
        c_exp.flush_expired(current_ts_ns=1000 + 10_000_000)
        self.assertEqual(set(c_exp.snapshot_completed_traces().keys()), {20})
        c_exp.flush_expired(current_ts_ns=1000 + 39_999_999)
        self.assertEqual(set(c_exp.snapshot_completed_traces().keys()), {20})
        c_exp.flush_expired(current_ts_ns=1000 + 40_000_000)
        self.assertEqual(set(c_exp.snapshot_completed_traces().keys()), {20, 21})
        # max_completed_traces=2 evicts oldest (20) when 22 completes
        c_exp.ingest(make_event(22, 5000, 10, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=1))
        self.assertEqual(set(c_exp.snapshot_completed_traces().keys()), {21, 22})

        # Constructor min-clamp (0 -> 1), fractional sampling_rate=0.5, and flush_and_get_completed_traces(None)
        c_min = rc_mod.RequestCorrelator(
            grace_window_ms=0.0,
            max_completed_traces=0,
            max_active_buffers=0,
            max_lifecycle_events=0,
            max_events_per_trace=0,
            sampling_rate=0.5,
        )
        self.assertEqual(
            (
                c_min.grace_window_ns,
                c_min.max_completed_traces,
                c_min.max_active_buffers,
                c_min.max_events_per_trace,
                c_min.connection_lifecycle_events.maxlen,
                c_min.dropped_trace_events,
            ),
            (0, 1, 1, 1, 1, 0),
        )
        for bad_grace in (-0.1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                rc_mod.RequestCorrelator(grace_window_ms=bad_grace)
        for rid in range(1, 30):
            c_min.ingest(make_event(rid, 1000 + rid, 10, ac.LAYER_INGRESS_NIC))
        flushed = c_min.flush_and_get_completed_traces()
        self.assertEqual(len(flushed), 1)
        self.assertFalse(c_min._is_request_expired(999999, 10_000_000))

        # Per-trace event cap (active & completed), call_depth-matched shadow stack unwind, snapshot isolation
        c_cap = rc_mod.RequestCorrelator(max_events_per_trace=3)
        c_cap.ingest(make_event(70, 100, 0, ac.LAYER_USER_FUNC, call_depth=0, is_return=0, ip=0x111, tid=5))
        c_cap.ingest(make_event(70, 150, 0, ac.LAYER_USER_FUNC, call_depth=1, is_return=0, ip=0x222, tid=5))
        c_cap.ingest(make_event(70, 250, 0, ac.LAYER_USER_FUNC, call_depth=0, is_return=1, ip=0, tid=5))
        c_cap.ingest(make_event(70, 300, 0, ac.LAYER_INGRESS_NIC))
        self.assertEqual(c_cap.dropped_trace_events, 1)
        done_cap = c_cap.flush_and_get_completed_traces()
        self.assertEqual(len(done_cap[70]), 3)
        self.assertEqual((int(done_cap[70][2].ip), int(done_cap[70][2].duration_ns)), (0x111, 150))
        # Late event onto completed trace at cap increments dropped_trace_events
        c_cap.ingest(make_event(70, 400, 0, ac.LAYER_INGRESS_NIC))
        self.assertEqual(c_cap.dropped_trace_events, 2)
        # Mismatched call_depth does not pop lower-depth frame; late completed event is sorted on snapshot
        c_lat = rc_mod.RequestCorrelator(max_events_per_trace=4)
        c_lat.ingest(make_event(80, 100, 0, ac.LAYER_USER_FUNC, call_depth=0, is_return=0, ip=0xAAA, tid=6))
        c_lat.ingest(
            make_event(80, 200, 0, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=1)
        )
        c_lat.ingest(make_event(80, 150, 0, ac.LAYER_USER_FUNC, call_depth=2, is_return=1, ip=0, tid=6))
        snap_lat = c_lat.snapshot_completed_traces()
        self.assertEqual([int(e.timestamp) for e in snap_lat[80]], [100, 150, 200])
        self.assertEqual(int(snap_lat[80][1].ip), 0)
        snap_lat[80][0].ip = 0xDEAD
        self.assertEqual(int(c_lat.snapshot_completed_traces()[80][0].ip), 0xAAA)

    def test_trace_args_exact_tokens_posix_dd_port_bva_and_offset_policy(self) -> None:
        """Cover port BVA (0/65535/65536/-1), POSIX '--' isolation, exact token steps, and OffsetResolutionPolicy."""
        self.assertTrue(ta.has_help_flag(["-L", "4", "-h"]))
        self.assertTrue(ta.has_help_flag(["--help"]))
        self.assertFalse(ta.has_help_flag(["--", "--help"]))
        self.assertFalse(ta.has_help_flag(["-L", "4"]))

        # Port BVA: 0 & 65535 valid; -1, 65536, non-digit invalid
        self.assertEqual(ta._validate_port_token("0"), "0")
        self.assertEqual(ta._validate_port_token("65535"), "65535")
        for bad_port in ("-1", "65536", "abc"):
            with self.assertRaises(ValueError):
                ta._validate_port_token(bad_port)

        # Exact daemon_args token-list equality catches return 2 -> 1 / None operand duplication
        host_opt = ta.parse_trace_cli_options(
            ["-L", "4", "--layer=7", "-p", "0", "--port=65535", "-t", "99", "--ringbuf-mb=16", "--binary=/bin/a", "--proto", "TCP", "--proto=UDP", "-u", "/u1", "--url=/u2", "--no-autostart", "-j", "-v"]
        )
        self.assertEqual(
            host_opt.daemon_args,
            ("-L", "4", "-L", "7", "-p", "0", "-p", "65535", "-t", "99", "--ringbuf-mb", "16", "-b", "/bin/a", "--proto", "tcp", "--proto", "udp", "--no-autostart", "-j", "-v"),
        )
        self.assertEqual((host_opt.custom_url, host_opt.json_mode, host_opt.no_autostart, host_opt.proto_filter), ("/u2", True, True, "udp"))

        # POSIX '--' guard in host parser: flags after '--' MUST NOT set json_mode/no_autostart/proto_filter
        dd_host = ta.parse_trace_cli_options(["--", "-j", "--no-autostart", "--proto", "udp", "-L", "--url=/x"])
        self.assertEqual(dd_host.daemon_args, ("--", "-j", "--no-autostart", "--proto", "udp", "-L", "--url=/x"))
        self.assertFalse(dd_host.json_mode)
        self.assertFalse(dd_host.no_autostart)
        self.assertEqual(dd_host.proto_filter, "all")
        self.assertEqual(dd_host.custom_url, ta.DEFAULT_TRACE_URL)
        self.assertEqual(ta.parse_trace_cli_options(["--", "/after_dd"]).custom_url, "/after_dd")
        self.assertEqual(ta.parse_trace_cli_options(["/pos_url"]).custom_url, "/pos_url")
        # Exact boundary: missing value for '-L' (kills >= -> > at L123) & '=' inside query value (kills split('=',1)->split('=',2) at L129)
        with self.assertRaises(ValueError):
            ta.parse_trace_cli_options(["-L"])
        self.assertEqual(
            ta.parse_trace_cli_options(["--url=/compute?input=live_kray_eval"]).custom_url,
            "/compute?input=live_kray_eval",
        )

        # OffsetResolutionPolicy & parse_remote_trace_options
        seen_resolve: list[tuple[str, str, str]] = []

        def _resolver(binary: str, symbol: str, raw: str) -> str:
            seen_resolve.append((binary, symbol, raw))
            return "0xfeed"

        self.assertEqual(ta.OffsetResolutionPolicy(False, "./mock_server", "f", _resolver).resolve("0x1"), "0x1")
        self.assertEqual(ta.OffsetResolutionPolicy(True, None, "f", _resolver).resolve("0x1"), "0x1")
        self.assertEqual(ta.OffsetResolutionPolicy(True, "./mock_server", None, _resolver).resolve("0x1"), "0x1")
        self.assertEqual(ta.OffsetResolutionPolicy(True, "./mock_server", "f", None).resolve("0x1"), "0x1")
        self.assertEqual(ta.OffsetResolutionPolicy(True, "./mock_server", "f", _resolver).resolve("0x1"), "0xfeed")

        rem_mock = ta.parse_remote_trace_options(["--binary=./mock_server", "--offset=0x0", "-o", "0x2", "--proto", "TCP", "-u", "/r", "--no-autostart", "-j"], resolve_offset=True, offset_resolver=_resolver)
        self.assertEqual(rem_mock.daemon_args, ("-b", "./mock_server", "-o", "0xfeed", "-o", "0xfeed", "-j"))
        self.assertEqual((rem_mock.custom_url, rem_mock.json_mode, rem_mock.no_autostart, rem_mock.proto_filter), ("/r", True, True, "tcp"))

        rem_lib = ta.parse_remote_trace_options(["-b", "libcrypto_mock.so", "-o", "0x0"], resolve_offset=True, offset_resolver=_resolver)
        self.assertEqual(rem_lib.daemon_args, ("-b", "libcrypto_mock.so", "-o", "0xfeed"))
        self.assertEqual(seen_resolve[-1], ("./libcrypto_mock.so", "verify_request_token", "0x0"))

        # resolve_offset=False or binary after '--' does NOT resolve
        rem_nores = ta.parse_remote_trace_options(["-b", "./mock_server", "-o", "0x0"], resolve_offset=False, offset_resolver=_resolver)
        self.assertEqual(rem_nores.daemon_args, ("-b", "./mock_server", "-o", "0x0"))
        rem_dd = ta.parse_remote_trace_options(["-o", "0x0", "--", "./mock_server", "--no-autostart"], resolve_offset=True, offset_resolver=_resolver)
        self.assertEqual(rem_dd.daemon_args, ("-o", "0x0", "--", "./mock_server", "--no-autostart"))
        self.assertFalse(rem_dd.no_autostart)


class TestRenderRuntimeCorrelatorCliAndGuards(unittest.TestCase):
    """Mutation-hardened unit tests for graphviz_renderer, port_discovery, bpf_map_ops, sim_correlator, pipeline, krayctl_main & ReDoS/0X guards."""

    def test_graphviz_renderer_all_helpers_cache_and_async(self) -> None:
        """Cover heatmap boundaries, overflow cluster, module detection, edges, cache hits, fallback SVG, and async rendering."""
        self.assertEqual(gr.SVG_CACHE.max_entries, 128)
        self.assertEqual(gr.sanitize_graphviz_id("lib-a.so.1"), "lib_a_so_1")
        self.assertEqual(gr.sanitize_graphviz_id(""), "module")
        self.assertEqual(gr.escape_graphviz_label('a\\b"c\r\n<d>'), 'a\\\\b\\"c\\r\\n\\<d\\>')

        # _heatmap_style exact thresholds: >35.0 red, >=10.0 orange, <10.0 green
        self.assertEqual(gr._heatmap_style(35.01)[0], "#e74c3c")
        self.assertEqual(gr._heatmap_style(35.0)[0], "#f39c12")
        self.assertEqual(gr._heatmap_style(10.0)[0], "#f39c12")
        self.assertEqual(gr._heatmap_style(9.99)[0], "#2ecc71")

        # _build_overflow_cluster: 0 empty vs 1 present (kills <=0 -> <=1)
        self.assertEqual(gr._build_overflow_cluster(0), [])
        ovf1 = "\n".join(gr._build_overflow_cluster(1))
        self.assertIn("Dropped Events: 1", ovf1)

        # _detect_app_module_names (omitted layer_type, first-main stickiness, shared lib detection)
        self.assertEqual(
            gr._detect_app_module_names(
                [
                    {"module": "no_layer"},
                    {"layer_type": ac.LAYER_USER_FUNC, "module": "first_main"},
                    {"layer_type": ac.LAYER_USER_FUNC, "module": "second_main"},
                ]
            ),
            ("first_main", "libcrypto_mock.so"),
        )
        hops = [
            {"hop_index": 0, "layer_type": ac.LAYER_INGRESS_NIC, "osi_layer": "L2", "symbol_or_probe": "xdp", "module": "kernel:eth0", "tid": 100, "parent_tid": 0, "duration_ms": 0.1, "pct_of_rtt": 1.0},
            {"hop_index": 1, "layer_type": ac.LAYER_KERNEL_NET, "osi_layer": "L4", "symbol_or_probe": "tcp_rcv", "module": "kernel:tcp", "tid": 100, "parent_tid": 0, "duration_ms": 0.2, "pct_of_rtt": 12.0},
            {"hop_index": 2, "layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "kernel_skip", "module": "kernel:skip", "tid": 100, "parent_tid": 0, "duration_ms": 0.1, "pct_of_rtt": 1.0, "is_return": True},
            {"hop_index": 3, "layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "handle_req", "module": "my_srv", "tid": 105, "parent_tid": 1, "duration_ms": 5.0, "pct_of_rtt": 50.0},
            {"hop_index": 4, "layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "libx.so+0x10", "module": "libx.so.1", "tid": 106, "parent_tid": 0, "duration_ms": 2.0, "pct_of_rtt": 20.0, "stripped": False},
            {"hop_index": 5, "layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "stripped_flag_only", "module": "my_srv", "tid": 106, "parent_tid": 106, "duration_ms": 1.0, "pct_of_rtt": 10.0, "stripped": True},
            {"hop_index": 6, "layer_type": ac.LAYER_USER_FUNC, "osi_layer": "L7", "symbol_or_probe": "lib_plain", "module": "libx.so.1", "tid": 106, "parent_tid": 0, "duration_ms": 1.0, "pct_of_rtt": 5.0, "stripped": False},
            {"hop_index": 7, "layer_type": ac.LAYER_EGRESS_NIC, "osi_layer": "L2_OUT", "symbol_or_probe": "tx", "module": "kernel:eth0", "tid": 106, "parent_tid": 0, "duration_ms": 0.1, "pct_of_rtt": 1.0},
        ]
        self.assertEqual(gr._detect_app_module_names(hops), ("my_srv", "libx.so.1"))
        self.assertEqual(gr._detect_app_module_names([]), ("mock_server", "libcrypto_mock.so"))

        # Exact tier classification & stripped/non-stripped styling & edges (kills L129-184)
        tiers, node_entries = gr._classify_nodes(hops, "libx.so.1")
        self.assertEqual(len(tiers["ingress"]), 1)
        self.assertEqual(len(tiers["kernel"]), 1)
        self.assertEqual(len(tiers["app_main"]), 1)
        self.assertEqual(len(tiers["app_lib"]), 3)
        self.assertEqual(len(tiers["egress"]), 1)
        self.assertNotIn("[STRIPPED ELF OFFSET]", tiers["app_main"][0])
        self.assertNotIn("#8e44ad", tiers["app_main"][0])
        self.assertIn("[STRIPPED ELF OFFSET]", tiers["app_lib"][0])
        self.assertIn("#8e44ad", tiers["app_lib"][0])
        self.assertIn("[STRIPPED ELF OFFSET]", tiers["app_lib"][1])
        self.assertNotIn("[STRIPPED ELF OFFSET]", tiers["app_lib"][2])

        edges = gr._build_dot_edges(node_entries)
        self.assertEqual(len(edges), len(node_entries) - 1)
        self.assertIn("hop_6 -> hop_7", edges[-1])
        handoff_edges = [e for e in edges if "Thread Handoff" in e]
        self.assertEqual(len(handoff_edges), 1)
        self.assertIn("Thread Handoff (TID 100 -> TID 105)", handoff_edges[0])

        diag = {"req_id": "0x1<x>", "drop_count": 2, "hop_timeline": hops}
        dot_src = gr._compose_dot_source(diag)
        self.assertIn("Dropped Events: 2", dot_src)
        self.assertIn("Module: my_srv", dot_src)
        self.assertIn("Module: libx.so.1 (Stripped)", dot_src)
        self.assertNotIn("kernel_skip", dot_src)
        self.assertNotIn("Dropped Events", gr._compose_dot_source({"req_id": "0x1", "hop_timeline": []}))

        # _build_fallback_svg escaping & drop_count > 0 vs == 0
        fb0 = gr._build_fallback_svg(diag, 0)
        self.assertIn("0x1&lt;x&gt;", fb0)
        self.assertNotIn("OVERFLOW", fb0)
        fb1 = gr._build_fallback_svg(diag, 1)
        self.assertIn("Dropped Events: 1", fb1)

        # lookup_cached_svg_for_dot (missing dot, fingerprint sensitivity, mem & disk hit), render_graphviz_dot_and_svg, async
        with tempfile.TemporaryDirectory(prefix="kray_gr_") as td:
            base = Path(td)
            fake_dot = base / "dot"
            fake_dot.write_bytes(b"dotbin")
            cache_dir = base / "cache"
            cache_dir.mkdir(mode=0o700)
            os.chmod(str(cache_dir), 0o700)

            with mock.patch.object(gr, "resolve_fast_tool", return_value=str(base / "no_dot")):
                self.assertEqual(gr.lookup_cached_svg_for_dot("digraph {}"), (None, None, None))
                # No dot_bin falls back directly without calling subprocess (kills L317 & L385 and->or)
                with mock.patch.object(gr.subprocess, "check_output", side_effect=AssertionError("dot must not run")):
                    _, sp_nodot = gr.render_graphviz_dot_and_svg({"req_id": "0x2", "hop_timeline": []}, str(base / "nodot"))
                    self.assertNotIn("OVERFLOW", sp_nodot.read_text(encoding="utf-8"))
                    started_nd: list[threading.Event] = []
                    gr.render_svg_async_or_cached(
                        {"req_id": "0x2", "hop_timeline": []}, str(base / "nodot_a"),
                        html_out_path=None, defer_uncached_svg=True, on_async_render_start=started_nd.append,
                    )
                    self.assertEqual(started_nd, [])

            # Fingerprint tuple sensitivity in svg_key (kills L268 dot_sig[0/1/2] mutants)
            with (
                mock.patch.object(gr, "resolve_fast_tool", return_value=str(fake_dot)),
                mock.patch.object(gr, "get_disk_cache_dir", return_value=None),
                mock.patch.object(gr, "compute_file_fingerprint", side_effect=[("/d1", 10, 20), ("/d2", 10, 20), ("/d1", 11, 20), ("/d1", 10, 21)]),
            ):
                keys = {gr.lookup_cached_svg_for_dot("digraph { x }")[1] for _ in range(4)}
                self.assertEqual(len(keys), 4)

            gr.SVG_CACHE.clear()
            with (
                mock.patch.object(gr, "resolve_fast_tool", return_value=str(fake_dot)),
                mock.patch.object(gr, "get_disk_cache_dir", return_value=cache_dir),
            ):
                b1, k1, c1 = gr.lookup_cached_svg_for_dot("digraph { a -> b }")
                self.assertEqual(b1, str(fake_dot))
                self.assertIsNotNone(k1)
                self.assertIsNone(c1)
                assert k1 is not None
                gr._store_rendered_svg(k1, "<svg>CACHED</svg>")
                self.assertEqual(gr.lookup_cached_svg_for_dot("digraph { a -> b }")[2], "<svg>CACHED</svg>")
                gr.SVG_CACHE.clear()
                self.assertEqual(gr.lookup_cached_svg_for_dot("digraph { a -> b }")[2], "<svg>CACHED</svg>")

                dp, sp = gr.render_graphviz_dot_and_svg(diag, str(base / "only"), dot_only=True)
                self.assertTrue(dp.is_file() and not sp.exists())

                gr.SVG_CACHE.clear()
                with mock.patch.object(gr.subprocess, "check_output", return_value="<svg>RENDERED</svg>") as mock_dot:
                    _, sp2 = gr.render_graphviz_dot_and_svg(diag, str(base / "sync"))
                    self.assertEqual(sp2.read_text(encoding="utf-8"), "<svg>RENDERED</svg>")
                    _, sp3 = gr.render_graphviz_dot_and_svg(diag, str(base / "sync2"))
                    self.assertEqual(sp3.read_text(encoding="utf-8"), "<svg>RENDERED</svg>")
                mock_dot.assert_called_once()

                gr.SVG_CACHE.clear()
                for cf in cache_dir.glob("svg_*.svg"):
                    cf.unlink()
                with mock.patch.object(gr.subprocess, "check_output", side_effect=OSError("no dot")):
                    _, sp_fb = gr.render_graphviz_dot_and_svg(diag, str(base / "fb"))
                self.assertIn("4-Tier Topology", sp_fb.read_text(encoding="utf-8"))

                # render_svg_async_or_cached: html_out_path present vs missing parent vs None; on_svg_ready present vs None
                started_ev: list[threading.Event] = []
                ready_svgs: list[str] = []
                html_out = base / "dash.html"
                with (
                    mock.patch.object(gr.subprocess, "check_output", return_value="<svg>ASYNC</svg>"),
                    mock.patch.object(gr, "render_interactive_dashboard_html") as mock_html,
                ):
                    gr.render_svg_async_or_cached(
                        diag, str(base / "async1"), html_out_path=str(html_out), defer_uncached_svg=True,
                        on_async_render_start=started_ev.append, on_svg_ready=ready_svgs.append,
                    )
                    self.assertEqual(len(started_ev), 1)
                    self.assertTrue(started_ev[0].wait(timeout=3.0))
                    self.assertEqual(ready_svgs, ["<svg>ASYNC</svg>"])
                    self.assertEqual(mock_html.call_count, 1)
                    # Async with missing parent html dir must NOT call render_interactive_dashboard_html (kills L354)
                    gr.SVG_CACHE.clear()
                    for cf in cache_dir.glob("svg_*.svg"):
                        cf.unlink()
                    started_ev.clear()
                    gr.render_svg_async_or_cached(
                        diag, str(base / "async_nodir"), html_out_path=str(base / "missing_dir" / "d.html"),
                        defer_uncached_svg=True, on_async_render_start=started_ev.append, on_svg_ready=None,
                    )
                    self.assertTrue(started_ev[0].wait(timeout=3.0))
                    self.assertEqual(mock_html.call_count, 1)
                    # Cached deferred hit: html_out_path=None skips html render; html_out_path set renders html (kills L382 & L398)
                    ready_svgs.clear()
                    gr.render_svg_async_or_cached(diag, str(base / "async2"), html_out_path=None, defer_uncached_svg=True, on_svg_ready=None)
                    self.assertEqual(mock_html.call_count, 1)
                    gr.render_svg_async_or_cached(diag, str(base / "async3"), html_out_path=str(html_out), defer_uncached_svg=True, on_svg_ready=ready_svgs.append)
                    self.assertEqual(ready_svgs, ["<svg>ASYNC</svg>"])
                    self.assertEqual(mock_html.call_count, 2)
                    # Non-deferred sync wrapper: html_out_path=None vs set (kills L400)
                    gr.render_svg_async_or_cached(diag, str(base / "sync_w1"), html_out_path=None, on_svg_ready=None)
                    self.assertEqual(mock_html.call_count, 2)
                    ready_svgs.clear()
                    gr.render_svg_async_or_cached(diag, str(base / "sync_w2"), html_out_path=str(html_out), on_svg_ready=ready_svgs.append)
                    self.assertEqual(ready_svgs, ["<svg>ASYNC</svg>"])
                    self.assertEqual(mock_html.call_count, 3)

    def test_port_discovery_bva_bool_guard_proc_and_lsof(self) -> None:
        """Cover parse_port_spec (bool msg, empty/alpha tokens, 0/65535/65536), classify_port_range, /proc/net, and lsof."""
        self.assertEqual(pd_mod.classify_port_range(0), "wildcard_0")
        self.assertEqual(pd_mod.classify_port_range(1), "well_known_1_1023")
        self.assertEqual(pd_mod.classify_port_range(1023), "well_known_1_1023")
        self.assertEqual(pd_mod.classify_port_range(1024), "registered_1024_49151")
        self.assertEqual(pd_mod.classify_port_range(32767), "registered_1024_49151")
        self.assertEqual(pd_mod.classify_port_range(32768), "ephemeral_32768_65535")
        self.assertEqual(pd_mod.classify_port_range(65535), "ephemeral_32768_65535")

        self.assertEqual(pd_mod.parse_port_spec("all"), [0])
        self.assertEqual(pd_mod.parse_port_spec("0"), [0])
        self.assertEqual(pd_mod.parse_port_spec("   "), [0])
        self.assertEqual(pd_mod.parse_port_spec("80, 0, 443, 65535"), [80, 0, 443, 65535])
        for bool_val in (True, False):
            with self.assertRaises(ValueError) as ctx_bool:
                pd_mod.parse_port_spec(bool_val)
            self.assertIn("Boolean", str(ctx_bool.exception))
        for bad_spec in (",,,", "80,,443", "abc", "80,abc", "-1", "65536"):
            with self.assertRaises(ValueError, msg=repr(bad_spec)):
                pd_mod.parse_port_spec(bad_spec)

        # _parse_proc_net_ports column slice [1:3] & _scan_proc_net_source header skip [1:]
        self.assertEqual(pd_mod._parse_proc_net_ports("0000:0001 0100007F:1F90 00000000:0000 0000:0002"), [8080, 0])
        self.assertEqual(pd_mod._parse_proc_net_ports("  0: badhex:ZZZZ nocolon 0A"), [])
        self.assertEqual(pd_mod._extract_lsof_line_ports("*:*"), [0])
        self.assertEqual(pd_mod._extract_lsof_line_ports("127.0.0.1:8080->127.0.0.1:54321"), [8080, 54321])

        with tempfile.TemporaryDirectory(prefix="kray_pd_") as td:
            p_tcp = Path(td) / "tcp"
            p_tcp.write_text("sl 0100007F:0099 rem_address st\n0: 0100007F:0050 00000000:0000 0A\n", encoding="utf-8")
            found: list[dict[str, Any]] = []
            seen: set[tuple[int, str]] = set()
            pd_mod._scan_proc_net_source(found, seen, "tcp", p_tcp, "kprobe:tcp_v4_rcv")
            pd_mod._scan_proc_net_source(found, seen, "tcp", Path(td) / "missing", "kprobe:tcp_v4_rcv")
            self.assertEqual([(f["port"], f["proto"]) for f in found], [(80, "tcp"), (0, "tcp")])
            # Boundary port 65535 accepted; duplicate & out-of-range ports ignored
            pd_mod._append_port_entry(found, seen, 65535, "tcp", "p", "h")
            pd_mod._append_port_entry(found, seen, 80, "tcp", "p", "h")
            pd_mod._append_port_entry(found, seen, -1, "tcp", "p", "h")
            pd_mod._append_port_entry(found, seen, 65536, "tcp", "p", "h")
            self.assertEqual([f["port"] for f in found], [80, 0, 65535])

        lsof_sample = (
            "HEADER 0 root 3u IPv4 1 0t0 TCP 127.0.0.1:9999\n"
            "srv 100 root 3u IPv4 1 0t0 TCP 127.0.0.1:8080 (LISTEN)\n"
            "short8 1 root 3u IPv4 1 0t0 TCP\n"
            "dns 101 root 4u IPv4 2 0t0 UDP *:53\n"
        )
        with (
            mock.patch.object(pd_mod, "_discover_linux_proc_ports"),
            mock.patch.object(pd_mod.shutil, "which", return_value="/usr/sbin/lsof"),
            mock.patch.object(pd_mod.subprocess, "check_output", return_value=lsof_sample),
        ):
            inv = pd_mod.discover_ports_and_protocols()["port_protocol_inventory"]
        self.assertEqual(inv["total_ports_scanned"], 65536)
        self.assertEqual(
            [(e["port"], e["proto"], e["process"], e["hook"]) for e in inv["active_endpoints"]],
            [(8080, "tcp", "srv", "kprobe:tcp_v4_rcv"), (53, "udp", "dns", "kprobe:udp_rcv")],
        )
        self.assertEqual(len(inv["port_ranges"]["well_known_1_1023"]), 1)
        self.assertEqual(len(inv["port_ranges"]["registered_1024_49151"]), 1)
        self.assertEqual(len(inv["protocols"]), 8)

    def test_bpf_map_ops_all_exported_functions(self) -> None:
        """Cover all 10 exported functions in kray/runtime/bpf_map_ops.py."""
        with tempfile.TemporaryDirectory(prefix="kray_bmo_") as td:
            base = Path(td)
            pin = base / "kray_cfg_map"
            pin.write_bytes(b"1")

            # clear_pinned_runtime_config_map: uid=0 unlinks directly; uid=1 & uid=1000 invoke sudo rm -f
            with mock.patch.object(bmo.os, "geteuid", return_value=0):
                bmo.clear_pinned_runtime_config_map(pin)
                self.assertFalse(pin.exists())
                bmo.clear_pinned_runtime_config_map(pin)
            for non_root_uid in (1, 1000):
                with (
                    mock.patch.object(bmo.os, "geteuid", return_value=non_root_uid),
                    mock.patch.object(bmo, "sudo_prefix", return_value=["sudo", "-n"]),
                    mock.patch.object(bmo.subprocess, "run") as mock_rm,
                ):
                    bmo.clear_pinned_runtime_config_map(pin)
                self.assertEqual(mock_rm.call_args.args[0], ["sudo", "-n", "rm", "-f", "--", str(pin)])

            # wait_for_pinned_runtime_config_map: early exit, exact default max_polls=100, exact deadline==monotonic
            exited = mock.MagicMock()
            exited.poll.return_value = 1
            self.assertFalse(bmo.wait_for_pinned_runtime_config_map(exited, map_path=pin))
            running = mock.MagicMock()
            running.poll.return_value = None
            with mock.patch.object(bmo, "_pinned_map_exists", side_effect=[False] * 99 + [True]) as mock_pe99, mock.patch.object(bmo.time, "sleep"):
                self.assertTrue(bmo.wait_for_pinned_runtime_config_map(running, map_path=pin))
                self.assertEqual(mock_pe99.call_count, 100)
            with mock.patch.object(bmo, "_pinned_map_exists", side_effect=[False] * 100 + [True]) as mock_pe100, mock.patch.object(bmo.time, "sleep"):
                self.assertFalse(bmo.wait_for_pinned_runtime_config_map(running, map_path=pin))
                self.assertEqual(mock_pe100.call_count, 100)
            with (
                mock.patch.object(bmo, "_pinned_map_exists", return_value=False) as mock_pe_dl,
                mock.patch.object(bmo.time, "monotonic", side_effect=[10.0, 11.0]),
            ):
                self.assertFalse(bmo.wait_for_pinned_runtime_config_map(running, timeout_sec=1.0, map_path=pin))
                self.assertEqual(mock_pe_dl.call_count, 1)
            for non_root_uid in (1, 1000):
                with (
                    mock.patch.object(bmo.os, "geteuid", return_value=non_root_uid),
                    mock.patch.object(bmo.subprocess, "run", return_value=mock.MagicMock(returncode=0)) as mock_t,
                ):
                    self.assertTrue(bmo._pinned_map_exists(pin))
                    mock_t.assert_called_once()
            with mock.patch.object(bmo.os, "geteuid", return_value=0):
                self.assertFalse(bmo._pinned_map_exists(pin))

            # _proc_comm_matches exact 15-byte truncation, find_pids_by_comm & has_live_pinned_kray_map
            with mock.patch("builtins.open", mock.mock_open(read_data=b"123456789012345\n")):
                self.assertTrue(bmo._proc_comm_matches("100", b"123456789012345"))
            with mock.patch("builtins.open", side_effect=OSError()):
                self.assertFalse(bmo._proc_comm_matches("100", b"123456789012345"))
            e_num1 = mock.MagicMock()
            e_num1.name = "100"
            e_num2 = mock.MagicMock()
            e_num2.name = "200"
            e_txt = mock.MagicMock()
            e_txt.name = "self"
            with (
                mock.patch.object(bmo.os, "scandir", return_value=[e_txt, e_num1, e_num2]),
                mock.patch.object(bmo, "_proc_comm_matches", side_effect=lambda p, e: p in ("100", "200") and e == b"123456789012345"),
            ):
                self.assertEqual(bmo.find_pids_by_comm("1234567890123456", exclude={100}), [200])
            with mock.patch.object(bmo.os, "scandir", side_effect=OSError()):
                self.assertEqual(bmo.find_pids_by_comm("tracer_daemon"), [])
            pin.write_bytes(b"1")
            with mock.patch.object(bmo.os, "geteuid", return_value=1), mock.patch.object(bmo.os, "access", return_value=True):
                self.assertTrue(bmo.has_live_pinned_kray_map(pin))
            with mock.patch.object(bmo.os, "geteuid", return_value=0), mock.patch.object(bmo.os, "access", return_value=False):
                self.assertTrue(bmo.has_live_pinned_kray_map(pin))
            with mock.patch.object(bmo.os, "geteuid", return_value=1), mock.patch.object(bmo.os, "access", return_value=False):
                with mock.patch.object(bmo, "find_pids_by_comm", return_value=[555]):
                    self.assertTrue(bmo.has_live_pinned_kray_map(pin))
                with mock.patch.object(bmo, "find_pids_by_comm", return_value=[]):
                    self.assertFalse(bmo.has_live_pinned_kray_map(pin))

            # sync_linux_pinned_bpf_map: exact KrayRuntimeCfg bytes for capture_enabled=True/False & omitted filter_flags
            lock = threading.Lock()
            fake_bpftool = base / "bpftool"
            fake_bpftool.write_bytes(b"b")
            for cap_en, exp_cap_byte in ((True, 1), (False, 0)):
                cfg_dict = {"target_pid": 42, "target_port": 8080, "capture_enabled": cap_en, "config_epoch": 3}
                with (
                    mock.patch.object(bmo.sys, "platform", "linux"),
                    mock.patch.object(bmo, "has_live_pinned_kray_map", return_value=True),
                    mock.patch.object(bmo.shutil, "which", return_value=str(fake_bpftool)),
                    mock.patch.object(bmo, "sudo_prefix", return_value=[]),
                    mock.patch.object(bmo.subprocess, "run") as mock_bpf,
                ):
                    bmo.sync_linux_pinned_bpf_map(lambda d=cfg_dict: d, lock, pinned_map=pin)
                argv = mock_bpf.call_args.args[0]
                self.assertEqual(argv[:6], [str(fake_bpftool), "map", "update", "pinned", str(pin), "key"])
                val_bytes = bytes(int(h, 16) for h in argv[argv.index("value") + 1 :])
                decoded = bmo.KrayRuntimeCfg.from_buffer_copy(val_bytes)
                self.assertEqual((decoded.target_pid, decoded.target_port, decoded.capture_enabled, decoded.filter_flags, decoded.config_epoch), (42, 8080, exp_cap_byte, 0, 3))

            # try_tcp_loopback_connect, send_udp_probe (AF_INET/AF_INET6 + recvfrom(1024)), check_udp_listener, probe_loopback_listeners
            fake_sock = mock.MagicMock()
            fake_sock.__enter__.return_value = fake_sock
            fake_sock.connect_ex.return_value = 0
            with mock.patch.object(bmo.socket, "socket", return_value=fake_sock) as mock_sock_cls:
                self.assertTrue(bmo.try_tcp_loopback_connect(socket.AF_INET, "127.0.0.1", 8080))
                bmo.send_udp_probe(8080, use_ipv6=False)
                self.assertEqual(mock_sock_cls.call_args.args[0], socket.AF_INET)
                self.assertEqual(fake_sock.sendto.call_args.args, (b"KRAY_UDP_PROBE", ("127.0.0.1", 8080)))
                self.assertEqual(fake_sock.recvfrom.call_args.args, (1024,))
                bmo.send_udp_probe(8080, use_ipv6=True)
                self.assertEqual(mock_sock_cls.call_args.args[0], socket.AF_INET6)
                self.assertEqual(fake_sock.sendto.call_args.args, (b"KRAY_UDP_PROBE", ("::1", 8080)))

            bad_udp_table = (
                "sl 0100007F:1F90 rem 07\n"
                "0: 0100007F:1F90 07\n"
                "1: 0100007F:1F90 00000000:0000 0A\n"
                "2: 0100007F:9999 00000000:0000 07\n"
            )
            with mock.patch.object(Path, "read_text", return_value=bad_udp_table):
                self.assertEqual(bmo.check_udp_listener(8080), (False, False))
            udp_table = "sl local_address rem_address st\n0: 0100007F:1F90 00000000:0000 07\n"
            with mock.patch.object(Path, "read_text", side_effect=[OSError(), udp_table]):
                self.assertEqual(bmo.check_udp_listener(8080), (True, True))
            with mock.patch.object(bmo, "try_tcp_loopback_connect", side_effect=[False, True]):
                self.assertEqual(bmo.probe_loopback_listeners(8080, "all"), (True, True, False, False))
            with mock.patch.object(bmo, "check_udp_listener", return_value=(True, False)):
                self.assertEqual(bmo.probe_loopback_listeners(8080, "udp"), (False, False, True, False))
            with mock.patch.object(bmo, "try_tcp_loopback_connect", return_value=False):
                self.assertEqual(bmo.probe_loopback_listeners(8080, "tcp"), (False, False, False, False))

            self.assertEqual(bmo.resolve_uprobe_offset_and_lib(None, "/l", None), ("/l", None, None))
            self.assertEqual(bmo.resolve_uprobe_offset_and_lib(None, "/l", "0x10"), ("/l", None, "0x10"))
            lib_f = base / "libx.so"
            lib_f.write_bytes(b"x")
            srv_f = base / "srv"
            srv_f.write_bytes(b"s")
            self.assertEqual(bmo.resolve_uprobe_offset_and_lib(str(srv_f), None, "libx.so:0x10"), (str(lib_f.resolve()), "libx.so", "0x10"))

    def test_sim_correlator_pipeline_krayctl_main_and_security_guards(self) -> None:
        """Cover sim_correlator, pipeline, krayctl_main, ReDoS guards in diagnostics/linux_daemon, and 0X hex normalization."""
        # 1) sim_correlator: concrete PID/acceptor/worker boundary tests (pid=1, tid=0/1/2, explicit_pid=1)
        self.assertEqual(sc_mod._first_positive_event_pid([]), 0)
        evs_topo_1 = [
            make_event(1, 1000, 100, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L4_SOCKET, pid=0, tid=99),
            make_event(1, 1050, 100, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L4_SOCKET, pid=0, tid=0),
            make_event(1, 1100, 100, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L4_SOCKET, pid=1, tid=1),
            make_event(1, 1200, 100, ac.LAYER_USER_FUNC, call_depth=1, pid=1, tid=2),
        ]
        self.assertEqual(sc_mod.resolve_thread_topology(evs_topo_1, 0, "live"), sc_mod.ThreadTopology(1, 1, 99))
        self.assertEqual(
            sc_mod.resolve_thread_topology(
                [make_event(1, 1000, 100, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L4_SOCKET, pid=5, tid=2), make_event(1, 1100, 100, ac.LAYER_USER_FUNC, pid=5, tid=1)],
                1,
                "live",
            ),
            sc_mod.ThreadTopology(1, 2, 1),
        )
        self.assertEqual(sc_mod.resolve_thread_topology([], 0, "live"), sc_mod.ThreadTopology(0, 0, 0))
        self.assertEqual(sc_mod.resolve_thread_topology([], 0, "simulate"), sc_mod.ThreadTopology(10420, 10420, 10425))

        # _group_uncorrelated_events: non-zero req_id picks largest; req_id==0 drop filter (L136)
        uncorr_evs = [
            make_event(10, 1000, 10, ac.LAYER_KERNEL_NET),
            make_event(20, 1000, 10, ac.LAYER_KERNEL_NET),
            make_event(20, 1100, 10, ac.LAYER_KERNEL_NET),
        ]
        self.assertEqual(list(sc_mod._group_uncorrelated_events(uncorr_evs).keys()), [20])
        self.assertEqual(sc_mod._group_uncorrelated_events([make_event(0, 1000, 10, ac.LAYER_KERNEL_NET, flags=0)]), {})
        drop_mix = [
            make_event(0, 1000, 10, ac.LAYER_USER_FUNC, flags=ac.FLAG_SKB_DROP),
            make_event(0, 1010, 10, ac.LAYER_INGRESS_NIC, flags=0),
            make_event(0, 1020, 10, ac.LAYER_USER_FUNC, flags=0),
        ]
        grouped_drop = sc_mod._group_uncorrelated_events(drop_mix)
        self.assertEqual(len(grouped_drop[0]), 2)

        # _load_proc_maps_text: pre-populated maps, live /proc/<pid>/maps vs /proc/self/maps, simulate augmentation
        fake_sym = mock.MagicMock()
        fake_sym.binary_path = Path("/app/mock_server")
        fake_sym.lib_path = Path("/app/libcrypto_mock.so")
        self.assertEqual(
            sc_mod._load_proc_maps_text(fake_sym, 10, "live", "existing_maps"),
            "existing_maps",
        )
        seen_paths: list[str] = []

        def _fake_exists(self_p: Path) -> bool:
            seen_paths.append(str(self_p))
            return str(self_p) == "/proc/1/maps"

        with (
            mock.patch.object(Path, "exists", _fake_exists),
            mock.patch.object(Path, "open", mock.mock_open(read_data=b"1000-2000 r-xp 0 0:0 1 /app/other\n")),
        ):
            live_m1 = sc_mod._load_proc_maps_text(fake_sym, 1, "live", "")
            live_m0 = sc_mod._load_proc_maps_text(fake_sym, 0, "live", "")
            sim_m0 = sc_mod._load_proc_maps_text(fake_sym, 0, "simulate", "")
            sim_already = sc_mod._load_proc_maps_text(fake_sym, 0, "simulate", "mock_server\nlibcrypto_mock.so\n")
        self.assertEqual(live_m1, "1000-2000 r-xp 0 0:0 1 /app/other")
        self.assertEqual(live_m0, "")
        self.assertIn("/proc/1/maps", seen_paths)
        self.assertIn("/proc/self/maps", seen_paths)
        self.assertIn("mock_server", sim_m0)
        self.assertIn("libcrypto_mock.so", sim_m0)
        self.assertEqual(sim_already, "mock_server\nlibcrypto_mock.so")

        # _compute_exclusive_self_durations exact boundaries (entry<=0, exit<entry, child==parent boundaries, clamp to 0, 3-dec round)
        f_list = [
            {"tid": 1, "call_depth": 0, "entry_ts": 0, "exit_ts": 100, "total_dur_ns": 100, "self_duration_ms": 9.9},
            {"tid": 1, "call_depth": 0, "entry_ts": 1, "exit_ts": 1, "total_dur_ns": 2_000_000, "self_duration_ms": 2.0},
            {"tid": 1, "call_depth": 1, "entry_ts": 1, "exit_ts": 1, "total_dur_ns": 765_433, "self_duration_ms": 0.765},
            {"tid": 2, "call_depth": 0, "entry_ts": 10, "exit_ts": 20, "total_dur_ns": 500, "self_duration_ms": 0.001},
            {"tid": 2, "call_depth": 1, "entry_ts": 10, "exit_ts": 20, "total_dur_ns": 900, "self_duration_ms": 0.001},
        ]
        sc_mod._compute_exclusive_self_durations(f_list)
        self.assertEqual(f_list[0]["self_duration_ms"], 9.9)
        self.assertEqual(f_list[1]["self_duration_ms"], 1.235)
        self.assertEqual(f_list[3]["self_duration_ms"], 0.0)

        # _build_symbolicated_func edge cases (entry_ts=0, on_cpu=1, ts=2; entry_ts=1, ts=2, on_cpu=0; 3-dec rounding)
        res_stub = {"symbol": "fn", "module": "m", "module_path": "/m", "rel_offset": 0, "stripped": False, "flags": 0}
        e_no_entry = make_event(1, 2, 1, ac.LAYER_USER_FUNC, call_depth=0, is_return=1, tid=1)
        ent1 = sc_mod._build_symbolicated_func(e_no_entry, res_stub, 0, 0)
        self.assertEqual((ent1["entry_ts"], ent1["total_dur_ns"], ent1["off_cpu_ms"]), (1, 1, 0.0))
        e_zero_on = make_event(1, 2, 0, ac.LAYER_USER_FUNC, call_depth=0, is_return=1, tid=1)
        ent2 = sc_mod._build_symbolicated_func(e_zero_on, res_stub, 1, 0)
        self.assertEqual((ent2["entry_ts"], ent2["total_dur_ns"]), (1, 1))
        e_no_ts = make_event(1, 5_000_000, 0, ac.LAYER_USER_FUNC, call_depth=0, is_return=1, tid=1)
        ent3 = sc_mod._build_symbolicated_func(e_no_ts, res_stub, 0, 0)
        self.assertEqual((ent3["entry_ts"], ent3["total_dur_ns"]), (0, 0))
        e_frac = make_event(1, 5_123_456, 1_111_444, ac.LAYER_USER_FUNC, call_depth=0, is_return=1, tid=1)
        ent4 = sc_mod._build_symbolicated_func(e_frac, res_stub, 2_000_000, 0)
        self.assertEqual((ent4["duration_ms"], ent4["self_duration_ms"], ent4["on_cpu_ms"], ent4["off_cpu_ms"]), (3.123, 3.123, 1.111, 2.012))

        # Full correlate_and_symbolicate_sim_events: worker_bio_ns filtering, uncorrelated fallback, lifecycle drops, default target_pid=0
        fake_sym.parse_proc_maps.return_value = []
        fake_sym.load_elf_symbol_table.return_value = {}
        fake_sym.resolve_runtime_ip.side_effect = [
            {"symbol": "inner_work", "module": "mock_server", "module_path": "/app/mock_server", "rel_offset": 0x10, "stripped": False, "flags": 0},
            {"symbol": "execute_storage_query", "module": "mock_server", "module_path": "/app/mock_server", "rel_offset": 0x20, "stripped": False, "flags": 0},
            {"symbol": "orphan_fn", "module": "mock_server", "module_path": "/app/mock_server", "rel_offset": 0x30, "stripped": False, "flags": 0},
        ]
        trace_evs = [
            make_event(0x77, 1_000_000, 100_000, ac.LAYER_INGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, pid=500, tid=500),
            make_event(0x77, 2_000_000, 0, ac.LAYER_USER_FUNC, call_depth=0, is_return=0, ip=0x20, pid=500, tid=505),
            make_event(0x77, 2_500_000, 0, ac.LAYER_USER_FUNC, call_depth=1, is_return=0, ip=0x10, pid=500, tid=505),
            make_event(0x77, 3_500_000, 1_000_000, ac.LAYER_USER_FUNC, call_depth=1, is_return=1, ip=0x10, pid=500, tid=505),
            make_event(0x77, 3_600_000, 999_000, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L5_SYSCALL_MEM, pid=500, tid=500),  # wrong tid
            make_event(0x77, 3_700_000, 888_000, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L4_TCP, pid=500, tid=505),  # wrong depth
            make_event(0x77, 3_800_000, 777_000, ac.LAYER_KERNEL_NET, call_depth=ac.OSI_L5_SYSCALL_MEM, pid=500, tid=505),  # wrong layer
            make_event(0x77, 4_000_000, 2_500_000, ac.LAYER_USER_ENTRY, call_depth=ac.OSI_L5_SYSCALL_MEM, pid=500, tid=505),  # exact worker_bio_ns
            make_event(0x77, 5_000_000, 1_000_000, ac.LAYER_USER_FUNC, call_depth=0, is_return=1, ip=0x20, pid=500, tid=505),
            make_event(0x77, 5_500_000, 500_000, ac.LAYER_USER_FUNC, call_depth=9, is_return=1, ip=0x30, pid=500, tid=505),  # missing entry
            make_event(0x77, 6_000_000, 100_000, ac.LAYER_EGRESS_NIC, call_depth=ac.OSI_L2_DATALINK, is_return=1, pid=500, tid=505),
            make_event(0, 6_500_000, 50, ac.LAYER_KERNEL_NET, flags=ac.FLAG_SKB_DROP),
            make_event(0, 6_600_000, 50, ac.LAYER_KERNEL_NET, flags=0),
            make_event(0x88, 6_700_000, 50, ac.LAYER_KERNEL_NET, flags=ac.FLAG_SKB_DROP),
        ]
        self.assertEqual(sc_mod.correlate_and_symbolicate_sim_events([], fake_sym, 0)["trace_count"], 0)
        res_corr = sc_mod.correlate_and_symbolicate_sim_events(trace_evs, fake_sym, 0)
        self.assertEqual(res_corr["req_id"], 0x77)
        self.assertEqual(len(res_corr["lifecycle_drop_events"]), 1)
        by_sym = {f["symbol_or_probe"]: f for f in res_corr["symbolicated_functions"]}
        self.assertEqual(by_sym["inner_work"]["self_duration_ms"], 1.0)
        self.assertEqual(by_sym["execute_storage_query"]["off_cpu_ms"], 2.5)
        self.assertEqual(by_sym["execute_storage_query"]["duration_ms"], 3.5)
        self.assertEqual(by_sym["execute_storage_query"]["self_duration_ms"], 2.5)
        self.assertEqual(by_sym["orphan_fn"]["entry_ts"], 5_000_000)
        # Uncorrelated fallback when no EGRESS_NIC event completes a trace (kills L147 & L333)
        res_uncorr = sc_mod.correlate_and_symbolicate_sim_events([make_event(0, 1000, 10, ac.LAYER_KERNEL_NET, flags=ac.FLAG_SKB_DROP)], fake_sym, 0)
        self.assertEqual((res_uncorr["req_id"], res_uncorr["lifecycle_drop_events"]), (0, []))
        res_uncorr_nz = sc_mod.correlate_and_symbolicate_sim_events([make_event(1, 1000, 10, ac.LAYER_KERNEL_NET, pid=1, tid=1), make_event(0, 1010, 10, ac.LAYER_KERNEL_NET, flags=ac.FLAG_SKB_DROP)], fake_sym, 0)
        self.assertEqual((res_uncorr_nz["req_id"], len(res_uncorr_nz["lifecycle_drop_events"])), (1, 1))

        # 2) pipeline.py: PipelineConfig defaults, valid config/positional/default calls, indent=2 JSON, TypeError guards
        def_pcfg = pipe_mod.PipelineConfig()
        self.assertEqual((def_pcfg.port, def_pcfg.simulate_drops, def_pcfg.pid), (8080, 0, 0))
        with mock.patch.object(pipe_mod, "execute_tracer_pipeline", side_effect=lambda cfg: cfg) as mock_exec:
            cfg_valid = pipe_mod.PipelineConfig(binary_path="/bin/srv", port=9090, mode="live")
            self.assertIs(pipe_mod.run_tracer_pipeline(config=cfg_valid), cfg_valid)
            c_def = pipe_mod.run_tracer_pipeline()
            self.assertEqual((c_def.binary_path, c_def.lib_path, c_def.port, c_def.out_prefix, c_def.ai_report_path), (None, None, 8080, "trace_output", "ai_diagnosis.json"))
            c_pos = pipe_mod.run_tracer_pipeline("/bin/x", "/lib/y.so", 7070, "pref", "rep.json", mode="simulate")
            self.assertEqual((c_pos.binary_path, c_pos.lib_path, c_pos.port, c_pos.out_prefix, c_pos.ai_report_path), ("/bin/x", "/lib/y.so", 7070, "pref", "rep.json"))
            self.assertEqual(mock_exec.call_count, 3)
        with self.assertRaises(TypeError):
            pipe_mod.run_tracer_pipeline(bogus_kwarg=1)
        with self.assertRaises(TypeError):
            pipe_mod.run_tracer_pipeline("/bin/x", config=pipe_mod.PipelineConfig())
        with self.assertRaises(TypeError):
            pipe_mod.run_tracer_pipeline(config=pipe_mod.PipelineConfig(), fast_mode=True)

        with tempfile.TemporaryDirectory(prefix="kray_pipe_") as td:
            ai_json = Path(td) / "diag.json"
            with (
                mock.patch.object(pipe_mod, "_raise_nofile_soft_limit"),
                mock.patch.object(pipe_mod, "resolve_uprobe_offset_and_lib", return_value=(None, None, None)),
                mock.patch.object(pipe_mod, "BinarySymbolicator"),
                mock.patch.object(pipe_mod, "execute_wire_to_code_capture", return_value={"ok": 1}) as mock_cap,
                mock.patch.object(pipe_mod, "build_diagnosis_bundle", return_value={"req_id": "0x9"}),
                mock.patch.object(pipe_mod, "render_svg_async_or_cached") as mock_svg,
            ):
                out_d = pipe_mod.execute_tracer_pipeline(
                    pipe_mod.PipelineConfig(port=8088, out_prefix=str(Path(td) / "o"), ai_report_path=str(ai_json), iface="", mode="bogus")
                )
            self.assertEqual(out_d, {"req_id": "0x9"})
            self.assertEqual(ai_json.read_text(encoding="utf-8"), json.dumps({"req_id": "0x9"}, indent=2))
            self.assertEqual(stat.S_IMODE(os.lstat(str(ai_json)).st_mode), 0o600)
            self.assertEqual((mock_cap.call_args.args[0].iface, mock_cap.call_args.args[0].mode), ("lo", "simulate"))
            mock_svg.assert_called_once()
            # Symlink ai_report_path rejected atomically with OSError
            sym_ai = Path(td) / "sym_diag.json"
            sym_ai.symlink_to(ai_json)
            with (
                mock.patch.object(pipe_mod, "_raise_nofile_soft_limit"),
                mock.patch.object(pipe_mod, "resolve_uprobe_offset_and_lib", return_value=(None, None, None)),
                mock.patch.object(pipe_mod, "BinarySymbolicator"),
                mock.patch.object(pipe_mod, "execute_wire_to_code_capture", return_value={"ok": 1}),
                mock.patch.object(pipe_mod, "build_diagnosis_bundle", return_value={"req_id": "0x9"}),
                mock.patch.object(pipe_mod, "render_svg_async_or_cached"),
                self.assertRaises(OSError),
            ):
                pipe_mod.execute_tracer_pipeline(
                    pipe_mod.PipelineConfig(port=8088, out_prefix=str(Path(td) / "o"), ai_report_path=str(sym_ai))
                )

        # 3) krayctl_main.py: direct in-process main() for empty, --, -- <cmd> <arg>, help, help <topic>, help <bad>, -V, unknown
        with (
            mock.patch.object(km, "usage", return_value=0) as mock_u,
            mock.patch.object(km, "cmd_version", return_value=0) as mock_v,
            mock.patch.object(km, "help_trace", return_value=0) as mock_ht,
            mock.patch.object(km, "cmd_trace", return_value=0) as mock_ct,
        ):
            self.assertEqual(km.main([]), 0)
            self.assertEqual(km.main(["--"]), 0)
            self.assertEqual(km.main(["--", "trace", "-j"]), 0)
            mock_ct.assert_called_once_with(["-j"])
            self.assertEqual(km.main(["help"]), 0)
            self.assertEqual(km.main(["-h", "trace", "extra"]), 0)
            mock_ht.assert_called_once()
            self.assertEqual(km.main(["-V"]), 0)
            mock_v.assert_called_once()
            self.assertGreaterEqual(mock_u.call_count, 3)
            err_b = io.StringIO()
            with contextlib.redirect_stderr(err_b):
                self.assertEqual(km.main(["help", "no_such_topic"]), km.EX_CLI_USAGE_ERROR)
                self.assertEqual(km.main(["no_such_cmd"]), km.EX_CLI_USAGE_ERROR)
            self.assertIn("Unknown help topic", err_b.getvalue())
            self.assertIn("Unknown command", err_b.getvalue())

        # 4) ReDoS guard-deletion & uppercase 0X hex offset regression tests across diagnostics_builder, linux_daemon_runner, remote_vm_capture
        mock_sym_g = mock.MagicMock()
        mock_sym_g.load_elf_text_functions.return_value = {}
        for bad_rx in ("(a+)+b", "a" * 129):
            with self.assertRaises(ValueError, msg=bad_rx):
                db_mod._match_focus_symbol_hops([], mock_sym_g, bad_rx, "simulate")
            with self.assertRaises(ValueError, msg=bad_rx):
                ldr_mod.select_live_uprobe_symbol(Path("/app/srv"), [("fn_a", 32, "fn_a")], bad_rx, mock_sym_g)

        cfg_stub = mock.MagicMock(focus_symbol=None, binary_path=None)
        uprobe_local = ldr_mod.build_local_uprobe_args(cfg_stub, Path("/app/srv"), mock_sym_g, None, "0X1140")
        self.assertEqual(uprobe_local[-2:], ["-o", "0x1140"])
        rem_cmd: list[str] = []
        rvc_mod._append_remote_uprobe_args(rem_cmd, cfg_stub, mock_sym_g, None, "0X1140")
        self.assertEqual(rem_cmd[-2:], ["-o", "0x1140"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

# ======== 노트 ========
# 1 HTML 대시보드 XSS 탈출·텍스트 익스포터 인젝션 방어
#   설명: html.escape 및 <script> 내부 '</' 이스케이프, Mermaid/FlameGraph 구분자 살균을 직접 단언해 가드 삭제 변이를 즉시 탐지한다.
#   관련: kray/render/dashboard_html.py, kray/render/text_exporters.py, test_advanced_quality.py
#   개념: OWASP XSS Prevention, Papadakis et al. 2019, ISTQB CTFL v4.0.1
# 2 게이트웨이·상관기·CLI·런타임 파서 변이 방어
#   설명: HTTP DoS 1MiB/chunked, sticky-world/root 디렉터리, ReDoS focus_symbol, shadow-stack backfill, L2 egress 트리거, POSIX '--' 및 7-Layer 메트릭 전 분기를 검증한다.
#   관련: kray/gateway/*, kray/correlator/request_correlator.py, kray/cli/trace_args.py, kray/runtime/*
#   개념: ISO/IEC/IEEE 29119-4:2021, RFC 9110/9112, JSON-RPC 2.0, POSIX.1-2024 XBD §12.2
