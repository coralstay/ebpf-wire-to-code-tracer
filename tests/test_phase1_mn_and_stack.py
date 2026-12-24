#!/usr/bin/env python3
# ---
# title: tests.test_phase1_mn_and_stack
# description: ADR-02 Phase 1 Tier 0·Tier 1(libtracer_kernel_sim) 및 DRAFT-4 R_net·R_tail·R_verdict 오프라인 테스트 스위트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] ADR-02 Phase 1(M:N 소켓 우선 귀속·MULTIPLEXED_TID·꼬리 사용자 스택·/tmp/perf-<pid>.map 보안 파서)과
#   DRAFT-4(R_net·R_tail·R_verdict 정적 JSON 스냅샷)의 정확성·보안성·하위 호환성을 macOS/Linux 오프라인
#   환경에서 3초 이내에 결정론적으로 검증한다. 참고: docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md,
#   backlog/drafts/draft-4.
# [동작] 입력: perf-map 경계 픽스처, libtracer_kernel_sim C 훅 시나리오, JSONL 스트림 -> 처리:
#   Tier 0(T0-01..T0-10) + Tier 1(T1-01..T1-07) + DRAFT-4 단위·통합 단언 -> 출력: unittest 결과.
# [확인] make test-offline 및 python3 -B -m unittest tests/test_phase1_mn_and_stack.py -v 통과.
# [한계] 실제 Linux 커널 BPF Verifier·실시간 3-런타임 스택 언와인딩은 scripts/verify_phase1_live_e2e.py에서 검증한다.

"""Offline Tier 0 + Tier 1 C-sim test suite for ADR-02 Phase 1 and DRAFT-4."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import tempfile
import unittest
from pathlib import Path

from kray.abi.constants import (
    FLAG_SKB_DROP,
    FLAG_TCP_RETRANSMIT,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    OSI_L2_DATALINK,
    OSI_L4_SOCKET,
    OSI_L5_SYSCALL_MEM,
    OSI_L6_PRE_COMPUTE,
    OSI_L7_APP,
)
from kray.abi.events import KRAY_EVENT_STRUCT
from kray.cli.snapshot_cli import run_snapshot_cli
from kray.runtime.capture_parser import (
    build_observed_network_summary,
    parse_live_jsonl_stream,
)
from kray.runtime.slo_snapshot import (
    build_slo_snapshot,
    build_slo_snapshot_from_jsonl,
    compute_slo_rates,
)
from kray.symbolicator.perf_map import (
    PerfMapResolver,
    load_perf_map_file,
    lookup_perf_map_entries,
    parse_nspid_from_status,
    parse_perf_map_bytes,
    resolve_perf_map_candidates,
    sanitize_perf_symbol,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SIM_EXT = "dylib" if platform.system() == "Darwin" else "so"
SIM_LIB_PATH = REPO_ROOT / f"libtracer_kernel_sim.{SIM_EXT}"


class KrayAsyncMeta(ctypes.Structure):
    """Exact 32-byte mirror of struct kray_async_meta_t in progs/kray_abi_always_on.h."""

    _fields_ = [
        ("user_stack_id", ctypes.c_int32),
        ("stack_pid", ctypes.c_uint32),
        ("stack_tid", ctypes.c_uint32),
        ("inflight_socks", ctypes.c_uint16),
        ("attribution_mode", ctypes.c_uint8),
        ("stack_trigger_layer", ctypes.c_uint8),
        ("stack_trigger_dur_ns", ctypes.c_uint64),
        ("active_sk_ptr", ctypes.c_uint64),
    ]


class KrayAlwaysOnStats(ctypes.Structure):
    """Exact 40-byte mirror of struct kray_always_on_stats_t in progs/kray_abi_always_on.h."""

    _fields_ = [
        ("total_observed", ctypes.c_uint64),
        ("suppressed_events", ctypes.c_uint64),
        ("exemplar_emitted", ctypes.c_uint64),
        ("anomaly_emitted", ctypes.c_uint64),
        ("stack_capture_errors", ctypes.c_uint64),
    ]


def _should_capture_tail_stack(
    *,
    osi_layer: int,
    dur_ns: int,
    threshold_ns: int,
    flags: int,
) -> bool:
    """Pure Tier 0 predicate mirroring progs/kray_async_meta.h tail-only process-context rule."""
    if osi_layer < OSI_L4_SOCKET or threshold_ns <= 0:
        return False
    is_anomaly = bool(flags & (FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT))
    return is_anomaly or dur_ns >= threshold_ns


def _load_sim_lib() -> ctypes.CDLL:
    lib = ctypes.CDLL(str(SIM_LIB_PATH))
    lib.sim_reset_all.argtypes = []
    lib.sim_configure_runtime.argtypes = [
        ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint8, ctypes.c_uint64,
    ]
    lib.sim_configure_always_on.argtypes = [ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint32]
    lib.sim_set_stack_capture.argtypes = [ctypes.c_uint8]
    lib.sim_set_fake_user_stack.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint32]
    lib.sim_set_fake_stackid_error.argtypes = [ctypes.c_int]
    lib.sim_get_async_meta.argtypes = [ctypes.c_uint64, ctypes.POINTER(KrayAsyncMeta)]
    lib.sim_get_async_meta.restype = ctypes.c_int
    lib.sim_get_tid_inflight_count.argtypes = [ctypes.c_uint32]
    lib.sim_get_tid_inflight_count.restype = ctypes.c_uint32
    lib.sim_get_user_stack.argtypes = [
        ctypes.c_int32, ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint32,
    ]
    lib.sim_get_user_stack.restype = ctypes.c_int
    lib.sim_get_always_on_stats.argtypes = [ctypes.POINTER(KrayAlwaysOnStats)]
    lib.sim_perfmap_test_lookup.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_int64,
        ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t,
    ]
    lib.sim_perfmap_test_lookup.restype = ctypes.c_int
    lib.sim_perfmap_parse_nspid.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)]
    lib.sim_perfmap_parse_nspid.restype = ctypes.c_int
    lib.sim_perfmap_lru_alternating_test.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
        ctypes.c_uint64, ctypes.c_uint64,
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.sim_perfmap_lru_alternating_test.restype = ctypes.c_int
    lib.sim_perfmap_lru_eviction_test.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.sim_perfmap_lru_eviction_test.restype = ctypes.c_int
    lib.sim_set_packet_capture.argtypes = [ctypes.c_uint8]
    lib.sim_pending_events_count.argtypes = []
    lib.sim_pending_events_count.restype = ctypes.c_uint32
    lib.sim_pending_pkt_samples_count.argtypes = []
    lib.sim_pending_pkt_samples_count.restype = ctypes.c_uint32
    lib.sim_get_ringbuf_default_bytes.argtypes = []
    lib.sim_get_ringbuf_default_bytes.restype = ctypes.c_uint32
    lib.sim_get_pkt_ringbuf_default_bytes.argtypes = []
    lib.sim_get_pkt_ringbuf_default_bytes.restype = ctypes.c_uint32
    lib.sim_events_ringbuf_pkt_leak_count.argtypes = []
    lib.sim_events_ringbuf_pkt_leak_count.restype = ctypes.c_uint32
    lib.sim_pkt_ringbuf_telemetry_leak_count.argtypes = []
    lib.sim_pkt_ringbuf_telemetry_leak_count.restype = ctypes.c_uint32
    lib.sim_tcp_v4_ingress_pipeline.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint16,
        ctypes.c_uint8, ctypes.c_uint16,
        ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    ]
    lib.sim_tcp_v4_ingress_pipeline.restype = ctypes.c_int
    lib.sim_run_mn_interleaved_scenario.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint16, ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.sim_run_seq_and_rst_scenario.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.sim_run_eagain_split_keepalive_scenario.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.sim_run_outbound_db_client_scenario.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.sim_run_tail_stack_scenario.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint32, ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
    ]
    return lib


class TestPhase1Tier0AndDraft4(unittest.TestCase):
    """Tier 0 pure unit, security, perf-map, and DRAFT-4 formula contract tests."""

    def test_t0_01_abi_64b_invariance(self) -> None:
        self.assertEqual(KRAY_EVENT_STRUCT.size, 64)
        self.assertEqual(ctypes.sizeof(KrayAsyncMeta), 32)
        self.assertEqual(ctypes.sizeof(KrayAlwaysOnStats), 40)

    def test_t0_02_perf_map_unsorted_and_boundaries(self) -> None:
        raw_map = (
            b"7f003000 100 py::third:/app/a.py:30\n"
            b"0x7f001000 0x80 JS:*handleOrder /app/server.js:12\n"
            b"7f002000 40 Ljava/net/Http;.send\n"
        )
        entries = parse_perf_map_bytes(raw_map)
        self.assertEqual(len(entries), 3)
        self.assertEqual(lookup_perf_map_entries(entries, 0x7F001000), "JS:*handleOrder /app/server.js:12")
        self.assertEqual(lookup_perf_map_entries(entries, 0x7F001040), "JS:*handleOrder /app/server.js:12")
        self.assertEqual(lookup_perf_map_entries(entries, 0x7F00107F), "JS:*handleOrder /app/server.js:12")
        self.assertIsNone(lookup_perf_map_entries(entries, 0x7F001080))
        self.assertIsNone(lookup_perf_map_entries(entries, 0x7F000FFF))
        self.assertEqual(lookup_perf_map_entries(entries, 0x7F003010), "py::third:/app/a.py:30")

    def test_t0_03_perf_map_malformed_and_overflow_lines(self) -> None:
        raw_map = (
            b"\n"
            b"not_hex 100 bad_entry\n"
            b"7f001000 0 zero_size_fn\n"
            b"7f002000 100\n"
            b"ffffffffffffffff 10 overflow_fn\n"
            b"7f005000 20 valid_fn\n"
        )
        entries = parse_perf_map_bytes(raw_map)
        self.assertEqual(len(entries), 1)
        self.assertEqual(lookup_perf_map_entries(entries, 0x7F005005), "valid_fn")

    def test_t0_04_perf_map_overlapping_latest_wins(self) -> None:
        raw_map = (
            b"7f001000 200 old_tier1_jit\n"
            b"7f001000 200 new_tier2_jit\n"
            b"7f001080 40 inner_recompiled_jit\n"
        )
        entries = parse_perf_map_bytes(raw_map)
        self.assertEqual(lookup_perf_map_entries(entries, 0x7F001010), "new_tier2_jit")
        self.assertEqual(lookup_perf_map_entries(entries, 0x7F001090), "inner_recompiled_jit")

    def test_t0_05_perf_map_symlink_and_ansi_security(self) -> None:
        self.assertEqual(sanitize_perf_symbol("\x1b[31mevil\x1b[0m_fn\x07\x7f"), "evil_fn")
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "real.txt"
            target.write_text("7f001000 100 secret_fn\n", encoding="utf-8")
            link_path = Path(tmp_dir) / "perf-99999.map"
            os.symlink(target, link_path)

            self.assertEqual(load_perf_map_file(link_path), ())
            resolver = PerfMapResolver()
            self.assertFalse(resolver.load(link_path))

    def test_t0_06_and_t0_07_tail_stack_trigger_predicate(self) -> None:
        thresh = 10_000_000
        self.assertFalse(_should_capture_tail_stack(osi_layer=OSI_L5_SYSCALL_MEM, dur_ns=500_000, threshold_ns=thresh, flags=0))
        self.assertTrue(_should_capture_tail_stack(osi_layer=OSI_L5_SYSCALL_MEM, dur_ns=15_000_000, threshold_ns=thresh, flags=0))
        self.assertTrue(_should_capture_tail_stack(osi_layer=OSI_L6_PRE_COMPUTE, dur_ns=12_000_000, threshold_ns=thresh, flags=0))
        self.assertTrue(_should_capture_tail_stack(osi_layer=OSI_L7_APP, dur_ns=10_000_000, threshold_ns=thresh, flags=0))
        self.assertTrue(_should_capture_tail_stack(osi_layer=OSI_L4_SOCKET, dur_ns=100_000, threshold_ns=thresh, flags=FLAG_SKB_DROP))
        self.assertFalse(_should_capture_tail_stack(osi_layer=OSI_L2_DATALINK, dur_ns=20_000_000, threshold_ns=thresh, flags=FLAG_SKB_DROP))

    def test_t0_08_perf_map_hot_reload_and_truncated_tail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            map_path = Path(tmp_dir) / "perf-1234.map"
            map_path.write_bytes(b"7f001000 100 first_fn\n")
            resolver = PerfMapResolver()
            self.assertTrue(resolver.load(map_path))
            self.assertEqual(resolver.lookup_ip(0x7F001010), "first_fn")
            self.assertIsNone(resolver.lookup_ip(0x7F002010))

            # Append one complete line plus one incomplete trailing line (concurrent JIT write)
            with map_path.open("ab") as handle:
                handle.write(b"7f002000 100 second_fn\n7f003000 100 partial_no_newline")
            self.assertTrue(resolver.reload_if_changed())
            self.assertEqual(resolver.lookup_ip(0x7F002010), "second_fn")
            self.assertIsNone(resolver.lookup_ip(0x7F003010))

            # Atomic inode replacement
            replacement = Path(tmp_dir) / "perf-1234.map.new"
            replacement.write_bytes(b"7f004000 80 replaced_fn\n")
            os.replace(replacement, map_path)
            self.assertTrue(resolver.reload_if_changed())
            self.assertEqual(resolver.lookup_ip(0x7F004010), "replaced_fn")
            self.assertIsNone(resolver.lookup_ip(0x7F001010))

    def test_t0_09_nspid_container_candidates_and_stale_rejection(self) -> None:
        status_sample = "Name:\tpython3\nPid:\t48291\nNSpid:\t48291\t1\nUid:\t1000\t1000\t1000\t1000\n"
        self.assertEqual(parse_nspid_from_status(status_sample), 1)
        candidates = resolve_perf_map_candidates(48291, status_text=status_sample)
        self.assertEqual(candidates, ("/proc/48291/root/tmp/perf-1.map", "/tmp/perf-48291.map"))

        host_only_status = "Name:\tpython3\nPid:\t1234\nNSpid:\t1234\n"
        self.assertEqual(resolve_perf_map_candidates(1234, status_text=host_only_status), ("/tmp/perf-1234.map",))

        with tempfile.TemporaryDirectory() as tmp_dir:
            stale_path = Path(tmp_dir) / "perf-5555.map"
            stale_path.write_bytes(b"7f001000 100 stale_fn\n")
            future_proc_start_ns = stale_path.stat().st_mtime_ns + 60_000_000_000
            self.assertEqual(load_perf_map_file(stale_path, proc_start_ns=future_proc_start_ns), ())

    def test_t0_10_draft4_slo_formulas_and_snapshot_cli(self) -> None:
        baseline_records = [
            {"req_id": "0x1", "osi": 5, "call_depth": OSI_L4_SOCKET, "duration_ns": 200_000, "flags": 0, "layer_type": LAYER_USER_ENTRY},
            {"req_id": "0x2", "osi": 5, "call_depth": OSI_L4_SOCKET, "duration_ns": 300_000, "flags": 0, "layer_type": LAYER_USER_ENTRY},
            # reason=2 (NOT_SPECIFIED) must NOT inflate R_net per DRAFT-4 (reason > 2)
            {"req_id": "0x2", "osi": 4, "call_depth": 4, "duration_ns": 0, "flags": FLAG_SKB_DROP, "ip": "0x2", "layer_type": LAYER_KERNEL_NET},
        ]
        base_rates = compute_slo_rates(baseline_records, tau5_dwell_ns=5_000_000, tau6_runq_ns=2_000_000)
        self.assertEqual(base_rates["r_net_pct"], 0.0)
        self.assertEqual(base_rates["r_tail_pct"], 0.0)
        self.assertEqual(base_rates["r_verdict_pct"], 0.0)
        self.assertEqual(base_rates["verdict_status"], "OK")

        degraded_records = [
            {"req_id": "0x1", "osi": 5, "call_depth": OSI_L4_SOCKET, "duration_ns": 8_000_000, "flags": 0, "layer_type": LAYER_USER_ENTRY},
            {"req_id": "0x2", "osi": 6, "call_depth": OSI_L6_PRE_COMPUTE, "duration_ns": 3_000_000, "flags": 0, "layer_type": LAYER_USER_ENTRY},
            {"req_id": "0x3", "osi": 4, "call_depth": 4, "duration_ns": 100_000, "flags": FLAG_SKB_DROP, "ip": "0x5", "layer_type": LAYER_KERNEL_NET},
            {"req_id": "0x4", "osi": 4, "call_depth": 4, "duration_ns": 100_000, "flags": FLAG_TCP_RETRANSMIT, "ip": "0x1", "layer_type": LAYER_KERNEL_NET},
        ]
        deg_rates = compute_slo_rates(degraded_records, tau5_dwell_ns=5_000_000, tau6_runq_ns=2_000_000)
        self.assertEqual(deg_rates["r_net_pct"], 50.0)
        self.assertEqual(deg_rates["r_tail_pct"], 50.0)
        self.assertEqual(deg_rates["r_verdict_pct"], 100.0)
        self.assertEqual(deg_rates["verdict_status"], "DEGRADED")

        # Always-On histogram denominator floor
        hist = {"type": "kernel_histogram", "layers": {"L4.5_SOCKET": {"count": 100, "p50_us": 50.0, "p95_us": 200.0, "p99_us": 8000.0, "max_us": 8000.0}}}
        snap = build_slo_snapshot(degraded_records, profile_name="spring-postgres", kernel_histogram=hist)
        self.assertEqual(snap["rates"]["counts"]["observed_requests"], 100)
        self.assertEqual(snap["rates"]["r_net_pct"], 2.0)
        self.assertEqual(snap["rates"]["r_tail_pct"], 2.0)
        self.assertEqual(snap["profile"]["target_repo"], "react-next-spring-postgresql-terraform-aws")
        self.assertFalse(snap["non_invasive_boundary"]["modifies_target_repo"])

        # CLI end-to-end test
        with tempfile.TemporaryDirectory() as tmp_dir:
            in_jsonl = Path(tmp_dir) / "sample.jsonl"
            out_json = Path(tmp_dir) / "snapshot.json"
            in_jsonl.write_text(
                "\n".join(json.dumps(row) for row in degraded_records) + "\n",
                encoding="utf-8",
            )
            rc = run_snapshot_cli([
                "--input", str(in_jsonl),
                "--profile", "spring-postgres",
                "--tau5-us", "5000",
                "--tau6-us", "2000",
                "--out", str(out_json),
            ])
            self.assertEqual(rc, 0)
            loaded = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(loaded["kind"], "kray_slo_snapshot")
            self.assertEqual(loaded["rates"]["r_net_pct"], 50.0)


@unittest.skipUnless(SIM_LIB_PATH.is_file(), "libtracer_kernel_sim not built")
class TestPhase1Tier1KernelSim(unittest.TestCase):
    """Tier 1 tests executing compiled production progs/tracer_kernel.c & daemon/daemon_perfmap.h."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.lib = _load_sim_lib()

    def setUp(self) -> None:
        self.lib.sim_reset_all()

    def test_t1_01_mn_two_socket_interleaving_zero_bleed(self) -> None:
        self.lib.sim_configure_runtime(2000, 8080, 1, 1)
        req_a, req_b = ctypes.c_uint64(0), ctypes.c_uint64(0)
        eg_a, eg_b = ctypes.c_uint64(0), ctypes.c_uint64(0)
        rc = self.lib.sim_run_mn_interleaved_scenario(
            2000, 500, 50001, 50002, 8080,
            ctypes.byref(req_a), ctypes.byref(req_b),
            ctypes.byref(eg_a), ctypes.byref(eg_b),
        )
        self.assertEqual(rc, 0)
        self.assertNotEqual(req_a.value, 0)
        self.assertNotEqual(req_b.value, 0)
        self.assertNotEqual(req_a.value, req_b.value)
        self.assertEqual(eg_a.value, req_a.value)
        self.assertEqual(eg_b.value, req_b.value)

        meta_a, meta_b = KrayAsyncMeta(), KrayAsyncMeta()
        self.assertEqual(self.lib.sim_get_async_meta(req_a.value, ctypes.byref(meta_a)), 1)
        self.assertEqual(self.lib.sim_get_async_meta(req_b.value, ctypes.byref(meta_b)), 1)
        self.assertEqual(meta_a.attribution_mode, 1)
        self.assertEqual(meta_b.attribution_mode, 1)
        self.assertEqual(meta_a.inflight_socks, 2)
        self.assertEqual(meta_b.inflight_socks, 2)
        self.assertEqual(self.lib.sim_get_tid_inflight_count(500), 0)

    def test_t1_02_sequential_and_abrupt_tcp_close_zero_leak(self) -> None:
        self.lib.sim_configure_runtime(2001, 8080, 1, 1)
        req_a, req_b, req_c = ctypes.c_uint64(0), ctypes.c_uint64(0), ctypes.c_uint64(0)
        final_cnt = ctypes.c_uint32(99)
        self.lib.sim_run_seq_and_rst_scenario(
            2001, 501, 8080,
            ctypes.byref(req_a), ctypes.byref(req_b), ctypes.byref(req_c),
            ctypes.byref(final_cnt),
        )
        meta_a, meta_b, meta_c = KrayAsyncMeta(), KrayAsyncMeta(), KrayAsyncMeta()
        self.assertEqual(self.lib.sim_get_async_meta(req_a.value, ctypes.byref(meta_a)), 1)
        self.assertEqual(self.lib.sim_get_async_meta(req_b.value, ctypes.byref(meta_b)), 1)
        self.assertEqual(self.lib.sim_get_async_meta(req_c.value, ctypes.byref(meta_c)), 1)
        self.assertEqual(meta_a.attribution_mode, 0)
        self.assertEqual(meta_a.inflight_socks, 1)
        self.assertEqual(meta_b.attribution_mode, 1)
        self.assertEqual(meta_c.attribution_mode, 0)
        self.assertEqual(meta_c.inflight_socks, 1)
        self.assertEqual(final_cnt.value, 0)

    def test_t1_03_tail_only_user_stack_and_production_c_perfmap(self) -> None:
        self.lib.sim_configure_runtime(2002, 8080, 1, 1)
        self.lib.sim_configure_always_on(1, 10_000_000, 0x0E)
        fake_ips = (ctypes.c_uint64 * 2)(0x7F100010, 0x7F100210)
        self.lib.sim_set_fake_user_stack(fake_ips, 2)

        last_fast, slow_req = ctypes.c_uint64(0), ctypes.c_uint64(0)
        self.lib.sim_run_tail_stack_scenario(
            2002, 502, 8080, 40, 25_000_000,
            ctypes.byref(last_fast), ctypes.byref(slow_req),
        )
        fast_meta, slow_meta = KrayAsyncMeta(), KrayAsyncMeta()
        self.assertEqual(self.lib.sim_get_async_meta(last_fast.value, ctypes.byref(fast_meta)), 1)
        self.assertEqual(fast_meta.user_stack_id, -1)

        self.assertEqual(self.lib.sim_get_async_meta(slow_req.value, ctypes.byref(slow_meta)), 1)
        self.assertGreaterEqual(slow_meta.user_stack_id, 0)
        self.assertEqual(slow_meta.stack_pid, 2002)
        self.assertEqual(slow_meta.stack_tid, 502)

        out_ips = (ctypes.c_uint64 * 8)()
        depth = self.lib.sim_get_user_stack(slow_meta.user_stack_id, out_ips, 8)
        self.assertEqual(depth, 2)
        self.assertEqual(out_ips[0], 0x7F100010)
        self.assertEqual(out_ips[1], 0x7F100210)

        # Exercise production C daemon/daemon_perfmap.h directly
        with tempfile.TemporaryDirectory() as tmp_dir:
            perf_file = Path(tmp_dir) / "perf-2002.map"
            perf_file.write_bytes(
                b"7f100000 100 \x1b[31mpy::slow_handler\x1b[0m\n"
                b"7f100200 100 main_loop\n"
            )
            out_buf = ctypes.create_string_buffer(128)
            uid = os.geteuid()
            found = self.lib.sim_perfmap_test_lookup(
                str(perf_file).encode(), uid, 0, out_ips[0], out_buf, len(out_buf),
            )
            self.assertEqual(found, 1)
            self.assertEqual(out_buf.value.decode(), "py::slow_handler")

            # CWE-59 symlink rejection in C parser
            sym_link = Path(tmp_dir) / "perf-evil.map"
            os.symlink(perf_file, sym_link)
            self.assertEqual(
                self.lib.sim_perfmap_test_lookup(str(sym_link).encode(), uid, 0, out_ips[0], out_buf, len(out_buf)),
                -1,
            )

            # C NSpid parser check
            ns_pid = ctypes.c_uint32(0)
            self.assertEqual(
                self.lib.sim_perfmap_parse_nspid(b"Pid:\t48291\nNSpid:\t48291\t1\n", ctypes.byref(ns_pid)),
                1,
            )
            self.assertEqual(ns_pid.value, 1)

    def test_t1_04_additive_jsonl_roundtrip_backward_compat(self) -> None:
        sample_jsonl = "\n".join([
            json.dumps({
                "req_id": "0xabc", "ts": 1000, "duration_ns": 25_000_000,
                "layer": 3, "layer_type": 3, "osi": 5, "call_depth": 5, "is_ret": 0,
                "pid": 100, "tid": 100, "parent_tid": 0,
                "src_ip": "127.0.0.1", "dst_ip": "127.0.0.1", "src_port": 51000, "dst_port": 8080,
                "payload_bytes": 64, "proto": "TCP", "ip": "0x40", "flags": 0, "drops": 0,
                "attribution_mode": "MULTIPLEXED_TID", "inflight_socks": 4,
                "user_stack_trigger_layer": "L4.5", "user_stack_trigger_us": 25000,
                "user_stack": [{"ip": "0x7f100010", "symbol": "py::slow_handler", "source": "perf_map"}],
            }),
            json.dumps({
                "req_id": "0xdef", "ts": 2000, "duration_ns": 100_000,
                "layer": 3, "layer_type": 3, "osi": 5, "call_depth": 5, "is_ret": 0,
                "pid": 100, "tid": 101, "parent_tid": 0,
                "src_ip": "127.0.0.1", "dst_ip": "127.0.0.1", "src_port": 51001, "dst_port": 8080,
                "payload_bytes": 64, "proto": "TCP", "ip": "0x40", "flags": 0, "drops": 0,
            }),
        ])
        raw_records, events, malformed, _ = parse_live_jsonl_stream(sample_jsonl)
        self.assertEqual(malformed, 0)
        self.assertEqual(len(events), 2)

        async_summary = build_observed_network_summary(0xABC, [events[0]], raw_records)
        self.assertEqual(async_summary["attribution_mode"], "MULTIPLEXED_TID")
        self.assertEqual(async_summary["inflight_socks"], 4)
        self.assertEqual(async_summary["user_stack"][0]["symbol"], "py::slow_handler")

        legacy_summary = build_observed_network_summary(0xDEF, [events[1]], raw_records)
        self.assertNotIn("attribution_mode", legacy_summary)
        self.assertNotIn("user_stack", legacy_summary)

        snap = build_slo_snapshot_from_jsonl(sample_jsonl)
        self.assertEqual(snap["rates"]["counts"]["observed_requests"], 2)
        self.assertEqual(snap["rates"]["r_tail_pct"], 50.0)

    def test_t1_05_stack_capture_eexist_error_records_minus_one(self) -> None:
        self.lib.sim_configure_runtime(2003, 8080, 1, 1)
        self.lib.sim_configure_always_on(1, 10_000_000, 0x0E)
        self.lib.sim_set_fake_stackid_error(-17)  # -EEXIST

        last_fast, slow_req = ctypes.c_uint64(0), ctypes.c_uint64(0)
        self.lib.sim_run_tail_stack_scenario(
            2003, 503, 8080, 0, 25_000_000,
            ctypes.byref(last_fast), ctypes.byref(slow_req),
        )
        slow_meta = KrayAsyncMeta()
        self.assertEqual(self.lib.sim_get_async_meta(slow_req.value, ctypes.byref(slow_meta)), 1)
        self.assertEqual(slow_meta.user_stack_id, -1)

        stats = KrayAlwaysOnStats()
        self.lib.sim_get_always_on_stats(ctypes.byref(stats))
        self.assertGreaterEqual(stats.stack_capture_errors, 1)

    def test_t1_06_eagain_split_send_and_keepalive_10x(self) -> None:
        self.lib.sim_configure_runtime(2004, 8080, 1, 1)
        after_eagain = ctypes.c_uint32(99)
        after_split = ctypes.c_uint32(99)
        ka_distinct = ctypes.c_uint32(0)
        ka_mux = ctypes.c_uint32(99)
        rc = self.lib.sim_run_eagain_split_keepalive_scenario(
            2004, 504, 8080,
            ctypes.byref(after_eagain), ctypes.byref(after_split),
            ctypes.byref(ka_distinct), ctypes.byref(ka_mux),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(after_eagain.value, 0)
        self.assertEqual(after_split.value, 0)
        self.assertEqual(ka_distinct.value, 10)
        self.assertEqual(ka_mux.value, 0)

    def test_t1_07_outbound_db_client_zero_false_multiplex(self) -> None:
        # Target port 0 (capture all ports) to rigorously test SOCK_ROLE_CLIENT guard
        self.lib.sim_configure_runtime(2005, 0, 1, 1)
        srv_req = ctypes.c_uint64(0)
        rc = self.lib.sim_run_outbound_db_client_scenario(
            2005, 505, 8080, 5432, ctypes.byref(srv_req),
        )
        self.assertEqual(rc, 0)
        self.assertNotEqual(srv_req.value, 0)
        meta = KrayAsyncMeta()
        self.assertEqual(self.lib.sim_get_async_meta(srv_req.value, ctypes.byref(meta)), 1)
        self.assertEqual(meta.attribution_mode, 0)
        self.assertEqual(meta.inflight_socks, 1)
        self.assertEqual(self.lib.sim_get_tid_inflight_count(505), 0)

    def test_t1_08_multi_pid_perfmap_lru_no_thrashing_and_eviction(self) -> None:
        """1-A: 16-slot multi-PID LRU cache avoids reload thrashing on alternating PIDs and bounds memory."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            map_a = Path(tmp_dir) / "perf-1001.map"
            map_b = Path(tmp_dir) / "perf-1002.map"
            map_a.write_bytes(b"7f200000 100 service_a::handle_order\n")
            map_b.write_bytes(b"7f300000 100 service_b::encode_reply\n")

            sym_a = ctypes.create_string_buffer(128)
            sym_b = ctypes.create_string_buffer(128)
            reloads = ctypes.c_uint64(0)
            hits = ctypes.c_uint64(0)
            evictions = ctypes.c_uint64(0)
            uid = os.geteuid()

            ok = self.lib.sim_perfmap_lru_alternating_test(
                str(map_a).encode(), str(map_b).encode(), uid,
                0x7F200020, 0x7F300040,
                sym_a, sym_b, len(sym_a),
                ctypes.byref(reloads), ctypes.byref(hits), ctypes.byref(evictions),
            )
            self.assertEqual(ok, 1)
            self.assertEqual(sym_a.value.decode(), "service_a::handle_order")
            self.assertEqual(sym_b.value.decode(), "service_b::encode_reply")
            self.assertEqual(reloads.value, 2)
            self.assertEqual(hits.value, 18)
            self.assertEqual(evictions.value, 0)

            ev_reloads = ctypes.c_uint64(0)
            ev_count = ctypes.c_uint64(0)
            ev_ok = self.lib.sim_perfmap_lru_eviction_test(
                str(map_a).encode(), uid, 0x7F200020, 20,
                ctypes.byref(ev_reloads), ctypes.byref(ev_count),
            )
            self.assertEqual(ev_ok, 1)
            self.assertEqual(ev_reloads.value, 20)
            self.assertEqual(ev_count.value, 4)

    def test_t1_09_dual_ringbuf_events_and_pkt_events_isolation(self) -> None:
        """Option 2: 64B telemetry lands in events (4 MiB) and 200B packets land strictly in pkt_events (1 MiB)."""
        self.assertEqual(self.lib.sim_get_ringbuf_default_bytes(), 4 * 1024 * 1024)
        self.assertEqual(self.lib.sim_get_pkt_ringbuf_default_bytes(), 1 * 1024 * 1024)

        self.lib.sim_configure_runtime(2006, 8080, 1, 1)
        self.lib.sim_set_packet_capture(1)
        rc = self.lib.sim_tcp_v4_ingress_pipeline(
            0x0100007F, 0x0100007F, 55001, 8080, 5, 64, 0, 1, 1, 0, 1, 0, 1, 1,
        )
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(self.lib.sim_pending_events_count(), 3)
        self.assertGreaterEqual(self.lib.sim_pending_pkt_samples_count(), 1)
        self.assertEqual(self.lib.sim_events_ringbuf_pkt_leak_count(), 0)
        self.assertEqual(self.lib.sim_pkt_ringbuf_telemetry_leak_count(), 0)

    def test_t1_10_daemon_multi_tu_zero_mutable_globals_contract(self) -> None:
        """1-B & 2: daemon/ has zero mutable static globals and zero size-based ringbuf demux."""
        daemon_dir = REPO_ROOT / "daemon"
        c_files = sorted(daemon_dir.glob("*.c"))
        self.assertGreaterEqual(len(c_files), 18)

        mutable_static_vars: list[str] = []
        for path in [*sorted(daemon_dir.glob("*.h")), *c_files]:
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.startswith("static "):
                    continue
                if "(" in line or line.startswith(("static const ", "static inline ")):
                    continue
                if line.rstrip().endswith(";"):
                    mutable_static_vars.append(f"{path.name}:{lineno}: {line}")
        self.assertEqual(mutable_static_vars, [])

        event_c = (daemon_dir / "daemon_fmt_event.c").read_text(encoding="utf-8")
        self.assertNotIn("sizeof(struct kray_pkt_sample_t)", event_c)
        self.assertIn("handle_telemetry_event", event_c)

        daemon_main = (daemon_dir / "tracer_daemon.c").read_text(encoding="utf-8")
        self.assertIn("ring_buffer__new(", daemon_main)
        self.assertIn("ring_buffer__add(", daemon_main)
        self.assertIn("volatile sig_atomic_t g_kray_exiting = 0;", daemon_main)


if __name__ == "__main__":
    unittest.main()
