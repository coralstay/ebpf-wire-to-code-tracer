#!/usr/bin/env python3
# ---
# title: test_property_and_regression
# description: 프로토콜 디섹터·SLA 벤치마크·CLI 제어평면·C 시뮬레이터의 프로퍼티 기반 및 회귀·멱등성 테스트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 테스트는 고정 샘플 위주여서 임의 바이트·경계값·반복 실행 시 숨어 있던
#   파서 크래시(HTTP/2 짧은 DATA, PostgreSQL StartupMessage 도달 불가), 0-CPU 나눗셈,
#   빈 파일 IndexError, 잘못된 CLI 인자 미검증, 멱등성 회귀를 자동으로 잡지 못했다.
# [동작] 입력: Hypothesis 전략(활성 시) 또는 시드 고정 stdlib 생성기(100회+)와
#   격리 임시 디렉터리 → 처리: 디섹터 30종, SLA 퍼센타일·델타·ABABAB·렌더러,
#   krayctl·remote_target·tracer_agent·libtracer_kernel_sim 2회 연속 호출 검증 →
#   출력: unittest 및 pytest(Hypothesis) 양쪽 통과 여부.
# [확인] python3 -m unittest test_property_and_regression.py 및
#   Hypothesis 포함 pytest 실행으로 전체 불변식·회귀·멱등성 통과 확인(2026-12-11).
# [한계] macOS 샌드박스 및 비리눅스 환경에서는 실제 커널 eBPF 부착, 원격 SSH VM,
#   루프백 connect()가 필요한 라이브 소켓 경로는 로컬 단위·시뮬레이터 경로로 대체 검증한다.

"""Property-based, regression, and idempotency tests for eBPF-WireToCode-Tracer."""

from __future__ import annotations

import contextlib
import ctypes
import io
import json
import os
import random
import statistics
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False
    given = None
    settings = None
    st = None

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import kray.proto as kpd
import kray.sla as ksb
from kray import (
    host_ops,
    remote_target,
)
from tests import _agent_compat as tracer_agent

KRAYCTL_PATH = ROOT_DIR / "bin" / "kray"
REAL_SLA_JSON = ROOT_DIR / "docs" / "audit_and_verification" / "bpf_sla_benchmark_report.json"

ALL_DIRECT_DISSECTORS: dict[str, Any] = {
    "http1": kpd.dissect_http1,
    "http2": kpd.dissect_http2,
    "tls": kpd.dissect_tls,
    "websocket": kpd.dissect_websocket,
    "dns": kpd.dissect_dns,
    "redis": kpd.dissect_redis,
    "mysql": kpd.dissect_mysql,
    "postgres": kpd.dissect_postgres,
    "kafka": kpd.dissect_kafka,
    "mqtt": kpd.dissect_mqtt,
    "ssh": kpd.dissect_ssh,
    "ntp": kpd.dissect_ntp,
    "icmp": kpd.dissect_icmp,
    "arp": kpd.dissect_arp,
    "unix": kpd.dissect_unix,
    "wifi": kpd.dissect_wifi,
    "bluetooth": kpd.dissect_bluetooth,
    "nfs": kpd.dissect_nfs,
    "smb": kpd.dissect_smb,
    "ftp": kpd.dissect_ftp,
    "iscsi": kpd.dissect_iscsi,
    "vlan": kpd.dissect_vlan,
    "memcached": kpd.dissect_memcached,
    "802.3": kpd.dissect_eth_8023,
    "802.1ad": kpd.dissect_qinq_8021ad,
    "ipv4": kpd.dissect_ipv4,
    "ipv6": kpd.dissect_ipv6,
    "tcp": kpd.dissect_tcp_segment,
    "udp": kpd.dissect_udp_datagram,
    "stack": kpd.dissect_full_stack,
}

PBT_ITERATIONS = 100


def _pbt_settings() -> Any:
    """Return Hypothesis settings with database disabled to avoid untracked .hypothesis files."""
    return settings(max_examples=PBT_ITERATIONS, deadline=None, database=None)


def _run_subprocess_twice(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str]]:
    """Run an identical command twice consecutively and return both CompletedProcess results."""
    r1 = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        env=env,
        input=stdin_text,
        check=False,
    )
    r2 = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        env=env,
        input=stdin_text,
        check=False,
    )
    return r1, r2


def _build_http2_frame(
    *,
    with_preface: bool,
    stream_id: int,
    hdr_payload: bytes,
    data_payload: bytes,
    declared_data_len: int,
    trailing: bytes,
) -> bytes:
    """Construct synthetic HTTP/2 HEADERS + DATA byte streams including short/mismatched DATA lengths."""
    buf = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" if with_preface else b""
    hlen = len(hdr_payload) & 0xFFFFFF
    sid = stream_id & 0x7FFFFFFF
    hdr_header = bytes([(hlen >> 16) & 0xFF, (hlen >> 8) & 0xFF, hlen & 0xFF, 1, 4]) + struct.pack("!I", sid)
    dlen = declared_data_len & 0xFFFFFF
    data_header = bytes([(dlen >> 16) & 0xFF, (dlen >> 8) & 0xFF, dlen & 0xFF, 0, 1]) + struct.pack("!I", sid)
    return buf + hdr_header + hdr_payload + data_header + data_payload + trailing


def _build_tls_client_hello(sni_host: bytes, declared_ext_len: int, trailing: bytes) -> bytes:
    """Construct a synthetic TLS 1.3 ClientHello with configurable SNI extension length."""
    sni_list = b"\x00" + struct.pack("!H", len(sni_host)) + sni_host
    sni_body = struct.pack("!H", len(sni_list)) + sni_list
    ext_len = declared_ext_len & 0xFFFF
    sni_ext = struct.pack("!HH", 0x0000, ext_len) + sni_body
    sup_ver_ext = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
    exts = sni_ext + sup_ver_ext
    hs_body = (
        struct.pack("!H", 0x0303)
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", 2)
        + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs_hdr = b"\x01" + struct.pack("!I", len(hs_body))[1:]
    rec_hdr = struct.pack("!BHH", 22, 0x0303, len(hs_hdr) + len(hs_body))
    return rec_hdr + hs_hdr + hs_body + trailing


def _build_minimal_sla_report(*, empty_p2_runs: bool = False) -> dict[str, Any]:
    """Build a minimal valid SLA report schema for render_markdown_scorecard boundary testing."""
    return {
        "schema_version": "1.0",
        "draft": "DRAFT-2",
        "environment": {
            "timestamp_utc": "2026-12-11T00:00:00Z",
            "kernel_release": "5.14.0-687.10.1.el9_8.0.1.aarch64",
            "arch": "aarch64",
            "ncpus": 4,
            "mem_total_gib": 4.0,
            "bpftool_version": "bpftool v7.4.0",
            "libbpf_version": "libbpf v1.4",
            "veristat_available": False,
            "clang_version": "clang version 19.1.7",
            "python_version": "3.14.0",
            "bpf_jit_enable": 1,
        },
        "sysctl_guard": {
            "pre_run_bpf_stats_enabled": 0,
            "post_run_bpf_stats_enabled": 0,
            "restored_to_zero": True,
        },
        "pillar1_bpf_profiling": {
            "target": "mock_server --fast-storage",
            "load_summary": {"achieved_rps": 150.0, "total_ok": 750},
            "ringbuf_drops": 0,
            "prog_stats": {
                "wall_sec": 5.0,
                "total_progs": 1,
                "active_progs": 1,
                "total_bpf_cpu_pct_all_cores": 0.42,
                "total_bpf_cpu_pct_single_core": 1.68,
                "total_bytes_xlated": 1600,
                "total_xlated_insns": 200,
                "total_bytes_jited": 1200,
                "total_prog_bytes_memlock": 4096,
                "programs": [
                    {
                        "name": "xdp_ingress_filter",
                        "type": "xdp",
                        "delta_run_cnt": 100,
                        "delta_run_time_ns": 50000,
                        "avg_run_ns": 500.0,
                        "cpu_pct_all_cores": 0.0002,
                        "cpu_pct_single_core": 0.001,
                        "xlated_insns": 200,
                        "bytes_jited": 1200,
                    },
                ],
            },
            "maps": [
                {
                    "id": 1,
                    "name": "__bpf_rb_events",
                    "type": "ringbuf",
                    "max_entries": 4194304,
                    "bytes_memlock": 4202496,
                },
            ],
            "map_count": 1,
            "total_map_bytes_memlock": 4202496,
            "total_bpf_bytes_memlock": 4206592,
            "total_bpf_memlock_mib": 4.01,
            "ringbuf": {"name": "__bpf_rb_events", "max_entries_bytes": 4194304, "bytes_memlock": 4202496},
            "daemon_mem": {"vm_rss_kb": 12288, "vm_size_kb": 65536, "vm_hwm_kb": 12288},
        },
        "pillar2_kretprobe_nmissed": {
            "pre_fix_observed_baseline": {
                "concurrent_blocking_sockets": 64,
                "default_maxactive": 10,
                "kprobe__tcp_recvmsg_delta": 128,
                "kretprobe__tcp_recvmsg_delta": 74,
                "silent_missed_returns": 54,
            },
            "post_fix_runs": []
            if empty_p2_runs
            else [
                {
                    "concurrent_blocking_sockets": 64,
                    "handled": 64,
                    "configured_maxactive": 2048,
                    "total_delta_nmissed": 0,
                    "bpftool_crosscheck": {
                        "kprobe__tcp_recvmsg_delta": 128,
                        "kretprobe__tcp_recvmsg_delta": 128,
                        "tcp_recvmsg_entry_ret_diff": 0,
                        "kprobe__tcp_sendmsg_delta": 64,
                        "kretprobe__tcp_sendmsg_delta": 64,
                        "tcp_sendmsg_entry_ret_diff": 0,
                    },
                    "leftover_kprobe_events_after_exit": 0,
                },
            ],
            "all_zero_nmissed": True,
        },
        "pillar3_openloop_sla": {
            "sweep_tiers": [
                {
                    "target_rps": 1000,
                    "achieved_rps": 1000.0,
                    "intended_p50_ms": 0.25,
                    "intended_p99_ms": 0.85,
                    "intended_p999_ms": 1.25,
                    "rfc5481_pdv_p99_ms": 0.70,
                    "bpf_cpu_pct_all_cores": 1.10,
                    "bpf_cpu_pct_single_core": 4.40,
                    "ringbuf_drops": 0,
                    "daemon_vm_rss_kb": 12288,
                },
            ],
            "max_zero_drop_rps": 1000,
            "rated_sla_rps": 1000,
            "ababab_rounds": [
                {
                    "round": 1,
                    "mode": "OFF",
                    "total_ok": 1000,
                    "achieved_rps": 1000.0,
                    "intended_p50_ms": 0.20,
                    "intended_p95_ms": 0.50,
                    "intended_p99_ms": 0.70,
                    "intended_p999_ms": 1.00,
                    "service_p50_ms": 0.18,
                    "service_p99_ms": 0.65,
                    "service_p999_ms": 0.90,
                    "rfc5481_pdv_p50_ms": 0.10,
                    "rfc5481_pdv_p99_ms": 0.60,
                    "rfc5481_pdv_p999_ms": 0.90,
                    "rfc8239_ipdv_mean_ms": 0.05,
                    "rfc8239_ipdv_p99_ms": 0.30,
                    "bpf_cpu_pct_all_cores": 0.0,
                    "bpf_cpu_pct_single_core": 0.0,
                    "ringbuf_drops": 0,
                },
                {
                    "round": 2,
                    "mode": "ON",
                    "total_ok": 1000,
                    "achieved_rps": 1000.0,
                    "intended_p50_ms": 0.22,
                    "intended_p95_ms": 0.55,
                    "intended_p99_ms": 0.75,
                    "intended_p999_ms": 1.10,
                    "service_p50_ms": 0.20,
                    "service_p99_ms": 0.70,
                    "service_p999_ms": 1.00,
                    "rfc5481_pdv_p50_ms": 0.11,
                    "rfc5481_pdv_p99_ms": 0.64,
                    "rfc5481_pdv_p999_ms": 0.98,
                    "rfc8239_ipdv_mean_ms": 0.06,
                    "rfc8239_ipdv_p99_ms": 0.34,
                    "bpf_cpu_pct_all_cores": 1.15,
                    "bpf_cpu_pct_single_core": 4.60,
                    "ringbuf_drops": 0,
                },
            ],
            "ababab_summary": ksb.summarize_ababab_rounds(
                [
                    {
                        "round": 1,
                        "mode": "OFF",
                        "total_ok": 1000,
                        "intended_p50_ms": 0.20,
                        "intended_p95_ms": 0.50,
                        "intended_p99_ms": 0.70,
                        "intended_p999_ms": 1.00,
                        "service_p50_ms": 0.18,
                        "service_p99_ms": 0.65,
                        "service_p999_ms": 0.90,
                        "rfc5481_pdv_p50_ms": 0.10,
                        "rfc5481_pdv_p99_ms": 0.60,
                        "rfc5481_pdv_p999_ms": 0.90,
                        "rfc8239_ipdv_mean_ms": 0.05,
                        "rfc8239_ipdv_p99_ms": 0.30,
                        "bpf_cpu_pct_all_cores": 0.0,
                        "bpf_cpu_pct_single_core": 0.0,
                        "ringbuf_drops": 0,
                    },
                    {
                        "round": 2,
                        "mode": "ON",
                        "total_ok": 1000,
                        "intended_p50_ms": 0.22,
                        "intended_p95_ms": 0.55,
                        "intended_p99_ms": 0.75,
                        "intended_p999_ms": 1.10,
                        "service_p50_ms": 0.20,
                        "service_p99_ms": 0.70,
                        "service_p999_ms": 1.00,
                        "rfc5481_pdv_p50_ms": 0.11,
                        "rfc5481_pdv_p99_ms": 0.64,
                        "rfc5481_pdv_p999_ms": 0.98,
                        "rfc8239_ipdv_mean_ms": 0.06,
                        "rfc8239_ipdv_p99_ms": 0.34,
                        "bpf_cpu_pct_all_cores": 1.15,
                        "bpf_cpu_pct_single_core": 4.60,
                        "ringbuf_drops": 0,
                    },
                ],
            ),
            "rated_on_prog_snapshot": None,
        },
    }


class TestProtocolDissectorProperties(unittest.TestCase):
    """Property-based and regression tests for kray_proto_dissector.py."""

    def _assert_dissect_invariants(self, data: bytes, port_hint: int, proto_hint: str = "") -> None:
        detected_1 = kpd.detect_protocol(data, port_hint=port_hint)
        detected_2 = kpd.detect_protocol(data, port_hint=port_hint)
        self.assertIsInstance(detected_1, str)
        self.assertTrue(len(detected_1) > 0)
        self.assertEqual(detected_1, detected_2)

        f1 = kpd.dissect_frame(data, port_hint=port_hint, proto_hint=proto_hint)
        f2 = kpd.dissect_frame(data, port_hint=port_hint, proto_hint=proto_hint)
        self.assertEqual(f1.raw_data, data)
        self.assertGreaterEqual(len(f1.fields), 1)
        d1 = f1.to_dict()
        d2 = f2.to_dict()
        self.assertEqual(d1, d2)
        self.assertEqual(d1["byte_count"], len(data))
        json.dumps(d1)
        self.assertEqual(kpd.format_frame_tree(f1), kpd.format_frame_tree(f2))

    def test_pbt_arbitrary_bytes_no_crash_and_idempotent(self) -> None:
        """PBT-01: Arbitrary byte streams and port hints never crash and dissect deterministically."""
        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                data=st.binary(min_size=0, max_size=256),
                port_hint=st.one_of(
                    st.integers(min_value=-10, max_value=70000),
                    st.sampled_from([0, 21, 22, 53, 80, 123, 443, 445, 1883, 2049, 3260, 3306, 5432, 6379, 8080, 9092, 50051]),
                ),
            )
            def _check(data: bytes, port_hint: int) -> None:
                self._assert_dissect_invariants(data, port_hint)

            _check()
        else:
            rng = random.Random(20261211)
            ports = [-1, 0, 21, 22, 53, 80, 123, 443, 445, 1883, 2049, 3260, 3306, 5432, 6379, 8080, 9092, 50051, 70000]
            for i in range(PBT_ITERATIONS):
                size = 0 if i == 0 else rng.randint(1, 256)
                data = rng.randbytes(size)
                self._assert_dissect_invariants(data, rng.choice(ports))

    def test_pbt_all_30_direct_dissectors_no_crash_and_deterministic(self) -> None:
        """PBT-02: Every individual dissect_* function is crash-free and deterministic on arbitrary bytes."""
        proto_keys = sorted(ALL_DIRECT_DISSECTORS.keys())

        def _check_one(proto_key: str, data: bytes) -> None:
            fn = ALL_DIRECT_DISSECTORS[proto_key]
            f1 = fn(data)
            f2 = fn(data)
            self.assertEqual(f1.raw_data, data)
            self.assertEqual(f1.to_dict(), f2.to_dict())

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                proto_key=st.sampled_from(proto_keys),
                data=st.binary(min_size=0, max_size=200),
            )
            def _check(proto_key: str, data: bytes) -> None:
                _check_one(proto_key, data)

            _check()
        else:
            rng = random.Random(20261212)
            for i in range(PBT_ITERATIONS):
                key = proto_keys[i % len(proto_keys)]
                _check_one(key, rng.randbytes(rng.randint(0, 200)))

    def test_pbt_http1_framing_detection_and_determinism(self) -> None:
        """PBT-03: Valid HTTP/1.1 requests and responses auto-detect as http1 and parse idempotently."""
        methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"]

        def _check_http(method: str, path_seg: str, body: str) -> None:
            raw = f"{method} /{path_seg} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Test: 1\r\n\r\n{body}".encode("latin1")
            self.assertEqual(kpd.detect_protocol(raw, port_hint=8080), "http1")
            f1 = kpd.dissect_frame(raw, port_hint=8080)
            f2 = kpd.dissect_frame(raw, port_hint=8080)
            self.assertEqual(f1.proto_id, "http1")
            self.assertIn(method, f1.summary)
            self.assertEqual(f1.to_dict(), f2.to_dict())

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                method=st.sampled_from(methods),
                path_seg=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-/?=&", min_size=1, max_size=40),
                body=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 {}:\"", min_size=0, max_size=60),
            )
            def _check(method: str, path_seg: str, body: str) -> None:
                _check_http(method, path_seg, body)

            _check()
        else:
            rng = random.Random(20261213)
            chars = "abcdefghijklmnopqrstuvwxyz0123456789_-/"
            for _ in range(PBT_ITERATIONS):
                seg = "".join(rng.choice(chars) for _ in range(rng.randint(1, 30)))
                body = "".join(rng.choice(chars) for _ in range(rng.randint(0, 40)))
                _check_http(rng.choice(methods), seg, body)

    def test_pbt_http2_grpc_framing_including_short_data_frames(self) -> None:
        """PBT-04: HTTP/2 + gRPC framing never crashes even when DATA frame length < 5 bytes."""

        def _check_h2(
            with_preface: bool,
            stream_id: int,
            hdr_payload: bytes,
            data_payload: bytes,
            declared_data_len: int,
            trailing: bytes,
        ) -> None:
            raw = _build_http2_frame(
                with_preface=with_preface,
                stream_id=stream_id,
                hdr_payload=hdr_payload,
                data_payload=data_payload,
                declared_data_len=declared_data_len,
                trailing=trailing,
            )
            f1 = kpd.dissect_http2(raw)
            f2 = kpd.dissect_http2(raw)
            self.assertEqual(f1.to_dict(), f2.to_dict())
            self.assertEqual(f1.raw_data, raw)
            if with_preface:
                self.assertEqual(kpd.detect_protocol(raw, port_hint=50051), "http2")
            wrapped = kpd.dissect_frame(raw, port_hint=50051, proto_hint="http2")
            self.assertNotIn("CORRUPTED_FRAME", wrapped.summary)

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                with_preface=st.booleans(),
                stream_id=st.integers(min_value=0, max_value=0xFFFFFFFF),
                hdr_payload=st.binary(min_size=0, max_size=24),
                data_payload=st.binary(min_size=0, max_size=32),
                declared_data_len=st.integers(min_value=0, max_value=40),
                trailing=st.binary(min_size=0, max_size=16),
            )
            def _check(
                with_preface: bool,
                stream_id: int,
                hdr_payload: bytes,
                data_payload: bytes,
                declared_data_len: int,
                trailing: bytes,
            ) -> None:
                _check_h2(with_preface, stream_id, hdr_payload, data_payload, declared_data_len, trailing)

            _check()
        else:
            rng = random.Random(20261214)
            for i in range(PBT_ITERATIONS):
                dlen = i % 7 if i < 20 else rng.randint(0, 40)
                _check_h2(
                    bool(i % 2),
                    rng.randint(0, 0xFFFFFFFF),
                    rng.randbytes(rng.randint(0, 16)),
                    rng.randbytes(rng.randint(0, 24)),
                    dlen,
                    rng.randbytes(rng.randint(0, 16)),
                )

    def test_pbt_tls_record_and_client_hello_extensions(self) -> None:
        """PBT-05: TLS records and ClientHello extensions parse safely and clamp overlong extension lengths."""

        def _check_tls(host_bytes: bytes, declared_ext_len: int, trailing: bytes) -> None:
            raw = _build_tls_client_hello(host_bytes, declared_ext_len, trailing)
            self.assertEqual(kpd.detect_protocol(raw, port_hint=443), "tls")
            f1 = kpd.dissect_tls(raw)
            f2 = kpd.dissect_tls(raw)
            self.assertEqual(f1.to_dict(), f2.to_dict())
            self.assertIn("TLS Handshake: ClientHello", f1.summary)

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                host=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789.-", min_size=1, max_size=32),
                declared_ext_len=st.integers(min_value=0, max_value=512),
                trailing=st.binary(min_size=0, max_size=24),
            )
            def _check(host: str, declared_ext_len: int, trailing: bytes) -> None:
                _check_tls(host.encode("ascii"), declared_ext_len, trailing)

            _check()
        else:
            rng = random.Random(20261215)
            for i in range(PBT_ITERATIONS):
                host = f"svc-{i}.kray.internal".encode("ascii")
                _check_tls(host, rng.randint(0, 512), rng.randbytes(rng.randint(0, 20)))

    def test_pbt_postgres_framing_including_startup_v3(self) -> None:
        """PBT-06: PostgreSQL StartupMessage (v3.0) and tagged messages dissect deterministically."""

        def _check_pg(is_startup: bool, payload: bytes) -> None:
            if is_startup:
                raw = struct.pack("!II", 8 + len(payload), 0x00030000) + payload
                f1 = kpd.dissect_postgres(raw)
                f2 = kpd.dissect_postgres(raw)
                self.assertEqual(f1.summary, "Postgres: StartupMessage (v3.0)")
                self.assertEqual(f1.to_dict(), f2.to_dict())
            else:
                query = payload + b"\x00"
                raw = b"Q" + struct.pack("!I", len(query) + 4) + query
                self.assertEqual(kpd.detect_protocol(raw, port_hint=5432), "postgres")
                f1 = kpd.dissect_postgres(raw)
                f2 = kpd.dissect_postgres(raw)
                self.assertIn("Postgres Query:", f1.summary)
                self.assertEqual(f1.to_dict(), f2.to_dict())

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                is_startup=st.booleans(),
                payload=st.binary(min_size=0, max_size=80),
            )
            def _check(is_startup: bool, payload: bytes) -> None:
                _check_pg(is_startup, payload)

            _check()
        else:
            rng = random.Random(20261216)
            for i in range(PBT_ITERATIONS):
                _check_pg(bool(i % 2), rng.randbytes(rng.randint(0, 64)))

    def test_pbt_redis_resp_framing_no_crash_and_deterministic(self) -> None:
        """PBT-07: Redis RESP arrays, bulk strings, simple replies, and malformed counts parse safely."""

        def _check_redis(tokens: list[str]) -> None:
            parts = [f"*{len(tokens)}\r\n".encode("ascii")]
            for tok in tokens:
                raw_t = tok.encode("latin1")
                parts.append(f"${len(raw_t)}\r\n".encode("ascii") + raw_t + b"\r\n")
            raw = b"".join(parts)
            self.assertEqual(kpd.detect_protocol(raw, port_hint=6379), "redis")
            f1 = kpd.dissect_redis(raw)
            f2 = kpd.dissect_redis(raw)
            self.assertEqual(f1.to_dict(), f2.to_dict())

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                tokens=st.lists(
                    st.text(alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:_-", min_size=1, max_size=24),
                    min_size=1,
                    max_size=6,
                ),
            )
            def _check(tokens: list[str]) -> None:
                _check_redis(tokens)

            _check()
        else:
            rng = random.Random(20261217)
            cmds = ["GET", "SET", "HGET", "LPUSH", "PUBLISH", "PING"]
            for i in range(PBT_ITERATIONS):
                toks = [rng.choice(cmds), f"key:{i}", f"val_{rng.randint(0, 9999)}"]
                _check_redis(toks)

    def test_reg_01_dissector_bug_fixes_and_cli_idempotency(self) -> None:
        """REG-01: Verify fixed HTTP/2 short DATA crash, Postgres StartupMessage, TLS clamp, and CLI 2x idempotency."""
        # 1. HTTP/2 empty DATA (dlen=0) and 3-byte DATA (dlen=3) with trailing bytes
        for dlen in (0, 1, 3, 4):
            raw = _build_http2_frame(
                with_preface=True,
                stream_id=1,
                hdr_payload=b"",
                data_payload=b"\xaa" * dlen,
                declared_data_len=dlen,
                trailing=b"\x00" * 8,
            )
            direct = kpd.dissect_http2(raw)
            self.assertEqual(direct.proto_id, "http2")
            wrapped = kpd.dissect_frame(raw, proto_hint="http2")
            self.assertNotIn("CORRUPTED_FRAME", wrapped.summary)

        # 2. PostgreSQL StartupMessage v3.0 (previously unreachable dead elif branch)
        pg_startup = struct.pack("!II", 23, 0x00030000) + b"user\x00postgres\x00\x00"
        pg_frame = kpd.dissect_postgres(pg_startup)
        self.assertEqual(pg_frame.summary, "Postgres: StartupMessage (v3.0)")
        self.assertTrue(any(f.name == "Protocol Version" for f in pg_frame.fields))

        # 3. TLS ClientHello extension over-read clamp: trailing secret bytes must not leak into SNI
        tls_raw = _build_tls_client_hello(b"ok.local", declared_ext_len=200, trailing=b"TRAILING_SECRET_BYTES")
        tls_frame = kpd.dissect_tls(tls_raw)
        sni_fields = [f for f in tls_frame.fields if "SNI" in f.name]
        self.assertEqual(len(sni_fields), 1)
        self.assertEqual(sni_fields[0].value, "ok.local")
        self.assertNotIn("545241494c494e47", sni_fields[0].hex_repr.lower())

        # 4. Malformed huge Redis array integer (>4300 digits) must not crash
        huge_redis = b"*" + (b"9" * 5000) + b"\r\n"
        r_frame = kpd.dissect_redis(huge_redis)
        self.assertEqual(r_frame.proto_id, "redis")

        # 5. CLI 2x consecutive idempotency
        for sub in (["list"], ["test"], ["inspect", "grpc"], ["inspect", "postgres"]):
            r1, r2 = _run_subprocess_twice([sys.executable, str(KRAYCTL_PATH), "proto", *sub])
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(r2.returncode, 0)
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertEqual(r1.stderr, r2.stderr)


class TestSlaBenchmarkPropertiesAndRegression(unittest.TestCase):
    """Property-based and regression tests for kray_sla_benchmark.py."""

    def test_pbt_percentile_monotonicity_permutation_and_rfc_jitter(self) -> None:
        """PBT-08: Percentiles satisfy min <= p50 <= p95 <= p99 <= p99.9 <= max and RFC 5481/8239 invariants."""

        def _check_samples(samples_ns: list[int], shift_ns: int) -> None:
            s1 = ksb.summarize_openloop_latencies_ns(samples_ns)
            s2 = ksb.summarize_openloop_latencies_ns(samples_ns)
            self.assertEqual(s1, s2)

            self.assertGreaterEqual(s1["intended_min_ms"], 0.0)
            self.assertLessEqual(s1["intended_min_ms"], s1["intended_p50_ms"])
            self.assertLessEqual(s1["intended_p50_ms"], s1["intended_p95_ms"])
            self.assertLessEqual(s1["intended_p95_ms"], s1["intended_p99_ms"])
            self.assertLessEqual(s1["intended_p99_ms"], s1["intended_p999_ms"])
            self.assertLessEqual(s1["intended_p999_ms"], s1["intended_max_ms"])
            self.assertLessEqual(s1["intended_min_ms"] - 1e-4, s1["intended_mean_ms"])
            self.assertLessEqual(s1["intended_mean_ms"], s1["intended_max_ms"] + 1e-4)

            # Permutation invariance of percentiles
            rev_p99 = ksb.compute_percentile_ms(list(reversed(samples_ns)), 99.0)
            self.assertEqual(ksb.compute_percentile_ms(samples_ns, 99.0), rev_p99)

            # RFC 5481 PDV ordering & shift invariance
            self.assertGreaterEqual(s1["rfc5481_pdv_p50_ms"], 0.0)
            self.assertLessEqual(s1["rfc5481_pdv_p50_ms"], s1["rfc5481_pdv_p99_ms"])
            self.assertLessEqual(s1["rfc5481_pdv_p99_ms"], s1["rfc5481_pdv_p999_ms"])
            self.assertLessEqual(s1["rfc5481_pdv_p999_ms"], s1["rfc5481_pdv_max_ms"])

            shifted = [v + shift_ns for v in samples_ns]
            s_shift = ksb.summarize_openloop_latencies_ns(shifted)
            self.assertAlmostEqual(s1["rfc5481_pdv_p99_ms"], s_shift["rfc5481_pdv_p99_ms"], places=3)
            self.assertAlmostEqual(s1["rfc8239_ipdv_p99_ms"], s_shift["rfc8239_ipdv_p99_ms"], places=3)
            self.assertGreaterEqual(s1["rfc8239_ipdv_mean_ms"], 0.0)
            self.assertGreaterEqual(s1["rfc8239_ipdv_p99_ms"], 0.0)

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                samples_ns=st.lists(st.integers(min_value=0, max_value=500_000_000), min_size=1, max_size=120),
                shift_ns=st.integers(min_value=0, max_value=10_000_000),
            )
            def _check(samples_ns: list[int], shift_ns: int) -> None:
                _check_samples(samples_ns, shift_ns)

            _check()
        else:
            rng = random.Random(20261218)
            for _ in range(PBT_ITERATIONS):
                n = rng.randint(1, 100)
                vals = [rng.randint(0, 500_000_000) for _ in range(n)]
                _check_samples(vals, rng.randint(0, 10_000_000))

    def test_pbt_compute_prog_deltas_non_negative_and_zero_ncpus_safe(self) -> None:
        """PBT-09: _compute_prog_deltas handles zero/negative wall_ns & ncpus, clamps counter wraps, and sorts deterministically."""

        def _check_deltas(
            entries: list[tuple[int, int, int, int]],
            wall_ns: int,
            ncpus: int,
        ) -> None:
            snap1: dict[int, dict[str, Any]] = {}
            snap2: dict[int, dict[str, Any]] = {}
            for idx, (c1, c2, t1, t2) in enumerate(entries, 1):
                snap1[idx] = {"id": idx, "name": f"prog_{idx}", "type": "kprobe", "run_cnt": c1, "run_time_ns": t1}
                snap2[idx] = {
                    "id": idx,
                    "name": f"prog_{idx}",
                    "type": "kprobe",
                    "run_cnt": c2,
                    "run_time_ns": t2,
                    "bytes_xlated": 64 * idx,
                    "bytes_jited": 48 * idx,
                    "bytes_memlock": 4096,
                }
            res1 = ksb._compute_prog_deltas(snap1, snap2, wall_ns, ncpus)
            res2 = ksb._compute_prog_deltas(snap1, snap2, wall_ns, ncpus)
            self.assertEqual(res1, res2)
            self.assertGreaterEqual(res1["sum_delta_run_cnt"], 0)
            self.assertGreaterEqual(res1["sum_delta_run_time_ns"], 0)
            self.assertGreaterEqual(res1["total_bpf_cpu_pct_all_cores"], 0.0)
            self.assertGreaterEqual(res1["total_bpf_cpu_pct_single_core"], 0.0)
            if wall_ns > 0 and ncpus >= 1:
                self.assertLessEqual(res1["total_bpf_cpu_pct_all_cores"], res1["total_bpf_cpu_pct_single_core"] + 1e-4)
            progs = res1["programs"]
            self.assertEqual(res1["sum_delta_run_cnt"], sum(p["delta_run_cnt"] for p in progs))
            self.assertEqual(res1["sum_delta_run_time_ns"], sum(p["delta_run_time_ns"] for p in progs))
            sort_keys = [(p["delta_run_time_ns"], p["delta_run_cnt"], p["bytes_xlated"]) for p in progs]
            self.assertEqual(sort_keys, sorted(sort_keys, reverse=True))

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                entries=st.lists(
                    st.tuples(
                        st.integers(min_value=0, max_value=100_000),
                        st.integers(min_value=0, max_value=100_000),
                        st.integers(min_value=0, max_value=1_000_000_000),
                        st.integers(min_value=0, max_value=1_000_000_000),
                    ),
                    min_size=0,
                    max_size=12,
                ),
                wall_ns=st.integers(min_value=-1000, max_value=10_000_000_000),
                ncpus=st.integers(min_value=-2, max_value=16),
            )
            def _check(entries: list[tuple[int, int, int, int]], wall_ns: int, ncpus: int) -> None:
                _check_deltas(entries, wall_ns, ncpus)

            _check()
        else:
            rng = random.Random(20261219)
            for i in range(PBT_ITERATIONS):
                ncpus = 0 if i == 0 else (-1 if i == 1 else rng.randint(1, 16))
                wall_ns = 0 if i == 2 else rng.randint(-10, 5_000_000_000)
                entries = [
                    (
                        rng.randint(0, 10000),
                        rng.randint(0, 10000),
                        rng.randint(0, 1_000_000),
                        rng.randint(0, 1_000_000),
                    )
                    for _ in range(rng.randint(0, 8))
                ]
                _check_deltas(entries, wall_ns, ncpus)

    def test_pbt_sla_tier_selection_and_ababab_summary_invariants(self) -> None:
        """PBT-10: SLA tier selection is permutation-invariant and ABABAB gates satisfy exact threshold semantics."""

        def _check_sla(tiers_spec: list[tuple[int, float, bool, float]], drops: list[int], cpus: list[float]) -> None:
            sweep = [
                {
                    "target_rps": rps,
                    "achieved_rps": rps * ratio,
                    "zero_drop": zd,
                    "bpf_cpu_pct_all_cores": cpu,
                }
                for rps, ratio, zd, cpu in tiers_spec
            ]
            mzd1, rated1 = ksb.select_sla_tiers(sweep, fallback_rps=500)
            mzd2, rated2 = ksb.select_sla_tiers(list(reversed(sweep)), fallback_rps=500)
            self.assertEqual((mzd1, rated1), (mzd2, rated2))
            if not sweep:
                expected_tiers = (500, 500)
            else:
                valid_tiers = [
                    t
                    for t in sweep
                    if t["target_rps"] > 0
                    and t["zero_drop"]
                    and t.get("dropped_samples", 0) == 0
                    and t["achieved_rps"] >= 0.95 * t["target_rps"]
                ]
                if not valid_tiers:
                    expected_tiers = (0, 0)
                else:
                    exp_mzd = max(t["target_rps"] for t in valid_tiers)
                    elig = [t for t in valid_tiers if t["bpf_cpu_pct_all_cores"] < 2.5]
                    if not elig:
                        elig = [t for t in valid_tiers if t["bpf_cpu_pct_all_cores"] < 3.0]
                    exp_rated = max(t["target_rps"] for t in elig) if elig else exp_mzd
                    expected_tiers = (exp_mzd, exp_rated)
            self.assertEqual((mzd1, rated1), expected_tiers)
            if valid_tiers if sweep else False:
                self.assertLessEqual(rated1, mzd1)

            self.assertEqual(len(drops), len(cpus))
            rounds: list[dict[str, Any]] = []
            for idx, (dr, cpu) in enumerate(zip(drops, cpus), 1):
                base = {
                    "round": idx,
                    "total_ok": 100,
                    "intended_p50_ms": 0.2,
                    "intended_p95_ms": 0.5,
                    "intended_p99_ms": 0.8,
                    "intended_p999_ms": 1.1,
                    "service_p50_ms": 0.15,
                    "service_p99_ms": 0.7,
                    "service_p999_ms": 1.0,
                    "rfc5481_pdv_p50_ms": 0.1,
                    "rfc5481_pdv_p99_ms": 0.6,
                    "rfc5481_pdv_p999_ms": 0.9,
                    "rfc8239_ipdv_mean_ms": 0.05,
                    "rfc8239_ipdv_p99_ms": 0.25,
                }
                rounds.append({**base, "mode": "OFF", "ringbuf_drops": 0, "bpf_cpu_pct_all_cores": 0.0, "bpf_cpu_pct_single_core": 0.0})
                rounds.append({**base, "mode": "ON", "intended_p99_ms": 1.0, "ringbuf_drops": dr, "bpf_cpu_pct_all_cores": cpu, "bpf_cpu_pct_single_core": cpu * 4.0})

            summary = ksb.summarize_ababab_rounds(rounds)
            self.assertEqual(summary, ksb.summarize_ababab_rounds(rounds))
            expected_cpu_mean = round(statistics.mean(cpus), 4)
            self.assertEqual(summary["on_bpf_cpu_pct_all_cores_mean"], expected_cpu_mean)
            self.assertEqual(summary["on_total_ringbuf_drops"], sum(drops))
            self.assertEqual(summary["sla_zero_drop"], sum(drops) == 0)
            self.assertEqual(summary["sla_bpf_cpu_under_3pct"], expected_cpu_mean < 3.0)
            # Identical OFF and ON p999 yield 0 delta; non-identical p99 (0.8 -> 1.0) yields +25.0%
            self.assertEqual(summary["deltas"]["intended_p999_ms"]["delta_median_ms"], 0.0)
            self.assertEqual(summary["deltas"]["intended_p999_ms"]["delta_mean_ms"], 0.0)
            self.assertEqual(summary["deltas"]["intended_p99_ms"]["delta_median_pct"], 25.0)
            self.assertEqual(summary["deltas"]["intended_p99_ms"]["delta_mean_pct"], 25.0)

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                tiers_spec=st.lists(
                    st.tuples(
                        st.integers(min_value=100, max_value=20000),
                        st.floats(min_value=0.5, max_value=1.05, allow_nan=False, allow_infinity=False),
                        st.booleans(),
                        st.floats(min_value=0.0, max_value=10.0, allow_nan=False, allow_infinity=False),
                    ),
                    min_size=0,
                    max_size=8,
                ),
                drops=st.lists(st.integers(min_value=0, max_value=50), min_size=1, max_size=4),
                cpus=st.lists(st.floats(min_value=0.0, max_value=8.0, allow_nan=False, allow_infinity=False), min_size=1, max_size=4),
            )
            def _check(
                tiers_spec: list[tuple[int, float, bool, float]],
                drops: list[int],
                cpus: list[float],
            ) -> None:
                n = min(len(drops), len(cpus))
                _check_sla(tiers_spec, drops[:n], cpus[:n])

            _check()
        else:
            rng = random.Random(20261220)
            for _ in range(PBT_ITERATIONS):
                tiers_spec = [
                    (rng.randint(100, 10000), rng.uniform(0.6, 1.02), bool(rng.randint(0, 1)), rng.uniform(0.0, 6.0))
                    for _ in range(rng.randint(0, 6))
                ]
                k = rng.randint(1, 3)
                _check_sla(
                    tiers_spec,
                    [rng.choice([0, 0, 1, 5]) for _ in range(k)],
                    [rng.uniform(0.0, 5.0) for _ in range(k)],
                )

    def test_reg_02_sla_cli_validation_boundaries_and_render_idempotency(self) -> None:
        """REG-02: Invalid SLA CLI flags/corrupt JSON exit 2 cleanly; --render-only is byte-identical across 2 runs."""
        from kray.sla import runner as sla_runner

        # Valid boundary values accepted directly in-process
        self.assertEqual(sla_runner.parse_args(["--conns", "1", "--sweep-sec", "0.01", "--ababab-sec", "0.01"]).conns, 1)
        self.assertEqual(sla_runner.parse_args(["--conns", "256"]).conns, 256)

        bad_arg_vectors = [
            ["--tiers", ""],
            ["--tiers", "0,1000"],
            ["--tiers", "-500"],
            ["--tiers", "abc"],
            ["--blocking-conns", ""],
            ["--blocking-conns", "0"],
            ["--conns", "0"],
            ["--conns", "257"],
            ["--sweep-sec", "0"],
            ["--sweep-sec", "-1.5"],
            ["--sweep-sec", "nan"],
            ["--ababab-sec", "0"],
            ["--ababab-sec", "-1"],
            ["--ababab-sec", "inf"],
        ]
        for argv in bad_arg_vectors:
            with self.subTest(argv=argv):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
                    sla_runner.parse_args(argv)
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("error:", err_buf.getvalue())
                self.assertIn(argv[0], err_buf.getvalue())

                r1, r2 = _run_subprocess_twice([sys.executable, str(KRAYCTL_PATH), "bench", *argv])
                self.assertEqual(r1.returncode, 2)
                self.assertEqual(r2.returncode, 2)
                self.assertEqual(r1.stderr, r2.stderr)
                self.assertIn("error:", r1.stderr)
                self.assertIn(argv[0], r1.stderr)
                self.assertNotIn("Local execution requires Linux", r1.stderr)

        # Missing & corrupt JSON in --render-only exit cleanly with code 2
        with tempfile.TemporaryDirectory(prefix="kray_sla_reg_") as td:
            uni_dir = Path(td) / "유니코드 공백 dir"
            uni_dir.mkdir(parents=True, exist_ok=True)
            missing_json = uni_dir / "missing.json"
            corrupt_json = uni_dir / "corrupt.json"
            corrupt_json.write_text("{not valid json", encoding="utf-8")
            md_path = uni_dir / "scorecard.md"

            for bad_json in (missing_json, corrupt_json):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(KRAYCTL_PATH),
                        "bench",
                        "--render-only",
                        "--json-out",
                        str(bad_json),
                        "--md-out",
                        str(md_path),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2)
                self.assertIn("Failed to render SLA scorecard", res.stderr)

            # Empty post_fix_runs renders safely without IndexError
            empty_p2_json = uni_dir / "empty_p2.json"
            empty_p2_json.write_text(json.dumps(_build_minimal_sla_report(empty_p2_runs=True)), encoding="utf-8")
            r_empty1, r_empty2 = _run_subprocess_twice(
                [
                    sys.executable,
                    str(KRAYCTL_PATH),
                    "bench",
                    "--render-only",
                    "--json-out",
                    str(empty_p2_json),
                    "--md-out",
                    str(md_path),
                ],
            )
            self.assertEqual(r_empty1.returncode, 0)
            self.assertEqual(r_empty2.returncode, 0)
            self.assertTrue(md_path.is_file())

            # Real report --render-only 2x idempotency (same output path & Unicode space path)
            if REAL_SLA_JSON.is_file():
                real_md = uni_dir / "real_scorecard.md"
                cmd = [
                    sys.executable,
                    str(KRAYCTL_PATH),
                    "bench",
                    "--render-only",
                    "--json-out",
                    str(REAL_SLA_JSON),
                    "--md-out",
                    str(real_md),
                ]
                res1 = subprocess.run(cmd, capture_output=True, text=True, check=False)
                bytes1 = real_md.read_bytes()
                res2 = subprocess.run(cmd, capture_output=True, text=True, check=False)
                bytes2 = real_md.read_bytes()
                self.assertEqual(res1.returncode, 0)
                self.assertEqual(res2.returncode, 0)
                self.assertEqual(bytes1, bytes2)
                self.assertGreater(len(bytes1), 1000)

        # Empty sample list and out-of-range percentile clamp
        self.assertEqual(ksb.compute_percentile_ms([], 50.0), 0.0)
        self.assertEqual(ksb.compute_percentile_ms([1_000_000], -10.0), 1.0)
        self.assertEqual(ksb.compute_percentile_ms([1_000_000], 150.0), 1.0)
        self.assertEqual(ksb.summarize_ababab_rounds([])["on_total_ringbuf_drops"], 0)
        self.assertEqual(ksb.select_sla_tiers([], fallback_rps=500), (500, 500))


class TestCliAndRuntimePropertiesAndRegression(unittest.TestCase):
    """Property-based and regression tests for krayctl, host_ops, remote_target, tracer_agent, and C sim."""

    def test_pbt_trace_and_remote_trace_cli_parsing(self) -> None:
        """PBT-11: parse_trace_cli_args & parse_remote_trace_args are deterministic, pure, and preserve flags."""

        def _check_cli(
            layer: str,
            port: int,
            ringbuf_mb: int,
            json_flag: bool,
            verbose_flag: bool,
            no_autostart: bool,
            proto: str,
            url: str,
        ) -> None:
            host_tokens = ["-L", layer, f"--port={port}", f"--ringbuf-mb={ringbuf_mb}", f"--url={url}"]
            if json_flag:
                host_tokens.append("--json")
            if verbose_flag:
                host_tokens.append("-v")
            snapshot = list(host_tokens)
            d1, u1, j1 = host_ops.parse_trace_cli_args(host_tokens)
            d2, u2, j2 = host_ops.parse_trace_cli_args(host_tokens)
            self.assertEqual(host_tokens, snapshot)
            self.assertEqual((d1, u1, j1), (d2, u2, j2))
            self.assertEqual(j1, json_flag)
            self.assertEqual(u1, url)
            expected_d1 = ["-L", layer, "-p", str(port), "--ringbuf-mb", str(ringbuf_mb)]
            if json_flag:
                expected_d1.append("--json")
            if verbose_flag:
                expected_d1.append("-v")
            self.assertEqual(d1, expected_d1)

            rem_tokens = ["--custom-url", url, f"--proto={proto}", *d1]
            if no_autostart:
                rem_tokens.append("--no-autostart")
            rem_snap = list(rem_tokens)
            r1 = remote_target.parse_remote_trace_args(rem_tokens, resolve_offset=False)
            r2 = remote_target.parse_remote_trace_args(rem_tokens, resolve_offset=False)
            self.assertEqual(rem_tokens, rem_snap)
            self.assertEqual(r1, r2)
            self.assertEqual(r1[0], expected_d1)
            self.assertEqual(r1[1], url)
            self.assertEqual(r1[2], json_flag)
            self.assertEqual(r1[3], no_autostart)
            self.assertEqual(r1[4], proto.lower())

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                layer=st.sampled_from(["2", "3", "4", "5", "6", "7", "l4", "tcp", "sched"]),
                port=st.integers(min_value=1, max_value=65535),
                ringbuf_mb=st.sampled_from([1, 2, 4, 8, 16, 64, 256]),
                json_flag=st.booleans(),
                verbose_flag=st.booleans(),
                no_autostart=st.booleans(),
                proto=st.sampled_from(["all", "tcp", "udp", "TCP", "UDP"]),
                url_seg=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=24),
            )
            def _check(
                layer: str,
                port: int,
                ringbuf_mb: int,
                json_flag: bool,
                verbose_flag: bool,
                no_autostart: bool,
                proto: str,
                url_seg: str,
            ) -> None:
                _check_cli(layer, port, ringbuf_mb, json_flag, verbose_flag, no_autostart, proto, f"/{url_seg}")

            _check()
        else:
            rng = random.Random(20261221)
            layers = ["2", "3", "4", "5", "6", "7", "tcp", "sched"]
            protos = ["all", "tcp", "udp", "TCP"]
            rbs = [1, 2, 4, 8, 16, 64]
            for i in range(PBT_ITERATIONS):
                _check_cli(
                    rng.choice(layers),
                    rng.randint(1, 65535),
                    rng.choice(rbs),
                    bool(i % 2),
                    bool((i // 2) % 2),
                    bool((i // 4) % 2),
                    rng.choice(protos),
                    f"/req_{i}",
                )

    def test_pbt_port_spec_correlator_and_c_latency_bucket(self) -> None:
        """PBT-12: parse_port_spec, RequestCorrelator isolation, and compiled C sim_latency_bucket monotonicity."""
        lib = tracer_agent.get_c_harness_lib()
        if lib is not None:
            lib.sim_latency_bucket.argtypes = [ctypes.c_uint64]
            lib.sim_latency_bucket.restype = ctypes.c_uint32

        def _check_runtime(ports: list[int], d1: int, d2: int, ev_drop: int, map_drop: int, sim_drop: int) -> None:
            spec = ",".join(str(p) for p in ports)
            p1 = tracer_agent.parse_port_spec(spec)
            p2 = tracer_agent.parse_port_spec(spec)
            self.assertEqual(p1, ports)
            self.assertEqual(p1, p2)

            combined = tracer_agent.compute_final_drop_count(ev_drop, map_drop, sim_drop)
            self.assertEqual(combined, max(ev_drop, map_drop) + sim_drop)
            self.assertGreaterEqual(combined, max(ev_drop, map_drop))

            # RequestCorrelator multi-request isolation and canonical layer ordering
            corr = tracer_agent.RequestCorrelator(grace_window_ms=50.0)
            req_a = 0x10000 + (d1 & 0xFFFF)
            req_b = 0x20000 + (d2 & 0xFFFF)
            base_ts = 1_000_000_000
            for layer in (1, 2, 3, 4, 5, 6):
                corr.ingest(tracer_agent.make_event(req_id=req_a, timestamp=base_ts + layer * 1000, duration_ns=100, layer_type=layer))
                corr.ingest(tracer_agent.make_event(req_id=req_b, timestamp=base_ts + layer * 1000 + 50, duration_ns=200, layer_type=layer))
            done = corr.get_completed_traces()
            self.assertIn(req_a, done)
            self.assertIn(req_b, done)
            self.assertTrue(all(ev.req_id == req_a for ev in done[req_a]))
            self.assertTrue(all(ev.req_id == req_b for ev in done[req_b]))
            layers_a = [ev.layer_type for ev in done[req_a]]
            self.assertEqual(layers_a, sorted(layers_a))

            if lib is not None:
                lo, hi = (d1, d2) if d1 <= d2 else (d2, d1)
                b_lo = int(lib.sim_latency_bucket(lo))
                b_hi = int(lib.sim_latency_bucket(hi))
                self.assertEqual(b_lo, int(lib.sim_latency_bucket(lo)))
                self.assertGreaterEqual(b_lo, 0)
                self.assertLessEqual(b_hi, 31)
                self.assertLessEqual(b_lo, b_hi)

        if HAS_HYPOTHESIS:

            @_pbt_settings()
            @given(
                ports=st.lists(st.integers(min_value=1, max_value=65535), min_size=1, max_size=6),
                d1=st.integers(min_value=0, max_value=(1 << 64) - 1),
                d2=st.integers(min_value=0, max_value=(1 << 64) - 1),
                ev_drop=st.integers(min_value=0, max_value=10_000),
                map_drop=st.integers(min_value=0, max_value=10_000),
                sim_drop=st.integers(min_value=0, max_value=10_000),
            )
            def _check(ports: list[int], d1: int, d2: int, ev_drop: int, map_drop: int, sim_drop: int) -> None:
                _check_runtime(ports, d1, d2, ev_drop, map_drop, sim_drop)

            _check()
        else:
            rng = random.Random(20261222)
            for _ in range(PBT_ITERATIONS):
                ports = [rng.randint(1, 65535) for _ in range(rng.randint(1, 5))]
                _check_runtime(
                    ports,
                    rng.randint(0, (1 << 64) - 1),
                    rng.randint(0, (1 << 64) - 1),
                    rng.randint(0, 1000),
                    rng.randint(0, 1000),
                    rng.randint(0, 1000),
                )

    def test_reg_03_remote_target_empty_files_and_bad_args(self) -> None:
        """REG-03: remote_target._read_first_line handles empty files & Unicode paths; bad verify-batch exits 2."""
        with tempfile.TemporaryDirectory(prefix="kray_rt_reg_") as td:
            uni_dir = Path(td) / "경로 공백 test"
            uni_dir.mkdir(parents=True, exist_ok=True)
            empty_f = uni_dir / "empty.txt"
            empty_f.write_text("", encoding="utf-8")
            ws_f = uni_dir / "ws.txt"
            ws_f.write_text("   \n", encoding="utf-8")
            ok_f = uni_dir / "ok.txt"
            ok_f.write_text("  hello world  \nsecond\n", encoding="utf-8")

            self.assertEqual(remote_target._read_first_line(str(empty_f), "DEF"), "DEF")
            self.assertEqual(remote_target._read_first_line(str(ws_f), "DEF"), "")
            self.assertEqual(remote_target._read_first_line(str(ok_f), "DEF"), "hello world")
            self.assertEqual(remote_target._read_first_line(str(uni_dir / "missing.txt"), "DEF"), "DEF")

        for bad_args in (
            [],
            ["nonexistent-action"],
            ["verify-batch", "abc"],
            ["verify-batch", "1", "xyz"],
            ["verify-batch", "50", "10"],
            ["verify-batch", "0", "5"],
            ["verify-batch", "1", "101"],
        ):
            with self.subTest(bad_args=bad_args):
                r1, r2 = _run_subprocess_twice([sys.executable, str(ROOT_DIR / "kray" / "remote_target.py"), *bad_args])
                self.assertEqual(r1.returncode, 2)
                self.assertEqual(r2.returncode, 2)
                self.assertEqual(r1.stderr, r2.stderr)

    def test_reg_04_krayctl_isolated_unicode_home_install_uninstall_idempotency(self) -> None:
        """REG-04: krayctl install/uninstall and core commands are idempotent under paths with spaces & Unicode."""
        with tempfile.TemporaryDirectory(prefix="kray_home_reg_") as td:
            uni_home = Path(td) / "홈 디렉토리 space"
            uni_home.mkdir(parents=True, exist_ok=True)
            env = dict(os.environ, HOME=str(uni_home), NO_COLOR="1")

            i1, i2 = _run_subprocess_twice([sys.executable, str(KRAYCTL_PATH), "install", "--user"], env=env)
            self.assertEqual(i1.returncode, 0)
            self.assertEqual(i2.returncode, 0)
            self.assertEqual(i1.stdout, i2.stdout)
            link_path = uni_home / ".local" / "bin" / "kray"
            self.assertTrue(link_path.is_symlink())
            self.assertEqual(link_path.resolve(), KRAYCTL_PATH.resolve())

            u1, u2 = _run_subprocess_twice([sys.executable, str(KRAYCTL_PATH), "uninstall", "--user"], env=env)
            self.assertEqual(u1.returncode, 0)
            self.assertEqual(u2.returncode, 0)
            self.assertFalse(link_path.exists() or link_path.is_symlink())

        for args, expected_rc in (
            (["--version"], 0),
            (["help", "trace"], 0),
            (["verify", "1"], 0),
            (["verify", "bogus_scenario"], 2),
            (["unknown_cmd"], 2),
        ):
            with self.subTest(args=args):
                r1, r2 = _run_subprocess_twice([sys.executable, str(KRAYCTL_PATH), *args])
                self.assertEqual(r1.returncode, expected_rc)
                self.assertEqual(r2.returncode, expected_rc)
                self.assertEqual(r1.stdout, r2.stdout)
                self.assertEqual(r1.stderr, r2.stderr)

    def test_reg_05_tracer_agent_bad_port_mcp_parse_error_and_unicode_idempotency(self) -> None:
        """REG-05: tracer_agent validates --port, survives malformed MCP JSON-RPC, and is idempotent on Unicode paths."""
        # 1. Invalid --port exits cleanly with code 2 (no raw ValueError traceback)
        for bad_port in ("abc", "-1", "70000"):
            with self.subTest(bad_port=bad_port):
                r1, r2 = _run_subprocess_twice([sys.executable, str(KRAYCTL_PATH), "agent", "--port", bad_port])
                self.assertEqual(r1.returncode, 2)
                self.assertEqual(r2.returncode, 2)
                self.assertNotIn("Traceback", r1.stderr)
                self.assertEqual(r1.stderr, r2.stderr)

        # 2. Simulate 2x into same directory containing spaces + Unicode & MCP malformed JSON recovery
        with tempfile.TemporaryDirectory(prefix="kray_agent_reg_") as td:
            out_dir = Path(td) / "출력 경로 space"
            out_dir.mkdir(parents=True, exist_ok=True)
            out_prefix = out_dir / "trace"
            ai_path = out_dir / "ai.json"
            html_path = out_dir / "dash.html"

            sim_cmd = [
                sys.executable,
                str(KRAYCTL_PATH),
                "agent",
                "--mode",
                "simulate",
                "--out",
                str(out_prefix),
                "--ai-report",
                str(ai_path),
                "--html-out",
                str(html_path),
            ]
            s1 = subprocess.run(sim_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(s1.returncode, 0, s1.stderr)
            snap_files_1 = sorted(p.name for p in out_dir.iterdir())
            snap_ai_1 = ai_path.read_bytes()
            snap_dot_1 = out_prefix.with_suffix(".dot").read_bytes()
            snap_svg_1 = out_prefix.with_suffix(".svg").read_bytes()
            snap_html_1 = html_path.read_bytes()

            s2 = subprocess.run(sim_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(s2.returncode, 0, s2.stderr)
            self.assertEqual(sorted(p.name for p in out_dir.iterdir()), snap_files_1)
            self.assertEqual(ai_path.read_bytes(), snap_ai_1)
            self.assertEqual(out_prefix.with_suffix(".dot").read_bytes(), snap_dot_1)
            self.assertEqual(out_prefix.with_suffix(".svg").read_bytes(), snap_svg_1)
            self.assertEqual(html_path.read_bytes(), snap_html_1)

            # 3. MCP stdio mode survives invalid JSON line and answers subsequent valid initialize call
            mcp_stdin = (
                "{broken json\n"
                "[]\n"
                + json.dumps({"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}})
                + "\n"
            )
            mcp_cmd = [
                sys.executable,
                str(KRAYCTL_PATH),
                "agent",
                "--mode",
                "simulate",
                "--serve",
                "mcp",
                "--out",
                str(out_dir / "mcp"),
                "--ai-report",
                str(out_dir / "mcp.json"),
                "--html-out",
                str(out_dir / "mcp.html"),
            ]
            m1, m2 = _run_subprocess_twice(mcp_cmd, stdin_text=mcp_stdin)
            self.assertEqual(m1.returncode, 0, m1.stderr)
            self.assertEqual(m2.returncode, 0, m2.stderr)
            self.assertEqual(m1.stdout, m2.stdout)
            lines = [json.loads(line) for line in m1.stdout.splitlines() if line.strip()]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["error"]["code"], -32700)
            self.assertEqual(lines[1]["error"]["code"], -32600)
            self.assertEqual(lines[2]["id"], 7)
            self.assertIn("serverInfo", lines[2]["result"])

    def test_reg_06_c_simulator_pipeline_idempotency_and_bucket_boundaries(self) -> None:
        """REG-06: libtracer_kernel_sim.dylib emits identical events across repeated resets and obeys bucket edges."""
        lib = tracer_agent.get_c_harness_lib()
        if lib is None:
            self.skipTest("libtracer_kernel_sim shared library is not built")

        lib.sim_latency_bucket.argtypes = [ctypes.c_uint64]
        lib.sim_latency_bucket.restype = ctypes.c_uint32
        self.assertEqual(int(lib.sim_latency_bucket(0)), 0)
        self.assertEqual(int(lib.sim_latency_bucket(999)), 0)
        self.assertEqual(int(lib.sim_latency_bucket(1000)), 1)
        self.assertEqual(int(lib.sim_latency_bucket((1 << 64) - 1)), 31)

        def _run_once() -> tuple[int, list[tuple[int, int, int, int, int, int]]]:
            with tracer_agent._C_HARNESS_LOCK:
                lib.sim_reset_all()
                lib.sim_configure_runtime(0, 8080, 1, 1)
                rc = int(
                    lib.sim_run_full_wire_to_code_pipeline(
                        0x0100007F,
                        0x0100007F,
                        54321,
                        8080,
                        1000,
                        1001,
                        1002,
                        0x401100,
                        0x401200,
                        0x401300,
                        0x401400,
                        0x401500,
                        12_000_000,
                        0,
                        0,
                    ),
                )
                cnt = int(lib.sim_pending_events_count())
                evs: list[tuple[int, int, int, int, int, int]] = []
                for _ in range(cnt):
                    ev = tracer_agent.KrayEvent()
                    if lib.sim_pop_event(ctypes.byref(ev)) == 1:
                        evs.append((ev.req_id, ev.layer_type, ev.call_depth, ev.duration_ns, ev.dst_port, ev.drop_count))
                return rc, evs

        run1 = _run_once()
        run2 = _run_once()
        self.assertEqual(run1, run2)
        self.assertGreater(run1[0], 0)
        self.assertEqual(run1[0], len(run1[1]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
