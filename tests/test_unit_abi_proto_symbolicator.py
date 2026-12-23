# ---
# title: test_unit_abi_proto_symbolicator
# description: ABI 이벤트·L7 데이터 디섹터·프로토콜 감지기·ELF 파서·심볼리케이터 변이 적정성(>=85%) 단위 테스트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 독립 변이 검증에서 events.py(21.57%), dissectors_l7_data.py(22.09%), detector.py(39.41%),
#   elf_parser.py(0.83%, 240/242 미커버), symbolicator.py(21.74%)가 변이 게이트(>=85%)에 미달했다.
#   특히 coerce_event(dict) 반환값, DNS 포인터 루프, Redis 깊이 DoS, Postgres SSLRequest/파이프라이닝,
#   MQTT QoS=0, --focus-symbol 정규식 필터 반전 및 ELF 파서 전 분기를 직접 검증해야 한다.
#   참고: Papadakis et al. Mutation Testing Survey(arXiv:1808.05969), ISO/IEC/IEEE 29119-4,
#   ISTQB CTFL v4.0.1, 레거시코드활용전략(Characterization Testing), RFC 1035/5905/7143,
#   OASIS MQTT v5.0, PostgreSQL Wire Protocol 3.0, Redis RESP2/3, ELF64/System V ABI.
# [동작] 입력: 합성 바이너리 패킷·KrayEvent·readelf/nm/SSH 배치 출력 → 처리: 플랫폼 독립 순수 단위
#   검증으로 모든 분기·경계·오류 조건을 확인 → 출력: unittest 통과 결과.
# [확인] python3 -B -m unittest test_unit_abi_proto_symbolicator.py 및 mut-audit.py --sandbox metapath --min-score 85
#   실측 통과(abi/events+metadata_decoder 95.55%, proto/detector 92.50%, dissectors_l7_data 95.83%,
#   dissectors_l2_l4+storage+web+models+formatter 94.17%, symbolicator proc_maps+toolchain+source_extractor+disassembler 93.17%).
# [한계] 실제 Linux ELF 바이너리의 readelf/nm 프로세스 실행은 모킹된 서브프로세스 출력으로 검증한다.

"""Mutation-adequate unit tests for kray.abi.events, kray.proto.*, and kray.symbolicator.*."""

from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray.abi import constants as abi_const
from kray.abi import events as abi_events
from kray.abi import metadata_decoder as abi_meta
from kray.proto import catalog as proto_catalog
from kray.proto import detector as proto_detector
from kray.proto import dissectors_l2_l4 as l2_l4
from kray.proto import dissectors_l7_data as l7_data
from kray.proto import dissectors_l7_storage as l7_storage
from kray.proto import dissectors_l7_web as l7_web
from kray.proto import formatter as proto_fmt
from kray.proto import models as proto_models
from kray.symbolicator import disassembler as disasm_mod
from kray.symbolicator import elf_parser as ep
from kray.symbolicator import proc_maps as pm_mod
from kray.symbolicator import source_extractor as src_mod
from kray.symbolicator import symbolicator as sym_mod
from kray.symbolicator import toolchain as tc


class TestAbiEvents(unittest.TestCase):
    """Mutation-hardened unit tests for kray/abi/events.py."""

    def test_legacy_alias_make_event_and_clone_isolation(self) -> None:
        """Verify PEP 562 KRAY_RUNTIME_CFG_STRUCT, make_event unknown-key guard, and clone isolation."""
        self.assertIs(abi_events.KRAY_RUNTIME_CFG_STRUCT, abi_events.KRAY_RUNTIME_CONFIG_STRUCT)
        self.assertEqual(abi_events.KRAY_RUNTIME_CFG_STRUCT.size, 16)
        self.assertIn("KRAY_RUNTIME_CFG_STRUCT", dir(abi_events))
        with self.assertRaises(AttributeError):
            _ = abi_events.NO_SUCH_ABI_ATTR

        ev = abi_events.make_event(10, 2000, 300, abi_const.LAYER_USER_FUNC, call_depth=2, is_return=1, pid=77, tid=88)
        self.assertEqual((ev.req_id, ev.timestamp, ev.duration_ns, ev.layer_type, ev.call_depth, ev.is_return, ev.pid, ev.tid), (10, 2000, 300, 4, 2, 1, 77, 88))
        ev_def = abi_events.make_event(1, 2, 3, 4)
        self.assertEqual(
            (ev_def.call_depth, ev_def.is_return, ev_def.ip, ev_def.pid, ev_def.tid, ev_def.parent_tid, ev_def.src_ip, ev_def.dst_ip, ev_def.src_port, ev_def.dst_port, ev_def.flags, ev_def.drop_count),
            (0, 0, 0, 10420, 10420, 0, 0x0100007F, 0x0100007F, 54322, 8080, 0, 0),
        )
        with self.assertRaises(TypeError):
            abi_events.make_event(1, 2, 3, 4, bogus_field=99)

        cloned = abi_events.clone_event(ev)
        cloned.req_id = 999
        self.assertEqual(ev.req_id, 10)
        self.assertEqual(abi_events.compute_runtime_rel_offset(0x5010, 0x5000, 0x1000), 0x1010)
        self.assertEqual(abi_events.compute_uprobe_file_offset(0x21480, 0x20000, 0x10000), 0x11480)

    def test_parse_event_int_ip_coerce_and_uprobe_filter(self) -> None:
        """Cover parse_event_int, parse_event_ip_addr (IPv4/IPv6/unix), coerce_event, should_attach_uprobe_symbol."""  # ---- 1
        # parse_event_int
        self.assertEqual(abi_events.parse_event_int(None), 0)
        self.assertEqual(abi_events.parse_event_int(None, 7), 7)
        self.assertEqual(abi_events.parse_event_int(False, 7), 7)
        self.assertEqual(abi_events.parse_event_int(True, 7), 7)
        self.assertEqual(abi_events.parse_event_int(42, 7), 42)
        self.assertEqual(abi_events.parse_event_int("  0x10  ", 7), 16)
        self.assertEqual(abi_events.parse_event_int(" 25 ", 7), 25)
        self.assertEqual(abi_events.parse_event_int("   ", 7), 7)
        self.assertEqual(abi_events.parse_event_int("not_a_num", 7), 7)
        self.assertEqual(abi_events.parse_event_int(3.9, 7), 3)
        self.assertEqual(abi_events.parse_event_int(object(), 7), 7)

        # parse_event_ip_addr
        self.assertEqual(abi_events.parse_event_ip_addr(1234, 9), 1234)
        self.assertEqual(abi_events.parse_event_ip_addr("unix:0x20", 9), 32)
        expected_v4 = int(struct.unpack("=I", ipaddress.IPv4Address("10.20.30.40").packed)[0])
        self.assertEqual(abi_events.parse_event_ip_addr("10.20.30.40", 9), expected_v4)
        self.assertEqual(abi_events.parse_event_ip_addr("999.1.1.1", 9), 9)
        words = struct.unpack("=IIII", ipaddress.IPv6Address("fe80::1").packed)
        expected_v6 = int(words[0] ^ words[1] ^ words[2] ^ words[3])
        self.assertEqual(abi_events.parse_event_ip_addr("fe80::1%eth0%extra", 9), expected_v6)
        # 4 distinct non-zero 32-bit IPv6 words kill every words[i] index mutant
        full_v6 = "2001:db8:1234:5678:9abc:def0:1122:3344"
        w_full = struct.unpack("=IIII", ipaddress.IPv6Address(full_v6).packed)
        self.assertEqual(len(set(w_full)), 4)
        self.assertEqual(
            abi_events.parse_event_ip_addr(f"{full_v6}%en0", 9),
            int(w_full[0] ^ w_full[1] ^ w_full[2] ^ w_full[3]),
        )
        self.assertEqual(abi_events.parse_event_ip_addr("unix:10:20", 9), 9)
        self.assertEqual(abi_events.parse_event_ip_addr("zzzz::bad"), 0)
        self.assertEqual(abi_events.parse_event_ip_addr("zzzz::bad", 9), 9)
        self.assertEqual(abi_events.parse_event_ip_addr("0x30", 9), 48)
        self.assertEqual(abi_events.normalize_hex_offset("0X1140"), "0x1140")
        self.assertEqual(abi_events.normalize_hex_offset("  0xAbCd  "), "0xabcd")
        self.assertEqual(abi_events.normalize_hex_offset("1A2b"), "0x1a2b")

        # coerce_event: KrayEvent clone, 63B vs 64B bytes, dict with aliases, unsupported type
        orig = abi_events.make_event(0x42, 1000, 50, 2, call_depth=4, is_return=1, ip=0x1234, pid=11, tid=12)
        c_ev = abi_events.coerce_event(orig)
        self.assertIsInstance(c_ev, abi_events.KrayEvent)
        c_ev.pid = 999
        self.assertEqual(orig.pid, 11)

        raw64 = bytes(orig)
        with self.assertRaises(ValueError) as ctx_b63:
            abi_events.coerce_event(raw64[:63])
        self.assertIn("Expected 64-byte", str(ctx_b63.exception))
        from_bytes = abi_events.coerce_event(raw64)
        self.assertEqual((from_bytes.req_id, from_bytes.ip, from_bytes.pid, from_bytes.tid), (0x42, 0x1234, 11, 12))
        from_mv = abi_events.coerce_event(memoryview(raw64 + b"\x00\x00"))
        self.assertEqual(from_mv.req_id, 0x42)
        self.assertEqual(abi_events.coerce_event({"layer_type": "bad"}).layer_type, 1)

        from_dict = abi_events.coerce_event(
            {
                "req_id": "0x7",
                "ts": 555,
                "duration_ns": 66,
                "layer": 2,
                "osi": 4,
                "is_ret": 1,
                "ip": "0x200",
                "pid": 100,
                "tid": 101,
                "parent_tid": 99,
                "src_ip": "10.20.30.40",
                "dst_ip": "fe80::1%eth0",
                "src_port": 50000,
                "dst_port": 8080,
                "flags": 0x10,
                "drops": 3,
            }
        )
        self.assertIsInstance(from_dict, abi_events.KrayEvent)
        self.assertEqual(
            (from_dict.req_id, from_dict.timestamp, from_dict.duration_ns, from_dict.layer_type, from_dict.call_depth, from_dict.is_return),
            (7, 555, 66, 2, 4, 1),
        )
        self.assertEqual(
            (from_dict.ip, from_dict.pid, from_dict.tid, from_dict.parent_tid, from_dict.src_ip, from_dict.dst_ip, from_dict.drop_count),
            (0x200, 100, 101, 99, expected_v4, expected_v6, 3),
        )
        # coerce_event empty dict checks exact default values for all 16 fields
        empty_ev = abi_events.coerce_event({})
        self.assertEqual(
            (
                empty_ev.req_id,
                empty_ev.timestamp,
                empty_ev.duration_ns,
                empty_ev.layer_type,
                empty_ev.call_depth,
                empty_ev.is_return,
                empty_ev.ip,
                empty_ev.pid,
                empty_ev.tid,
                empty_ev.parent_tid,
                empty_ev.src_ip,
                empty_ev.dst_ip,
                empty_ev.src_port,
                empty_ev.dst_port,
                empty_ev.flags,
                empty_ev.drop_count,
            ),
            (0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        )
        with self.assertRaises(TypeError):
            abi_events.coerce_event(12345)

        # should_attach_uprobe_symbol exact 15 vs 16 BVA + excluded prefixes
        self.assertFalse(abi_events.should_attach_uprobe_symbol("", 32))
        self.assertFalse(abi_events.should_attach_uprobe_symbol("malloc@plt", 32))
        self.assertFalse(abi_events.should_attach_uprobe_symbol("good_fn", 15))
        self.assertTrue(abi_events.should_attach_uprobe_symbol("good_fn", 16))
        self.assertFalse(abi_events.should_attach_uprobe_symbol("std::string::size", 64))
        self.assertFalse(abi_events.should_attach_uprobe_symbol("_start", 64))

        # compute_final_drop_count
        self.assertEqual(abi_events.compute_final_drop_count(0), 0)
        self.assertEqual(abi_events.compute_final_drop_count(10), 10)
        self.assertEqual(abi_events.compute_final_drop_count(10, 5, 2), 12)
        self.assertEqual(abi_events.compute_final_drop_count(5, bpf_drop_cnt_map_val=20, simulate_drops=3), 23)
        with self.assertRaises(TypeError):
            abi_events.compute_final_drop_count(1, unknown_arg=2)

    def test_metadata_decoder_all_layers_and_ec10_bit_collision(self) -> None:
        """Cover decode_event_metadata across L2-L7 + fallback and EC-10 extract_tcp_wire_flags matrix."""
        # L7 userspace event (EC-10: FLAG_STRIPPED_SYMBOL at call_depth=OSI_L4_TCP must yield empty TCP flags)
        ev_l7 = abi_events.make_event(
            1, 100, 250, abi_const.LAYER_USER_FUNC, call_depth=abi_const.OSI_L4_TCP,
            is_return=1, ip=0x401200, flags=abi_const.FLAG_STRIPPED_SYMBOL,
        )
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_l7),
            {
                "osi_layer_id": abi_const.OSI_L7_APP,
                "osi_layer_name": "L7_COMPUTE_ALU",
                "user_call_depth": abi_const.OSI_L4_TCP,
                "instruction_pointer": 0x401200,
                "is_return": True,
                "duration_ns": 250,
            },
        )
        self.assertEqual(abi_meta.extract_tcp_wire_flags(ev_l7), ())

        # L2 datalink: ingress extracts 12-bit VLAN ID; egress forces vlan_id=0
        raw_l2 = (3 << 32) | (0x2123 << 16) | 1500
        ev_l2_in = abi_events.make_event(1, 100, 40, abi_const.LAYER_INGRESS_NIC, call_depth=abi_const.OSI_L2_DATALINK, ip=raw_l2)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_l2_in),
            {
                "osi_layer_id": abi_const.OSI_L2_DATALINK,
                "osi_layer_name": "L2_DATALINK",
                "cpu_id": 3,
                "rc": 0x2123,
                "vlan_id": 0x0123,
                "pkt_len": 1500,
                "duration_ns": 40,
            },
        )
        ev_l2_out = abi_events.make_event(1, 100, 45, abi_const.LAYER_EGRESS_NIC, call_depth=abi_const.OSI_L2_DATALINK, ip=raw_l2)
        self.assertEqual(abi_meta.decode_event_metadata(ev_l2_out)["vlan_id"], 0)

        # L3 IP normal (upper bits ignored), SKB_DROP, TCP_RETRANSMIT, and extract_tcp_wire_flags == ()
        # Use odd ttl=65, ihl=21, new_tcp_state=3, prev_cpu_id=3, target_cpu_id=7 to kill & 0xFF -> & 0xFE mutants
        raw_l34 = (1 << 40) | (3 << 32) | (65 << 24) | (21 << 16) | 513
        ev_l3 = abi_events.make_event(1, 100, 50, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L3_IP, ip=raw_l34, flags=abi_const.FLAG_TCP_SYN)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_l3),
            {"osi_layer_id": abi_const.OSI_L3_IP, "osi_layer_name": "L3_NETWORK_IP", "ttl": 65, "ihl_bytes": 21, "pkt_len": 513, "duration_ns": 50},
        )
        self.assertEqual(abi_meta.extract_tcp_wire_flags(ev_l3), ())

        ev_drop = abi_events.make_event(1, 100, 55, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L3_IP, ip=42, flags=abi_const.FLAG_SKB_DROP)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_drop),
            {"osi_layer_id": abi_const.OSI_L3_IP, "osi_layer_name": "L3_NETWORK_IP", "skb_drop_reason": 42, "ttl": 0, "ihl_bytes": 0, "pkt_len": 0, "duration_ns": 55},
        )
        ev_retrans = abi_events.make_event(1, 100, 60, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L4_TCP, ip=7, flags=abi_const.FLAG_TCP_RETRANSMIT)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_retrans),
            {"osi_layer_id": abi_const.OSI_L4_TCP, "osi_layer_name": "L4_TRANSPORT_TCP", "retransmit_count": 7, "ttl": 0, "ihl_bytes": 0, "pkt_len": 0, "duration_ns": 60},
        )

        # L4 TCP with and without state transition, plus all 6 TCP wire flags (bit 0 = FLAG_TCP_FIN = 0x01 or SYN)
        ev_l4_state = abi_events.make_event(
            1, 100, 70, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L4_TCP, ip=raw_l34,
            flags=(
                abi_const.FLAG_TCP_SYN
                | abi_const.FLAG_TCP_ACK
                | abi_const.FLAG_TCP_PSH
                | abi_const.FLAG_TCP_FIN
                | abi_const.FLAG_TCP_RST
                | abi_const.FLAG_TCP_RETRANSMIT
            ),
        )
        self.assertEqual(
            abi_meta.extract_tcp_wire_flags(ev_l4_state),
            ("SYN", "ACK", "PSH", "FIN", "RST", "RETRANSMIT"),
        )
        ev_l4_clean = abi_events.make_event(1, 100, 70, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L4_TCP, ip=raw_l34, flags=0)
        d_l4 = abi_meta.decode_event_metadata(ev_l4_clean)
        self.assertEqual(d_l4["osi_layer_name"], "L4_TRANSPORT_TCP")
        self.assertEqual((d_l4["old_tcp_state"], d_l4["new_tcp_state"]), (1, 3))
        # Exact shift=32 boundary: bit 32 only triggers state; bit 31 set does NOT trigger state
        ev_l4_bit32 = abi_events.make_event(1, 100, 70, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L4_TCP, ip=(1 << 32), flags=0)
        self.assertEqual(abi_meta.decode_event_metadata(ev_l4_bit32)["new_tcp_state"], 1)
        ev_l4_nostate = abi_events.make_event(1, 100, 70, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L4_TCP, ip=0x80000000 | (65 << 24) | (21 << 16) | 129, flags=0)
        self.assertNotIn("old_tcp_state", abi_meta.decode_event_metadata(ev_l4_nostate))
        self.assertEqual(abi_meta.extract_tcp_wire_flags(ev_l4_nostate), ())

        # Direct _decode_l3_l4_network high-bit mask check (event_flags & 0xFF)
        self.assertEqual(
            abi_meta._decode_l3_l4_network(abi_const.OSI_L4_TCP, 9, 10, 0x100 | abi_const.FLAG_SKB_DROP)["skb_drop_reason"],
            9,
        )

        # L4.5 socket, L5 syscall/mem, L6 pre-compute, and unknown fallback
        ev_sock = abi_events.make_event(1, 100, 80, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L4_SOCKET, ip=4096)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_sock),
            {"osi_layer_id": abi_const.OSI_L4_SOCKET, "osi_layer_name": "L4_5_SOCKET_QUEUE", "copied_or_sent_bytes": 4096, "sock_dwell_ns": 80},
        )
        ev_l5 = abi_events.make_event(1, 100, 90, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L5_SYSCALL_MEM, ip=(5 << 32) | 8192)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_l5),
            {"osi_layer_id": abi_const.OSI_L5_SYSCALL_MEM, "osi_layer_name": "L5_SYSCALL_MEM", "page_faults": 5, "copied_or_bio_bytes": 8192, "duration_ns": 90},
        )
        ev_l6 = abi_events.make_event(1, 100, 95, abi_const.LAYER_KERNEL_NET, call_depth=abi_const.OSI_L6_PRE_COMPUTE, ip=(12345 << 16) | (3 << 8) | 7)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_l6),
            {"osi_layer_id": abi_const.OSI_L6_PRE_COMPUTE, "osi_layer_name": "L6_PRE_COMPUTE_GATE", "lock_wait_ns": 12345, "prev_cpu_id": 3, "target_cpu_id": 7, "runq_or_off_cpu_ns": 95},
        )
        ev_unk = abi_events.make_event(1, 100, 111, abi_const.LAYER_KERNEL_NET, call_depth=99, ip=777)
        self.assertEqual(
            abi_meta.decode_event_metadata(ev_unk),
            {"osi_layer_id": 99, "osi_layer_name": "OSI_99", "raw_ip": 777, "duration_ns": 111},
        )


class TestProtoL7DataAndDetector(unittest.TestCase):
    """Mutation-hardened unit tests for dissectors_l7_data.py and detector.py."""

    @staticmethod
    def _field_map(frame: object) -> dict[str, str]:
        return {f.name: str(f.value) for f in frame.fields}  # type: ignore[attr-defined]

    @staticmethod
    def _hex_map(frame: object) -> dict[str, str]:
        return {f.name: str(f.hex_repr) for f in frame.fields}  # type: ignore[attr-defined]

    def test_dns_pointer_loop_response_and_label_boundaries(self) -> None:
        """DNS: <12B, Query vs Response, compression pointer jump, loop detection, 63B vs 64B BVA."""
        self.assertEqual(l7_data.dissect_dns(b"\x00" * 11).fields, [])

        # Response (qr=1, rcode=3 NXDomain) with valid compression pointer to label at offset 12
        # Offset 12: \x03api\x00 (ends at 17), second test uses pointer from offset 16 back to 12
        hdr_resp = struct.pack("!HHHHHH", 0x1234, 0x8183, 1, 1, 0, 0)
        q_63 = bytes([63]) + (b"a" * 63) + b"\x00" + struct.pack("!HH", 28, 1)
        f_resp = l7_data.dissect_dns(hdr_resp + q_63)
        m_resp = self._field_map(f_resp)
        self.assertIn("Response", m_resp["Flags"])
        self.assertIn("NXDomain", m_resp["Flags"])
        self.assertEqual(m_resp["Query QNAME"], "a" * 63)
        self.assertEqual(m_resp["Query QTYPE"], "AAAA (28)")
        self.assertNotIn("Compression Warning", m_resp)
        # Exact DNS header field hex slices + all RCODE/QTYPE lookup keys
        h_resp = self._hex_map(f_resp)
        self.assertEqual(
            (h_resp["Transaction ID"], h_resp["Flags"], h_resp["Questions (QDCOUNT)"], h_resp["Answers (ANCOUNT)"], h_resp["Authority RRs (NSCOUNT)"], h_resp["Additional RRs (ARCOUNT)"]),
            ("1234", "8183", "0001", "0001", "0000", "0000"),
        )
        for rcode_val, rcode_lbl in ((0, "NoError"), (1, "FormErr"), (2, "ServFail"), (3, "NXDomain"), (5, "Refused")):
            f_rc = l7_data.dissect_dns(struct.pack("!HHHHHH", 1, 0x8000 | rcode_val, 0, 0, 0, 0))
            self.assertIn(rcode_lbl, self._field_map(f_rc)["Flags"])
        for qt_val, qt_lbl in ((1, "A"), (5, "CNAME"), (12, "PTR"), (15, "MX"), (16, "TXT"), (28, "AAAA")):
            f_qt = l7_data.dissect_dns(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x01a\x00" + struct.pack("!HH", qt_val, 1))
            self.assertEqual(self._field_map(f_qt)["Query QTYPE"], f"{qt_lbl} ({qt_val})")

        # Query (qr=0) with valid compression pointer jump: offset 12="sub" + ptr to offset 18="com\x00"
        hdr_q = struct.pack("!HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0)
        # 12: \x03sub (4B -> 16), 16: \xc0\x14 (2B -> 18), 18: QTYPE=15(MX) (2B -> 20), 20: \x03com\x00
        pkt_ptr = hdr_q + b"\x03sub\xc0\x14" + struct.pack("!H", 15) + b"\x03com\x00"
        m_ptr = self._field_map(l7_data.dissect_dns(pkt_ptr))
        self.assertIn("Query", m_ptr["Flags"])
        self.assertEqual(m_ptr["Query QNAME"], "sub.com")
        self.assertEqual(m_ptr["Query QTYPE"], "MX (15)")
        self.assertNotIn("Compression Warning", m_ptr)

        # Self-referencing compression pointer cycle at offset 12 -> 0xc00c
        pkt_loop = hdr_q + b"\xc0\x0c"
        m_loop = self._field_map(l7_data.dissect_dns(pkt_loop))
        self.assertEqual(m_loop["Compression Warning"], "POINTER_LOOP_DETECTED")

        # 2-hop cycle: offset 12 -> 14, offset 14 -> 12
        pkt_loop2 = hdr_q + b"\xc0\x0e\xc0\x0c"
        self.assertEqual(self._field_map(l7_data.dissect_dns(pkt_loop2))["Compression Warning"], "POINTER_LOOP_DETECTED")

        # Out-of-bounds pointer -> loop/invalid flagged; truncated 1B pointer -> no crash
        self.assertEqual(self._field_map(l7_data.dissect_dns(hdr_q + b"\xc0\xff"))["Compression Warning"], "POINTER_LOOP_DETECTED")
        self.assertNotIn("Compression Warning", self._field_map(l7_data.dissect_dns(hdr_q + b"\xc0")))

        # Exact DNS compression pointer offset > 255 ((label_length & 0x3F) << 8) & exact boundary pointer_target == len(data)
        big_dns = hdr_q + b"\xc1\x00" + (b"\x00" * 242) + b"\x02ok\x00"  # offset 256 == 0x100
        self.assertEqual(self._field_map(l7_data.dissect_dns(big_dns))["Query QNAME"], "ok")
        oob_exact = hdr_q + bytes([0xC0, 14])  # len == 14, pointer_target == 14 == len(data)
        self.assertEqual(self._field_map(l7_data.dissect_dns(oob_exact))["Compression Warning"], "POINTER_LOOP_DETECTED")

        # Invalid 64-byte label (0x40) rejected; exact 255B vs 256B total_chars boundary
        self.assertNotIn("Query QNAME", self._field_map(l7_data.dissect_dns(hdr_q + bytes([64]) + b"b" * 64 + b"\x00")))
        self.assertNotIn("Query QNAME", self._field_map(l7_data.dissect_dns(hdr_q + b"\x05ab")))
        # 5 labels of 50 chars each -> 5 * 51 = 255 total_chars (allowed); +1 label of 1 char -> 257 (>255 stopped)
        exact_255 = (bytes([50]) + b"x" * 50) * 5 + b"\x00"
        self.assertEqual(len(self._field_map(l7_data.dissect_dns(hdr_q + exact_255))["Query QNAME"].split(".")), 5)
        over_255 = (bytes([50]) + b"x" * 50) * 5 + b"\x01y\x00"
        self.assertEqual(len(self._field_map(l7_data.dissect_dns(hdr_q + over_255))["Query QNAME"].split(".")), 5)

    def test_redis_resp2_resp3_depth_and_element_dos_caps(self) -> None:
        """Redis: bulk CRLF smuggling, Null, RESP3 Map % (count*2), Set ~, depth 4 vs 5, 64-element cap."""
        self.assertEqual(l7_data.dissect_redis(b"").fields, [])
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"+OK\r\n"))["Content"], "OK")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"_\r\n"))["Content"], "NULL")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"PING"))["Content"], "PING")
        self.assertIn("0x01", self._field_map(l7_data.dissect_redis(b"\x01bad"))["RESP Type"])
        self.assertIn("0x7f", self._field_map(l7_data.dissect_redis(b"\x7fbad"))["RESP Type"])
        self.assertEqual(len(l7_data.dissect_redis(b"*" + b"A" * 100 + b"\r\n").summary), len("Redis: ") + 80)

        # Binary-safe bulk string with embedded CRLF, empty bulk $0, bulk inside array, NULL bulk, malformed bulk
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"$5\r\na\r\nb!\r\n"))["Content"], "a\\r\\nb!")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"$0\r\n\r\n"))["Content"], "")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"*2\r\n$3\r\nSET\r\n$1\r\nk\r\n"))["Parsed Command"], "SET k")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"$-1\r\n"))["Content"], "NULL")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"*\r\n"))["Array Status"], "MALFORMED_COUNT")
        self.assertIn("bad", self._field_map(l7_data.dissect_redis(b"$bad\r\n"))["Content"])
        self.assertIn("abc", self._field_map(l7_data.dissect_redis(b"$3\r\nabc"))["Content"])

        # Array NULL, nested NULL_ARRAY, malformed count, exact 18-digit accepted vs 19-digit rejected
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"*-1\r\n"))["Parsed Command"], "NULL")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"*1\r\n*-1\r\n"))["Parsed Command"], "NULL_ARRAY")
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"*abc\r\n"))["Array Status"], "MALFORMED_COUNT")
        self.assertEqual(l7_data._parse_resp_line_int(b"1" * 18), int("1" * 18))
        self.assertIsNone(l7_data._parse_resp_line_int(b"1" * 19))
        self.assertEqual(self._field_map(l7_data.dissect_redis(b"*" + b"9" * 19 + b"\r\n"))["Array Status"], "MALFORMED_COUNT")

        # RESP3 Map '%' multiplies count by 2 vs Set '~' uses count
        resp3_map = b"%2\r\n+k1\r\n:1\r\n+k2\r\n:2\r\n"
        self.assertEqual(self._field_map(l7_data.dissect_redis(resp3_map))["Parsed Command"], "k1 1 k2 2")
        resp3_set = b"~2\r\n+a\r\n+b\r\n"
        self.assertEqual(self._field_map(l7_data.dissect_redis(resp3_set))["Parsed Command"], "a b")

        # Exact nesting depth DoS boundary: depth 4 allowed, depth 5 blocked
        d4 = (b"*1\r\n" * 4) + b"+ok\r\n"
        d5 = (b"*1\r\n" * 5) + b"+deep\r\n"
        self.assertEqual(self._field_map(l7_data.dissect_redis(d4))["Parsed Command"], "ok")
        self.assertNotIn("Parsed Command", self._field_map(l7_data.dissect_redis(d5)))

        # Exact element cap boundary: 66 elements capped at 64
        arr66 = b"*66\r\n" + (b"+x\r\n" * 66)
        self.assertEqual(len(self._field_map(l7_data.dissect_redis(arr66))["Parsed Command"].split()), 64)

    def test_mysql_postgres_kafka_and_mqtt_dissectors(self) -> None:
        """Cover MySQL, Postgres (Startup/SSLRequest/CancelRequest/pipelining), Kafka, and MQTT QoS 0/1."""
        # MySQL: verify >=7B non-ERR query does NOT misclassify as ERR_Packet; verify <7B ERR has no Error Code
        self.assertEqual(l7_data.dissect_mysql(b"\x01\x00\x00").fields, [])
        self.assertEqual(len(l7_data.dissect_mysql(b"\x01\x00\x00\x00").fields), 2)
        sql_bytes = b"SELECT 1"
        mysql_q = struct.pack("<I", 1 + len(sql_bytes))[:3] + b"\x02\x03" + sql_bytes + b"EXTRA"
        f_mysql_q = l7_data.dissect_mysql(mysql_q)
        m_mysql_q = self._field_map(f_mysql_q)
        self.assertEqual(m_mysql_q["SQL Statement"], "SELECT 1")
        self.assertEqual(m_mysql_q["Sequence ID"], "2")
        self.assertEqual(m_mysql_q["Command / Type"], "COM_QUERY (0x03)")
        self.assertEqual(self._hex_map(f_mysql_q)["Packet Length"], mysql_q[:3].hex())
        self.assertEqual(self._hex_map(f_mysql_q)["Command / Type"], "03")
        self.assertNotIn("Error Code", m_mysql_q)
        self.assertNotIn("ERR_Packet", f_mysql_q.summary)
        # 3-byte packet_len with distinct bytes [1] != [2] kills data[2]<<16 -> data[1]<<16; COM_QUIT(1) kills ==0 -> ==1
        f_mysql_big = l7_data.dissect_mysql(bytes([0x01, 0x02, 0x03, 0x00, 0x01]))
        self.assertEqual(self._field_map(f_mysql_big)["Packet Length"], f"{0x030201} bytes")
        self.assertEqual(f_mysql_big.summary, "MySQL: COM_QUIT")
        # Also test >=7B non-ERR non-QUERY packet (e.g. COM_INIT_DB) to kill command_code==0xFF or len(data)>=7
        mysql_initdb = struct.pack("<I", 4)[:3] + b"\x00\x02db1"
        f_initdb = l7_data.dissect_mysql(mysql_initdb)
        self.assertIn("COM_INIT_DB", f_initdb.summary)
        self.assertNotIn("Error Code", self._field_map(f_initdb))
        self.assertIn("OK_Packet", l7_data.dissect_mysql(b"\x01\x00\x00\x01\x00").summary)
        mysql_err = b"\x05\x00\x00\x01\xff" + struct.pack("<H", 1045)
        f_merr = l7_data.dissect_mysql(mysql_err)
        self.assertEqual(self._field_map(f_merr)["Error Code"], "1045")
        self.assertEqual(self._hex_map(f_merr)["Error Code"], struct.pack("<H", 1045).hex())
        self.assertNotIn("Error Code", self._field_map(l7_data.dissect_mysql(b"\x02\x00\x00\x01\xff\x01")))
        self.assertIn("COM_PING", l7_data.dissect_mysql(b"\x01\x00\x00\x00\x0e").summary)

        # Postgres Startup, SSLRequest (full summary+field count+hex kills fallthrough), CancelRequest, 3-msg pipeline
        self.assertEqual(l7_data.dissect_postgres(b"Q\x00\x00\x00").fields, [])
        pg_start = struct.pack("!II", 12, 0x00030000) + b"\x00\x00\x00\x00"
        f_pg_start = l7_data.dissect_postgres(pg_start)
        self.assertIn("StartupMessage", f_pg_start.summary)
        self.assertEqual(self._field_map(f_pg_start)["Protocol Version"], "3.0 (0x00030000)")
        self.assertEqual(self._hex_map(f_pg_start)["Protocol Version"], "00030000")
        self.assertEqual(len(f_pg_start.fields), 2)
        pg_ssl = struct.pack("!II", 8, 80877103)
        f_pg_ssl = l7_data.dissect_postgres(pg_ssl)
        self.assertIn("SSLRequest", f_pg_ssl.summary)
        self.assertEqual(len(f_pg_ssl.fields), 2)
        self.assertEqual(self._field_map(f_pg_ssl)["Request Code"], "SSLRequest (80877103)")
        self.assertEqual(self._hex_map(f_pg_ssl)["Request Code"], pg_ssl[4:8].hex())
        pg_ssl_bad_len = struct.pack("!II", 9, 80877103) + b"\x00"
        self.assertNotIn("Request Code", self._field_map(l7_data.dissect_postgres(pg_ssl_bad_len)))
        pg_cancel = struct.pack("!IIII", 16, 80877102, 4242, 0xDEADBEEF)
        f_pg_cancel = l7_data.dissect_postgres(pg_cancel)
        m_can = self._field_map(f_pg_cancel)
        h_can = self._hex_map(f_pg_cancel)
        self.assertIn("CancelRequest", f_pg_cancel.summary)
        self.assertEqual(len(f_pg_cancel.fields), 4)
        self.assertEqual(m_can["Backend PID"], "4242")
        self.assertEqual(m_can["Secret Key"], "[REDACTED]")
        self.assertEqual((h_can["Request Code"], h_can["Backend PID"]), (pg_cancel[4:8].hex(), pg_cancel[8:12].hex()))
        self.assertNotIn("Backend PID", self._field_map(l7_data.dissect_postgres(pg_cancel[:15])))

        pg_mal = b"Q" + struct.pack("!I", 3)
        self.assertEqual(self._field_map(l7_data.dissect_postgres(pg_mal))["Frame Status"], "MALFORMED_LENGTH")
        pg_empty_q = b"Q" + struct.pack("!I", 4)
        self.assertNotIn("SQL Query", self._field_map(l7_data.dissect_postgres(pg_empty_q)))
        self.assertNotIn("Frame Status", self._field_map(l7_data.dissect_postgres(pg_empty_q)))
        pg_space = b" " + struct.pack("!I", 4)
        self.assertIn("' '", self._field_map(l7_data.dissect_postgres(pg_space))["Message Type"])
        self.assertEqual(self._hex_map(l7_data.dissect_postgres(pg_space))["Message Type"], "20")
        pg_term = b"X" + struct.pack("!I", 4)
        self.assertIn("Terminate", l7_data.dissect_postgres(pg_term).summary)

        q1 = b"Q" + struct.pack("!I", 4 + len(b"SELECT 1\x00")) + b"SELECT 1\x00"
        q2 = b"Q" + struct.pack("!I", 4 + len(b"SELECT 2\x00")) + b"SELECT 2\x00"
        q3 = b"Q" + struct.pack("!I", 4 + len(b"SELECT 3\x00")) + b"SELECT 3\x00"
        self.assertNotIn("Pipelined Messages", self._field_map(l7_data.dissect_postgres(q1)))
        m_pipe = self._field_map(l7_data.dissect_postgres(q1 + q2 + q3))
        self.assertEqual(m_pipe["SQL Query"], "SELECT 1")
        self.assertEqual(m_pipe["Pipelined Messages"], "3")
        # Pipeline ending in exact 5B Terminate (next_len==4, cursor+5==len(data)) kills <= and <4 mutants
        self.assertEqual(self._field_map(l7_data.dissect_postgres(q1 + pg_term))["Pipelined Messages"], "2")
        # Trailing invalid pipelined msg stops counting cleanly
        m_pipe_bad = self._field_map(l7_data.dissect_postgres(q1 + b"Q" + struct.pack("!I", 3)))
        self.assertNotIn("Pipelined Messages", m_pipe_bad)

        # Kafka: <8B, 8B, exact 12B, full with hex slices, truncated client_id, and all API keys
        self.assertEqual(l7_data.dissect_kafka(b"\x00" * 7).fields, [])
        k8 = struct.pack("!Ihh", 10, 3, 1)
        self.assertNotIn("Correlation ID", self._field_map(l7_data.dissect_kafka(k8)))
        k12 = struct.pack("!Ihhi", 8, 3, 1, 55)
        self.assertEqual(self._field_map(l7_data.dissect_kafka(k12))["Correlation ID"], "55")
        k_full = struct.pack("!Ihhih", 18, 0, 2, 77, 4) + b"kray"
        f_k = l7_data.dissect_kafka(k_full)
        m_k, h_k = self._field_map(f_k), self._hex_map(f_k)
        self.assertEqual((m_k["Correlation ID"], m_k["Client ID"]), ("77", "kray"))
        self.assertEqual((h_k["Message Size"], h_k["API Version"]), (k_full[:4].hex(), k_full[6:8].hex()))
        # Truncated client_id (len==14+3 < 14+4) and zero client_id_len must NOT emit Client ID
        self.assertNotIn("Client ID", self._field_map(l7_data.dissect_kafka(k_full[:-1])))
        self.assertNotIn("Client ID", self._field_map(l7_data.dissect_kafka(struct.pack("!Ihhih", 10, 0, 2, 77, 0))))
        for ak, albl in ((0, "Produce"), (1, "Fetch"), (2, "ListOffsets"), (3, "Metadata"), (8, "OffsetCommit"), (9, "OffsetFetch"), (10, "FindCoordinator"), (11, "JoinGroup"), (14, "SyncGroup"), (18, "ApiVersions")):
            self.assertIn(albl, self._field_map(l7_data.dissect_kafka(struct.pack("!Ihh", 4, ak, 0)))["API Key"])

        # MQTT: <2B, malformed 5B varint (with hex), 4B valid varint, all packet types, flags bit0, QoS=0/1 payload, 256B topic, CONNECT trailing byte
        self.assertEqual(l7_data.dissect_mqtt(b"\x30").fields, [])
        f_mal_v = l7_data.dissect_mqtt(b"\x30\x80\x80\x80\x80\x01")
        self.assertEqual(self._field_map(f_mal_v)["Remaining Length"], "MALFORMED_VARINT")
        self.assertEqual(self._hex_map(f_mal_v)["Remaining Length"], "80808080")
        self.assertEqual(self._field_map(l7_data.dissect_mqtt(b"\x30\x80"))["Remaining Length"], "MALFORMED_VARINT")
        # Valid 4-byte Remaining Length kills range(4) -> range(3)
        self.assertEqual(self._field_map(l7_data.dissect_mqtt(b"\x30\x80\x80\x80\x01"))["Remaining Length"], f"{1 << 21} bytes")
        # All 14 MQTT packet types + flags bit 0 (RETAIN=1 -> 0x31)
        for ptype, plbl in (
            (1, "CONNECT"), (2, "CONNACK"), (3, "PUBLISH"), (4, "PUBACK"), (5, "PUBREC"),
            (6, "PUBREL"), (7, "PUBCOMP"), (8, "SUBSCRIBE"), (9, "SUBACK"), (10, "UNSUBSCRIBE"),
            (11, "UNSUBACK"), (12, "PINGREQ"), (13, "PINGRESP"), (14, "DISCONNECT"),
        ):
            self.assertIn(plbl, self._field_map(l7_data.dissect_mqtt(bytes([(ptype << 4) | 1, 0])))["Packet Type"])
        self.assertIn("0x1", self._field_map(l7_data.dissect_mqtt(b"\x31\x00"))["Flags"])

        topic = b"sensors/temp"
        payload_q0 = b"22.5C"
        body_q0 = struct.pack("!H", len(topic)) + topic + payload_q0
        m_q0 = self._field_map(l7_data.dissect_mqtt(bytes([0x30, len(body_q0)]) + body_q0))
        self.assertNotIn("Packet Identifier", m_q0)
        self.assertEqual(m_q0["Topic"], "sensors/temp")
        self.assertEqual(m_q0["Payload"], "22.5C")

        # 2-byte Remaining Length (>= 128) with QoS=1 + assert exact Payload (kills payload_start += 2 -> += 1)
        big_payload = b"ABCD" + b"z" * 126
        body_q1 = struct.pack("!H", len(topic)) + topic + struct.pack("!H", 55) + big_payload
        rem = len(body_q1)
        varint_2b = bytes([(rem & 0x7F) | 0x80, rem >> 7])
        m_q1 = self._field_map(l7_data.dissect_mqtt(bytes([0x32]) + varint_2b + body_q1))
        self.assertEqual(m_q1["Packet Identifier"], "55")
        self.assertEqual(m_q1["Remaining Length"], f"{rem} bytes")
        self.assertTrue(m_q1["Payload"].startswith("ABCD"))
        # 256-byte topic kills topic_name_length << 8 -> << 9
        t256 = b"t" * 256
        b256 = struct.pack("!H", 256) + t256 + b"OK"
        v256 = bytes([(len(b256) & 0x7F) | 0x80, len(b256) >> 7])
        m_t256 = self._field_map(l7_data.dissect_mqtt(bytes([0x30]) + v256 + b256))
        self.assertEqual((len(m_t256["Topic"]), m_t256["Payload"]), (256, "OK"))

        # CONNECT with trailing byte after MQTT (kills +2 -> +3) and 256-byte proto_name (kills <<8 -> <<9)
        mqtt_conn = b"\x10\x07\x00\x04MQTT\x05"
        self.assertEqual(self._field_map(l7_data.dissect_mqtt(mqtt_conn))["Protocol Name"], "MQTT")
        mqtt_conn_256 = b"\x10\x82\x02\x01\x00" + (b"P" * 256)
        self.assertEqual(len(self._field_map(l7_data.dissect_mqtt(mqtt_conn_256))["Protocol Name"]), 256)

    def test_detector_magic_overrides_port_heuristics_and_dissect_frame(self) -> None:
        """Verify strong magic overrides conflicting ports, iSCSI/NTP/Memcached/Kafka/L2 boundaries, and dissect_frame."""  # ---- 2
        det = proto_detector.detect_protocol
        self.assertEqual(det(b"", port_hint=0), "http1")
        self.assertEqual(det(b"", port_hint=53), "dns")

        # Strong ASCII & binary magic MUST override conflicting port hints
        self.assertEqual(det(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", port_hint=80), "http2")
        self.assertEqual(det(b"GET / HTTP/1.1\r\n\r\n", port_hint=443), "http1")
        self.assertEqual(det(b"SSH-2.0-OpenSSH_9.0\r\n", port_hint=80), "ssh")
        self.assertEqual(det(b"220 FTP Ready\r\n", port_hint=80), "ftp")
        self.assertEqual(det(b"*1\r\n$4\r\nPING\r\n", port_hint=80), "redis")
        self.assertNotEqual(det(b"*1_no_crlf", port_hint=53), "redis")
        self.assertEqual(det(b"UNIX\x00\x01\x02\x03", port_hint=80), "unix")

        self.assertEqual(det(b"\xfeSMB" + b"\x00" * 10, port_hint=80), "smb")
        self.assertEqual(det(b"\x00\x00\x00\x10\xfeSMB", port_hint=80), "smb")  # exact 8B NetBIOS SMB
        self.assertNotEqual(det(b"\x00\x00\x00\x10\xfeSM", port_hint=53), "smb")  # 7B too short
        nfs_udp = b"\x00" * 12 + struct.pack("!I", 100003) + b"\x00" * 8
        nfs_tcp = b"\x80" + b"\x00" * 15 + struct.pack("!I", 100003) + b"\x00" * 8
        self.assertEqual(det(nfs_udp, port_hint=80), "nfs")
        self.assertNotEqual(det(nfs_udp[:23], port_hint=53), "nfs")
        self.assertEqual(det(nfs_tcp, port_hint=80), "nfs")
        self.assertNotEqual(det(nfs_tcp[:27], port_hint=53), "nfs")
        self.assertNotEqual(det(b"\x00" + nfs_tcp[1:], port_hint=53), "nfs")  # bit 0x80 unset
        self.assertEqual(det(b"\x81\x00\x00\x0a", port_hint=80), "vlan")
        self.assertNotEqual(det(b"\x81\x00\x00", port_hint=53), "vlan")
        self.assertEqual(det(b"\x00\x01\x08\x00\x06\x04\x00\x01", port_hint=80), "arp")
        self.assertNotEqual(det(b"\x00\x01\x08\x00\x06\x04\x00", port_hint=53), "arp")
        # All TLS content types (20..23) & minor versions (1..4) accepted; 0 & 5 rejected
        for ct in (20, 21, 22, 23):
            self.assertEqual(det(bytes([ct, 3, 3, 0, 5]), port_hint=80), "tls")
        for mv in (1, 2, 3, 4):
            self.assertEqual(det(bytes([22, 3, mv, 0, 5]), port_hint=80), "tls")
        self.assertNotEqual(det(b"\x16\x03\x00\x00\x05", port_hint=53), "tls")
        self.assertNotEqual(det(b"\x16\x03\x05\x00\x05", port_hint=53), "tls")
        self.assertNotEqual(det(b"\x16\x03\x03\x00", port_hint=53), "tls")
        self.assertNotEqual(det(b"\x16\x02\x03\x00\x05", port_hint=53), "tls")

        # Postgres strong binary magic + exact length boundaries (len==4, msg_len==3 rejected)
        pg_q = b"Q" + struct.pack("!I", 9) + b"SEL;\x00"
        self.assertNotEqual(det(b"Q\x00\x00\x04", port_hint=53), "postgres")
        self.assertNotEqual(det(b"Q" + struct.pack("!I", 3) + b"Q", port_hint=53), "postgres")
        self.assertEqual(det(struct.pack("!II", 8, 0x00030000), port_hint=80), "postgres")
        self.assertNotEqual(det(struct.pack("!II", 7, 0x00030000), port_hint=53), "postgres")
        self.assertEqual(det(struct.pack("!II", 8, 80877103), port_hint=80), "postgres")
        self.assertNotEqual(det(struct.pack("!II", 9, 80877103) + b"\x00", port_hint=53), "postgres")
        self.assertEqual(det(struct.pack("!IIII", 16, 80877102, 1, 2), port_hint=80), "postgres")
        self.assertNotEqual(det(struct.pack("!IIII", 16, 80877102, 1, 2)[:15], port_hint=53), "postgres")
        self.assertEqual(det(pg_q, port_hint=80), "postgres")
        self.assertEqual(det(pg_q + pg_q, port_hint=80), "postgres")
        # MQTT all types (1,2,3,4,8,12), len==1 rejected, type 13 rejected; WS all opcodes (1,2,8,9,10) & 7 rejected
        self.assertNotEqual(det(b"\x10", port_hint=53), "mqtt")
        for mtype in (1, 2, 3, 4, 8, 12):
            self.assertEqual(det(bytes([mtype << 4, 0]), port_hint=80), "mqtt")
        self.assertNotEqual(det(bytes([13 << 4, 0]), port_hint=53), "mqtt")
        self.assertEqual(det(b"\x10\x06\x00\x04MQTT", port_hint=80), "mqtt")
        self.assertEqual(det(b"\x30\x03abc", port_hint=80), "mqtt")
        for ws_op in (1, 2, 8, 9, 10):
            self.assertEqual(det(bytes([0x80 | ws_op, 0x80]), port_hint=80), "websocket")
        self.assertNotEqual(det(bytes([0x87, 0x80]), port_hint=53), "websocket")
        self.assertNotEqual(det(b"\x91\x80", port_hint=53), "websocket")  # RSV bit set
        self.assertNotEqual(det(b"\x81\x00", port_hint=53), "websocket")  # unmasked

        # Explicit port_hint takes precedence over portless structured binary heuristics; test ALL iSCSI opcodes (set Immediate bit 0x40 to avoid WS byte overlap on op 1/2)
        iscsi_bhs = bytes([0x03, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) + (b"\x00" * 40)
        for iscsi_op in (0, 1, 2, 3, 4, 5, 6, 0x20, 0x21, 0x23, 0x25):
            self.assertEqual(det(bytes([0x40 | iscsi_op]) + iscsi_bhs[1:], port_hint=0), "iscsi")
        self.assertNotEqual(det(bytes([0x47]) + iscsi_bhs[1:], port_hint=0), "iscsi")
        self.assertEqual(det(iscsi_bhs, port_hint=53), "dns")  # port_hint overrides portless binary
        # iSCSI negative boundaries: len 47, bit7=1, bad opcode, Final bit=0, reserved!=0, AHS*4 & DataSegLen BVA
        self.assertNotEqual(det(iscsi_bhs[:47], port_hint=0), "iscsi")
        self.assertNotEqual(det(bytes([0x83]) + iscsi_bhs[1:], port_hint=0), "iscsi")
        self.assertNotEqual(det(bytes([0x3F]) + iscsi_bhs[1:], port_hint=0), "iscsi")
        self.assertNotEqual(det(bytes([0x03, 0x00]) + iscsi_bhs[2:], port_hint=0), "iscsi")
        self.assertNotEqual(det(bytes([0x03, 0x80, 0x00, 0x01]) + iscsi_bhs[4:], port_hint=0), "iscsi")
        self.assertNotEqual(det(bytes([0x03, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10]) + b"\x00" * 40, port_hint=0), "iscsi")
        # Non-zero TotalAHSLength at data[4] = 1 -> 4 bytes AHS (total 52B accepted vs 51B rejected; kills data[5]*4 & data[4]*5)
        iscsi_ahs_ok = bytes([0x03, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]) + (b"\x00" * 44)
        self.assertEqual(det(iscsi_ahs_ok, port_hint=0), "iscsi")
        self.assertNotEqual(det(iscsi_ahs_ok[:-1], port_hint=0), "iscsi")

        # NTP (mode 1..6 vs 7/0), Memcached (exact 24B empty body), Kafka (len 12/13, api_key 0/74, api_ver 20/21, exact 8+client_len==msg_size)
        ntp_48 = bytes([0x23, 0x10]) + (b"\x00" * 46)  # stratum=16 exact boundary
        self.assertEqual(det(ntp_48, port_hint=0), "ntp")
        self.assertNotEqual(det(bytes([0x27, 0x01]) + b"\x00" * 46, port_hint=0), "ntp")
        self.assertNotEqual(det(bytes([0x23, 0x11]) + b"\x00" * 46, port_hint=0), "ntp")
        self.assertNotEqual(det(ntp_48[:47], port_hint=0), "ntp")
        memc = struct.pack("!BBHBBHIIQ", 0x80, 0x00, 3, 0, 0, 0, 3, 0, 0) + b"key"
        self.assertEqual(det(memc, port_hint=0), "memcached")
        self.assertEqual(det(struct.pack("!BBHBBHIIQ", 0x81, 0x01, 0, 0, 0, 0, 0, 0, 0), port_hint=0), "memcached")
        self.assertNotEqual(det(memc[:-1], port_hint=0), "memcached")
        kafka_pkt = struct.pack("!Ihhih", 14, 0, 20, 1, 6) + b"kray"  # api_key=0, api_ver=20, 8+6==14==msg_size
        self.assertEqual(det(kafka_pkt, port_hint=0), "kafka")
        self.assertEqual(det(struct.pack("!Ihhih", 14, 74, 0, 1, 4) + b"kray", port_hint=0), "kafka")
        self.assertNotEqual(det(struct.pack("!Ihhih", 14, 0, 21, 1, 4) + b"kray", port_hint=0), "kafka")
        self.assertNotEqual(det(struct.pack("!Ihh", 8, 0, 0) + b"\x00" * 4, port_hint=0), "kafka")  # len==12 (<14)
        self.assertNotEqual(det(struct.pack("!Ihh", 9, 0, 0) + b"\x00" * 5, port_hint=0), "kafka")  # len==13 (<14)
        self.assertNotEqual(det(kafka_pkt[:11], port_hint=0), "kafka")
        self.assertNotEqual(det(kafka_pkt[:-1], port_hint=0), "kafka")

        # ICMP (all 4 types 0,3,8,11; default port_hint=0), Bluetooth (all 4 types 1..4; zero handle rejected)
        for ic_t in (0, 3, 8, 11):
            self.assertEqual(det(bytes([ic_t, 15, 0, 0, 0, 1, 0, 1])), "icmp")
        self.assertNotEqual(det(bytes([10, 0, 0, 0, 0, 1, 0, 1]), port_hint=0), "icmp")
        icmp_pkt = bytes([8, 15, 0, 0, 0, 1, 0, 1])
        self.assertNotEqual(det(bytes([8, 16, 0, 0, 0, 1, 0, 1]), port_hint=0), "icmp")
        self.assertEqual(det(icmp_pkt, port_hint=9999), "http1")
        for bt_t in (1, 2, 3, 4):
            self.assertEqual(det(bytes([bt_t, 0x7E, 0x0E, 0x04, 0, 0, 0, 0, 0]), port_hint=0), "bluetooth")
        self.assertEqual(det(bytes([0x04, 0xFE, 0x0E, 0x04, 0, 0, 0, 0, 0]), port_hint=0), "bluetooth")
        self.assertEqual(det(bytes([0x04, 0xFF, 0x0E]) + b"\x00" * 6, port_hint=0), "http1")
        self.assertEqual(det(bytes([0x01, 0x00, 0x00]) + b"\x00" * 6, port_hint=0), "http1")
        self.assertEqual(det(bytes([0x04, 0x00, 0x00]) + b"\x00" * 6, port_hint=0), "http1")

        # Wi-Fi 802.11 subtypes (exact boundary checks: mgmt<=13, ctrl>=7, data<=12) & rejection cases
        mac1, mac2 = b"\xaa\xbb\xcc\xdd\xee\x01", b"\xaa\xbb\xcc\xdd\xee\x02"
        for fc in (0x00D0, 0x0074, 0x00C8):  # mgmt(0,sub13), ctrl(1,sub7), data(2,sub12)
            wifi_pkt = struct.pack("<HH", fc, 100) + mac1 + mac2 + b"\x00" * 8
            self.assertEqual(det(wifi_pkt, port_hint=0), "wifi", hex(fc))
        for bad_fc in (0x00E0, 0x0064, 0x00D8, 0x0081):  # sub14, ctrl sub6, data sub13, ver!=0
            self.assertNotEqual(det(struct.pack("<HH", bad_fc, 100) + mac1 + mac2 + b"\x00" * 8, port_hint=0), "wifi", hex(bad_fc))
        self.assertNotEqual(det(struct.pack("<HH", 0x0080, 0x8000) + mac1 + mac2 + b"\x00" * 8, port_hint=0), "wifi")
        self.assertNotEqual(det(struct.pack("<HH", 0x0080, 100) + mac1 + mac1 + b"\x00" * 8, port_hint=0), "wifi")
        self.assertNotEqual(det(struct.pack("<HH", 0x0080, 100) + (b"\x00" * 6) + mac2 + b"\x00" * 8, port_hint=0), "wifi")
        self.assertNotEqual(det(struct.pack("<HH", 0x0080, 100) + mac1 + (b"\x00" * 6) + b"\x00" * 8, port_hint=0), "wifi")

        # dissect_frame edge cases: empty, unknown proto, exception -> CORRUPTED_FRAME, alias canonical ID
        self.assertEqual(self._field_map(proto_detector.dissect_frame(b"", proto_hint="dns"))["Frame Status"], "EMPTY_PAYLOAD")
        self.assertEqual(self._field_map(proto_detector.dissect_frame(b"xyz", proto_hint="unknown_xyz"))["Frame Status"], "UNSUPPORTED_PROTOCOL")
        self.assertEqual(self._field_map(proto_detector.dissect_frame(b"\x00\x01", proto_hint="dns"))["Frame Status"], "TRUNCATED_FRAME")
        bad_spec = proto_catalog.ProtocolSpec(
            proto_id="broken_proto",
            name="Broken",
            osi="L7",
            transport="TCP",
            default_ports=(),
            aliases=(),
            description="d",
            dissect_handler=lambda _d: (_ for _ in ()).throw(ValueError("boom")),
            sample_builder=lambda: b"x",
        )
        with mock.patch.object(proto_detector.REGISTRY, "lookup", return_value=bad_spec):
            f_err = proto_detector.dissect_frame(b"abc", proto_hint="broken_proto")
        self.assertEqual(self._field_map(f_err)["Frame Status"], "MALFORMED_OR_TRUNCATED")


class TestProtoL2L4StorageWebModelsFormatter(unittest.TestCase):
    """Golden field-level unit tests for dissectors_l2_l4, dissectors_l7_storage, dissectors_l7_web, models, formatter."""

    @staticmethod
    def _fmap(frame: proto_models.DissectedFrame) -> dict[str, str]:
        return {f.name: str(f.value) for f in frame.fields}

    @staticmethod
    def _hmap(frame: proto_models.DissectedFrame) -> dict[str, str]:
        return {f.name: str(f.hex_repr) for f in frame.fields}

    def test_dissectors_l2_l4_golden_fields_and_boundaries(self) -> None:
        """Cover every L2-L4 dissector, TCP TLV options, and truncated/boundary paths."""
        self.assertEqual(l2_l4._format_mac(b"\x01\xab\xcd\xef\x00\x12"), "01:ab:cd:ef:00:12")
        self.assertEqual(l2_l4._format_ipv4(b"\x0a\x14\x1e\x28"), "10.20.30.40")
        self.assertEqual(l2_l4._ethertype_label(0x0800), "IPv4")
        self.assertEqual(l2_l4._ethertype_label(0x9999), "0x9999")
        self.assertEqual(l2_l4._ip_proto_label(6), "TCP")
        self.assertEqual(l2_l4._ip_proto_label(250), "Proto(250)")

        # _parse_tcp_options: NOP-only, MSS, WScale, SACKPerm, Timestamps, unknown, EOL, truncated, invalid_len
        self.assertEqual(l2_l4._parse_tcp_options(b"\x01\x01"), "NOP-only")
        opts_all = (
            b"\x01"
            + b"\x02\x04\x05\xb4"  # MSS=1460
            + b"\x03\x03\x07"  # WScale=7
            + b"\x04\x02"  # SACKPerm
            + b"\x08\x0a" + struct.pack("!II", 111, 222)  # Timestamps
            + b"\x1e\x03\xaa"  # unknown Opt(30,len=3)
            + b"\x00\x02\x04\x01\x01"  # EOL stops parsing
        )
        self.assertEqual(
            l2_l4._parse_tcp_options(opts_all),
            "MSS=1460, WScale=7, SACKPerm, Timestamps(TSval=111,TSecr=222), Opt(30,len=3), EOL",
        )
        self.assertEqual(l2_l4._parse_tcp_options(b"\x02"), "Kind(2,truncated)")
        self.assertEqual(l2_l4._parse_tcp_options(b"\x02\x01"), "Kind(2,invalid_len=1)")
        self.assertEqual(l2_l4._parse_tcp_options(b"\x02\x06\x00"), "Kind(2,invalid_len=6)")

        # ICMP: <8B, Echo Request (8), Echo Reply (0), Dest Unreachable (3 - no Identifier/Seq)
        self.assertEqual(l2_l4.dissect_icmp(b"\x08" * 7).fields, [])
        m_icmp_req = self._fmap(l2_l4.dissect_icmp(struct.pack("!BBHHH", 8, 0, 0x1234, 0x00AA, 7)))
        self.assertEqual(m_icmp_req["Type"], "Echo Request (8)")
        self.assertEqual(m_icmp_req["Identifier"], "0x00aa (170)")
        self.assertEqual(m_icmp_req["Sequence Number"], "7")
        m_icmp_rep = self._fmap(l2_l4.dissect_icmp(struct.pack("!BBHHH", 0, 0, 0x1111, 0x0001, 2)))
        self.assertEqual(m_icmp_rep["Type"], "Echo Reply (0)")
        self.assertEqual(m_icmp_rep["Sequence Number"], "2")
        m_icmp_unr = self._fmap(l2_l4.dissect_icmp(struct.pack("!BBHHH", 3, 1, 0x2222, 0, 0)))
        self.assertEqual(m_icmp_unr["Type"], "Destination Unreachable (3)")
        self.assertNotIn("Identifier", m_icmp_unr)

        # ARP: <28B, Request(1), Reply(2), Unknown(9) + exact hex_repr & Target MAC
        self.assertEqual(l2_l4.dissect_arp(b"\x00" * 27).fields, [])
        arp_req = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + b"\xaa\xbb\xcc\xdd\xee\x01\x0a\x00\x00\x01\x11\x22\x33\x44\x55\x66\x0a\x00\x00\x02"
        f_arp_req = l2_l4.dissect_arp(arp_req)
        self.assertIn("Who has 10.0.0.2? Tell 10.0.0.1", f_arp_req.summary)
        self.assertEqual(self._fmap(f_arp_req)["Sender MAC"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(self._fmap(f_arp_req)["Target MAC"], "11:22:33:44:55:66")
        self.assertEqual(self._fmap(f_arp_req)["Target IP"], "10.0.0.2")
        self.assertEqual(
            (self._hmap(f_arp_req)["Hardware Type"], self._hmap(f_arp_req)["Protocol Type"], self._hmap(f_arp_req)["Opcode"]),
            ("0001", "0800", "0001"),
        )
        arp_rep = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + arp_req[8:]
        self.assertIn("10.0.0.1 is at aa:bb:cc:dd:ee:01", l2_l4.dissect_arp(arp_rep).summary)
        arp_unk = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 9) + arp_req[8:]
        self.assertIn("Op(9)", self._fmap(l2_l4.dissect_arp(arp_unk))["Opcode"])

        # Wi-Fi: <24B, all 4 frame types, exact 30B WDS (no QoS), 32B WDS+QoS + exact hex_repr
        self.assertEqual(l2_l4.dissect_wifi(b"\x00" * 23).fields, [])
        fc_wds_qos = (2 << 2) | (8 << 4) | (1 << 8) | (1 << 9)
        wifi_wds30 = (
            struct.pack("<HH", fc_wds_qos, 314)
            + b"\x01\x02\x03\x04\x05\x06"
            + b"\x11\x12\x13\x14\x15\x16"
            + b"\x21\x22\x23\x24\x25\x26"
            + struct.pack("<H", (42 << 4) | 3)
            + b"\x31\x32\x33\x34\x35\x36"
        )
        m_w30 = self._fmap(l2_l4.dissect_wifi(wifi_wds30))
        self.assertEqual(m_w30["WDS Source Address (A4)"], "31:32:33:34:35:36")
        self.assertNotIn("QoS Control", m_w30)
        wifi_full = wifi_wds30 + struct.pack("<H", 0x0005)
        f_wifi = l2_l4.dissect_wifi(wifi_full)
        m_wifi, h_wifi = self._fmap(f_wifi), self._hmap(f_wifi)
        self.assertEqual(m_wifi["Duration / ID"], "314 us")
        self.assertEqual(m_wifi["BSSID / Dest Address (A3)"], "21:22:23:24:25:26")
        self.assertEqual(m_wifi["Sequence Number"], "42")
        self.assertEqual(m_wifi["Fragment Number"], "3")
        self.assertEqual(m_wifi["WDS Source Address (A4)"], "31:32:33:34:35:36")
        self.assertIn("TID=5", m_wifi["QoS Control"])
        self.assertEqual((h_wifi["Transmitter Address (A2)"], h_wifi["QoS Control"]), ("111213141516", "0500"))
        for ft, flbl in ((0, "Management"), (1, "Control"), (2, "Data"), (3, "Extension")):
            wp = struct.pack("<HH", ft << 2, 10) + b"\x01" * 6 + b"\x02" * 6 + b"\x03" * 6 + struct.pack("<H", 0)
            self.assertIn(flbl, self._fmap(l2_l4.dissect_wifi(wp))["Frame Control"])
        # Plain mgmt frame (no A4, no QoS)
        wifi_plain = struct.pack("<HH", 0x0080, 10) + b"\x01" * 6 + b"\x02" * 6 + b"\x03" * 6 + struct.pack("<H", 0)
        m_wifi_p = self._fmap(l2_l4.dissect_wifi(wifi_plain))
        self.assertNotIn("WDS Source Address (A4)", m_wifi_p)
        self.assertNotIn("QoS Control", m_wifi_p)

        # Bluetooth: <9B, empty payload vs non-empty ATT payload + packet_type distinct from last byte & exact hex_repr
        self.assertEqual(l2_l4.dissect_bluetooth(b"\x02" * 8).fields, [])
        bt_empty = struct.pack("<BHHHH", 2, 0x2042, 4, 0, 0x0004)
        f_bt0 = l2_l4.dissect_bluetooth(bt_empty)
        m_bt0, h_bt0 = self._fmap(f_bt0), self._hmap(f_bt0)
        self.assertEqual(m_bt0["HCI Packet Type"], "HCI ACL Data (0x02)")
        self.assertEqual(m_bt0["Connection Handle"], "0x042")
        self.assertIn("ATT", m_bt0["L2CAP Channel ID"])
        self.assertEqual(h_bt0["L2CAP Payload Length"], "0000")
        self.assertNotIn("L2CAP Payload", m_bt0)
        bt_data = struct.pack("<BHHHH", 2, 0x0042, 7, 3, 0x0004) + b"\xde\xad\xbe"
        f_bt_d = l2_l4.dissect_bluetooth(bt_data)
        self.assertEqual(self._fmap(f_bt_d)["HCI Packet Type"], "HCI ACL Data (0x02)")
        self.assertEqual(self._fmap(f_bt_d)["L2CAP Payload"], "deadbe")
        self.assertEqual(self._hmap(f_bt_d)["L2CAP Payload Length"], "0300")

        # VLAN (<4B, 4B no inner ethertype, 6B with inner ethertype), Eth 802.3 (<18B, >=18B), QinQ (<10B, >=10B)
        self.assertEqual(l2_l4.dissect_vlan(b"\x81\x00\x00").fields, [])
        vlan_4 = struct.pack("!HH", 0x8100, (5 << 13) | (1 << 12) | 100)
        m_v4 = self._fmap(l2_l4.dissect_vlan(vlan_4))
        self.assertEqual((m_v4["VLAN Identifier (VID)"], m_v4["Drop Eligible Indicator (DEI)"]), ("100", "1"))
        self.assertNotIn("Encapsulated EtherType", m_v4)
        m_v6 = self._fmap(l2_l4.dissect_vlan(vlan_4 + struct.pack("!H", 0x86DD)))
        self.assertIn("IPv6", m_v6["Encapsulated EtherType"])

        self.assertEqual(l2_l4.dissect_eth_8023(b"\x00" * 17).fields, [])
        eth_pkt = b"\x01\x02\x03\x04\x05\x06\x0a\x0b\x0c\x0d\x0e\x0f\x08\x00" + b"ABCD" + struct.pack("!I", 0x11223344)
        m_eth = self._fmap(l2_l4.dissect_eth_8023(eth_pkt))
        self.assertEqual(m_eth["Destination MAC"], "01:02:03:04:05:06")
        self.assertEqual(m_eth["Source MAC"], "0a:0b:0c:0d:0e:0f")
        self.assertEqual(m_eth["Payload Length"], "4 bytes")
        self.assertIn("0x11223344", m_eth["Frame Check Sequence (FCS)"])

        self.assertEqual(l2_l4.dissect_qinq_8021ad(b"\x88\xa8" * 4).fields, [])
        qinq = struct.pack("!HHHHH", 0x88A8, 200, 0x8100, 300, 0x0800)
        f_qq = l2_l4.dissect_qinq_8021ad(qinq)
        m_qq = self._fmap(f_qq)
        self.assertEqual((m_qq["Outer S-VID"], m_qq["Inner C-VID"]), ("200", "300"))
        self.assertEqual(self._hmap(f_qq)["Inner C-TAG TPID"], "8100")
        self.assertIn("IPv4", m_qq["Encapsulated EtherType"])

        # IPv4 (<20B, valid IHL=20 + hex_repr, invalid IHL=12 warning), IPv6 (<40B, valid 40B + trailing bytes + hex_repr)
        self.assertEqual(l2_l4.dissect_ipv4(b"\x45" * 19).fields, [])
        ip4_ok = struct.pack("!BBHHHBBH4s4s", 0x45, 0x29, 60, 0x1234, 0x6000, 64, 6, 0xABCD, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
        f_ip4 = l2_l4.dissect_ipv4(ip4_ok)
        m_ip4, h_ip4 = self._fmap(f_ip4), self._hmap(f_ip4)
        self.assertNotIn("Header Warning", m_ip4)
        self.assertEqual((m_ip4["Source IP"], m_ip4["Destination IP"], m_ip4["Time To Live (TTL)"]), ("10.0.0.1", "10.0.0.2", "64"))
        self.assertEqual((h_ip4["DSCP & ECN"], h_ip4["Protocol"]), ("29", "06"))
        self.assertIn("DF=1, MF=1", m_ip4["Identification & Flags"])
        ip4_bad_ihl = bytes([0x43]) + ip4_ok[1:]
        self.assertIn("Header Warning", self._fmap(l2_l4.dissect_ipv4(ip4_bad_ihl)))

        self.assertEqual(l2_l4.dissect_ipv6(b"\x60" * 39).fields, [])
        v6_src = ipaddress.IPv6Address("2001:db8::1").packed
        v6_dst = ipaddress.IPv6Address("2001:db8::2").packed
        ip6_pkt = struct.pack("!IHBB", (6 << 28) | (0x12 << 20) | 0x34567, 24, 17, 55) + v6_src + v6_dst + b"\xff"
        f_ip6 = l2_l4.dissect_ipv6(ip6_pkt)
        m_ip6, h_ip6 = self._fmap(f_ip6), self._hmap(f_ip6)
        self.assertEqual(m_ip6["Flow Label"], "0x34567")
        self.assertEqual(m_ip6["Next Header"], "UDP (17)")
        self.assertEqual((h_ip6["Payload Length"], h_ip6["Destination IPv6 Address"]), ("0018", v6_dst.hex()))
        self.assertIn("2001:db8::1", m_ip6["Source IPv6 Address"])
        self.assertIn("2001:db8::2", m_ip6["Destination IPv6 Address"])

        # TCP (<20B, DOFF<20 warning, DOFF=20 no options + FIN bit0, DOFF=24 with MSS option + hex_repr), UDP (<8B, empty & payload + hex)
        self.assertEqual(l2_l4.dissect_tcp_segment(b"\x00" * 19).fields, [])
        tcp_bad_doff = struct.pack("!HHIIHHHH", 1234, 80, 10, 20, (4 << 12) | 0x00, 4096, 0x1111, 0)
        m_tbad = self._fmap(l2_l4.dissect_tcp_segment(tcp_bad_doff))
        self.assertIn("Header Warning", m_tbad)
        self.assertIn("0x00", m_tbad["Flags"])
        tcp_doff20_fin = struct.pack("!HHIIHHHH", 1234, 80, 10, 20, (5 << 12) | 0x01, 4096, 0x1111, 0)
        m_t20 = self._fmap(l2_l4.dissect_tcp_segment(tcp_doff20_fin))
        self.assertIn("FIN", m_t20["Flags"])
        self.assertNotIn("TCP Options", m_t20)
        tcp_opts = struct.pack("!HHIIHHHH", 50000, 443, 100, 200, (6 << 12) | 0x1A, 8192, 0x2222, 0) + b"\x02\x04\x05\xb4"
        f_topts = l2_l4.dissect_tcp_segment(tcp_opts)
        m_topts = self._fmap(f_topts)
        self.assertNotIn("Header Warning", m_topts)
        self.assertIn("SYN|ACK|PSH", m_topts["Flags"])
        self.assertIn("MSS=1460", m_topts["TCP Options"])
        self.assertEqual(self._hmap(f_topts)["Destination Port"], "01bb")

        self.assertEqual(l2_l4.dissect_udp_datagram(b"\x00" * 7).fields, [])
        self.assertNotIn("Datagram Payload", self._fmap(l2_l4.dissect_udp_datagram(struct.pack("!HHHH", 53, 5353, 8, 0))))
        f_udp = l2_l4.dissect_udp_datagram(struct.pack("!HHHH", 53, 5353, 12, 0xCAFE) + b"ping")
        self.assertEqual(self._fmap(f_udp)["Datagram Payload"], "ping")
        self.assertEqual(self._hmap(f_udp)["Source Port"], "0035")

        # Full stack: <34B, bad IHL<20 (with trailing bytes + hex_repr), truncated L4, IHL=24 + DOFF=20 (odd 5 words) + L7 HTTP payload
        self.assertEqual(l2_l4.dissect_full_stack(b"\x00" * 33).fields, [])
        eth14 = b"\x01\x02\x03\x04\x05\x06\x0a\x0b\x0c\x0d\x0e\x0f\x08\x00"
        f_fs_bad = l2_l4.dissect_full_stack(eth14 + bytes([0x43]) + ip4_ok[1:] + b"\x99\x88")
        self.assertIn("MALFORMED_IPV4_IHL", f_fs_bad.summary)
        self.assertEqual(len(self._hmap(f_fs_bad)["L3 IPv4 Header"]), 40)
        self.assertIn("TRUNCATED_L4", l2_l4.dissect_full_stack(eth14 + ip4_ok + b"\x00" * 10).summary)
        ip4_24 = bytes([0x46]) + ip4_ok[1:] + b"\x01\x01\x01\x01"
        full_ok = eth14 + ip4_24 + tcp_doff20_fin + b"GET /ok HTTP/1.1\r\n"
        f_fs = l2_l4.dissect_full_stack(full_ok)
        m_fs = self._fmap(f_fs)
        self.assertIn("10.0.0.1->10.0.0.2", f_fs.summary)
        self.assertEqual(m_fs["L7 HTTP/1.1 Payload"], "GET /ok HTTP/1.1")
        self.assertIn("DOFF=20B", m_fs["L4 TCP Header"])

    def test_dissectors_l7_storage_golden_fields_and_boundaries(self) -> None:
        """Cover SSH, NTP, AF_UNIX, NFS, SMB2/3, FTP, iSCSI, and Memcached exact fields & negative paths."""
        # SSH: banner (3-part, 2-part), binary (<5B, 5B, >=6B with hex_repr)
        m_ssh3 = self._fmap(l7_storage.dissect_ssh(b"SSH-2.0-OpenSSH_9.6\r\n"))
        self.assertEqual((m_ssh3["Protocol Version"], m_ssh3["Software Version"]), ("SSH-2.0", "OpenSSH_9.6"))
        m_ssh2 = self._fmap(l7_storage.dissect_ssh(b"SSH-2.0\n"))
        self.assertEqual(m_ssh2["Software Version"], "2.0")
        self.assertEqual(l7_storage.dissect_ssh(b"\x00\x01\x02\x03").fields, [])
        f_ssh_bin = l7_storage.dissect_ssh(struct.pack("!IBB", 32, 6, 20))
        self.assertEqual(self._fmap(f_ssh_bin)["Message Type"], "SSH_MSG_KEXINIT (20)")
        self.assertEqual(self._hmap(f_ssh_bin)["Message Type"], "14")
        self.assertEqual(self._fmap(l7_storage.dissect_ssh(struct.pack("!IB", 16, 4)))["Message Type"], "Type(0) (0)")

        # NTP: <48B vs 48B + all modes 1..5 & exact hex_repr
        self.assertEqual(l7_storage.dissect_ntp(b"\x23" * 47).fields, [])
        ntp_pkt = struct.pack("!BBBb", 0x23, 2, 6, -20) + (b"\x00" * 8) + b"GPS\x00" + (b"\x00" * 32)
        f_ntp = l7_storage.dissect_ntp(ntp_pkt)
        m_ntp = self._fmap(f_ntp)
        self.assertEqual((m_ntp["Version Number (VN)"], m_ntp["Mode"], m_ntp["Stratum"]), ("4", "Client (3)", "2"))
        self.assertEqual(self._hmap(f_ntp)["Precision"], "ec")
        self.assertIn("-20", m_ntp["Precision"])
        self.assertEqual(m_ntp["Reference ID"], "GPS\x00")
        for n_mode, n_lbl in ((1, "Symmetric Active"), (2, "Symmetric Passive"), (3, "Client"), (4, "Server"), (5, "Broadcast")):
            self.assertIn(n_lbl, self._fmap(l7_storage.dissect_ntp(bytes([(4 << 3) | n_mode]) + ntp_pkt[1:]))["Mode"])

        # AF_UNIX: <16B text vs >=16B binary (empty & >64B truncated payload + hex_repr)
        self.assertEqual(self._fmap(l7_storage.dissect_unix(b"hello"))["Payload Buffer"], "hello")
        unix_16 = struct.pack("!IIII", 0x554E4958, 1234, 1000, 1000)
        self.assertNotIn("IPC Payload", self._fmap(l7_storage.dissect_unix(unix_16)))
        f_unix = l7_storage.dissect_unix(unix_16 + (b"P" * 70))
        m_unix = self._fmap(f_unix)
        self.assertEqual((m_unix["Sender PID"], len(m_unix["IPC Payload"])), ("1234", 64))
        self.assertEqual(self._hmap(f_unix)["IPC Magic Header"], "554e4958")

        # NFS: <24B, UDP raw CALL (0) vs TCP record-mark REPLY (1) + all procedures + hex_repr
        self.assertEqual(l7_storage.dissect_nfs(b"\x00" * 23).fields, [])
        nfs_call = struct.pack("!IIIIII", 0x11223344, 0, 2, 100003, 3, 6)
        f_nfs_c = l7_storage.dissect_nfs(nfs_call)
        m_nfs_c = self._fmap(f_nfs_c)
        self.assertEqual(m_nfs_c["RPC Message Type"], "CALL (0)")
        self.assertEqual(m_nfs_c["Program Number"], "NFS (100003)")
        self.assertEqual(m_nfs_c["NFS Procedure"], "READ (6)")
        self.assertEqual(self._hmap(f_nfs_c)["Program Version"], "00000003")
        for n_proc, n_plbl in ((0, "NULL"), (1, "GETATTR"), (2, "SETATTR"), (3, "LOOKUP"), (4, "ACCESS"), (6, "READ"), (7, "WRITE"), (8, "CREATE")):
            self.assertIn(n_plbl, self._fmap(l7_storage.dissect_nfs(struct.pack("!IIIIII", 1, 0, 2, 100003, 3, n_proc)))["NFS Procedure"])
        nfs_tcp_rep = struct.pack("!I", 0x80000018) + struct.pack("!IIIIII", 0x55667788, 1, 2, 100005, 4, 99)
        m_nfs_r = self._fmap(l7_storage.dissect_nfs(nfs_tcp_rep))
        self.assertEqual(m_nfs_r["RPC Message Type"], "REPLY (1)")
        self.assertEqual(m_nfs_r["Program Number"], "PROG(100005) (100005)")
        self.assertEqual(m_nfs_r["NFS Procedure"], "PROC(99) (99)")

        # SMB: <64B, non-SMB 64B (kills L181 or->and!), raw SMB2 64B + all commands + hex_repr, NetBIOS 4B-framed SMB2
        self.assertEqual(l7_storage.dissect_smb(b"\xfeSMB" + b"\x00" * 59).fields, [])
        self.assertEqual(l7_storage.dissect_smb(b"NOT!" + b"\x00" * 60).fields, [])
        smb_hdr = bytearray(64)
        smb_hdr[0:4] = b"\xfeSMB"
        struct.pack_into("<H", smb_hdr, 4, 64)
        struct.pack_into("<I", smb_hdr, 8, 0xC0000022)
        struct.pack_into("<H", smb_hdr, 12, 0x0008)
        struct.pack_into("<Q", smb_hdr, 24, 99)
        struct.pack_into("<Q", smb_hdr, 40, 0xABCDEF01)
        f_smb = l7_storage.dissect_smb(bytes(smb_hdr))
        m_smb = self._fmap(f_smb)
        self.assertEqual(m_smb["Command Code"], "READ (0x0008)")
        self.assertEqual(self._hmap(f_smb)["Command Code"], "0800")
        self.assertEqual(m_smb["Message ID"], "99")
        for s_cmd, s_lbl in ((0, "NEGOTIATE"), (1, "SESSION_SETUP"), (2, "LOGOFF"), (3, "TREE_CONNECT"), (4, "TREE_DISCONNECT"), (5, "CREATE"), (6, "CLOSE"), (8, "READ"), (9, "WRITE"), (14, "IOCTL")):
            struct.pack_into("<H", smb_hdr, 12, s_cmd)
            self.assertIn(s_lbl, self._fmap(l7_storage.dissect_smb(bytes(smb_hdr)))["Command Code"])
        struct.pack_into("<H", smb_hdr, 12, 0x0008)
        nb_smb = bytes([0x00, 0x00, 0x00, 64]) + bytes(smb_hdr)
        self.assertEqual(self._fmap(l7_storage.dissect_smb(nb_smb))["Command Code"], "READ (0x0008)")

        # FTP: 3-digit response, command with >32B args (kills [:32]->[:33]), command without args, LF-only
        m_ftp_r = self._fmap(l7_storage.dissect_ftp(b"220 Ready\r\n"))
        self.assertEqual((m_ftp_r["Response Code"], m_ftp_r["Response Description"]), ("220", "Ready"))
        f_ftp_c = l7_storage.dissect_ftp(b"user " + b"a" * 40 + b"\n")
        self.assertEqual(self._fmap(f_ftp_c)["FTP Command"], "USER")
        self.assertEqual(len(self._hmap(f_ftp_c)["Arguments"]), 64)
        self.assertEqual(self._fmap(l7_storage.dissect_ftp(b"QUIT\r\n"))["Arguments"], "<none>")

        # iSCSI: <48B vs 48B Immediate=1/0 + all opcodes + hex_repr
        self.assertEqual(l7_storage.dissect_iscsi(b"\x00" * 47).fields, [])
        iscsi = bytearray(48)
        iscsi[0] = 0x41  # Immediate=1, opcode=0x01 SCSI Command
        iscsi[5:8] = b"\x00\x01\x00"  # 256 bytes
        struct.pack_into("!Q", iscsi, 8, 3)
        struct.pack_into("!I", iscsi, 16, 0x01020304)
        struct.pack_into("!I", iscsi, 24, 77)
        f_iscsi = l7_storage.dissect_iscsi(bytes(iscsi))
        m_iscsi = self._fmap(f_iscsi)
        self.assertEqual(m_iscsi["Data Segment Length"], "256 bytes")
        self.assertEqual(self._hmap(f_iscsi)["Data Segment Length"], "000100")
        self.assertEqual(m_iscsi["Logical Unit Number (LUN)"], "3")
        self.assertEqual(m_iscsi["Command Sequence (CmdSN)"], "77")
        self.assertEqual(f_iscsi.fields[0].description, "Immediate")
        for i_op, i_lbl in ((0, "NOP-Out"), (1, "SCSI Command"), (2, "SCSI Task Mgmt"), (3, "Login Request"), (4, "Text Request"), (5, "SCSI Data-Out"), (6, "Logout Request"), (0x20, "NOP-In"), (0x21, "SCSI Response"), (0x23, "Login Response"), (0x25, "SCSI Data-In")):
            iscsi[0] = i_op
            self.assertIn(i_lbl, self._fmap(l7_storage.dissect_iscsi(bytes(iscsi)))["Opcode"])

        # Memcached: <24B, Request(0x80) with key+extras + all opcodes + hex_repr, Response(0x81) no key, unknown magic
        self.assertEqual(l7_storage.dissect_memcached(b"\x80" * 23).fields, [])
        mc_req = struct.pack("!BBHBBHIIQ", 0x80, 0x01, 4, 2, 0, 0, 6, 0x55, 0x99) + b"\x00\x00myky"
        f_mc = l7_storage.dissect_memcached(mc_req)
        m_mc = self._fmap(f_mc)
        self.assertEqual((m_mc["Magic Byte"], m_mc["Opcode"], m_mc["Cache Key"]), ("Request (0x80)", "SET (0x01)", "myky"))
        self.assertEqual((self._hmap(f_mc)["Opcode"], self._hmap(f_mc)["Opaque Token"]), ("01", "00000055"))
        for mc_op, mc_lbl in ((0, "GET"), (1, "SET"), (2, "ADD"), (3, "REPLACE"), (4, "DELETE")):
            self.assertIn(mc_lbl, self._fmap(l7_storage.dissect_memcached(struct.pack("!BBHBBHIIQ", 0x80, mc_op, 0, 0, 0, 0, 0, 0, 0)))["Opcode"])
        mc_resp = struct.pack("!BBHBBHIIQ", 0x81, 0x00, 0, 0, 0, 0, 0, 0, 0)
        self.assertEqual(self._fmap(l7_storage.dissect_memcached(mc_resp))["Magic Byte"], "Response (0x81)")
        self.assertNotIn("Cache Key", self._fmap(l7_storage.dissect_memcached(mc_resp)))
        self.assertEqual(self._fmap(l7_storage.dissect_memcached(struct.pack("!BBHBBHIIQ", 0x99, 0xFE, 0, 0, 0, 0, 0, 0, 0)))["Magic Byte"], "0x99")

    def test_dissectors_l7_web_models_and_formatter_golden(self) -> None:
        """Cover HTTP/1.1, HTTP/2+gRPC+Protobuf, TLS, WebSocket, models.py, and formatter.py."""
        # HTTP/1.1 request (0/1/2/3-part), response (0/1/2/3-part), LF-only, exact 120B vs 121B body truncation
        f_empty_req = proto_models.DissectedFrame("http1", "HTTP/1.1", "L7", "")
        l7_web._dissect_http1_request_line(f_empty_req, "", [])
        self.assertEqual((self._fmap(f_empty_req)["Method"], self._hmap(f_empty_req)["Method"]), ("GET", ""))
        f_empty_resp = proto_models.DissectedFrame("http1", "HTTP/1.1", "L7", "")
        l7_web._dissect_http1_response_line(f_empty_resp, "", [])
        self.assertEqual(self._fmap(f_empty_resp)["Version"], "HTTP/1.1")
        http_req120 = b"POST /api HTTP/1.1\r\nHost: kray.local\r\nNoColonLine\r\n\r\n" + (b"x" * 120)
        f_h1_120 = l7_web.dissect_http1(http_req120)
        m_h1, h_h1 = self._fmap(f_h1_120), self._hmap(f_h1_120)
        self.assertEqual((m_h1["Method"], m_h1["Request URI"], m_h1["Protocol Version"], m_h1["Header [Host]"]), ("POST", "/api", "HTTP/1.1", "kray.local"))
        self.assertEqual((h_h1["Method"], h_h1["Request URI"], h_h1["Protocol Version"]), (b"POST".hex(), b"/api".hex(), b"HTTP/1.1".hex()))
        self.assertEqual(f_h1_120.summary, "HTTP Request: POST /api HTTP/1.1")
        self.assertEqual(m_h1["Payload Body"], "x" * 120)
        self.assertNotIn("Header [NoColonLine]", m_h1)
        f_h1_121 = l7_web.dissect_http1(b"GET /a\r\n\r\n" + (b"y" * 121))
        self.assertEqual(f_h1_121.summary, "HTTP Request: GET /a")
        self.assertEqual((self._fmap(f_h1_121)["Protocol Version"], self._hmap(f_h1_121)["Protocol Version"]), ("HTTP/1.1", ""))
        self.assertEqual(self._fmap(f_h1_121)["Payload Body"], ("y" * 120) + "...")
        f_h1_1p_req = l7_web.dissect_http1(b"GET")
        self.assertEqual(f_h1_1p_req.summary, "HTTP Request: GET")
        self.assertEqual((self._fmap(f_h1_1p_req)["Request URI"], self._hmap(f_h1_1p_req)["Request URI"]), ("/", ""))
        f_h1_resp = l7_web.dissect_http1(b"HTTP/1.1 404 Not Found\nX-Id: 7\n\nshort")
        m_h1_resp, h_h1_resp = self._fmap(f_h1_resp), self._hmap(f_h1_resp)
        self.assertEqual((m_h1_resp["Version"], m_h1_resp["Status Code"], m_h1_resp["Status Reason"], m_h1_resp["Payload Body"]), ("HTTP/1.1", "404", "Not Found", "short"))
        self.assertEqual((h_h1_resp["Version"], h_h1_resp["Status Code"], h_h1_resp["Status Reason"]), (b"HTTP/1.1".hex(), b"404".hex(), b"Not Found".hex()))
        f_h1_2p = l7_web.dissect_http1(b"HTTP/1.1 204\r\n")
        self.assertEqual((self._fmap(f_h1_2p)["Status Code"], self._hmap(f_h1_2p)["Status Code"], self._fmap(f_h1_2p)["Status Reason"], self._hmap(f_h1_2p)["Status Reason"]), ("204", b"204".hex(), "OK", ""))
        f_h1_1p_resp = l7_web.dissect_http1(b"HTTP/1.1")
        self.assertEqual((self._fmap(f_h1_1p_resp)["Status Code"], self._hmap(f_h1_1p_resp)["Status Code"]), ("200", ""))

        # HTTP/1.1 credential redaction, terminal ESC/BEL escaping, & mixed LF/CRLF smuggling detection
        secret_req = (
            b"POST /api?api_key=sk_live_999&page=1 HTTP/1.1\r\n"
            b"Host: a\x1b[31mRED\r\n"
            b"Authorization: Bearer SECRET_JWT_TOKEN\r\n"
            b"Cookie: session_id=SUPER_SECRET_COOKIE\r\n"
            b"X-API-Key: raw_key_123\r\n"
            b"\r\n"
            b'{"password":"Hunter2!"}'
        )
        f_sec = l7_web.dissect_http1(secret_req)
        m_sec, h_sec = self._fmap(f_sec), self._hmap(f_sec)
        self.assertNotIn("sk_live_999", m_sec["Request URI"])
        self.assertIn("[REDACTED]", m_sec["Request URI"])
        self.assertEqual(h_sec["Request URI"], "")
        self.assertEqual(m_sec["Header [Authorization]"], "[REDACTED]")
        self.assertEqual(m_sec["Header [Cookie]"], "[REDACTED]")
        self.assertEqual(m_sec["Header [X-API-Key]"], "[REDACTED]")
        self.assertNotIn("Hunter2!", m_sec["Payload Body"])
        self.assertNotIn("\x1b", m_sec["Header [Host]"])
        self.assertIn("\\x1b", m_sec["Header [Host]"])
        sec_dump = json.dumps(f_sec.to_dict())
        for leak in ("SECRET_JWT_TOKEN", "SUPER_SECRET_COOKIE", "sk_live_999", "Hunter2!", "raw_key_123"):
            self.assertNotIn(leak, sec_dump)

        smug_req = b"GET / HTTP/1.1\nHost: victim\nAuthorization: Bearer SMUG_SECRET\n\nBody\r\n"
        f_smug = l7_web.dissect_http1(smug_req)
        m_smug = self._fmap(f_smug)
        self.assertEqual(m_smug["Line-Ending Discrepancy"], "BARE_LF_OR_CR_DETECTED")
        self.assertEqual(m_smug["Header [Host]"], "victim")
        self.assertEqual(m_smug["Header [Authorization]"], "[REDACTED]")
        self.assertNotIn("SMUG_SECRET", json.dumps(f_smug.to_dict()))
        f_cr = l7_web.dissect_http1(b"GET / HTTP/1.1\r\nHost: bare\rcr\r\n\r\nBody")
        self.assertEqual(self._fmap(f_cr)["Line-Ending Discrepancy"], "BARE_LF_OR_CR_DETECTED")
        self.assertIn("\\r", self._fmap(f_cr)["Header [Host]"])
        # Bare LF/CR ONLY in body must NOT flag header discrepancy; leading LF + tail CR must flag it
        f_clean_body_lf = l7_web.dissect_http1(b"GET / HTTP/1.1\r\nHost: ok\r\n\r\nBody\nLine2\rTail")
        self.assertNotIn("Line-Ending Discrepancy", self._fmap(f_clean_body_lf))
        f_lead_lf_tail_cr = l7_web.dissect_http1(b"\nHost: a\r")
        self.assertEqual(self._fmap(f_lead_lf_tail_cr)["Line-Ending Discrepancy"], "BARE_LF_OR_CR_DETECTED")
        lines_nl0, disc_nl0 = l7_web._split_http1_lines_strict("\n\r")
        self.assertEqual((lines_nl0, disc_nl0), (["", "\r"], True))
        lines_tailcr, disc_tailcr = l7_web._split_http1_lines_strict("GET / HTTP/1.1\rHost: x")
        self.assertTrue(disc_tailcr)
        self.assertEqual(lines_tailcr, ["GET / HTTP/1.1\rHost: x"])

        # LEB128 varint (multi-byte, non-zero offset, exact 10B max vs 11B overflow, truncated, empty)
        self.assertEqual(l7_web._decode_leb128_varint(b"\xac\x02", 0), (300, 2))
        self.assertEqual(l7_web._decode_leb128_varint(b"\xff\xac\x02", 1), (300, 3))
        self.assertIsNotNone(l7_web._decode_leb128_varint((b"\x81" * 9) + b"\x01", 0))
        self.assertIsNone(l7_web._decode_leb128_varint((b"\x81" * 10) + b"\x01", 0))
        self.assertIsNone(l7_web._decode_leb128_varint(b"\x81", 0))
        self.assertIsNone(l7_web._decode_leb128_varint(b"", 0))

        # HTTP/2 + gRPC DATA + Protobuf wire types 0/1/2/5 + all frame types/flags + PADDED valid vs PADDED_ERROR
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        self.assertEqual(len(l7_web.dissect_http2(preface + b"\x00" * 8).fields), 1)
        h2_hdr = bytes([0, 0, 4, 1, 0x25]) + struct.pack("!I", 0x80000003) + b"\x82\x86\x84\x41"
        pb_str = b"\x0a\x02hi"
        grpc_body = b"\x00" + struct.pack("!I", len(pb_str)) + pb_str + b"\xff"  # trailing extra byte tests message_length slice
        padded_payload = bytes([2]) + grpc_body + b"\x00\x00"
        d_hdr = bytes([0, 0, len(padded_payload), 0, 0x09]) + struct.pack("!I", 0x80000003) + padded_payload
        f_h2 = l7_web.dissect_http2(preface + h2_hdr + d_hdr)
        m_h2, h_h2 = self._fmap(f_h2), self._hmap(f_h2)
        self.assertEqual(f_h2.summary, "gRPC / HTTP/2 DATA: Stream=3, gRPC MsgLen=4B (Compressed=0)")
        self.assertEqual((m_h2["Payload Length"], h_h2["Payload Length"], m_h2["Stream ID"], h_h2["Stream ID"]), ("4", "000004", "3", "80000003"))
        self.assertEqual(m_h2["Frame Type"], "HEADERS (0x01)")
        self.assertIn("END_STREAM|END_HEADERS|PRIORITY", m_h2["Flags"])
        self.assertEqual((h_h2["Flags"], h_h2["DATA Pad Length"]), ("25", "02"))
        self.assertEqual(m_h2["gRPC DATA Frame"], f"Stream=3, Len={len(padded_payload)}B")
        self.assertEqual(h_h2["gRPC DATA Frame"], d_hdr[:9].hex())
        self.assertEqual((m_h2["gRPC Compressed-Flag"], h_h2["gRPC Compressed-Flag"]), ("0", "00"))
        self.assertEqual((m_h2["gRPC Message-Length"], h_h2["gRPC Message-Length"]), ("4 bytes", "00000004"))
        self.assertEqual(m_h2["DATA Pad Length"], "2 bytes")
        self.assertIn("field #1 (wire_type=2 LEN): 'hi'", m_h2["Protobuf Wire Field"])
        self.assertEqual(h_h2["Protobuf Wire Field"], pb_str.hex())
        # Payload > 48B truncation & 3-byte length (0x010102 = 65794B)
        f_h2_big = l7_web.dissect_http2(bytes([1, 1, 2, 4, 0]) + struct.pack("!I", 7) + (b"\xab" * 50))
        self.assertEqual(self._fmap(f_h2_big)["Payload Length"], "65794")
        self.assertEqual(len(self._fmap(f_h2_big)["Frame Payload"]), 96)
        self.assertEqual(f_h2_big.summary, "HTTP/2 Frame: SETTINGS (Stream: 7, Len: 65794)")
        # gRPC DATA with non-zero byte[0] & byte[1] in 24-bit payload length (0x010102 = 65794B)
        h2_grpc_big = l7_web.dissect_http2(h2_hdr + bytes([1, 1, 2, 0, 1]) + struct.pack("!I", 9) + b"\x00\x00\x00\x00\x00")
        self.assertEqual(self._fmap(h2_grpc_big)["gRPC DATA Frame"], "Stream=9, Len=65794B")
        for ftype, flbl in ((0, "DATA"), (1, "HEADERS"), (2, "PRIORITY"), (3, "RST_STREAM"), (4, "SETTINGS"), (5, "PUSH_PROMISE"), (6, "PING"), (7, "GOAWAY"), (8, "WINDOW_UPDATE"), (9, "CONTINUATION")):
            self.assertIn(flbl, self._fmap(l7_web.dissect_http2(bytes([0, 0, 0, ftype, 0]) + struct.pack("!I", 1)))["Frame Type"])
        self.assertEqual(l7_web._decode_http2_flags(4, 1), "ACK")
        self.assertEqual(l7_web._decode_http2_flags(1, 32), "PRIORITY")
        # gRPC DATA boundaries: 4B too short, exact 5B compressed=1, non-DATA trailing frame skipped, PADDED empty/exact
        h2_4b = l7_web.dissect_http2(h2_hdr + bytes([0, 0, 4, 0, 1]) + struct.pack("!I", 1) + b"\x00\x00\x00\x00")
        self.assertNotIn("gRPC Compressed-Flag", self._fmap(h2_4b))
        h2_5b = l7_web.dissect_http2(h2_hdr + bytes([0, 0, 5, 0, 1]) + struct.pack("!I", 1) + b"\x01\x00\x00\x00\x00")
        self.assertEqual(self._fmap(h2_5b)["gRPC Compressed-Flag"], "1")
        self.assertEqual(next(f.description for f in h2_5b.fields if f.name == "gRPC Compressed-Flag"), "Compressed")
        h2_non_data = l7_web.dissect_http2(h2_hdr + bytes([0, 0, 5, 4, 0]) + struct.pack("!I", 0) + b"\x00" * 5)
        self.assertNotIn("gRPC DATA Frame", self._fmap(h2_non_data))

        # PADDED_ERROR when empty or pad_len >= payload_len
        for bad_pad_body in (b"", b"\x02\x00", b"\x03ab"):
            bad_pad = bytes([0, 0, len(bad_pad_body), 0, 0x08]) + struct.pack("!I", 5) + bad_pad_body
            self.assertIn("PADDED_ERROR", self._fmap(l7_web.dissect_http2(h2_hdr + bad_pad))["gRPC DATA Frame"])
        # Direct Protobuf wire types 0 (VARINT), 1 (I64), 2 (LEN), 5 (I32) with trailing extra byte + truncated negative cases
        for pb_bytes, expected_sub, exp_hex in (
            (b"\x08\xac\x02\xaa", "field #1 (wire_type=0 VARINT): 300", b"\x08\xac\x02".hex()),
            (b"\x11" + struct.pack("<Q", 0x1122334455667788) + b"\xaa", "field #2 (wire_type=1 I64): 0x1122334455667788", (b"\x11" + struct.pack("<Q", 0x1122334455667788)).hex()),
            (b"\x1a\x02ok\xaa", "field #3 (wire_type=2 LEN): 'ok'", b"\x1a\x02ok\xaa".hex()),
            (b"\x1d" + struct.pack("<I", 0xDEADBEEF) + b"\xaa", "field #3 (wire_type=5 I32): 0xdeadbeef", (b"\x1d" + struct.pack("<I", 0xDEADBEEF)).hex()),
        ):
            f_pb = proto_models.DissectedFrame("http2", "h2", "L7", "s")
            l7_web._decode_protobuf_field(f_pb, pb_bytes)
            self.assertEqual(self._fmap(f_pb)["Protobuf Wire Field"], expected_sub)
            self.assertEqual(self._hmap(f_pb)["Protobuf Wire Field"], exp_hex)
        for pb_bad in (b"", b"\x81", b"\x08\x81", b"\x0a\x81", b"\x11" + b"\x01" * 7, b"\x1d" + b"\x02" * 3):
            f_pb_bad = proto_models.DissectedFrame("http2", "h2", "L7", "s")
            l7_web._decode_protobuf_field(f_pb_bad, pb_bad)
            self.assertEqual(f_pb_bad.fields, [], pb_bad)

        # TLS: all content types/versions/handshakes/ciphers, 16384B vs 16385B, ClientHello boundaries & extensions
        self.assertEqual(l7_web.dissect_tls(b"\x16\x03\x03\x00").fields, [])
        for ct, ct_lbl in ((20, "ChangeCipherSpec"), (21, "Alert"), (22, "Handshake"), (23, "ApplicationData")):
            self.assertIn(ct_lbl, self._fmap(l7_web.dissect_tls(struct.pack("!BHH", ct, 0x0303, 1)))["Content Type"])
        for tv, tv_lbl in ((0x0300, "SSL 3.0"), (0x0301, "TLS 1.0"), (0x0302, "TLS 1.1"), (0x0303, "TLS 1.2 / TLS 1.3"), (0x0304, "TLS 1.3")):
            self.assertEqual(self._fmap(l7_web.dissect_tls(struct.pack("!BHH", 20, tv, 1)))["Legacy Version"], tv_lbl)
        for hs_t, hs_lbl in ((1, "ClientHello"), (2, "ServerHello"), (11, "Certificate"), (16, "ClientKeyExchange")):
            self.assertIn(hs_lbl, self._fmap(l7_web.dissect_tls(struct.pack("!BHHB", 22, 0x0303, 4, hs_t) + b"\x00\x00\x00"))["Handshake Type"])
        self.assertIn("(none)", l7_web._format_tls_cipher_suites(b""))
        for cs_code, cs_name in ((0x1301, "TLS_AES_128_GCM_SHA256"), (0x1302, "TLS_AES_256_GCM_SHA384"), (0x1303, "TLS_CHACHA20_POLY1305_SHA256"), (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"), (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"), (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"), (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384")):
            self.assertIn(cs_name, l7_web._format_tls_cipher_suites(struct.pack("!H", cs_code)))
        self.assertEqual(len(l7_web._format_tls_cipher_suites(struct.pack("!H", 0x1301) * 10).split(" / ")), 8)
        self.assertNotIn("Record Warning", self._fmap(l7_web.dissect_tls(struct.pack("!BHH", 23, 0x0303, 16384) + b"\x00")))
        tls_big = struct.pack("!BHH", 23, 0x0303, 16385) + b"\x00"
        self.assertIn("Record Warning", self._fmap(l7_web.dissect_tls(tls_big)))
        self.assertNotIn("Handshake Type", self._fmap(l7_web.dissect_tls(b"\x16\x03\x03\x00\x03\x01\x00\x00")))
        self.assertNotIn("Client Version", self._fmap(l7_web.dissect_tls(b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26" + b"\x00" * 38)))
        tls_sh = struct.pack("!BHHB", 22, 0x0303, 50, 2) + b"\x01\x01\x02" + (b"\x00" * 50)
        f_sh = l7_web.dissect_tls(tls_sh)
        m_sh, h_sh = self._fmap(f_sh), self._hmap(f_sh)
        self.assertEqual(m_sh["Handshake Type"], "ServerHello (2)")
        self.assertEqual(h_sh["Length"], "0032")
        self.assertEqual(m_sh["Handshake Length"], f"{0x010102} bytes")
        self.assertEqual(h_sh["Handshake Length"], "010102")
        # ClientHello exact minimum length boundary (47B vs 48B)
        ch_47 = struct.pack("!BHHB", 22, 0x0303, 42, 1) + b"\x00\x00\x26" + struct.pack("!H", 0x0303) + (b"\x11" * 32) + b"\x00\x00\x02\x13"
        self.assertEqual(len(ch_47), 47)
        self.assertNotIn("Client Version", self._fmap(l7_web.dissect_tls(ch_47)))
        self.assertIn("Client Version", self._fmap(l7_web.dissect_tls(ch_47 + b"\x01")))
        self.assertEqual((m_sh["Handshake Length"], self._hmap(f_sh)["Handshake Length"]), ("65794 bytes", "010102"))
        self.assertNotIn("Cipher Suites", m_sh)

        # ClientHello with odd cipher_suites_len (3) -> INVALID_ODD_LENGTH; TLS 1.1 legacy version + hex_repr
        ch_odd = struct.pack("!BHHB", 22, 0x0301, 52, 1) + b"\x00\x00\x30" + struct.pack("!H", 0x0302) + (b"\x00" * 32) + b"\x00" + struct.pack("!H", 3) + b"\x13\x01\xff"
        f_ch_odd = l7_web.dissect_tls(ch_odd)
        self.assertIn("INVALID_ODD_LENGTH", self._fmap(f_ch_odd)["Cipher Suites"])
        self.assertIn("TLS 1.1", self._fmap(f_ch_odd)["Client Version"])
        self.assertEqual(self._hmap(f_ch_odd)["Client Version"], "0302")
        # ClientHello with valid cipher + SNI (exact sni_len slice) + bad SNI name_type + supported_versions
        sni_host = b"api.kray.dev"
        ext_sni = struct.pack("!HHHBH", 0x0000, len(sni_host) + 7, len(sni_host) + 5, 0, len(sni_host)) + sni_host + b"XX"
        ext_sni_bad = struct.pack("!HHHBH", 0x0000, 6, 4, 1, 1) + b"z"
        ext_ver = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
        exts = ext_sni + ext_sni_bad + ext_ver
        ch_body = struct.pack("!H", 0x0303) + (b"\x11" * 32) + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
        ch_pkt = struct.pack("!BHHB", 22, 0x0301, len(ch_body) + 4, 1) + struct.pack("!I", len(ch_body))[1:] + ch_body
        f_ch = l7_web.dissect_tls(ch_pkt)
        m_ch = self._fmap(f_ch)
        self.assertIn("TLS_AES_128_GCM_SHA256", m_ch["Cipher Suites"])
        self.assertEqual(m_ch["Extension [server_name SNI]"], "api.kray.dev")
        self.assertEqual(len(self._hmap(f_ch)["Extension [server_name SNI]"]), (len(sni_host) + 7) * 2)
        self.assertIn("TLS 1.3", m_ch["Extension [supported_versions]"])

        # WebSocket: <2B, all opcodes (0,1,2,8,9,10), RSV bits, len<126 masked, len==126, len==127, missing mask key
        self.assertEqual(l7_web.dissect_websocket(b"\x81").fields, [])
        for ws_op, ws_lbl in ((0, "Continuation"), (1, "Text"), (2, "Binary"), (8, "Close"), (9, "Ping"), (10, "Pong")):
            self.assertIn(ws_lbl, self._fmap(l7_web.dissect_websocket(bytes([0x80 | ws_op, 0])))["Opcode"])
        mask_k = b"\x01\x02\x03\x04"
        raw_msg = b"A" * 65
        masked = bytes(b ^ mask_k[i % 4] for i, b in enumerate(raw_msg))
        ws_masked = bytes([0x91, 0x80 | len(raw_msg)]) + mask_k + masked
        f_ws_m = l7_web.dissect_websocket(ws_masked)
        m_ws = self._fmap(f_ws_m)
        self.assertEqual((m_ws["FIN"], m_ws["RSV Bits"], m_ws["Mask Bit"], m_ws["Masking Key"]), ("1", "0x1", "1", mask_k.hex()))
        self.assertEqual(len(m_ws["Decoded Payload"]), 64)
        self.assertEqual(next(f.description for f in f_ws_m.fields if f.name == "FIN"), "Final fragment")
        self.assertEqual(next(f.description for f in f_ws_m.fields if f.name == "Mask Bit"), "Payload is masked by client")
        f_ws_unm = l7_web.dissect_websocket(bytes([0x01, 65]) + (b"B" * 65))
        self.assertEqual(len(self._fmap(f_ws_unm)["Payload"]), 64)
        self.assertEqual(next(f.description for f in f_ws_unm.fields if f.name == "FIN"), "More fragments")
        self.assertEqual(next(f.description for f in f_ws_unm.fields if f.name == "Mask Bit"), "Unmasked")
        self.assertEqual(f_ws_unm.summary, "WebSocket: Text (FIN=0, Mask=0, Len=65)")
        self.assertEqual(self._fmap(l7_web.dissect_websocket(b"\x81\x85\x01\x02"))["Frame Status"], "TRUNCATED_FRAME")
        self.assertEqual(self._fmap(l7_web.dissect_websocket(b"\x82\x7e\x00"))["Frame Status"], "TRUNCATED_FRAME")
        self.assertEqual(self._fmap(l7_web.dissect_websocket(b"\x82\x7e\x00\x02ab"))["Payload"], "ab")
        self.assertEqual(self._fmap(l7_web.dissect_websocket(b"\x82\x7f\x00\x00"))["Frame Status"], "TRUNCATED_FRAME")
        self.assertEqual(self._fmap(l7_web.dissect_websocket(b"\x82\x7f" + struct.pack("!Q", 1 << 63)))["Frame Status"], "MALFORMED_LENGTH")
        self.assertEqual(self._fmap(l7_web.dissect_websocket(b"\x82\x7f" + struct.pack("!Q", 3) + b"xyz"))["Payload"], "xyz")

        # models.py: DissectedField, DissectedFrame, ProtocolSpec defaults, format_hexdump exact layout & 256B BVA
        spec_def = proto_models.ProtocolSpec("p", "P", "L7", (), "TCP", "d", lambda _b: df_m, lambda: b"")
        self.assertEqual(spec_def.port_default_priority, 10)
        self.assertEqual(proto_models.format_hexdump(b""), "    <empty data frame>")
        hd_20 = proto_models.format_hexdump(bytes(range(32, 52)))
        hd_lines = hd_20.splitlines()
        self.assertEqual(len(hd_lines), 2)
        self.assertEqual(
            hd_lines[0],
            "    0000  20 21 22 23 24 25 26 27   28 29 2a 2b 2c 2d 2e 2f  | !\"#$%&'()*+,-./|",
        )
        self.assertEqual(
            hd_lines[1],
            "    0010  30 31 32 33                                        |0123|",
        )
        hd_ascii = proto_models.format_hexdump(bytes([31, 32, 65, 126, 127]), max_bytes=16)
        self.assertIn("|. A~.|", hd_ascii)
        self.assertNotIn("truncated", proto_models.format_hexdump(b"a" * 256))
        self.assertIn("truncated 1 bytes; total 257 bytes", proto_models.format_hexdump(b"a" * 257))
        self.assertEqual(len(proto_models.format_hexdump(b"a" * 17, max_bytes=16).splitlines()), 2)
        df_m = proto_models.DissectedFrame("t", "Test", "L7", "sum")
        df_m.raw_data = b"AB"
        df_m.add_field("K", 123, "0x7b", "desc")
        d_out = df_m.to_dict()
        self.assertEqual((d_out["protocol_id"], d_out["byte_count"], d_out["fields"][0]["value"]), ("t", 2, "123"))

        # formatter.py: format_frame_tree, print_ports_registry, print_ieee_standards, run_all_protocols_test, run_cli
        tree_txt = proto_fmt.format_frame_tree(df_m)
        self.assertIn("(0x7b)", tree_txt)
        self.assertIn("— desc", tree_txt)
        empty_df = proto_models.DissectedFrame("e", "Empty", "L7", "sum")
        self.assertIn("Empty", proto_fmt.format_frame_tree(empty_df))

        buf_list = io.StringIO()
        with contextlib.redirect_stdout(buf_list):
            self.assertEqual(proto_fmt.run_cli(["list"]), 0)
        list_out = buf_list.getvalue()
        self.assertIn("  1. ", list_out)
        self.assertIn("Ports: L2/L3/Kernel", list_out)
        self.assertIn("Ports: 80, 8080", list_out)

        buf_ports = io.StringIO()
        with contextlib.redirect_stdout(buf_ports):
            self.assertEqual(proto_fmt.run_cli(["ports"]), 0)
        self.assertIn("Key: `http1`", buf_ports.getvalue())
        self.assertIn("TCP 49152~65535", buf_ports.getvalue())

        for cmd in (["ieee"], ["standards"], ["inspect", "http1"]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(proto_fmt.run_cli(cmd), 0, cmd)
            self.assertTrue(len(buf.getvalue()) > 20, cmd)

        buf_test = io.StringIO()
        with contextlib.redirect_stdout(buf_test):
            self.assertEqual(proto_fmt.run_cli(["test"]), 0)
        test_out = buf_test.getvalue()
        self.assertIn(" #01/22 ", test_out)
        self.assertIn("[PASS]", test_out)
        self.assertIn("22/22 PASSED (100% VERIFIED)", test_out)
        first_meta = next(iter(proto_catalog.PROTOCOLS_CATALOG.values()))
        self.assertIn(f" #01/22 {first_meta['name'].ljust(38)} : ", test_out)

        # Fail paths for run_all_protocols_test: detect mismatch, len(fields)==1, empty raw_data
        buf_fail = io.StringIO()
        with (
            mock.patch.object(proto_fmt, "detect_protocol", return_value="wrong"),
            contextlib.redirect_stdout(buf_fail),
        ):
            self.assertEqual(proto_fmt.run_cli(["test"]), 1)
        self.assertIn("[FAIL]", buf_fail.getvalue())
        self.assertIn("SOME TESTS FAILED", buf_fail.getvalue())

        one_field_frame = proto_models.DissectedFrame("http1", "HTTP/1.1", "L7", "s")
        one_field_frame.raw_data = b"x"
        one_field_frame.add_field("A", "1")
        with (
            mock.patch.object(proto_fmt, "dissect_frame", return_value=one_field_frame),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertFalse(proto_fmt.run_all_protocols_test())
        no_raw_frame = proto_models.DissectedFrame("http1", "HTTP/1.1", "L7", "s")
        no_raw_frame.add_field("A", "1")
        no_raw_frame.add_field("B", "2")
        with (
            mock.patch.object(proto_fmt, "dissect_frame", return_value=no_raw_frame),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertFalse(proto_fmt.run_all_protocols_test())

        # run_cli(argv=None) slices sys.argv[1:]
        with mock.patch.object(proto_fmt.sys, "argv", ["prog", "list"]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(proto_fmt.run_cli(None), 0)

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            self.assertEqual(proto_fmt.run_cli(["inspect", "no_such_proto"]), 2)
        self.assertIn("Unsupported protocol", err_buf.getvalue())


class TestSymbolicatorAndElfParser(unittest.TestCase):
    """Mutation-hardened platform-independent unit tests for elf_parser.py and symbolicator.py."""

    _SAMPLE_SECTIONS_NONPIE = (
        "  [ 1] .interp           PROGBITS        0000000000400238 000238 00001c 00   A  0   0  1\n"
        "  [14] .text             PROGBITS        0000000000401000 001000 000500 00  AX  0   0 16\n"
    )
    _SAMPLE_SECTIONS_PIE = (
        "  [14] .text             PROGBITS        0000000000001000 001000 000400 00  AX  0   0 16\n"
    )
    _SAMPLE_READELF_SYMS = (
        "    1: 0000000000401100    64 FUNC    GLOBAL DEFAULT   14 _Z11handle_reqv@@VERS\n"
        "    2: 0000000000401100    64 FUNC    GLOBAL DEFAULT   14 _Z11handle_reqv\n"
        "    3: 0000000000401200  0x40 FUNC    LOCAL  DEFAULT   14 helper_fn\n"
        "    4: 0000000000401300    16 OBJECT  GLOBAL DEFAULT   14 some_var\n"
        "    5: 0000000000000000    32 FUNC    GLOBAL DEFAULT  UND extern_fn\n"
        "    6: 0000000000401400    16 FUNC    GLOBAL DEFAULT   14 data_start\n"
        "    7: 0000000000401500    16 FUNC    GLOBAL DEFAULT   14 past_end\n"
        "    8: 0000000000401150    16 FUNC    GLOBAL DEFAULT   15 wrong_sec\n"
    )
    _SAMPLE_NM_OUT = (
        "0000000000401100 T handle_req(int)\n"
        "0000000000401200 t helper_fn\n"
        "0000000000401350 T _end\n"
        "0000000000401600 T out_of_text\n"
        "                 U printf\n"
    )

    def test_elf_parser_sections_symbols_nm_offsets_and_remote_batches(self) -> None:
        """Pure unit tests covering all elf_parser.py functions across PIE, non-PIE, nm fallback, and SSH batch."""
        # extract_text_section_info & extract_elf_section_base
        self.assertEqual(ep.extract_text_section_info(self._SAMPLE_SECTIONS_NONPIE), ("14", 0x401000, 0x500, 0x400000))
        self.assertEqual(ep.extract_elf_section_base(self._SAMPLE_SECTIONS_NONPIE), 0x400000)
        self.assertEqual(ep.extract_text_section_info(self._SAMPLE_SECTIONS_PIE), ("14", 0x1000, 0x400, 0))
        self.assertEqual(
            ep.extract_text_section_info("  [14] .text PROGBITS 0000000000000100 001000 000200\n")[3],
            0,
        )
        self.assertEqual(ep.extract_text_section_info("no text here"), (None, 0, 0, 0))

        # ingest_readelf_and_nm (primary readelf path + demangling + deduplication + filtering)
        table: dict[tuple[str, int], str] = {}
        funcs = ep.ingest_readelf_and_nm(
            table, "app", self._SAMPLE_SECTIONS_NONPIE, self._SAMPLE_READELF_SYMS, self._SAMPLE_NM_OUT
        )
        self.assertEqual(funcs, [("_Z11handle_reqv", 64, "handle_req"), ("helper_fn", 0x40, "helper_fn")])
        self.assertEqual(table[("app", 0x401100)], "handle_req")
        self.assertEqual(table[("app", 0x1100)], "handle_req")
        self.assertNotIn(("app", 0x401500), table)
        self.assertNotIn(("app", 0x401150), table)
        self.assertNotIn(("app", 0x401400), table)

        # No .text section header -> text_ndx is None path (accepts numeric ndx, rejects UND/ABS/COM)
        table_notext: dict[tuple[str, int], str] = {}
        funcs_notext = ep.ingest_readelf_and_nm(table_notext, "app", "", self._SAMPLE_READELF_SYMS, "")
        self.assertIn(("wrong_sec", 16, "wrong_sec"), funcs_notext)
        self.assertEqual(table_notext[("app", 0x1150)], "wrong_sec")  # >= 0x400000 fallback

        # Empty readelf_symbols -> falls back to nm output with .text bounds & non-code filter
        table_nm: dict[tuple[str, int], str] = {}
        funcs_nm = ep.ingest_readelf_and_nm(table_nm, "app", self._SAMPLE_SECTIONS_NONPIE, "", self._SAMPLE_NM_OUT)
        self.assertEqual(funcs_nm, [("handle_req", 32, "handle_req"), ("helper_fn", 32, "helper_fn")])
        self.assertNotIn(("app", 0x401600), table_nm)

        # ingest_nm_output direct
        t_direct: dict[tuple[str, int], str] = {}
        ep.ingest_nm_output(t_direct, "m", self._SAMPLE_NM_OUT, 0x400000)
        self.assertEqual(t_direct[("m", 0x1100)], "handle_req")
        self.assertNotIn(("m", 0x401350), t_direct)

        # _compute_file_offset_from_nm_line (sec_base>0 non-PIE, sec_base==0 confirmed PIE, sec_base=None fallback)
        self.assertIsNone(ep._compute_file_offset_from_nm_line("00001000 T other", "target", 0))
        self.assertIsNone(ep._compute_file_offset_from_nm_line("U target", "target", 0))
        self.assertIsNone(ep._compute_file_offset_from_nm_line("00401234 D target", "target", 0))
        self.assertEqual(ep._compute_file_offset_from_nm_line("00401234 T target", "target", 0x400000), "0x1234")
        self.assertEqual(ep._compute_file_offset_from_nm_line("00401234 T target", "target", 0), "0x401234")
        self.assertEqual(ep._compute_file_offset_from_nm_line("00401234 T target", "target", None), "0x1234")
        self.assertEqual(ep._compute_file_offset_from_nm_line("00001234 T target", "target", 0), "0x1234")

        # Exact boundaries in _record_symbol_offsets, _is_in_text_section, and nm fallback
        t_bva: dict[tuple[str, int], str] = {}
        ep._record_symbol_offsets(t_bva, "m", 0x400000, 0, "pie_at_400000")
        self.assertEqual(t_bva[("m", 0x400000)], "pie_at_400000")
        self.assertNotIn(("m", 0), t_bva)
        ep._record_symbol_offsets(t_bva, "m", 0x400000, None, "fallback_at_400000")
        self.assertEqual(t_bva[("m", 0)], "fallback_at_400000")
        ep._record_symbol_offsets(t_bva, "m", 0x3FFFFF, None, "below_400000")
        self.assertNotIn(("m", -1), t_bva)
        ep._record_symbol_offsets(t_bva, "m", 1, 1, "at_sec1")
        self.assertEqual(t_bva[("m", 0)], "at_sec1")
        self.assertTrue(ep._is_in_text_section("14", 0x401000, ("14", 0x401000, 0x100, 0x400000)))
        self.assertFalse(ep._is_in_text_section("14", 0x401100, ("14", 0x401000, 0x100, 0x400000)))
        self.assertTrue(ep._is_in_text_section("14", 0x999999, ("14", 0x401000, 0, 0x400000)))
        self.assertEqual(ep._compute_file_offset_from_nm_line("00400000 T exact_400k", "exact_400k", 0), "0x400000")
        self.assertEqual(ep._compute_file_offset_from_nm_line("00400000 T exact_400k", "exact_400k", None), "0x0")
        self.assertEqual(ep._compute_file_offset_from_nm_line("003fffff T below_400k", "below_400k", 0), "0x3fffff")
        self.assertEqual(ep._compute_file_offset_from_nm_line("00000001 T exact_1", "exact_1", 1), "0x0")

        # resolve_elf_hex_offset (nm -C primary hit, nm -D fallback, resolve_fast_tool=None fallback, error fallback)
        with mock.patch.object(ep, "resolve_fast_tool", return_value=None), mock.patch.object(
            ep.subprocess,
            "run",
            side_effect=[
                mock.MagicMock(returncode=0, stdout=self._SAMPLE_SECTIONS_NONPIE),
                mock.MagicMock(returncode=0, stdout="00401234 T primary_sym\n"),
            ],
        ) as mock_run_ok:
            self.assertEqual(ep.resolve_elf_hex_offset("/bin/app", "primary_sym", "0x999"), "0x1234")
            self.assertEqual(mock_run_ok.call_count, 2)
            self.assertEqual(mock_run_ok.call_args_list[0].args[0][0], "readelf")
            self.assertEqual(mock_run_ok.call_args_list[1].args[0][0], "nm")
        with mock.patch.object(ep, "resolve_fast_tool", return_value="/usr/bin/fake"), mock.patch.object(
            ep.subprocess,
            "run",
            side_effect=[
                mock.MagicMock(returncode=0, stdout=self._SAMPLE_SECTIONS_NONPIE),
                mock.MagicMock(returncode=1, stdout="nonempty_ignored"),
                mock.MagicMock(returncode=0, stdout="00401234 T my_sym\n"),
            ],
        ):
            self.assertEqual(ep.resolve_elf_hex_offset("/bin/app", "my_sym", "0x999"), "0x1234")
        with mock.patch.object(ep, "resolve_fast_tool", return_value="/usr/bin/fake"), mock.patch.object(
            ep.subprocess,
            "run",
            side_effect=[
                mock.MagicMock(returncode=0, stdout=self._SAMPLE_SECTIONS_NONPIE),
                mock.MagicMock(returncode=0, stdout="   "),
                mock.MagicMock(returncode=0, stdout="00401234 T empty_c_sym\n"),
            ],
        ):
            self.assertEqual(ep.resolve_elf_hex_offset("/bin/app", "empty_c_sym", "0x999"), "0x1234")
        with mock.patch.object(ep.subprocess, "run", side_effect=OSError("no tool")):
            self.assertEqual(ep.resolve_elf_hex_offset("/bin/app", "my_sym", "0x999"), "0x999")

        # _split_remote_sections (all 4 branches) & _parse_remote_batch_chunks & fetch_remote_elf_batch
        self.assertEqual(ep._split_remote_sections("SEC===SYMS_SPLIT===SYM===NM_SPLIT===NM"), ("SEC", "SYM", "NM"))
        self.assertEqual(ep._split_remote_sections("SEC===SYMS_SPLIT===SYM"), ("SEC", "SYM", ""))
        self.assertEqual(ep._split_remote_sections("SEC===NM_SPLIT===NM"), ("SEC", "", "NM"))
        self.assertEqual(ep._split_remote_sections("ONLY_NM"), ("", "", "ONLY_NM"))

        def _mock_remote_batch(argv: list[str], **_kwargs: object) -> str:
            remote_cmd = argv[-1]
            nonce_match = re.search(r"===KRAY_MOD_BEGIN_([0-9a-f]+):0===", remote_cmd)
            sfx = f"_{nonce_match.group(1)}" if nonce_match else ""
            return (
                f"===KRAY_MOD_BEGIN{sfx}:0===\n===KRAY_EXISTS{sfx}:1===\n"
                + self._SAMPLE_SECTIONS_NONPIE
                + f"\n===SYMS_SPLIT{sfx}===\n"
                + self._SAMPLE_READELF_SYMS
                + f"\n===NM_SPLIT{sfx}===\n"
                + self._SAMPLE_NM_OUT
                + f"\n===KRAY_MOD_END{sfx}:0===\n"
                f"===KRAY_MOD_BEGIN{sfx}:1===\n===KRAY_EXISTS{sfx}:0===\n===KRAY_MOD_END{sfx}:1===\n"
            )

        remote_cache: dict[str, tc.RemoteElfInfo] = {}
        with mock.patch.object(ep.subprocess, "check_output", side_effect=_mock_remote_batch) as mock_co:
            ep.fetch_remote_elf_batch(["./app", "./missing", "./unmarked"], remote_cache)
            # Second call with cached entries makes 0 SSH calls
            ep.fetch_remote_elf_batch(["./app", "./missing"], remote_cache)
        mock_co.assert_called_once()
        self.assertTrue(remote_cache["./app"].exists)
        self.assertEqual(len(remote_cache["./app"].text_functions), 2)
        self.assertFalse(remote_cache["./missing"].exists)
        self.assertNotIn("./unmarked", remote_cache)

    def test_elf_parser_local_caching_and_get_cached_elf_sec_base(self) -> None:
        """Cover get_cached_elf_sec_base, load_local_elf_binary, _load_cached_elf_snapshot, _run_local_readelf_and_nm."""
        with tempfile.TemporaryDirectory(prefix="kray_ep_") as td:
            base = Path(td)
            non_elf = base / "plain.bin"
            non_elf.write_bytes(b"NOT_ELF_DATA")
            fake_elf = base / "fake.elf"
            fake_elf.write_bytes(b"\x7fELF" + b"\x00" * 60)

            ep.ELF_SEC_BASE_CACHE.clear()
            ep.ELF_SYM_CACHE.clear()
            self.assertEqual(ep.get_cached_elf_sec_base(base / "nope"), 0)
            self.assertEqual(ep.get_cached_elf_sec_base(non_elf), 0)

            with mock.patch.object(ep, "resolve_fast_tool", return_value="/usr/bin/readelf"), mock.patch.object(
                ep.subprocess, "check_output", return_value=self._SAMPLE_SECTIONS_NONPIE
            ) as mock_co:
                self.assertEqual(ep.get_cached_elf_sec_base(fake_elf), 0x400000)
                self.assertEqual(ep.get_cached_elf_sec_base(fake_elf), 0x400000)  # memory cache hit
            mock_co.assert_called_once()

            # load_local_elf_binary: non-existent, non-ELF, ELF cold -> disk cache warm
            tbl: dict[tuple[str, int], str] = {}
            fns: dict[str, list[tuple[str, int, str]]] = {}
            ep.load_local_elf_binary(base / "nope", tbl, fns)
            self.assertEqual(fns, {})

            with mock.patch.object(ep, "get_disk_cache_dir", return_value=base):
                ep.load_local_elf_binary(non_elf, tbl, fns)
                self.assertEqual(fns["plain.bin"], [])

                with mock.patch.object(ep, "resolve_fast_tool", return_value="/usr/bin/fake"), mock.patch.object(
                    ep.subprocess,
                    "check_output",
                    side_effect=[
                        self._SAMPLE_SECTIONS_NONPIE,
                        self._SAMPLE_READELF_SYMS,
                        self._SAMPLE_NM_OUT,
                        "",
                    ],
                ):
                    ep.load_local_elf_binary(fake_elf, tbl, fns)
                self.assertEqual(tbl[("fake.elf", 0x1100)], "handle_req")
                self.assertEqual(len(fns["fake.elf"]), 2)

                # Clear memory cache so next load hits disk cache JSON
                ep.ELF_SYM_CACHE.clear()
                tbl2: dict[tuple[str, int], str] = {}
                fns2: dict[str, list[tuple[str, int, str]]] = {}
                ep.load_local_elf_binary(fake_elf, tbl2, fns2)
                self.assertEqual(tbl2[("fake.elf", 0x1100)], "handle_req")
                self.assertEqual(len(fns2["fake.elf"]), 2)

                # Corrupt disk cache JSON returns None gracefully
                corrupt_cache = base / "corrupt.json"
                corrupt_cache.write_text("{bad", encoding="utf-8")
                self.assertIsNone(ep._load_cached_elf_snapshot(("fake", 1, 2), corrupt_cache))
                bad_schema = base / "bad_schema.json"
                bad_schema.write_text(json.dumps({"only": 1}), encoding="utf-8")
                self.assertIsNone(ep._load_cached_elf_snapshot(("fake2", 1, 2), bad_schema))

            # Subprocess failure in _run_local_readelf_and_nm returns empty strings safely
            with mock.patch.object(ep, "resolve_fast_tool", return_value="/usr/bin/fake"), mock.patch.object(
                ep.subprocess, "check_output", side_effect=subprocess.CalledProcessError(1, ["readelf"])
            ):
                self.assertEqual(ep._run_local_readelf_and_nm(fake_elf), ("", "", ""))

    def test_symbolicator_ip_boundaries_focus_regex_and_module_paths(self) -> None:
        """Cover resolve_runtime_ip half-open boundaries + Tier 1/2/3, focus_symbol regex, and resolve_module_path."""
        segs = [
            {
                "vm_start": 0x1000,
                "vm_end": 0x2000,
                "file_offset": 0x100,
                "module_name": "app",
                "module_path": "/opt/app",
            }
        ]
        sym_tbl = {("app", 0x100): "at_start", ("app", 0x1500): "tier2_direct_ip"}

        # Half-open [vm_start, vm_end): vm_start hits Tier-1, vm_end misses to unknown
        r_start = sym_mod.resolve_runtime_ip(0x1000, segs, sym_tbl)
        self.assertEqual((r_start["symbol"], r_start["stripped"], r_start["flags"]), ("at_start", False, abi_const.FLAG_NONE))
        r_tier2 = sym_mod.resolve_runtime_ip(0x1500, segs, sym_tbl)
        self.assertEqual((r_tier2["symbol"], r_tier2["stripped"]), ("tier2_direct_ip", False))
        r_tier3 = sym_mod.resolve_runtime_ip(0x1FFF, segs, sym_tbl)
        self.assertEqual((r_tier3["symbol"], r_tier3["stripped"], r_tier3["flags"]), ("app+0x10ff", True, abi_const.FLAG_STRIPPED_SYMBOL))
        r_end = sym_mod.resolve_runtime_ip(0x2000, segs, sym_tbl)
        self.assertEqual((r_end["symbol"], r_end["module"], r_end["stripped"]), ("unknown+0x2000", "unknown", True))

        # select_auto_uprobe_targets: focus_symbol regex inclusion/exclusion + ReDoS guard + MAX_AUTO_UPROBES cap
        cands = [("handle_alpha", 32), ("other_beta", 32), ("bad@plt", 32), ("tiny", 8), ("handle_gamma", 64)]
        self.assertEqual(sym_mod.select_auto_uprobe_targets(cands, focus_symbol="^handle_"), ["handle_alpha", "handle_gamma"])
        for bad_rx in ("(a+)+b", "a" * 129):
            with self.assertRaises(ValueError, msg=bad_rx):
                sym_mod.select_auto_uprobe_targets(cands, focus_symbol=bad_rx)
        many = [(f"fn_{i}", 32) for i in range(80)]
        self.assertEqual(len(sym_mod.select_auto_uprobe_targets(many)), abi_const.MAX_AUTO_UPROBES)

        # BinarySymbolicator resolve_module_path & remote paths
        with tempfile.TemporaryDirectory(prefix="kray_sym_") as td:
            base = Path(td)
            fake_bin = base / "custom_srv"
            fake_bin.write_bytes(b"x")
            sibling_lib = base / "libhelper.so"
            sibling_lib.write_bytes(b"y")
            existing_mod = base / "existing.so"
            existing_mod.write_bytes(b"z")

            sym = sym_mod.BinarySymbolicator(str(fake_bin), str(sibling_lib))
            self.assertEqual(sym.raw_binary_path, str(fake_bin))
            self.assertEqual(sym.raw_lib_path, str(sibling_lib))
            self.assertIsNone(sym.resolve_module_path(""))
            self.assertIsNone(sym.resolve_module_path("unknown"))
            self.assertEqual(sym.resolve_module_path("existing.so", str(existing_mod)), str(existing_mod))
            with mock.patch.object(sym_mod.sys, "platform", "darwin"):
                self.assertEqual(
                    sym.resolve_module_path("remote.so", "/remote/remote.so", effective_mode="live"),
                    "/remote/remote.so",
                )
                # simulate mode with non-existent module_path must NOT shortcut; resolves via binary name
                self.assertEqual(
                    sym.resolve_module_path("custom_srv", "/nonexistent/custom_srv", effective_mode="simulate"),
                    str(fake_bin),
                )
            with mock.patch.object(sym_mod.sys, "platform", "linux"):
                self.assertEqual(
                    sym.resolve_module_path("custom_srv", "/nonexistent/custom_srv", effective_mode="live"),
                    str(fake_bin),
                )
            self.assertEqual(sym.resolve_module_path("custom_srv"), str(fake_bin))
            self.assertEqual(sym.resolve_module_path("libhelper.so"), str(sibling_lib))
            self.assertEqual(sym.resolve_module_path("hint.so", module_hint="/opt/hint.so"), "/opt/hint.so")
            mock_srv_file = base / "mock_server"
            mock_srv_file.write_bytes(b"m")
            with mock.patch.object(sym_mod, "ROOT_DIR", base):
                self.assertEqual(sym.resolve_module_path("mock_server"), str(mock_srv_file))
                sym_nolib = sym_mod.BinarySymbolicator(str(fake_bin), None)
                self.assertEqual(sym_nolib.resolve_module_path("libhelper.so", binary_path=str(fake_bin)), str(sibling_lib))
                self.assertEqual(sym_nolib.resolve_module_path("libcrypto_mock.so"), str(sym_nolib.lib_path))
            self.assertEqual(sym.resolve_module_path("unfound.so", "/fallback/path"), "/fallback/path")
            self.assertEqual(sym.resolve_module_path("unfound.so", ""), "unfound.so")

            with mock.patch.object(sym_mod, "extract_cpp_source_evidence", return_value={"ok": 1}) as mock_src:
                self.assertEqual(sym.extract_cpp_source_evidence("fn"), {"ok": 1})
                mock_src.assert_called_once_with(sym.binary_path, "fn", explicit_binary=True)
            with mock.patch.object(sym_mod, "extract_stripped_disassembly", return_value=("0x10", {"d": 1})) as mock_dis:
                self.assertEqual(sym.extract_stripped_disassembly("0x10"), ("0x10", {"d": 1}))
                mock_dis.assert_called_once()

            # _remote_query_paths & check_and_preload_remote_binary & _load_remote_elf_symbols
            self.assertEqual(sym_nolib._remote_query_paths(), [str(fake_bin)])
            sym_default = sym_mod.BinarySymbolicator(None, None)
            self.assertEqual(sym_default._remote_query_paths(), ["./mock_server", "./libcrypto_mock.so"])
            seen_fetch_paths: list[list[str]] = []

            def _fake_fetch(paths: list[str], cache: dict[str, tc.RemoteElfInfo], timeout: float = 20.0) -> None:
                seen_fetch_paths.append(list(paths))
                for p in paths:
                    cache[p] = tc.RemoteElfInfo(
                        exists=True,
                        entries=(tc.ElfSymbolEntry(0x1100, "remote_fn"),),
                        text_functions=(tc.ElfTextFunction("remote_fn", 32, "remote_fn"),),
                    )

            with mock.patch.object(sym_mod, "fetch_remote_elf_batch", side_effect=_fake_fetch), mock.patch.object(
                sym_mod.sys, "platform", "darwin"
            ):
                self.assertTrue(sym_default.check_and_preload_remote_binary(str(ROOT_DIR / "mock_server")))
                self.assertEqual(seen_fetch_paths[0], ["./mock_server", "./libcrypto_mock.so"])
                live_tbl = sym_default.load_elf_symbol_table(mode="live")
                self.assertEqual(live_tbl[("mock_server", 0x1100)], "remote_fn")
                live_fns = sym_default.load_elf_text_functions(mode="live")
                self.assertEqual(live_fns["mock_server"], [("remote_fn", 32, "remote_fn")])
                sim_tbl = sym_default.load_elf_symbol_table(mode="simulate")
                self.assertEqual(sim_tbl[("mock_server", 0x1240)], "execute_storage_query")

    def test_proc_maps_disassembler_source_extractor_and_toolchain(self) -> None:
        """Hermetic mutation-hardened unit tests for proc_maps, disassembler, source_extractor, and toolchain."""
        # 1) proc_maps.py: non-executable r--p/rw-p, 5-col anonymous, non-zero file_offset, bad hex/hyphens
        maps_text = (
            "\n"
            "7f000000-7f001000 r--p 00000000 08:01 100 /opt/ro.so\n"
            "7f001000-7f002000 rw-p 00000000 08:01 101 /opt/rw.so\n"
            "7f002000-7f003000 r-xp 00000000 08:01 101\n"  # 5-col anonymous skipped
            "7f003000 r-xp 00000000 08:01 102 /opt/nohyphen.so\n"
            "zzzz-7f004000 r-xp 00000000 08:01 103 /opt/badhex.so\n"
            "7f004000-7f005000-extra r-xp 00000000 08:01 104 /opt/twohyphen.so\n"
            "100000-10a000 r-xp 00002a00 08:01 105 /usr/lib/libcrypto_mock.so\n"
        )
        parsed_segs = pm_mod.parse_proc_maps(maps_text)
        self.assertEqual(
            parsed_segs,
            [
                {
                    "vm_start": 0x100000,
                    "vm_end": 0x10A000,
                    "file_offset": 0x2A00,
                    "module_path": "/usr/lib/libcrypto_mock.so",
                    "module_name": "libcrypto_mock.so",
                }
            ],
        )

        # 2) toolchain.py: is_elf_file, ElfTextFunction.as_legacy_tuple, resolve_fast_tool (darwin CLT, shutil.which, sentinel cache for None & non-None)
        self.assertEqual(tc.ElfTextFunction("_Z3foov", 32, "foo").as_legacy_tuple(), ("_Z3foov", 32, "foo"))
        self.assertEqual(tc.TOOL_PATH_CACHE.max_entries, 64)
        self.assertEqual(tc.OBJDUMP_CACHE.max_entries, 128)
        self.assertEqual(tc.OBJDUMP_RANGE_CACHE.max_entries, 256)
        self.assertEqual(tc.REMOTE_OBJDUMP_CACHE.max_entries, 256)
        self.assertEqual(tc.ELF_SEC_BASE_CACHE.max_entries, 128)
        self.assertEqual(tc.ELF_SYM_CACHE.max_entries, 128)
        self.assertEqual(tc.SOURCE_EVIDENCE_CACHE.max_entries, 512)
        self.assertEqual(tc.STRIPPED_OFFSET_CACHE.max_entries, 128)
        with tempfile.TemporaryDirectory(prefix="kray_tc_") as td:
            base = Path(td)
            elf_p = base / "a.elf"
            elf_p.write_bytes(b"\x7fELF\x02")
            non_elf = base / "b.txt"
            non_elf.write_bytes(b"ABCD")
            self.assertTrue(tc.is_elf_file(elf_p))
            self.assertFalse(tc.is_elf_file(non_elf))
            self.assertFalse(tc.is_elf_file(base / "missing"))

            tc.TOOL_PATH_CACHE.clear()
            with (
                mock.patch.object(tc.sys, "platform", "darwin"),
                mock.patch.object(Path, "is_file", return_value=True),
                mock.patch.object(tc.os, "access", return_value=True),
                mock.patch.object(tc.shutil, "which", return_value="/opt/bin/nm") as mock_wh,
            ):
                clt_nm = tc.resolve_fast_tool("nm")
                self.assertEqual(clt_nm, "/Library/Developer/CommandLineTools/usr/bin/nm")
                mock_wh.assert_not_called()
                # Cache hit returns immediately
                self.assertEqual(tc.resolve_fast_tool("nm"), "/Library/Developer/CommandLineTools/usr/bin/nm")
            tc.TOOL_PATH_CACHE.clear()
            with (
                mock.patch.object(tc.sys, "platform", "darwin"),
                mock.patch.object(Path, "is_file", return_value=True),
                mock.patch.object(tc.os, "access", return_value=False),
                mock.patch.object(tc.shutil, "which", return_value="/opt/bin/nm") as mock_wh_noexec,
            ):
                self.assertEqual(tc.resolve_fast_tool("nm"), "/opt/bin/nm")
                mock_wh_noexec.assert_called_once_with("nm")
            tc.TOOL_PATH_CACHE.clear()
            with (
                mock.patch.object(tc.sys, "platform", "linux"),
                mock.patch.object(tc.shutil, "which", return_value="/usr/bin/objdump") as mock_wh2,
            ):
                self.assertEqual(tc.resolve_fast_tool("objdump"), "/usr/bin/objdump")
                self.assertEqual(tc.resolve_fast_tool("objdump"), "/usr/bin/objdump")
                mock_wh2.assert_called_once()
            # Sentinel cache hit for None result (must NOT call shutil.which twice)
            with mock.patch.object(tc.shutil, "which", return_value=None) as mock_wh_none:
                self.assertIsNone(tc.resolve_fast_tool("no_such_tool_xyz"))
                self.assertIsNone(tc.resolve_fast_tool("no_such_tool_xyz"))
                mock_wh_none.assert_called_once()
            tc.TOOL_PATH_CACHE.clear()

        # 3) disassembler.py: get_cached_objdump, extract_insn_lines, _scan_verify_token_branch, discover_stripped_internal_offset,
        #    _extract_remote_disassembly, _extract_local_disassembly, extract_stripped_disassembly (including uppercase 0X1140)
        sample_disasm = (
            "0000000000001100 <verify_request_token>:\n"
            "  1100: d10083ff  sub sp, sp, #0x20\n"
            "  1104: 94000000  bl 0x0 <bad>\n"
            "  1108: 94000010  bl 1180 <strlen@plt>\n"
            "  110c: 94000020  bl 11a4 <internal_hash>\n"
            "00000000000011a4 <internal_hash>:\n"
            "  11a4: d65f03c0  ret\n"
            "  11a8: d503201f  nop\n"
            "  11ac: d503201f  nop\n"
            "  11b0: d503201f  nop\n"
            "\n"
            "  11b4: d503201f  nop\n"
        )
        self.assertEqual(len(disasm_mod._collect_verify_token_lines(sample_disasm)), 4)
        self.assertEqual(disasm_mod._scan_verify_token_branch(sample_disasm), "0x11a4")
        self.assertEqual(
            disasm_mod._scan_verify_token_branch("00001100 <verify_request_token>:\n  1104: bl 0x1 <tiny>\n"),
            "0x1",
        )
        plt_only = "00001100 <verify_request_token>:\n  1108: bl 1180 <foo@plt>\n  110c: bl 1190 <custom_strlen>\n"
        self.assertEqual(disasm_mod._scan_verify_token_branch(plt_only), "0x1180")
        strlen_only = "00001100 <verify_request_token>:\n  1108: bl 1190 <custom_strlen>\n  110c: bl 11a4 <internal>\n"
        self.assertEqual(disasm_mod._scan_verify_token_branch(strlen_only), "0x11a4")
        self.assertEqual(disasm_mod._first_instruction_address("  12a0: ret\n"), "0x12a0")
        self.assertEqual(disasm_mod._first_instruction_address("no insns"), "0x1140")
        fifteen_insns = "\n".join(f"  {0x1000 + i * 4:x}: d503201f  nop" for i in range(15))
        self.assertEqual(len(disasm_mod.extract_insn_lines(fifteen_insns, 0x1000)), 12)
        blank_after_3 = "  1000: nop\n  1004: nop\n  1008: nop\n\n  100c: nop\n\n  1010: nop\n"
        self.assertEqual(len(disasm_mod.extract_insn_lines(blank_after_3, 0x1000)), 4)
        self.assertEqual(len(disasm_mod.extract_insn_lines(sample_disasm, 0x11A4, max_lines=12)), 4)
        self.assertEqual(len(disasm_mod.extract_insn_lines(sample_disasm, 0x1100, max_lines=2)), 2)

        with tempfile.TemporaryDirectory(prefix="kray_dis_") as td:
            base = Path(td)
            fake_so = base / "libfoo.so"
            fake_so.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
            cache_dir = base / "cache"
            cache_dir.mkdir(mode=0o700)
            os.chmod(str(cache_dir), 0o700)

            tc.OBJDUMP_CACHE.clear()
            tc.OBJDUMP_RANGE_CACHE.clear()
            tc.STRIPPED_OFFSET_CACHE.clear()
            tc.REMOTE_OBJDUMP_CACHE.clear()
            with (
                mock.patch.object(disasm_mod, "get_disk_cache_dir", return_value=cache_dir),
                mock.patch.object(disasm_mod, "resolve_fast_tool", return_value=None),
                mock.patch.object(disasm_mod.subprocess, "check_output", return_value=sample_disasm) as mock_od,
            ):
                # Miss -> subprocess('objdump') -> mem hit -> clear mem -> disk hit
                self.assertEqual(disasm_mod.get_cached_objdump(fake_so), sample_disasm)
                self.assertEqual(mock_od.call_args.args[0][0], "objdump")
                self.assertEqual(disasm_mod.get_cached_objdump(fake_so), sample_disasm)
                mock_od.assert_called_once()
                tc.OBJDUMP_CACHE.clear()
                self.assertEqual(disasm_mod.get_cached_objdump(fake_so), sample_disasm)
                mock_od.assert_called_once()

                self.assertEqual(disasm_mod.discover_stripped_internal_offset(fake_so), "0x11a4")
                self.assertEqual(disasm_mod.discover_stripped_internal_offset(fake_so), "0x11a4")
                self.assertEqual(disasm_mod.discover_stripped_internal_offset(base / "missing.so"), "0x1140")
            tc.OBJDUMP_CACHE.clear()
            with (
                mock.patch.object(disasm_mod, "get_disk_cache_dir", return_value=None),
                mock.patch.object(disasm_mod, "resolve_fast_tool", return_value="/custom/objdump"),
                mock.patch.object(disasm_mod.subprocess, "check_output", return_value="  1000: ret\n") as mock_od2,
            ):
                disasm_mod.get_cached_objdump(fake_so)
                self.assertEqual(mock_od2.call_args.args[0][0], "/custom/objdump")

            # Local ELF range disassembly: stop-address (+64), 12-line cap, fallback when target_addr not in output,
            # missing file -> [], section_base == 0 vs 1, full objdump fallback, and range cache key sensitivity
            self.assertEqual(disasm_mod._extract_local_disassembly(base / "missing.so", 0x1140, "simulate"), [])
            rng_15 = "\n".join(f"  {0x401140 + i * 4:x}: d503201f  nop" for i in range(15))
            with (
                mock.patch.object(disasm_mod, "get_cached_elf_sec_base", return_value=0x400000),
                mock.patch.object(disasm_mod, "resolve_fast_tool", return_value=None),
                mock.patch.object(disasm_mod.subprocess, "check_output", return_value=rng_15) as mock_rng,
            ):
                insns = disasm_mod._extract_local_disassembly(fake_so, 0x1140, "simulate")
                self.assertEqual(len(insns), 12)
                self.assertEqual(mock_rng.call_args.args[0][0], "objdump")
                self.assertIn("--stop-address=0x401180", mock_rng.call_args.args[0])
                self.assertEqual(disasm_mod._extract_local_disassembly(fake_so, 0x1140, "simulate"), insns)
                mock_rng.assert_called_once()
            # Range cache key must distinguish path, mtime, and size (kills fingerprint[0/1/2] mutants)
            fake_so_b = base / "libbar.so"
            fake_so_b.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 40)
            with (
                mock.patch.object(disasm_mod, "compute_file_fingerprint", side_effect=[("/p1", 100, 10), ("/p2", 100, 10), ("/p1", 200, 10), ("/p1", 100, 20)]),
                mock.patch.object(disasm_mod, "get_cached_elf_sec_base", return_value=0),
                mock.patch.object(disasm_mod, "is_elf_file", return_value=True),
                mock.patch.object(disasm_mod, "_extract_local_elf_range", return_value=["1140: nop"]) as mock_er,
            ):
                tc.OBJDUMP_RANGE_CACHE.clear()
                for _ in range(4):
                    disasm_mod._extract_local_disassembly(fake_so_b, 0x1140, "simulate")
                self.assertEqual(mock_er.call_count, 4)
                self.assertEqual(mock_er.call_args_list[0].args[1], [0x1140])
            # section_base == 1 must try [offset+1, offset]
            tc.OBJDUMP_RANGE_CACHE.clear()
            with (
                mock.patch.object(disasm_mod, "get_cached_elf_sec_base", return_value=1),
                mock.patch.object(disasm_mod, "_extract_local_elf_range", return_value=["1141: nop"]) as mock_er1,
            ):
                disasm_mod._extract_local_disassembly(fake_so_b, 0x1140, "simulate")
                self.assertEqual(mock_er1.call_args.args[1], [0x1141, 0x1140])
            # Non-matching target address in range stdout falls back to regex slice[:12], and empty range falls back to full objdump
            non_matching_15 = "\n".join(f"  {0x9000 + i * 4:x}: nop" for i in range(15))
            with (
                mock.patch.object(disasm_mod, "resolve_fast_tool", return_value="/usr/bin/objdump"),
                mock.patch.object(disasm_mod.subprocess, "check_output", return_value=non_matching_15),
            ):
                fb_rng = disasm_mod._extract_local_elf_range(fake_so, [0x1140])
                self.assertEqual(len(fb_rng), 12)
                self.assertTrue(fb_rng[0].startswith("9000:"))
            tc.OBJDUMP_RANGE_CACHE.clear()
            with (
                mock.patch.object(disasm_mod, "get_cached_elf_sec_base", return_value=0),
                mock.patch.object(disasm_mod, "_extract_local_elf_range", return_value=[]),
                mock.patch.object(disasm_mod, "get_cached_objdump", return_value=sample_disasm),
            ):
                full_fb = disasm_mod._extract_local_disassembly(fake_so, 0x11A4, "simulate")
                self.assertEqual(len(full_fb), 4)
                self.assertTrue(full_fb[0].startswith("11a4:"))

            # Remote disassembly: 12-line cap, cache hit returns list (not None), simulate on darwin skips remote, live empty skips synthetic
            rem_15 = "\n".join(f"  {0x1140 + i * 4:x}: ret" for i in range(15))
            with (
                mock.patch.object(disasm_mod.subprocess, "check_output", return_value=rem_15) as mock_rem_od,
                mock.patch.object(disasm_mod.sys, "platform", "darwin"),
            ):
                sk_rem, info_rem = disasm_mod.extract_stripped_disassembly(fake_so, "0x1140", offset_hex="0X1140", module_path="/app/libfoo.so", mode="live")
                self.assertEqual((sk_rem, info_rem["offset"], len(info_rem["instructions"])), ("libfoo.so+0x1140", "0x1140", 12))
                _, info_rem_hit = disasm_mod.extract_stripped_disassembly(fake_so, "0x1140", offset_hex="0x1140", module_path="/app/libfoo.so", mode="live")
                self.assertEqual(len(info_rem_hit["instructions"]), 12)
                mock_rem_od.assert_called_once()
            # simulate mode on darwin must NOT invoke remote ssh; live mode with empty instructions must NOT synthesize fallback
            with (
                mock.patch.object(disasm_mod, "_extract_remote_disassembly", side_effect=AssertionError("must not call remote")) as mock_no_rem,
                mock.patch.object(disasm_mod.sys, "platform", "darwin"),
            ):
                sk_def, info_def = disasm_mod.extract_stripped_disassembly(base / "nonexistent.so", "0x1140", offset_hex=None, module_path=None, mode="simulate")
                self.assertEqual((sk_def, info_def["offset"]), ("nonexistent.so+0x1140", "0x1140"))
                mock_no_rem.assert_not_called()
            with (
                mock.patch.object(disasm_mod, "_extract_remote_disassembly", return_value=[]),
                mock.patch.object(disasm_mod.sys, "platform", "darwin"),
            ):
                _, info_live_empty = disasm_mod.extract_stripped_disassembly(base / "nonexistent.so", "0x1140", offset_hex="0x1140", module_path="/app/x.so", mode="live")
                self.assertEqual(info_live_empty["instructions"], [])

            # Uppercase 0X1140 simulate fallback: verify ALL 4 instruction offsets (+0, +4, +8, +12)
            sk_fb, info_fb = disasm_mod.extract_stripped_disassembly(base / "nonexistent.so", "0x1140", offset_hex="0X1140", mode="simulate")
            self.assertEqual((sk_fb, info_fb["offset"]), ("nonexistent.so+0x1140", "0x1140"))
            self.assertEqual([ins.split(":")[0] for ins in info_fb["instructions"]], ["1140", "1144", "1148", "114c"])

        # 4) source_extractor.py: DWARF nm+addr2line (all guard branches), snippet exact window (lines 1, 10, 30), cache & fallbacks
        self.assertEqual(src_mod._find_nm_symbol_hex("00001234 T ns::my_fn[abi:cxx11](int)\n", "my_fn"), "0x00001234")
        self.assertIsNone(src_mod._find_nm_symbol_hex("00001234 T other_fn()\n", "my_fn"))
        src_lines = ["// my_fn() comment", "void my_fn(int x);", "void my_fn(int x) {", "  return;", "}"]
        self.assertEqual(src_mod._find_symbol_line_in_source(src_lines, "my_fn"), 3)
        self.assertEqual(src_mod._find_symbol_line_in_source(src_lines, "missing_fn"), 1)

        with tempfile.TemporaryDirectory(prefix="kray_src_") as td:
            base = Path(td)
            bin_elf = base / "my_srv"
            bin_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00")
            # 30-line source file with colon in filename to verify rsplit(':', 1) and exact [target-2, target+18] window
            cpp_f = base / "a:my_srv.cpp"
            thirty_lines = [f"int line_{i:02d} = {i};" for i in range(1, 31)]
            cpp_f.write_text("\n".join(thirty_lines) + "\n", encoding="utf-8")
            plain_cpp = base / "my_srv.cpp"
            plain_cpp.write_text("\n".join(src_lines) + "\n", encoding="utf-8")
            cache_dir = base / "scache"
            cache_dir.mkdir(mode=0o700)
            os.chmod(str(cache_dir), 0o700)

            # Direct _resolve_dwarf_location negative & positive cases (kills L63-67 mutants)
            for bad_a2l in ("??:0\n", "no_colon_output\n", f"{base}/missing.cpp:5\n", f"{cpp_f}:?\n"):
                with (
                    mock.patch.object(src_mod, "resolve_fast_tool", side_effect=lambda t: f"/usr/bin/{t}"),
                    mock.patch.object(src_mod.subprocess, "check_output", side_effect=["00001234 T my_fn(int)\n", bad_a2l]),
                ):
                    self.assertEqual(src_mod._resolve_dwarf_location(bin_elf, "my_fn"), (None, None), bad_a2l)
            with (
                mock.patch.object(src_mod, "resolve_fast_tool", side_effect=lambda t: f"/usr/bin/{t}"),
                mock.patch.object(src_mod.subprocess, "check_output", side_effect=["00001234 T my_fn(int)\n", f"{cpp_f}:10 (discriminator 2)\n"]),
            ):
                self.assertEqual(src_mod._resolve_dwarf_location(bin_elf, "my_fn"), (cpp_f, 10))

            # Exact snippet boundaries at dwarf_line == 1, 10, and 30 (len(lines))
            for d_line, exp_first, exp_last in ((1, "   1 | int line_01 = 1;", "  19 | int line_19 = 19;"), (10, "   9 | int line_09 = 9;", "  28 | int line_28 = 28;"), (30, "  29 | int line_29 = 29;", "  30 | int line_30 = 30;")):
                tc.SOURCE_EVIDENCE_CACHE.clear()
                with (
                    mock.patch.object(src_mod, "get_disk_cache_dir", return_value=None),
                    mock.patch.object(src_mod, "_resolve_dwarf_location", return_value=(cpp_f, d_line)),
                ):
                    ev_win = src_mod.extract_cpp_source_evidence(bin_elf, "my_fn", explicit_binary=True)
                snip_lines = ev_win["snippet"].splitlines()
                self.assertEqual((ev_win["line"], snip_lines[0], snip_lines[-1]), (d_line, exp_first, exp_last))

            # Memory cache hit with cache_file=None (kills L99 or->and) & disk cache hit
            tc.SOURCE_EVIDENCE_CACHE.clear()
            with (
                mock.patch.object(src_mod, "get_disk_cache_dir", return_value=None),
                mock.patch.object(src_mod, "_resolve_dwarf_location", return_value=(plain_cpp, 3)) as mock_dw_mem,
            ):
                self.assertEqual(src_mod.extract_cpp_source_evidence(bin_elf, "my_fn", explicit_binary=True)["line"], 3)
                self.assertEqual(src_mod.extract_cpp_source_evidence(bin_elf, "my_fn", explicit_binary=True)["line"], 3)
                mock_dw_mem.assert_called_once()

            tc.SOURCE_EVIDENCE_CACHE.clear()
            with (
                mock.patch.object(src_mod, "get_disk_cache_dir", return_value=cache_dir),
                mock.patch.object(src_mod, "resolve_fast_tool", side_effect=lambda t: f"/usr/bin/{t}"),
                mock.patch.object(
                    src_mod.subprocess,
                    "check_output",
                    side_effect=["00001234 T my_fn(int)\n", f"{plain_cpp}:3\n"],
                ) as mock_dwarf,
            ):
                ev_dw = src_mod.extract_cpp_source_evidence(bin_elf, "my_fn", explicit_binary=True)
                self.assertEqual((ev_dw["file"], ev_dw["line"], ev_dw["function"]), (str(plain_cpp), 3, "my_fn"))
                tc.SOURCE_EVIDENCE_CACHE.clear()
                self.assertEqual(src_mod.extract_cpp_source_evidence(bin_elf, "my_fn", explicit_binary=True)["line"], 3)
                self.assertEqual(mock_dwarf.call_count, 2)

            # mock_server.cpp fallback (explicit_binary=False & explicit_binary=True with mock_server name)
            (base / "mock_server.cpp").write_text("\n".join(src_lines) + "\n", encoding="utf-8")
            tc.SOURCE_EVIDENCE_CACHE.clear()
            with (
                mock.patch.object(src_mod, "ROOT_DIR", base),
                mock.patch.object(src_mod, "get_disk_cache_dir", return_value=None),
                mock.patch.object(src_mod, "resolve_fast_tool", return_value=None),
            ):
                ev_ms = src_mod.extract_cpp_source_evidence(base / "mock_server", "my_fn", explicit_binary=True)
                self.assertEqual(ev_ms["file"], str(base / "mock_server.cpp"))
                ev_imp = src_mod.extract_cpp_source_evidence(base / "other_bin", "my_fn", explicit_binary=False)
                self.assertEqual(ev_imp["file"], str(base / "mock_server.cpp"))

            # Corrupt JSON disk cache ignored cleanly; source scan fallback works without DWARF; explicit missing returns line=0
            bad_json = cache_dir / "corrupt.json"
            bad_json.write_text("{bad", encoding="utf-8")
            self.assertIsNone(src_mod._read_cached_source_evidence(("k_bad",), bad_json))
            non_dict_json = cache_dir / "list.json"
            non_dict_json.write_text("[1,2]", encoding="utf-8")
            self.assertIsNone(src_mod._read_cached_source_evidence(("k_list",), non_dict_json))

            tc.SOURCE_EVIDENCE_CACHE.clear()
            with (
                mock.patch.object(src_mod, "get_disk_cache_dir", return_value=None),
                mock.patch.object(src_mod, "resolve_fast_tool", return_value=None),
            ):
                ev_scan = src_mod.extract_cpp_source_evidence(bin_elf, "my_fn", explicit_binary=True)
                self.assertEqual(ev_scan["line"], 3)
                ev_miss = src_mod.extract_cpp_source_evidence(base / "no_bin", "my_fn", explicit_binary=True)
                self.assertEqual((ev_miss["line"], ev_miss["snippet"]), (0, ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)

# ======== 노트 ========
# 1 ABI 이벤트 변환 및 심볼 필터 경계 검증
#   설명: coerce_event(dict/bytes/KrayEvent), parse_event_int(bool/hex/공백), IPv4/IPv6/unix IP 변환 및 uprobe 15B/16B 경계 변이를 직접 차단한다.
#   관련: kray/abi/events.py, test_advanced_quality.py
#   개념: Papadakis et al. Mutation Testing Survey, ISO/IEC/IEEE 29119-4, ELF64/System V ABI
# 2 L7 데이터 디섹터·감지기 및 ELF 심볼리케이터 변이 방어
#   설명: DNS 포인터 루프, Redis 깊이/원소 DoS 상한, Postgres SSLRequest/파이프라이닝, MQTT QoS=0, 강한 매직 우선순위 및 ELF 파서 전 분기를 검증한다.
#   관련: kray/proto/dissectors_l7_data.py, kray/proto/detector.py, kray/symbolicator/elf_parser.py, kray/symbolicator/symbolicator.py
#   개념: RFC 1035, RFC 7143, OASIS MQTT v5.0, 레거시코드활용전략
