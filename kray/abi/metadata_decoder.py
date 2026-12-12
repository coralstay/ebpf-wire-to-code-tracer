# ---
# title: kray.abi.metadata_decoder
# description: 64B KrayEvent의 (layer_type, call_depth) 및 비트 패킹 메타데이터 순수 디코더
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 decode_event_metadata()가 112줄 단일 조건문으로 작성되어 있고 ltype/cdepth/dur_ns 등
#   축약 식별자와 EC-10 플래그 도메인 충돌 위험을 내포하고 있었다. 리팩터링 2판(Decompose
#   Conditional)과 읽기 쉬운 코드(Ch.2 명확한 식별자)에 따라 계층별 소형 순수 디코더로 분해한다.
#   참고 표준: Linux bpf(2)/xdp_action, IEEE 802.1Q(12비트 VLAN ID), RFC 9293(TCP 상태/플래그).
# [동작] 입력: KrayEvent → 처리: LAYER_USER_FUNC 배타 분기 후 OSI L2~L6 계층별 비트 언팩
#   (L2 IEEE 802.1Q VID·xdp_action, L3/L4에서만 NetEventFlags 해석) → 출력: 구조화된 메타데이터 dict.
# [확인] test_verification_suite.py, test_live_packets.py, test_advanced_quality.py(MT-01, EC-10) 통과.
# [한계] 미등록 OSI 계층 ID는 raw_ip와 duration_ns를 그대로 보존하는 폴백 사전을 반환한다.

"""Pure bit-field metadata decoder for 64-byte KrayEvent telemetry records."""

from __future__ import annotations

from typing import Any

from kray.abi.constants import (
    KERNEL_NETWORK_LAYERS,
    LAYER_INGRESS_NIC,
    LAYER_USER_FUNC,
    OSI_L2_DATALINK,
    OSI_L3_IP,
    OSI_L4_SOCKET,
    OSI_L4_TCP,
    OSI_L5_SYSCALL_MEM,
    OSI_L6_PRE_COMPUTE,
    OSI_L7_APP,
    NetEventFlags,
)
from kray.abi.events import KrayEvent


def _decode_l2_datalink(layer_type: int, raw_ip: int, duration_ns: int) -> dict[str, Any]:
    cpu_id = (raw_ip >> 32) & 0xFFFF
    xdp_action_code = (raw_ip >> 16) & 0xFFFF
    vlan_id = (raw_ip >> 16) & 0x0FFF if layer_type == LAYER_INGRESS_NIC else 0
    packet_length = raw_ip & 0xFFFF
    return {
        "osi_layer_id": OSI_L2_DATALINK,
        "osi_layer_name": "L2_DATALINK",
        "cpu_id": cpu_id,
        "rc": xdp_action_code,
        "vlan_id": vlan_id,
        "pkt_len": packet_length,
        "duration_ns": duration_ns,
    }


def _decode_l3_l4_network(
    call_depth: int,
    raw_ip: int,
    duration_ns: int,
    event_flags: int,
) -> dict[str, Any]:
    osi_layer_name = "L3_NETWORK_IP" if call_depth == OSI_L3_IP else "L4_TRANSPORT_TCP"
    net_flags = NetEventFlags(event_flags & 0xFF)
    if net_flags & NetEventFlags.SKB_DROP:
        return {
            "osi_layer_id": call_depth,
            "osi_layer_name": osi_layer_name,
            "skb_drop_reason": raw_ip,
            "ttl": 0,
            "ihl_bytes": 0,
            "pkt_len": 0,
            "duration_ns": duration_ns,
        }
    if net_flags & NetEventFlags.TCP_RETRANSMIT:
        return {
            "osi_layer_id": call_depth,
            "osi_layer_name": osi_layer_name,
            "retransmit_count": raw_ip,
            "ttl": 0,
            "ihl_bytes": 0,
            "pkt_len": 0,
            "duration_ns": duration_ns,
        }
    metadata: dict[str, Any] = {
        "osi_layer_id": call_depth,
        "osi_layer_name": osi_layer_name,
        "ttl": (raw_ip >> 24) & 0xFF,
        "ihl_bytes": (raw_ip >> 16) & 0xFF,
        "pkt_len": raw_ip & 0xFFFF,
        "duration_ns": duration_ns,
    }
    if call_depth == OSI_L4_TCP and ((raw_ip >> 32) & 0xFFFF) != 0:
        metadata["old_tcp_state"] = (raw_ip >> 40) & 0xFF
        metadata["new_tcp_state"] = (raw_ip >> 32) & 0xFF
    return metadata


def _decode_l5_and_l6(call_depth: int, raw_ip: int, duration_ns: int) -> dict[str, Any]:
    if call_depth == OSI_L5_SYSCALL_MEM:
        return {
            "osi_layer_id": OSI_L5_SYSCALL_MEM,
            "osi_layer_name": "L5_SYSCALL_MEM",
            "page_faults": (raw_ip >> 32) & 0xFFFFFFFF,
            "copied_or_bio_bytes": raw_ip & 0xFFFFFFFF,
            "duration_ns": duration_ns,
        }
    return {
        "osi_layer_id": OSI_L6_PRE_COMPUTE,
        "osi_layer_name": "L6_PRE_COMPUTE_GATE",
        "lock_wait_ns": (raw_ip >> 16) & 0xFFFFFFFF,
        "prev_cpu_id": (raw_ip >> 8) & 0xFF,
        "target_cpu_id": raw_ip & 0xFF,
        "runq_or_off_cpu_ns": duration_ns,
    }


def extract_tcp_wire_flags(event: KrayEvent) -> tuple[str, ...]:
    """Return TCP wire flag names ONLY for kernel L4 TCP events, preventing EC-10 bit collision."""  # ---- 1
    layer_type = int(event.layer_type)
    call_depth = int(event.call_depth)
    if layer_type not in KERNEL_NETWORK_LAYERS or call_depth != OSI_L4_TCP:
        return ()
    net_flags = NetEventFlags(int(event.flags) & 0xFF)
    flag_specs = (
        (NetEventFlags.TCP_SYN, "SYN"),
        (NetEventFlags.TCP_ACK, "ACK"),
        (NetEventFlags.TCP_PSH, "PSH"),
        (NetEventFlags.TCP_FIN, "FIN"),
        (NetEventFlags.TCP_RST, "RST"),
        (NetEventFlags.TCP_RETRANSMIT, "RETRANSMIT"),
    )
    return tuple(label for bit, label in flag_specs if net_flags & bit)


def decode_event_metadata(event: KrayEvent) -> dict[str, Any]:
    """Decode the disjoint (layer_type, call_depth) encoding and bit-packed KrayEvent fields."""
    layer_type = int(event.layer_type)
    call_depth = int(event.call_depth)
    raw_ip = int(event.ip)
    duration_ns = int(event.duration_ns)

    if layer_type == LAYER_USER_FUNC:
        return {
            "osi_layer_id": OSI_L7_APP,
            "osi_layer_name": "L7_COMPUTE_ALU",
            "user_call_depth": call_depth,
            "instruction_pointer": raw_ip,
            "is_return": bool(event.is_return),
            "duration_ns": duration_ns,
        }
    if call_depth == OSI_L2_DATALINK:
        return _decode_l2_datalink(layer_type, raw_ip, duration_ns)
    if call_depth in (OSI_L3_IP, OSI_L4_TCP):
        return _decode_l3_l4_network(call_depth, raw_ip, duration_ns, int(event.flags))
    if call_depth == OSI_L4_SOCKET:
        return {
            "osi_layer_id": OSI_L4_SOCKET,
            "osi_layer_name": "L4_5_SOCKET_QUEUE",
            "copied_or_sent_bytes": raw_ip,
            "sock_dwell_ns": duration_ns,
        }
    if call_depth in (OSI_L5_SYSCALL_MEM, OSI_L6_PRE_COMPUTE):
        return _decode_l5_and_l6(call_depth, raw_ip, duration_ns)
    return {
        "osi_layer_id": call_depth,
        "osi_layer_name": f"OSI_{call_depth}",
        "raw_ip": raw_ip,
        "duration_ns": duration_ns,
    }

# ======== 노트 ========
# 1 L4 TCP 와이어 플래그 계층 가드
#   설명: 커널 L4 TCP 이벤트에서만 TCP 플래그를 추출해 L7 FLAG_STRIPPED_SYMBOL(0x02)의 가짜 RST 주입(EC-10)을 원천 차단한다.
#   관련: progs/kray_common.h, kray/abi/constants.py, test_advanced_quality.py
#   개념: RFC 9293, Linux bpf(2)/xdp_action, IEEE 802.1Q, 도메인 주도 개발 시작하기, 굳코드 배드코드
