# ---
# title: kray.abi.constants
# description: 64B KrayEvent 및 16B KrayRuntimeCfg 커널 ABI 상수·레이어 ID·분리된 IntFlag 정의
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-13'
# ---
# [왜] 기존 tracer_agent.py(L53-L54)에서 FLAG_STRIPPED_SYMBOL(0x02)과 FLAG_TCP_RST(0x02)가
#   동일 비트를 공유해 stripped L7 심볼 이벤트가 정상 TCP 세션에 가짜 RST를 주입하는
#   치명적 결함(EC-10)이 발생했다. 도메인 주도 개발 시작하기(Value Object) 및 리팩터링 2판
#   (Replace Primitive with Object)에 따라 L7 심볼 플래그와 커널 네트워크 플래그를 분리한다.
#   참고 표준: Linux bpf(2)/xdp_action ABI, RFC 9293(TCP 제어 플래그), ELF64/System V ABI, IEEE 802.1Q.
# [동작] 입력: 없음(순수 상수/IntFlag 모듈) → 처리: 커널 progs/kray_common.h 및 tracer_kernel.c와
#   1:1 일치하는 레이어·OSI·SymbolFlags·NetEventFlags 및 자동 Uprobe 제외 접두어 정의 →
#   출력: 하위 호환 FLAG_* 정수 별칭과 타입 안전 IntFlag 제공.
# [확인] test_property_and_regression.py 및 test_advanced_quality.py(MT-01, DF-04, EC-10) 통과.
# [한계] 커널 헤더 progs/kray_common.h의 비트 정의가 바뀌면 본 상수 테이블을 수동 동기화해야 한다.

"""Core kernel ABI constants and disjoint IntFlag types for eBPF Wire-to-Code Tracer."""

from __future__ import annotations

from enum import IntFlag
from pathlib import Path

VERSION = "2.0.3"
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
TARGET_KERNEL_RELEASE = "5.14.0-687.10.1.el9_8.0.1.aarch64 (Rocky Linux 9.8 Blue Onyx)"
PINNED_RUNTIME_CONFIG_MAP = "/sys/fs/bpf/kray_runtime_config_map"

# Layer constants matching tracer_kernel.c
LAYER_INGRESS_NIC = 1
LAYER_KERNEL_NET = 2
LAYER_USER_ENTRY = 3
LAYER_USER_FUNC = 4
LAYER_USER_EXIT = 5
LAYER_EGRESS_NIC = 6

KERNEL_NETWORK_LAYERS = frozenset((LAYER_INGRESS_NIC, LAYER_KERNEL_NET, LAYER_EGRESS_NIC))

# OSI layer identifiers packed into call_depth for non-L7 events
OSI_L2_DATALINK = 2
OSI_L3_IP = 3
OSI_L4_TCP = 4
OSI_L4_SOCKET = 5
OSI_L5_SYSCALL_MEM = 6
OSI_L7_APP = 7
OSI_L6_PRE_COMPUTE = 8


class SymbolFlags(IntFlag):
    """L7 userspace uprobe symbol flags (disjoint semantic domain from NetEventFlags)."""  # ---- 1

    NONE = 0x00
    THREAD_HANDOFF = 0x01
    STRIPPED_SYMBOL = 0x02


class NetEventFlags(IntFlag):
    """Kernel network/TCP wire flags valid only on L2-L4 network events."""  # ---- 2

    NONE = 0x00
    THREAD_HANDOFF = 0x01
    TCP_RST = 0x02
    TCP_RETRANSMIT = 0x04
    SKB_DROP = 0x08
    TCP_SYN = 0x10
    TCP_ACK = 0x20
    TCP_PSH = 0x40
    TCP_FIN = 0x80


# Backward-compatible integer flag aliases (100% API compatibility with existing tests)
FLAG_NONE = int(NetEventFlags.NONE)
FLAG_THREAD_HANDOFF = int(NetEventFlags.THREAD_HANDOFF)
FLAG_STRIPPED_SYMBOL = int(SymbolFlags.STRIPPED_SYMBOL)
FLAG_TCP_RST = int(NetEventFlags.TCP_RST)
FLAG_TCP_RETRANSMIT = int(NetEventFlags.TCP_RETRANSMIT)
FLAG_SKB_DROP = int(NetEventFlags.SKB_DROP)
FLAG_TCP_SYN = int(NetEventFlags.TCP_SYN)
FLAG_TCP_ACK = int(NetEventFlags.TCP_ACK)
FLAG_TCP_PSH = int(NetEventFlags.TCP_PSH)
FLAG_TCP_FIN = int(NetEventFlags.TCP_FIN)

MAX_AUTO_UPROBES = 64
EXCLUDED_SYMBOL_PREFIXES = (
    "_start",
    "_init",
    "_fini",
    "_dl_relocate_static_pie",
    "call_weak_fn",
    "__do_global_dtors_aux",
    "__libc_",
    "__cxa_",
    "__gxx_",
    "__gnu_cxx::",
    "std::",
    "operator ",
    "_ZSt",
    "_ZNSt",
    "_ZNKSt",
    "_GLOBAL__sub_I_",
    "frame_dummy",
    "register_tm_clones",
    "deregister_tm_clones",
)

# ======== 노트 ========
# 1 L7 심볼 플래그 도메인 분리
#   설명: FLAG_STRIPPED_SYMBOL(0x02)을 별도 SymbolFlags IntFlag로 격리해 EC-10 비트 충돌을 제거한다.
#   관련: progs/kray_common.h, kray/abi/metadata_decoder.py, test_advanced_quality.py
#   개념: 도메인 주도 개발 시작하기(Value Object), Fluent Python(IntFlag), ELF64/System V ABI
# 2 커널 네트워크 플래그 도메인 격리
#   설명: L2-L4 커널 TCP/SKB 플래그만 NetEventFlags로 해석하도록 타입 경계를 강제한다.
#   관련: progs/kray_common.h, kray/abi/metadata_decoder.py, test_advanced_quality.py
#   개념: RFC 9293, Linux bpf(2), 굳코드 배드코드(방어적 타입 설계)
