# ---
# title: kray.abi.events
# description: 16B KrayRuntimeCfg·64B KrayEvent 바이너리 ABI 구조체와 순수 오프셋·이벤트 변환 유틸리티
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 4,556줄 모놀리스 tracer_agent.py에서 바이너리 ABI 구조체와 순수 산술 함수를 L0 순수
#   도메인 커널로 추출했고, RequestCorrelator 내부에 묶여 외부(live_capture)가 비공개 호출하던
#   이벤트 변환(_coerce_event/_parse_int/_parse_ip_addr)을 L0 공개 함수(coerce_event)로 승격해
#   캡슐화 침해와 RequestCorrelator 저응집(LCOM4=3)을 동시에 해소한다.
#   참고: ELF64/System V ABI(리틀 엔디언 패킹·uprobe 오프셋), Linux bpf(2) RingBuf ABI,
#   RFC 9293/RFC 4291(IPv4/IPv6 주소 표현), 리팩터링 2판(Extract Module, Hide Delegate), 오브젝트.
# [동작] 입력: 이벤트 필드·bytes·dict 또는 ELF64/VM 오프셋·BPF 드랍 카운터 → 처리: ctypes 1-byte
#   packed 구조체 검증, 순수 IP/정수 파싱·coerce_event·오프셋·심볼 필터·드랍 합산 → 출력: KrayEvent/정수/bool.
# [확인] test_property_and_regression.py(PBT-12, REG-06) 및 test_advanced_quality.py(DF-04) 통과.
# [한계] 리틀 엔디언(<) ARM64/x86_64 Linux ABI를 전제한다.

"""Binary ABI structures (16B KrayRuntimeCfg, 64B KrayEvent) and pure coercion/offset helpers."""

from __future__ import annotations

import ctypes
import ipaddress
import struct
from typing import Any

from kray.abi.constants import EXCLUDED_SYMBOL_PREFIXES

__all__ = [
    "KRAY_EVENT_STRUCT",
    "KRAY_RUNTIME_CONFIG_STRUCT",
    "KrayEvent",
    "KrayRuntimeCfg",
    "KrayRuntimeConfig",
    "clone_event",
    "coerce_event",
    "compute_final_drop_count",
    "compute_runtime_rel_offset",
    "compute_uprobe_file_offset",
    "make_event",
    "normalize_hex_offset",
    "parse_event_int",
    "parse_event_ip_addr",
    "should_attach_uprobe_symbol",
]


class KrayRuntimeCfg(ctypes.LittleEndianStructure):
    """16-byte naturally aligned BPF runtime configuration matching struct kray_runtime_cfg_t."""

    _fields_ = [
        ("target_pid", ctypes.c_uint32),
        ("target_port", ctypes.c_uint16),
        ("capture_enabled", ctypes.c_uint8),
        ("filter_flags", ctypes.c_uint8),
        ("config_epoch", ctypes.c_uint64),
    ]


class KrayEvent(ctypes.LittleEndianStructure):
    """64-byte naturally aligned telemetry event matching struct kray_event_t in progs/kray_abi.h."""

    _fields_ = [
        ("req_id", ctypes.c_uint64),
        ("ip", ctypes.c_uint64),
        ("timestamp", ctypes.c_uint64),
        ("duration_ns", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("tid", ctypes.c_uint32),
        ("parent_tid", ctypes.c_uint32),
        ("src_ip", ctypes.c_uint32),
        ("dst_ip", ctypes.c_uint32),
        ("src_port", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
        ("layer_type", ctypes.c_uint8),
        ("is_return", ctypes.c_uint8),
        ("call_depth", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("drop_count", ctypes.c_uint32),
    ]


if ctypes.sizeof(KrayRuntimeCfg) != 16:
    raise AssertionError(f"Expected 16B KrayRuntimeCfg, got {ctypes.sizeof(KrayRuntimeCfg)}")
if ctypes.sizeof(KrayEvent) != 64:
    raise AssertionError(f"Expected 64B KrayEvent, got {ctypes.sizeof(KrayEvent)}")

KrayRuntimeConfig = KrayRuntimeCfg
KRAY_RUNTIME_CONFIG_STRUCT = struct.Struct("<IHBBQ")
KRAY_EVENT_STRUCT = struct.Struct("<QQQQIIIIIHHBBBBI")
if KRAY_RUNTIME_CONFIG_STRUCT.size != 16 or KRAY_EVENT_STRUCT.size != 64:
    raise AssertionError("Binary struct ABI size invariant violated")


_LEGACY_EVENT_ALIASES = ("KRAY_RUNTIME_CFG_STRUCT",)


def __getattr__(name: str) -> Any:
    """Expose legacy KRAY_RUNTIME_CFG_STRUCT alias lazily per PEP 562."""
    if name == "KRAY_RUNTIME_CFG_STRUCT":
        return KRAY_RUNTIME_CONFIG_STRUCT
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public ABI event attributes including legacy struct alias."""
    return sorted(set(globals()) | set(__all__) | set(_LEGACY_EVENT_ALIASES))

_DEFAULT_EVENT_OVERRIDES: dict[str, int] = {
    "ip": 0,
    "pid": 10420,
    "tid": 10420,
    "parent_tid": 0,
    "src_ip": 0x0100007F,
    "dst_ip": 0x0100007F,
    "src_port": 54322,
    "dst_port": 8080,
    "flags": 0,
    "drop_count": 0,
}


def make_event(
    req_id: int,
    timestamp: int,
    duration_ns: int,
    layer_type: int,
    call_depth: int = 0,
    is_return: int = 0,
    **field_overrides: int,
) -> KrayEvent:
    """Construct a 64B KrayEvent while keeping parameter count within Code Complete 2 limits."""  # ---- 1
    unknown_keys = set(field_overrides) - set(_DEFAULT_EVENT_OVERRIDES)
    if unknown_keys:
        raise TypeError(f"Unexpected KrayEvent field(s): {sorted(unknown_keys)}")
    merged = dict(_DEFAULT_EVENT_OVERRIDES)
    merged.update(field_overrides)
    return KrayEvent(
        req_id=req_id,
        timestamp=timestamp,
        duration_ns=duration_ns,
        layer_type=layer_type,
        call_depth=call_depth,
        is_return=is_return,
        **merged,
    )


def clone_event(event: KrayEvent) -> KrayEvent:
    """Return an independent copy of a KrayEvent to avoid in-place caller mutation (EC-17)."""  # ---- 2
    return KrayEvent.from_buffer_copy(bytes(event))


def parse_event_int(value: Any, default: int = 0) -> int:
    """Parse an event integer field (including hex strings) safely without accepting bool."""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return default
        try:
            return int(stripped, 0)
        except ValueError:
            return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_event_ip_addr(value: Any, default: int = 0) -> int:
    """Parse IPv4, IPv6 (XOR-folded 32-bit), unix:<inode>, or integer into uint32 ABI field."""
    if not isinstance(value, str):
        return parse_event_int(value, default)
    text = value.strip()
    if text.startswith("unix:"):
        return parse_event_int(text.split(":", 1)[1], default)
    if ":" in text:
        try:
            packed_v6 = ipaddress.IPv6Address(text.split("%", 1)[0]).packed
            words = struct.unpack("=IIII", packed_v6)
            return int(words[0] ^ words[1] ^ words[2] ^ words[3])
        except ValueError:
            return default
    if "." in text:
        try:
            return int(struct.unpack("=I", ipaddress.IPv4Address(text).packed)[0])
        except ValueError:
            return default
    return parse_event_int(text, default)


def coerce_event(raw_event: Any) -> KrayEvent:
    """Coerce a KrayEvent, 64-byte buffer, or JSON dict record into an owned KrayEvent copy."""  # ---- 3
    if isinstance(raw_event, KrayEvent):
        return clone_event(raw_event)
    if isinstance(raw_event, (bytes, bytearray, memoryview)):
        raw_event_bytes = bytes(raw_event)
        if len(raw_event_bytes) < 64:
            raise ValueError(
                f"Expected 64-byte KrayEvent buffer, got {len(raw_event_bytes)} bytes"
            )
        return KrayEvent.from_buffer_copy(raw_event_bytes[:64])
    if isinstance(raw_event, dict):
        return make_event(
            req_id=parse_event_int(raw_event.get("req_id", 0)),
            timestamp=parse_event_int(raw_event.get("timestamp", raw_event.get("ts", 0))),
            duration_ns=parse_event_int(raw_event.get("duration_ns", 0)),
            layer_type=parse_event_int(raw_event.get("layer_type", raw_event.get("layer", 1)), 1),
            call_depth=parse_event_int(raw_event.get("call_depth", raw_event.get("osi", 0))),
            is_return=parse_event_int(raw_event.get("is_return", raw_event.get("is_ret", 0))),
            ip=parse_event_int(raw_event.get("ip", 0)),
            pid=parse_event_int(raw_event.get("pid", 0)),
            tid=parse_event_int(raw_event.get("tid", 0)),
            parent_tid=parse_event_int(raw_event.get("parent_tid", 0)),
            src_ip=parse_event_ip_addr(raw_event.get("src_ip", 0)),
            dst_ip=parse_event_ip_addr(raw_event.get("dst_ip", 0)),
            src_port=parse_event_int(raw_event.get("src_port", 0)),
            dst_port=parse_event_int(raw_event.get("dst_port", 0)),
            flags=parse_event_int(raw_event.get("flags", 0)),
            drop_count=parse_event_int(raw_event.get("drop_count", raw_event.get("drops", 0))),
        )
    raise TypeError(f"Unsupported event type for coerce_event: {type(raw_event)!r}")


def compute_runtime_rel_offset(instruction_pointer: int, vm_start: int, file_offset: int) -> int:
    """Convert runtime virtual IP into ELF file-relative offset: (ip - vm_start) + file_offset."""
    return (int(instruction_pointer) - int(vm_start)) + int(file_offset)


def compute_uprobe_file_offset(symbol_vaddr: int, segment_vaddr: int, segment_offset: int) -> int:
    """Compute exact ELF uprobe file offset on 64KB-aligned aarch64 PIE/shared objects."""
    return (int(symbol_vaddr) - int(segment_vaddr)) + int(segment_offset)


def normalize_hex_offset(raw_offset: str) -> str:
    """Normalize a hex offset string case-insensitively to canonical lowercase '0x...' format."""
    stripped = raw_offset.strip()
    body = stripped[2:] if stripped[:2].lower() == "0x" else stripped
    return f"0x{body.lower()}"


def should_attach_uprobe_symbol(symbol_name: str, symbol_size: int = 32) -> bool:
    """Deterministic C++ ELF symbol filter preventing uprobe EMFILE explosion."""
    if not symbol_name or "@plt" in symbol_name or symbol_size < 16:
        return False
    return not any(symbol_name.startswith(prefix) for prefix in EXCLUDED_SYMBOL_PREFIXES)


def compute_final_drop_count(
    max_event_drop_count: int,
    bpf_drop_counter_value: int = 0,
    simulate_drops: int = 0,
    **legacy_kwargs: int,
) -> int:
    """Combine event ringbuf drops, BPF drop_cnt_map[0], and simulated drops safely."""
    if "bpf_drop_cnt_map_val" in legacy_kwargs:
        bpf_drop_counter_value = int(legacy_kwargs.pop("bpf_drop_cnt_map_val"))
    if legacy_kwargs:
        raise TypeError(f"Unexpected keyword argument(s): {sorted(legacy_kwargs)}")
    return max(int(max_event_drop_count), int(bpf_drop_counter_value)) + int(simulate_drops)


# ======== 노트 ========
# 1 파라미터 객체 기반 생성기
#   설명: 기존 16개 키워드 인자 호환을 유지하면서 Code Complete 2 파라미터 상한(<=7)을 준수한다.
#   관련: progs/kray_common.h, test_property_and_regression.py, test_advanced_quality.py
#   개념: 리팩터링 2판(Introduce Parameter Object), Code Complete 2, ELF64/System V ABI
# 2 불변 복사본 생성
#   설명: RequestCorrelator backfill 시 호출자가 보유한 KrayEvent 객체의 in-place 변이를 차단한다(EC-17).
#   관련: kray/correlator/request_correlator.py, test_advanced_quality.py
#   개념: 굳코드 배드코드(방어적 복사)
# 3 L0 공개 이벤트 변환 함수
#   설명: RequestCorrelator._coerce_event 비공개 호출(Inappropriate Intimacy)과 저응집(LCOM4=3)을 해소하기 위해 L0 ABI 모듈로 추출한다.
#   관련: kray/correlator/request_correlator.py, kray/runtime/live_capture.py, test_verification_suite.py
#   개념: 오브젝트(캡슐화), 클린 소프트웨어(SRP/LCOM), Linux bpf(2)
