# ---
# title: kray.abi
# description: eBPF 커널 ABI 상수·구조체·메타데이터 디코더 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 eager 배럴 __init__.py는 kray.abi.constants만 임포트해도 events/ctypes/metadata_decoder를
#   함께 로드했다. PEP 562 지연 파사드로 순수 도메인 모듈 격리와 최소 전이 결합도를 보장한다.
#   참고: PEP 562, 만들면서 배우는 클린아키텍처(Pure Domain Isolation), 소프트웨어 아키텍처 The Hard Parts.
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__로 요청된 하위 모듈만 지연 로드 →
#   출력: __all__ 공개 인터페이스 및 일관된 __dir__().
# [확인] test_property_and_regression.py 및 test_advanced_quality.py(런타임 sys.modules 격리) 통과.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 재노출 모듈이다.

"""L0 ABI subpackage lazily re-exporting binary layout definitions and pure decoders."""

from __future__ import annotations

import importlib
from typing import Any

_CONSTANTS_EXPORTS = (
    "EXCLUDED_SYMBOL_PREFIXES",
    "FLAG_NONE",
    "FLAG_SKB_DROP",
    "FLAG_STRIPPED_SYMBOL",
    "FLAG_TCP_ACK",
    "FLAG_TCP_FIN",
    "FLAG_TCP_PSH",
    "FLAG_TCP_RETRANSMIT",
    "FLAG_TCP_RST",
    "FLAG_TCP_SYN",
    "FLAG_THREAD_HANDOFF",
    "KERNEL_NETWORK_LAYERS",
    "LAYER_EGRESS_NIC",
    "LAYER_INGRESS_NIC",
    "LAYER_KERNEL_NET",
    "LAYER_USER_ENTRY",
    "LAYER_USER_EXIT",
    "LAYER_USER_FUNC",
    "MAX_AUTO_UPROBES",
    "OSI_L2_DATALINK",
    "OSI_L3_IP",
    "OSI_L4_SOCKET",
    "OSI_L4_TCP",
    "OSI_L5_SYSCALL_MEM",
    "OSI_L6_PRE_COMPUTE",
    "OSI_L7_APP",
    "PINNED_RUNTIME_CONFIG_MAP",
    "ROOT_DIR",
    "TARGET_KERNEL_RELEASE",
    "VERSION",
    "NetEventFlags",
    "SymbolFlags",
)
_EVENTS_EXPORTS = (
    "KRAY_EVENT_STRUCT",
    "KRAY_RUNTIME_CFG_STRUCT",
    "KrayEvent",
    "KrayRuntimeCfg",
    "KrayRuntimeConfig",
    "clone_event",
    "coerce_event",
    "compute_final_drop_count",
    "compute_runtime_rel_offset",
    "compute_uprobe_file_offset",
    "make_event",
    "parse_event_int",
    "parse_event_ip_addr",
    "should_attach_uprobe_symbol",
)
_DECODER_EXPORTS = ("decode_event_metadata", "extract_tcp_wire_flags")

_EXPORTS: dict[str, tuple[str, str]] = {
    **{name: ("kray.abi.constants", name) for name in _CONSTANTS_EXPORTS},
    **{name: ("kray.abi.events", name) for name in _EVENTS_EXPORTS},
    **{name: ("kray.abi.metadata_decoder", name) for name in _DECODER_EXPORTS},
}

__all__ = [
    "EXCLUDED_SYMBOL_PREFIXES",
    "FLAG_NONE",
    "FLAG_SKB_DROP",
    "FLAG_STRIPPED_SYMBOL",
    "FLAG_TCP_ACK",
    "FLAG_TCP_FIN",
    "FLAG_TCP_PSH",
    "FLAG_TCP_RETRANSMIT",
    "FLAG_TCP_RST",
    "FLAG_TCP_SYN",
    "FLAG_THREAD_HANDOFF",
    "KERNEL_NETWORK_LAYERS",
    "KRAY_EVENT_STRUCT",
    "KRAY_RUNTIME_CFG_STRUCT",
    "LAYER_EGRESS_NIC",
    "LAYER_INGRESS_NIC",
    "LAYER_KERNEL_NET",
    "LAYER_USER_ENTRY",
    "LAYER_USER_EXIT",
    "LAYER_USER_FUNC",
    "MAX_AUTO_UPROBES",
    "OSI_L2_DATALINK",
    "OSI_L3_IP",
    "OSI_L4_SOCKET",
    "OSI_L4_TCP",
    "OSI_L5_SYSCALL_MEM",
    "OSI_L6_PRE_COMPUTE",
    "OSI_L7_APP",
    "PINNED_RUNTIME_CONFIG_MAP",
    "ROOT_DIR",
    "TARGET_KERNEL_RELEASE",
    "VERSION",
    "KrayEvent",
    "KrayRuntimeCfg",
    "KrayRuntimeConfig",
    "NetEventFlags",
    "SymbolFlags",
    "clone_event",
    "coerce_event",
    "compute_final_drop_count",
    "compute_runtime_rel_offset",
    "compute_uprobe_file_offset",
    "decode_event_metadata",
    "extract_tcp_wire_flags",
    "make_event",
    "parse_event_int",
    "parse_event_ip_addr",
    "should_attach_uprobe_symbol",
]


def __getattr__(name: str) -> Any:
    """Lazily import and cache ABI subpackage symbols on first access."""
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public ABI subpackage attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__))
