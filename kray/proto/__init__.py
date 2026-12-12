# ---
# title: kray.proto
# description: 30종 프로토콜 디섹터·감지기·레지스트리·포매터 서브패키지 PEP 562 지연 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 eager 배럴 __init__.py는 순수 모델 kray.proto.models만 임포트해도 CLI 어댑터
#   kray.proto.formatter와 argparse/subprocess/tempfile/threading을 전이 로드(20개 kray.* 모듈)해
#   Separated Presentation 및 순수 도메인 격리를 훼손했다.
#   참고: PEP 562, 엔터프라이즈 애플리케이션 아키텍처 패턴(Separated Presentation),
#   만들면서 배우는 클린아키텍처(Pure Domain Isolation), 소프트웨어 아키텍처 The Hard Parts.
# [동작] 입력: 패키지 속성 조회 → 처리: PEP 562 __getattr__로 요청된 하위 모듈만 지연 로드 →
#   출력: __all__ 공개 인터페이스 및 일관된 __dir__().
# [확인] test_property_and_regression.py, kray_proto_dissector.py test, 런타임 격리 테스트 통과.
# [한계] 실행 로직이 없는 순수 PEP 562 지연 재노출 모듈이다.

"""L1/L2 protocol dissector package lazily re-exporting all 30 dissectors and formatters."""

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("kray.proto.catalog", ("PORT_DEFAULT_PROTOCOL", "PROTOCOLS_CATALOG", "REGISTRY", "ProtocolRegistry")),
    ("kray.proto.detector", ("detect_protocol", "dissect_frame")),
    (
        "kray.proto.dissectors_l2_l4",
        (
            "dissect_arp",
            "dissect_bluetooth",
            "dissect_eth_8023",
            "dissect_full_stack",
            "dissect_icmp",
            "dissect_ipv4",
            "dissect_ipv6",
            "dissect_qinq_8021ad",
            "dissect_tcp_segment",
            "dissect_udp_datagram",
            "dissect_vlan",
            "dissect_wifi",
        ),
    ),
    (
        "kray.proto.dissectors_l7_data",
        (
            "dissect_dns",
            "dissect_kafka",
            "dissect_mqtt",
            "dissect_mysql",
            "dissect_postgres",
            "dissect_redis",
        ),
    ),
    (
        "kray.proto.dissectors_l7_storage",
        (
            "dissect_ftp",
            "dissect_iscsi",
            "dissect_memcached",
            "dissect_nfs",
            "dissect_ntp",
            "dissect_smb",
            "dissect_ssh",
            "dissect_unix",
        ),
    ),
    (
        "kray.proto.dissectors_l7_web",
        ("dissect_http1", "dissect_http2", "dissect_tls", "dissect_websocket"),
    ),
    (
        "kray.proto.formatter",
        (
            "format_frame_tree",
            "print_ieee_standards",
            "print_ports_registry",
            "run_all_15_protocols_test",
            "run_all_protocols_test",
            "run_cli",
        ),
    ),
    (
        "kray.proto.models",
        ("DissectedField", "DissectedFrame", "ProtocolSpec", "format_hexdump"),
    ),
    ("kray.proto.sample_builder", ("build_sample_frame",)),
)

_EXPORTS: dict[str, tuple[str, str]] = {
    attr_name: (module_name, attr_name)
    for module_name, attr_names in _MODULE_EXPORTS
    for attr_name in attr_names
}

__all__ = [
    "PORT_DEFAULT_PROTOCOL",
    "PROTOCOLS_CATALOG",
    "REGISTRY",
    "DissectedField",
    "DissectedFrame",
    "ProtocolRegistry",
    "ProtocolSpec",
    "build_sample_frame",
    "detect_protocol",
    "dissect_arp",
    "dissect_bluetooth",
    "dissect_dns",
    "dissect_eth_8023",
    "dissect_frame",
    "dissect_ftp",
    "dissect_full_stack",
    "dissect_http1",
    "dissect_http2",
    "dissect_icmp",
    "dissect_ipv4",
    "dissect_ipv6",
    "dissect_iscsi",
    "dissect_kafka",
    "dissect_memcached",
    "dissect_mqtt",
    "dissect_mysql",
    "dissect_nfs",
    "dissect_ntp",
    "dissect_postgres",
    "dissect_qinq_8021ad",
    "dissect_redis",
    "dissect_smb",
    "dissect_ssh",
    "dissect_tcp_segment",
    "dissect_tls",
    "dissect_udp_datagram",
    "dissect_unix",
    "dissect_vlan",
    "dissect_websocket",
    "dissect_wifi",
    "format_frame_tree",
    "format_hexdump",
    "print_ieee_standards",
    "print_ports_registry",
    "run_all_15_protocols_test",
    "run_all_protocols_test",
    "run_cli",
]


def __getattr__(name: str) -> Any:
    """Lazily import and cache protocol subpackage symbols on first access."""
    target = _EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return all public protocol subpackage attributes per PEP 562."""
    return sorted(set(globals()) | set(__all__))
