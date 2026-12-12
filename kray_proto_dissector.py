#!/usr/bin/env python3
# ---
# title: kray_proto_dissector
# description: 22종 핵심 + 8종 확장 프로토콜 디섹터 하위 호환 파사드 및 CLI 진입점
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-04'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 1,929줄 단일 파일 kray_proto_dissector.py를 kray/proto/ 서브패키지(L1/L2)로
#   분해하면서 테스트·CLI 계약을 100% 유지하고, PYTHONSAFEPATH=1 / python3 -P 실행 시
#   sys.path 보강으로 ModuleNotFoundError 크래시를 차단한다.
#   참고: 레거시코드활용전략(Seam/Facade), 리팩터링 2판(Extract Module), clig.dev(Robustness),
#   POSIX.1-2024 §12.2, RFC 9113/8446/6455/1035.
# [동작] 입력: 모듈 import 또는 CLI 인자(list|ports|ieee|inspect|test) → 처리: kray.proto
#   공개 심볼 재노출 및 run_cli 위임 → 출력: 호환 API 및 종료 코드.
# [확인] kray_proto_dissector.py test(22/22), test_property_and_regression.py, test_failure_conditions.py 통과.
# [한계] 실제 파싱 구현은 kray/proto/ 모듈들에 위치하며 본 파일은 얇은 파사드 역할만 수행한다.

"""Backward-compatible facade & CLI entrypoint for kray.proto protocol dissectors."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from kray.proto import (
    PORT_DEFAULT_PROTOCOL,
    PROTOCOLS_CATALOG,
    REGISTRY,
    DissectedField,
    DissectedFrame,
    ProtocolRegistry,
    ProtocolSpec,
    build_sample_frame,
    detect_protocol,
    dissect_arp,
    dissect_bluetooth,
    dissect_dns,
    dissect_eth_8023,
    dissect_frame,
    dissect_ftp,
    dissect_full_stack,
    dissect_http1,
    dissect_http2,
    dissect_icmp,
    dissect_ipv4,
    dissect_ipv6,
    dissect_iscsi,
    dissect_kafka,
    dissect_memcached,
    dissect_mqtt,
    dissect_mysql,
    dissect_nfs,
    dissect_ntp,
    dissect_postgres,
    dissect_qinq_8021ad,
    dissect_redis,
    dissect_smb,
    dissect_ssh,
    dissect_tcp_segment,
    dissect_tls,
    dissect_udp_datagram,
    dissect_unix,
    dissect_vlan,
    dissect_websocket,
    dissect_wifi,
    format_frame_tree,
    format_hexdump,
    print_ieee_standards,
    print_ports_registry,
    run_all_15_protocols_test,
    run_all_protocols_test,
    run_cli,
)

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

if __name__ == "__main__":
    sys.exit(run_cli(sys.argv[1:]))
