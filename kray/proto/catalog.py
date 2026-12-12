# ---
# title: kray.proto.catalog
# description: 22종 핵심 + 8종 확장 프로토콜 단일 진실 원천(ProtocolRegistry) 및 파생 포트·카탈로그 테이블
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존에는 ProtocolSpec(catalog), _SAMPLE_BUILDERS(sample_builder), PORT_DEFAULT_PROTOCOL 및
#   인라인 포트 튜플(detector), _PORT_CATEGORIES(formatter) 5곳에 프로토콜 표가 분열되어 포트
#   드리프트(nfs 111 / smb 139 누락), websocket 포트 분류 누락, 별칭/확장 메타데이터 유실이 발생했다.
#   참고: RFC 6335 / IANA Service Name and Transport Protocol Port Number Registry,
#   RFC 9110/9112(HTTP/1.1), RFC 9113(HTTP/2), RFC 8446(TLS 1.3), RFC 6455(WebSocket),
#   RFC 1035(DNS), RFC 7143(iSCSI), RFC 9293(TCP), 리팩터링 2판(Shotgun Surgery 제거),
#   클린 소프트웨어(OCP, DRY), 오브젝트(다형적 레지스트리).
# [동작] 입력: 프로토콜 ID/별칭 문자열 또는 RFC 6335 포트 번호 → 처리: 단일 ProtocolRegistry에서
#   디섹터·샘플 빌더·IANA 포트 기본 매핑·포트 카테고리 메타데이터 파생 → 출력: ProtocolSpec,
#   PORT_DEFAULT_PROTOCOL, PROTOCOLS_CATALOG(22종).
# [확인] test_all_command_scenarios.py(proto list/ports/test 22/22) 및 test_advanced_quality.py 통과.
# [한계] 신규 프로토콜 추가 시 _PROTOCOL_SPECS 튜플에 ProtocolSpec 1건만 등록하면 모든 파생 표가 자동 갱신된다.

"""Unified protocol SSOT registry deriving catalog, port defaults, samples, and port groups."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from kray.proto.dissectors_l2_l4 import (
    dissect_arp,
    dissect_bluetooth,
    dissect_eth_8023,
    dissect_full_stack,
    dissect_icmp,
    dissect_ipv4,
    dissect_ipv6,
    dissect_qinq_8021ad,
    dissect_tcp_segment,
    dissect_udp_datagram,
    dissect_vlan,
    dissect_wifi,
)
from kray.proto.dissectors_l7_data import (
    dissect_dns,
    dissect_kafka,
    dissect_mqtt,
    dissect_mysql,
    dissect_postgres,
    dissect_redis,
)
from kray.proto.dissectors_l7_storage import (
    dissect_ftp,
    dissect_iscsi,
    dissect_memcached,
    dissect_nfs,
    dissect_ntp,
    dissect_smb,
    dissect_ssh,
    dissect_unix,
)
from kray.proto.dissectors_l7_web import (
    dissect_http1,
    dissect_http2,
    dissect_tls,
    dissect_websocket,
)
from kray.proto.models import DissectedFrame, ProtocolSpec
from kray.proto.sample_factories import (
    sample_arp,
    sample_bluetooth,
    sample_dns,
    sample_eth_8023,
    sample_ftp,
    sample_http1,
    sample_http2,
    sample_icmp,
    sample_ipv4,
    sample_ipv6,
    sample_iscsi,
    sample_kafka,
    sample_memcached,
    sample_mqtt,
    sample_mysql,
    sample_nfs,
    sample_ntp,
    sample_postgres,
    sample_qinq,
    sample_redis,
    sample_smb,
    sample_ssh,
    sample_stack,
    sample_tcp,
    sample_tls,
    sample_udp,
    sample_unix,
    sample_vlan,
    sample_websocket,
    sample_wifi,
)

__all__ = [
    "PORT_DEFAULT_PROTOCOL",
    "PROTOCOLS_CATALOG",
    "REGISTRY",
    "ProtocolRegistry",
]


def _normalize_proto_token(token: str) -> str:
    return token.lower().replace("/", "").replace(".", "").replace(" ", "")


_PROTOCOL_SPECS: tuple[ProtocolSpec, ...] = (
    ProtocolSpec(
        "http1", "HTTP/1.1", "L7 (Application)", (80, 8080, 8000, 3000), "TCP",
        "Hypertext Transfer Protocol (RFC 9110 / RFC 9112, obsoletes RFC 7230) text request/response framing",
        dissect_http1, sample_http1, ("http", "http11"),
        port_category="well_known", port_osi_label="TCP Port 80",
        port_summary="World Wide Web Hypertext Transfer Protocol (RFC 9112)",
        port_default_priority=20,
    ),
    ProtocolSpec(
        "http2", "HTTP/2 & gRPC", "L7 (Application)", (443, 50051, 8443), "TCP",
        "Binary Framing Layer (RFC 9113) with length, type, flags, stream_id and multiplexing",
        dissect_http2, sample_http2, ("grpc",),
        port_category="registered", port_osi_label="TCP Port 50051",
        port_summary="Multiplexed binary RPC with Protocol Buffers (RFC 9113)",
        port_default_priority=10,
    ),
    ProtocolSpec(
        "tls", "HTTPS / TLS Record Layer", "L6/L7 (Presentation/Session)", (443, 8443), "TCP",
        "Transport Layer Security (RFC 5246/8446) Record Layer and Handshake ClientHello",
        dissect_tls, sample_tls, ("https",),
        port_category="well_known", port_osi_label="TCP Port 443",
        port_summary="TLS 1.2 / 1.3 Transport Layer Security (RFC 8446)",
        port_default_priority=20,
    ),
    ProtocolSpec(
        "websocket", "WebSocket", "L7 (Application)", (80, 443, 8080, 3000), "TCP",
        "WebSocket Protocol (RFC 6455) frame header with FIN, opcode, mask key and payload",
        dissect_websocket, sample_websocket, ("ws",),
        port_category="well_known", port_osi_label="TCP Port 80/443",
        port_summary="Full-duplex upgraded WebSocket framing (RFC 6455)",
        port_default_priority=5,
    ),
    ProtocolSpec(
        "dns", "DNS (Domain Name System)", "L7 (Application)", (53,), "UDP / TCP",
        "DNS Protocol (RFC 1035) header with transaction ID, flags, queries and answers",
        dissect_dns, sample_dns,
        port_category="well_known", port_osi_label="UDP/TCP Port 53",
        port_summary="Hierarchical domain name resolution (RFC 1035)",
    ),
    ProtocolSpec(
        "redis", "Redis (RESP 2/3)", "L7 (Application)", (6379, 6380, 26379), "TCP",
        "REdis Serialization Protocol with Simple Strings, Bulk Strings, Arrays and Integers",
        dissect_redis, sample_redis, ("resp",),
        port_category="registered", port_osi_label="TCP Port 6379",
        port_summary="In-memory key-value data structure store (RESP 2/3)",
    ),
    ProtocolSpec(
        "mysql", "MySQL / MariaDB", "L7 (Application)", (3306, 33060), "TCP",
        "MySQL Client/Server Wire Protocol with 3-byte length, sequence ID and COM_QUERY",
        dissect_mysql, sample_mysql, ("mariadb",),
        port_category="registered", port_osi_label="TCP Port 3306",
        port_summary="Relational database client/server binary wire protocol",
    ),
    ProtocolSpec(
        "postgres", "PostgreSQL", "L7 (Application)", (5432, 5433, 6432), "TCP",
        "PostgreSQL Frontend/Backend Protocol 3.0 with message type char and int32 length",
        dissect_postgres, sample_postgres, ("postgresql", "pgsql"),
        port_category="registered", port_osi_label="TCP Port 5432",
        port_summary="Object-relational frontend/backend protocol 3.0",
    ),
    ProtocolSpec(
        "kafka", "Apache Kafka", "L7 (Application)", (9092, 9093, 9094), "TCP",
        "Kafka Binary Protocol with message size, API key, API version and correlation ID",
        dissect_kafka, sample_kafka,
        port_category="registered", port_osi_label="TCP Port 9092",
        port_summary="Distributed event streaming & commit log binary protocol",
    ),
    ProtocolSpec(
        "mqtt", "MQTT", "L7 (Application)", (1883, 8883), "TCP",
        "Message Queuing Telemetry Transport (v3.1.1/5.0) fixed header, packet types & topics",
        dissect_mqtt, sample_mqtt,
        port_category="registered", port_osi_label="TCP Port 1883",
        port_summary="IoT lightweight telemetry publish/subscribe (v3.1.1 / 5.0)",
    ),
    ProtocolSpec(
        "ssh", "SSH-2.0", "L7 (Application)", (22, 2222), "TCP",
        "Secure Shell Protocol (RFC 4253) version banner and binary packet protocol header",
        dissect_ssh, sample_ssh, ("ssh2",),
        port_category="well_known", port_osi_label="TCP Port 22",
        port_summary="Secure Shell encrypted remote execution (RFC 4253)",
    ),
    ProtocolSpec(
        "ntp", "NTP (Network Time Protocol)", "L7 (Application)", (123, 323), "UDP",
        "NTP Protocol (RFC 5905) 48-byte frame with LI, VN, mode, stratum, poll and timestamps",
        dissect_ntp, sample_ntp,
        port_category="well_known", port_osi_label="UDP Port 123",
        port_summary="Network Time Protocol sub-millisecond sync (RFC 5905)",
    ),
    ProtocolSpec(
        "icmp", "ICMP (Internet Control Message Protocol)", "L3/L4 (Network Control)", (0,),
        "IPPROTO_ICMP (1)",
        "ICMPv4/v6 Protocol (RFC 792) with type, code, checksum, identifier and sequence",
        dissect_icmp, sample_icmp,
        port_category="non_ip", port_osi_label="L3/L4 Network",
        port_summary="IPPROTO_ICMP (1) / Echo, Unreachable, TTL (RFC 792)",
    ),
    ProtocolSpec(
        "arp", "ARP (Address Resolution Protocol)", "L2/L3 (Link/Network)", (0,),
        "EtherType 0x0806",
        "ARP Protocol (RFC 826) 28-byte frame with hardware/proto types, opcode and MAC/IP mapping",
        dissect_arp, sample_arp,
        port_category="non_ip", port_osi_label="L2/L3 Link",
        port_summary="EtherType 0x0806 / IPv4 to MAC resolution (RFC 826)",
    ),
    ProtocolSpec(
        "unix", "AF_UNIX (Local IPC Socket)", "L4/L5 (Local IPC)", (0,), "PF_LOCAL / AF_UNIX",
        "Linux UNIX Domain Socket message framing with length header and SCM_CREDENTIALS",
        dissect_unix, sample_unix, ("af_unix",),
        port_category="non_ip", port_osi_label="L4/L5 IPC",
        port_summary="PF_LOCAL / SCM_CREDENTIALS / Kernel handoff",
    ),
    ProtocolSpec(
        "wifi", "Wi-Fi (IEEE 802.11 a/b/g/n/ac/ax/be)", "L2 (Data Link / MAC)", (0,),
        "IEEE 802.11 Wireless Frame",
        "Wireless Local Area Network MAC frame with Frame Control, BSSID, Receiver/Transmitter MACs",
        dissect_wifi, sample_wifi, ("802.11", "80211", "wlan"),
        port_category="non_ip", port_osi_label="L2 MAC",
        port_summary="mac80211 / nl80211 / Radiotap Wireless Frame",
    ),
    ProtocolSpec(
        "bluetooth", "Bluetooth & BLE (IEEE 802.15.1)", "L2/L4 (HCI / L2CAP)", (0,),
        "AF_BLUETOOTH / HCI / L2CAP",
        "Short-range wireless personal area network frame with HCI packet type, handle, and L2CAP channel",
        dissect_bluetooth, sample_bluetooth, ("bt", "ble", "802151"),
        port_category="non_ip", port_osi_label="L2/L4 HCI",
        port_summary="AF_BLUETOOTH / HCI / L2CAP / ATT / GATT",
    ),
    ProtocolSpec(
        "nfs", "NFS (Network File System v3/v4)", "L7 (File Sharing / Storage)", (2049, 111),
        "TCP / UDP",
        "Sun RPC / XDR protocol with Transaction ID, Program 100003, and LOOKUP/READ/WRITE procedures",
        dissect_nfs, sample_nfs, ("nfsv3", "nfsv4"),
        port_category="registered", port_osi_label="TCP/UDP Port 2049",
        port_summary="Network File System SunRPC/XDR storage (RFC 1813/7530)",
    ),
    ProtocolSpec(
        "smb", "SMB2 / SMB3 (Server Message Block)", "L7 (File Sharing / Storage)", (445, 139),
        "TCP (Direct-hosted NetBIOS-less)",
        "Microsoft Windows / Samba file sharing wire protocol with 0xFE 'SMB' magic, command and status",
        dissect_smb, sample_smb, ("smb2", "smb3", "cifs"),
        port_category="well_known", port_osi_label="TCP Port 445",
        port_summary="Direct-hosted NetBIOS-less Windows File Sharing (SMB2/3)",
    ),
    ProtocolSpec(
        "ftp", "FTP (File Transfer Protocol)", "L7 (File Transfer)", (21, 20), "TCP",
        "File Transfer Protocol (RFC 959) control connection with USER, PASS, PASV, RETR commands",
        dissect_ftp, sample_ftp,
        port_category="well_known", port_osi_label="TCP Port 21",
        port_summary="File Transfer Protocol interactive control (RFC 959)",
    ),
    ProtocolSpec(
        "iscsi", "iSCSI (IP SAN Block Storage)", "L5/L7 (Storage Area Network)", (3260,), "TCP",
        (
            "Internet Small Computer Systems Interface (RFC 7143, obsoletes RFC 3720) "
            "48-byte Basic Header Segment (BHS) and SCSI CDB"
        ),
        dissect_iscsi, sample_iscsi, ("san",),
        port_category="registered", port_osi_label="TCP Port 3260",
        port_summary="IP SAN SCSI over TCP (RFC 7143)",
    ),
    ProtocolSpec(
        "vlan", "VLAN (IEEE 802.1Q)", "L2 (Data Link Tagging)", (0,), "EtherType 0x8100",
        "Virtual LAN tagging standard with 3-bit Priority Code Point (PCP), Drop Eligible (DEI), and 12-bit VLAN ID",
        dissect_vlan, sample_vlan, ("802.1q", "8021q"),
        port_category="non_ip", port_osi_label="L2 Data Link",
        port_summary="EtherType 0x8100 / 802.1p CoS / 12-bit VID",
    ),
    # Extended 8 dissectors unified under the same SSOT registry
    ProtocolSpec(
        "memcached", "Memcached Binary Protocol", "L7 (Application Cache)", (11211,), "TCP",
        "Memcached 24-byte binary request/response protocol",
        dissect_memcached, sample_memcached, in_core_catalog=False,
        port_category="registered", port_osi_label="TCP Port 11211",
        port_summary="Memcached 24-byte binary request/response cache",
    ),
    ProtocolSpec(
        "802.3", "IEEE 802.3 Ethernet II MAC", "L2 (Data Link Layer)", (0,), "Ethernet II",
        "IEEE 802.3 Ethernet II header and CRC-32 FCS",
        dissect_eth_8023, sample_eth_8023, ("8023",), in_core_catalog=False,
    ),
    ProtocolSpec(
        "802.1ad", "IEEE 802.1ad QinQ Provider Bridge", "L2 (Double VLAN Tagging)", (0,),
        "EtherType 0x88A8",
        "IEEE 802.1ad double-tagged QinQ frame",
        dissect_qinq_8021ad, sample_qinq, ("8021ad", "qinq"), in_core_catalog=False,
    ),
    ProtocolSpec(
        "ipv4", "IPv4 (RFC 791 Network Layer)", "L3 (Network Layer)", (0,), "IPv4",
        "RFC 791 IPv4 packet header",
        dissect_ipv4, sample_ipv4, in_core_catalog=False,
    ),
    ProtocolSpec(
        "ipv6", "IPv6 (RFC 8200 Network Layer)", "L3 (Network Layer)", (0,), "IPv6",
        "RFC 8200 IPv6 packet header",
        dissect_ipv6, sample_ipv6, in_core_catalog=False,
    ),
    ProtocolSpec(
        "tcp", "TCP (RFC 9293 Transport Segment)", "L4 (Transport Layer)", (0,), "TCP",
        "RFC 9293 (obsoletes RFC 793) TCP segment header and options",
        dissect_tcp_segment, sample_tcp, in_core_catalog=False,
    ),
    ProtocolSpec(
        "udp", "UDP (RFC 768 User Datagram)", "L4 (Transport Layer)", (0,), "UDP",
        "RFC 768 UDP datagram header",
        dissect_udp_datagram, sample_udp, in_core_catalog=False,
    ),
    ProtocolSpec(
        "stack", "Full L2->L3->L4->L7 Encapsulation", "L2/L3/L4/L7 (End-to-End Wire Frame)",
        (0,), "Ethernet/IPv4/TCP/HTTP",
        "Full end-to-end L2-L7 encapsulated wire frame",
        dissect_full_stack, sample_stack, in_core_catalog=False,
    ),
)


class ProtocolRegistry:
    """Polymorphic SSOT registry unifying all 30 protocol specs, aliases, ports, and samples."""  # ---- 1

    def __init__(self, specs: tuple[ProtocolSpec, ...]) -> None:
        """Index protocol specs by canonical ID, explicit aliases, and normalized tokens."""
        self._by_id: dict[str, ProtocolSpec] = {}
        self._by_alias: dict[str, ProtocolSpec] = {}
        self._by_normalized: dict[str, ProtocolSpec] = {}
        for spec in specs:
            self._by_id[spec.proto_id] = spec
            self._by_alias[spec.proto_id] = spec
            self._by_normalized[_normalize_proto_token(spec.proto_id)] = spec
            for alias in spec.aliases:
                self._by_alias[alias] = spec
                self._by_normalized[_normalize_proto_token(alias)] = spec

    def lookup(self, protocol_id: str) -> ProtocolSpec | None:
        """Resolve a protocol ID or alias case-insensitively with token normalization."""
        lowered = protocol_id.lower()
        found = self._by_alias.get(lowered)
        if found is not None:
            return found
        return self._by_normalized.get(_normalize_proto_token(lowered))

    def get_handler(self, protocol_id: str) -> Callable[[bytes], DissectedFrame] | None:
        """Return the dissector callable registered for protocol_id, or None if unknown."""
        spec = self.lookup(protocol_id)
        return spec.dissect_handler if spec is not None else None

    def build_sample(self, protocol_id: str) -> bytes:
        """Build deterministic sample wire bytes for protocol_id or a fallback marker."""
        spec = self.lookup(protocol_id)
        return spec.sample_builder() if spec is not None else b"UNKNOWN_RAW_FRAME_PAYLOAD"

    def all_specs(self) -> tuple[ProtocolSpec, ...]:
        """Return all registered core and extended ProtocolSpec records."""
        return tuple(self._by_id.values())

    def ports_for(self, protocol_id: str) -> frozenset[int]:
        """Return all positive IANA/default transport ports bound to protocol_id."""
        spec = self.lookup(protocol_id)
        if spec is None:
            return frozenset()
        return frozenset(port for port in spec.default_ports if port > 0)

    def port_default_map(self) -> dict[int, str]:
        """Derive PORT_DEFAULT_PROTOCOL from ProtocolSpec.default_ports with priority order."""
        port_map: dict[int, str] = {}
        ordered_specs = sorted(
            self._by_id.values(),
            key=lambda spec: -spec.port_default_priority,
        )
        for spec in ordered_specs:
            for port in spec.default_ports:
                if port > 0 and port not in port_map:
                    port_map[port] = spec.proto_id
        return dict(sorted(port_map.items()))

    def specs_by_port_category(self, category: str) -> tuple[ProtocolSpec, ...]:
        """Return specs registered in a port category ordered by primary port then proto_id."""
        matched = [spec for spec in self._by_id.values() if spec.port_category == category]
        return tuple(sorted(matched, key=lambda spec: (spec.default_ports[0], spec.proto_id)))

    def core_catalog_dict(self) -> dict[str, dict[str, Any]]:
        """Derive the legacy 22-protocol PROTOCOLS_CATALOG mapping from core specs."""
        return {
            spec.proto_id: {
                "name": spec.name,
                "osi": spec.osi,
                "default_ports": list(spec.default_ports),
                "transport": spec.transport,
                "description": spec.description,
            }
            for spec in self._by_id.values()
            if spec.in_core_catalog
        }


REGISTRY = ProtocolRegistry(_PROTOCOL_SPECS)
PROTOCOLS_CATALOG: dict[str, dict[str, Any]] = REGISTRY.core_catalog_dict()
PORT_DEFAULT_PROTOCOL: dict[int, str] = REGISTRY.port_default_map()


# ======== 노트 ========
# 1 단일 진실 원천(SSOT) 프로토콜 레지스트리
#   설명: 22종 핵심 + 8종 확장 프로토콜의 메타데이터·디섹터·샘플 빌더·RFC 6335 포트 기본값·포트 카테고리를
#   단일 ProtocolRegistry에서 파생해 5개 분산 테이블 간의 드리프트(Shotgun Surgery)를 원천 제거한다.
#   관련: kray/proto/models.py, kray/proto/detector.py, kray/proto/sample_factories.py, test_advanced_quality.py
#   개념: RFC 6335(IANA Port Registry), 오브젝트(다형성), 클린 소프트웨어(OCP/DRY), 리팩터링 2판
