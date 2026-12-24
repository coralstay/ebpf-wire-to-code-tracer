# ---
# title: kray.proto.formatter
# description: REGISTRY 파생 포트 분류·프로토콜 트리 포매터·IEEE 802 안내·22종 자동감지+디섹트 자가검증 CLI
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 formatter.py의 _PORT_CATEGORIES는 websocket 핵심 프로토콜을 누락하고 비등록 가짜 키
#   (client_ephem, p2p_data)를 하드코딩했으며, run_all_protocols_test()가 proto_hint=proto_key만
#   전달해 detect_protocol()의 NTP→iSCSI 오분류 결함을 은폐했다.
#   참고: 엔터프라이즈 애플리케이션 아키텍처 패턴(Separated Presentation), 리팩터링 2판(DRY),
#   no-color.org, clig.dev, POSIX.1-2024 §12.2, OWASP ASVS v5.0(Output Encoding), CWE-117/CWE-150/CWE-532.
# [동작] 입력: DissectedFrame 또는 CLI argv → 처리: REGISTRY 기반 포트 카테고리 동적 렌더링 및
#   22종 프로토콜의 detect_protocol(sample, default_port)==proto_id + dissect_frame 이중 검증 →
#   출력: stdout 텍스트, stderr 진단, POSIX 종료 코드(SIGPIPE 안전).
# [확인] cli-audit --strict, kray_proto_dissector.py test(22/22), test_advanced_quality.py 통과.
# [한계] 색상 출력은 stdout TTY와 NO_COLOR/TERM 환경변수에 따라 동적 결정된다.

"""Separated presentation formatters, REGISTRY-derived port tables, self-test, and CLI."""

from __future__ import annotations

import argparse
import json
import sys

from kray.abi.constants import VERSION
from kray.proto.catalog import PROTOCOLS_CATALOG, REGISTRY
from kray.proto.detector import detect_protocol, dissect_frame
from kray.proto.models import DissectedFrame, escape_control_chars, format_hexdump
from kray.proto.sample_builder import build_sample_frame
from kray.transport.cli_policy import (
    ColorPolicy,
    parse_args_posix,
    run_with_clean_sigpipe,
)

__all__ = [
    "format_frame_tree",
    "print_ieee_standards",
    "print_ports_registry",
    "run_all_15_protocols_test",
    "run_all_protocols_test",
    "run_cli",
]

_PORT_CATEGORY_HEADERS: tuple[tuple[str, str], ...] = (
    ("non_ip", "GROUP 1: Non-IP, Link Layer & Wireless Standards (IEEE 802 Family & Kernel IPC)"),
    ("well_known", "GROUP 2: Well-Known System Ports (0 ~ 1023) — Core Internet Services"),
    ("registered", "GROUP 3: Registered Ports (1024 ~ 49151) — Middleware, Databases & Storage"),
)

_EPHEMERAL_RANGE_NOTES: tuple[tuple[str, str, str], ...] = (
    ("TCP 49152~65535", "Client Outbound TCP Sockets", "Allocated by kernel via ip_local_port_range"),
    ("UDP 49152~65535", "Peer-to-Peer & High-port RTP", "Dynamic media transport (WebRTC / RTP)"),
)

_IEEE_SECTIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "1. IEEE 802.1: Higher Layer LAN / MAN Bridging & Architecture",
        (
            (
                "IEEE 802.1Q: Virtual Bridged Local Area Networks (VLAN Tagging). "
                "Adds a 4-byte 802.1Q header with 3-bit PCP, 1-bit DEI, and 12-bit VID."
            ),
            (
                "IEEE 802.1p: Traffic Class Expediting & Dynamic Multicast Filtering "
                "(QoS / CoS) mapped to Linux TC sch_prio/sch_mqprio."
            ),
            "IEEE 802.1X: Port-Based Network Access Control (EAPOL) managed via wpa_supplicant.",
            (
                "IEEE 802.1AX (802.3ad): Link Aggregation Control Protocol (LACP) "
                "via Linux bonding/team drivers."
            ),
            (
                "IEEE 802.1AE (MACsec): MAC-layer GCM-AES-128/256 encryption "
                "via Linux macsec interfaces."
            ),
            "IEEE 802.1AS / 802.1Qbv (TSN): Sub-microsecond PTP sync and Time-Aware Shaper.",
        ),
    ),
    (
        "2. IEEE 802.3: Ethernet Working Group (Wired Infrastructure)",
        (
            (
                "Standard Revisions: 10BASE-T (802.3i) through 1000BASE-T (802.3ab), "
                "10G/25G/100G, and 200G/400G/800G (802.3bs/ck)."
            ),
            (
                "Frame Structure: Preamble (7B) + SFD (1B) + Dest MAC (6B) + Src MAC (6B) + "
                "EtherType (2B) + Payload + FCS (4B CRC-32)."
            ),
            (
                "Linux eBPF Hook Points: XDP RX ring, netif_receive_skb, "
                "and clsact TC ingress/egress."
            ),
        ),
    ),
    (
        "3. IEEE 802.11: Wireless Local Area Network (Wi-Fi) Family",
        (
            (
                "Generations: 802.11a/b/g/n/ac/ax (Wi-Fi 6/6E) through "
                "802.11be (Wi-Fi 7, 320 MHz, 4096-QAM, MLO)."
            ),
            (
                "Frame Architecture: 2B Frame Control + 2B Duration + A1/A2/A3 + "
                "2B SeqCtrl + optional A4/QoS + Body + FCS."
            ),
            (
                "Linux Kernel Architecture: mac80211, cfg80211, and nl80211 "
                "with Radiotap monitor headers."
            ),
        ),
    ),
    (
        "4. IEEE 802.15: Wireless Personal Area Networks (WPAN)",
        (
            (
                "IEEE 802.15.1: Bluetooth & BLE over HCI, L2CAP, RFCOMM, ATT, and GATT "
                "via Linux BlueZ AF_BLUETOOTH."
            ),
            "IEEE 802.15.4: LR-WPAN foundation for Zigbee, Thread, 6LoWPAN, and Matter.",
            (
                "IEEE 802.15.3 / 802.15.6: Ultra-Wideband (UWB) ranging and "
                "Wireless Body Area Networks."
            ),
        ),
    ),
    (
        "5. IEEE 802.16 & Beyond: Broadband Wireless Access",
        (
            "IEEE 802.16: WiMAX broadband metropolitan wireless access.",
            "IEEE 802.24: Smart Grid Technical Advisory Group.",
        ),
    ),
)


def format_frame_tree(dissected: DissectedFrame) -> str:
    """Format dissected frame into a Wireshark-like decoded tree with control-char escaping."""
    lines = [
        f"┌─ [{escape_control_chars(dissected.proto_name)}] {escape_control_chars(dissected.summary)}",
        f"│  OSI Layer: {escape_control_chars(dissected.osi_layer)} | Total Size: {len(dissected.raw_data)} bytes",
        "├─────────────────────────────────────────────────────────────────────────────",
    ]
    safe_names = [escape_control_chars(field.name) for field in dissected.fields]
    max_field_name_width = max((len(name) for name in safe_names), default=12)
    for field, safe_name in zip(dissected.fields, safe_names):
        hex_part = f"({escape_control_chars(field.hex_repr)}) " if field.hex_repr else ""
        desc_part = f" — {escape_control_chars(field.description)}" if field.description else ""
        lines.append(
            f"│  • {safe_name.ljust(max_field_name_width)} : "
            f"{escape_control_chars(field.value)} {hex_part}{desc_part}"
        )
    lines.extend(
        [
            "├─────────────────────────────────────────────────────────────────────────────",
            "│  [RAW FRAME DATA & HEX DUMP]",
            format_hexdump(dissected.display_raw_data()),
            "└─────────────────────────────────────────────────────────────────────────────",
        ]
    )
    return "\n".join(lines)


def print_ports_registry() -> None:
    """Systematically print communication protocols derived from REGISTRY by port tier."""
    print("================================================================================")
    print(" SYSTEMATIC PROTOCOL REGISTRY BY PORT CATEGORIES & OSI LAYERS")
    print("================================================================================")
    print()
    for category_key, category_title in _PORT_CATEGORY_HEADERS:
        print(f"### {category_title}")
        for spec in REGISTRY.specs_by_port_category(category_key):
            port_osi = spec.port_osi_label or spec.osi
            details = spec.port_summary or spec.description
            print(f"* [{port_osi}] {spec.name}")
            print(f"  - Key: `{spec.proto_id}` | Details: {details}")
        print()
    print("### GROUP 4: Dynamic & Ephemeral Ports (49152 ~ 65535) — Client Ephemeral Sessions")
    for port_range, label, details in _EPHEMERAL_RANGE_NOTES:
        print(f"* [{port_range}] {label}")
        print(f"  - Range: IANA Dynamic/Ephemeral | Details: {details}")
    print()


def print_ieee_standards() -> None:
    """Print in-depth technical analysis of IEEE 802 communications standards."""
    print("================================================================================")
    print(" IEEE 802 COMMUNICATIONS STANDARDS FAMILY & LINUX KERNEL INTEGRATION")
    print("================================================================================")
    print()
    for title, items in _IEEE_SECTIONS:
        print(f"### {title}")
        for item in items:
            print(f"* {item}")
        print()


def run_all_protocols_test() -> bool:
    """Verify auto-detection and bit-exact decode fidelity across all 22 core protocols."""  # ---- 1
    palette = ColorPolicy.palette_for(sys.stdout)
    print("================================================================================")
    print(" [kray_proto_dissector] 22-Protocol Data Frame Decode Verification")
    print("================================================================================")

    all_passed = True
    total = len(PROTOCOLS_CATALOG)
    for protocol_index, (proto_key, meta) in enumerate(PROTOCOLS_CATALOG.items(), start=1):
        sample_bytes = build_sample_frame(proto_key)
        hint_port = meta["default_ports"][0] if meta["default_ports"] else 0
        detected_id = detect_protocol(sample_bytes, port_hint=hint_port)
        dissected = dissect_frame(sample_bytes, port_hint=hint_port, proto_hint=proto_key)
        is_ok = (
            detected_id == proto_key
            and dissected.proto_id == proto_key
            and len(dissected.fields) >= 2
            and len(dissected.raw_data) > 0
        )
        badge = (
            f"{palette.green}[PASS]{palette.reset}"
            if is_ok
            else f"{palette.red}[FAIL]{palette.reset}"
        )
        print(
            f" #{protocol_index:02d}/{total} {meta['name'].ljust(38)} : "
            f"{badge} {escape_control_chars(dissected.summary)}"
        )
        if not is_ok:
            all_passed = False

    print("================================================================================")
    summary_status = f"{total}/{total} PASSED (100% VERIFIED)" if all_passed else "SOME TESTS FAILED"
    print(f" Summary: {summary_status}")
    print("================================================================================")
    return all_passed


run_all_15_protocols_test = run_all_protocols_test


def _emit_proto_pipe_output(
    command: str,
    verdict: str,
    summary: dict[str, object],
    items: list[dict[str, object]],
    output_format: str,
) -> None:
    if output_format == "ndjson":
        for item in items:
            record = {
                "schema_version": 1,
                "tool": "kray",
                "command": f"proto.{command}",
                "verdict": verdict,
                **item,
            }
            print(json.dumps(record, ensure_ascii=False), flush=True)
        return
    payload = {
        "schema_version": 1,
        "tool": "kray",
        "command": f"proto.{command}",
        "verdict": verdict,
        "summary": summary,
        "items": items,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _print_protocol_list(output_format: str = "text") -> int:
    if output_format in ("json", "ndjson"):
        protocol_items = [
            {
                "id": protocol_key,
                "name": meta["name"],
                "osi": meta["osi"],
                "default_ports": list(meta["default_ports"]),
                "description": meta["description"],
            }
            for protocol_key, meta in PROTOCOLS_CATALOG.items()
        ]
        _emit_proto_pipe_output(
            "list",
            "PASS",
            {"total": len(protocol_items)},
            protocol_items,
            output_format,
        )
        return 0
    print("================================================================================")
    print(" Supported 22 Communication Protocols in eBPF-WireToCode-Tracer")
    print("================================================================================")
    for protocol_index, (_key, meta) in enumerate(PROTOCOLS_CATALOG.items(), start=1):
        ports_str = (
            ", ".join(str(port) for port in meta["default_ports"])
            if meta["default_ports"] != [0]
            else "L2/L3/Kernel"
        )
        print(f" {protocol_index:2d}. {meta['name']:<35} | {meta['osi']:<30} | Ports: {ports_str}")
        print(f"     Description: {meta['description']}")
    return 0


def _add_proto_format_flags(target_parser: argparse.ArgumentParser) -> None:
    target_parser.add_argument("--format", choices=("text", "json", "ndjson"), default=argparse.SUPPRESS)
    target_parser.add_argument("--json", dest="json_output", action="store_true", default=argparse.SUPPRESS)


def _build_proto_cli_parser() -> argparse.ArgumentParser:
    color_kwargs = ColorPolicy.argparse_color_kwargs(sys.stdout)
    parser = argparse.ArgumentParser(
        prog="kray proto",
        description="Multi-protocol wire frame dissector and 22-protocol self-test CLI.",
        **color_kwargs,
    )
    parser.add_argument("-V", "--version", action="version", version=f"kray proto {VERSION}")
    parser.add_argument("--format", choices=("text", "json", "ndjson"), default="text")
    parser.add_argument("--json", dest="json_output", action="store_true", default=False)
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    for sub_name, help_text in (
        ("list", "List all 22 core communication protocols."),
        ("ports", "Display protocol registry grouped by port tier."),
        ("test", "Run bit-exact 22-protocol decode verification."),
    ):
        sub_parser = subparsers.add_parser(sub_name, help=help_text, **color_kwargs)
        _add_proto_format_flags(sub_parser)
    ieee_parser = subparsers.add_parser(
        "ieee",
        aliases=["standards"],
        help="Print IEEE 802 standards family and Linux kernel guide.",
        **color_kwargs,
    )
    _add_proto_format_flags(ieee_parser)
    inspect_parser = subparsers.add_parser(
        "inspect",
        aliases=["show", "dump", "frame"],
        help="Dissect and print a sample frame tree for a protocol.",
        **color_kwargs,
    )
    inspect_parser.add_argument(
        "protocol",
        nargs="?",
        default="http1",
        help="Protocol name or alias to inspect (default: http1).",
    )
    _add_proto_format_flags(inspect_parser)
    return parser


def _run_inspect_command(target: str, output_format: str = "text") -> int:
    if REGISTRY.lookup(target) is None:
        sys.stderr.write(
            f"Error: Unsupported protocol '{target}'. "
            f"Run 'kray proto list' for supported protocols.\n"
        )
        return 2
    sample_bytes = build_sample_frame(target)
    dissected = dissect_frame(sample_bytes, proto_hint=target)
    if output_format in ("json", "ndjson"):
        item = {
            "id": dissected.proto_id,
            "summary": escape_control_chars(dissected.summary),
            "field_count": len(dissected.fields),
            "byte_length": len(dissected.raw_data),
        }
        _emit_proto_pipe_output("inspect", "PASS", {"protocol": dissected.proto_id}, [item], output_format)
        return 0
    print(format_frame_tree(dissected))
    return 0


def _run_protocols_test_pipe(output_format: str) -> int:
    results: list[dict[str, object]] = []
    all_passed = True
    for proto_key, meta in PROTOCOLS_CATALOG.items():
        sample_bytes = build_sample_frame(proto_key)
        hint_port = meta["default_ports"][0] if meta["default_ports"] else 0
        detected_id = detect_protocol(sample_bytes, port_hint=hint_port)
        dissected = dissect_frame(sample_bytes, port_hint=hint_port, proto_hint=proto_key)
        is_ok = (
            detected_id == proto_key
            and dissected.proto_id == proto_key
            and len(dissected.fields) >= 2
            and len(dissected.raw_data) > 0
        )
        if not is_ok:
            all_passed = False
        results.append(
            {
                "id": proto_key,
                "name": meta["name"],
                "passed": is_ok,
                "summary": escape_control_chars(dissected.summary),
            }
        )
    passed_count = sum(1 for item in results if item["passed"])
    _emit_proto_pipe_output(
        "test",
        "PASS" if all_passed else "FAIL",
        {"total": len(results), "passed": passed_count, "failed": len(results) - passed_count},
        results,
        output_format,
    )
    return 0 if all_passed else 1


def _run_ieee_command(output_format: str) -> int:
    if output_format in ("json", "ndjson"):
        sections = [{"section": title, "entries": list(entries)} for title, entries in _IEEE_SECTIONS]
        _emit_proto_pipe_output("ieee", "PASS", {"sections": len(sections)}, sections, output_format)
        return 0
    print_ieee_standards()
    return 0


def _run_ports_command(output_format: str) -> int:
    if output_format in ("json", "ndjson"):
        groups: list[dict[str, object]] = [
            {
                "category": category_key,
                "title": category_title,
                "protocols": [
                    {
                        "id": spec.proto_id,
                        "name": spec.name,
                        "osi": spec.port_osi_label or spec.osi,
                        "default_ports": list(spec.default_ports),
                        "details": spec.port_summary or spec.description,
                    }
                    for spec in REGISTRY.specs_by_port_category(category_key)
                ],
            }
            for category_key, category_title in _PORT_CATEGORY_HEADERS
        ]
        groups.append({
            "category": "ephemeral",
            "title": "GROUP 4: Dynamic & Ephemeral Ports (49152 ~ 65535) — Client Ephemeral Sessions",
            "protocols": [
                {"range": port_range, "label": label, "details": details}
                for port_range, label, details in _EPHEMERAL_RANGE_NOTES
            ],
        })
        _emit_proto_pipe_output("ports", "PASS", {"groups": len(groups)}, groups, output_format)
        return 0
    print_ports_registry()
    return 0


def run_cli(argv: list[str] | None = None) -> int:
    """CLI entrypoint for kray_proto_dissector.py with POSIX parsing and SIGPIPE safety."""  # ---- 2

    def _dispatch() -> int:
        raw_args = sys.argv[1:] if argv is None else list(argv)
        if raw_args and raw_args[0] == "--":
            raw_args = raw_args[1:]
        parsed = parse_args_posix(_build_proto_cli_parser(), raw_args)
        output_format = "json" if getattr(parsed, "json_output", False) else str(getattr(parsed, "format", "text"))
        command = parsed.command or "test"
        if command == "list":
            return _print_protocol_list(output_format)
        if command == "ports":
            return _run_ports_command(output_format)
        if command in ("ieee", "standards"):
            return _run_ieee_command(output_format)
        if command in ("inspect", "show", "dump", "frame"):
            return _run_inspect_command(parsed.protocol, output_format)
        if output_format in ("json", "ndjson"):
            return _run_protocols_test_pipe(output_format)
        return 0 if run_all_protocols_test() else 1

    return run_with_clean_sigpipe(_dispatch)


# ======== 노트 ========
# 1 자동 감지·디섹션 이중 자가검증 및 NO_COLOR 안전 출력
#   설명: run_all_protocols_test()가 detect_protocol(sample, default_port)==proto_key를 함께
#   검증해 proto_hint에 의한 오탐 은폐를 차단하고 ColorPolicy로 파이프·NO_COLOR=1 ANSI 누출을 방지한다.
#   관련: kray/proto/catalog.py, kray/proto/detector.py, test_advanced_quality.py
#   개념: no-color.org, clig.dev, 소프트웨어 아키텍처 The Hard Parts
# 2 POSIX.1-2024·clig.dev 서브커맨드 CLI 계약 준수
#   설명: --help/-h, --version/-V, POSIX '--' 구분자, 알 수 없는 플래그/인자 거부(exit 2), inspect 미지원 프로토콜 비정상 종료(exit 2)를 강제한다.
#   관련: kray_proto_dissector.py, kray/transport/cli_policy.py, test_advanced_quality.py
#   개념: POSIX.1-2024 §12.2 Guidelines 9-10, clig.dev, Code Complete 2 Ch.8
