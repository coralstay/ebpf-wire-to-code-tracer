#!/usr/bin/env python3
# ---
# title: scripts.verify_live_kernel_packets
# description: 실리눅스 커널 9종 입출력 패킷(IPv4/IPv6 TCP·UDP·AF_UNIX·ICMP·ICMPv6·veth/VLAN/ARP·tc netem 손실) 실기동 eBPF 검증 및 해부 표시기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] 기존 tests/test_live_packets.py는 루프백 소켓 파싱과 C 시뮬레이터 호출만 수행하여,
#   실제 리눅스 커널에서 IPv4/IPv6 TCP·UDP·AF_UNIX·ICMP·ICMPv6·802.1Q VLAN·ARP·tc netem
#   손실/재전송 패킷이 eBPF 입출력 훅을 통과해 상관되고 -P/--packets로 해부 표시되는지
#   직접 증명하지 못했다. 실커널 tracer_daemon -P -j로 9종 전 경로를 검증한다.
# [동작] 입력: --daemon 경로 및 --json-out 경로 → 처리: 9종 실커널 트래픽(로컬 소켓·ping·
#   임시 veth+netns+VLAN+tc netem)을 tracer_daemon -P -j에 통과시켜 입출력 텔레메트리와
#   packet_sample 해부·자격증명 마스킹을 검증하고 정리 → 출력: 검증 JSON 리포트 및 종료 코드.
# [확인] Rocky Linux 9.8 aarch64 실커널에서 sudo python3 scripts/verify_live_kernel_packets.py 실행.
# [한계] Linux 호스트의 root(CAP_BPF/CAP_NET_ADMIN) 권한, iproute2(ip/tc), ping이 필요하다.

"""Live Linux kernel 9-protocol Ingress/Egress packet verification and display runner."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray.proto.packet_display import (
    dissect_live_packet_sample,
    format_live_packet_display,
)
from kray.runtime.capture_parser import (
    parse_live_jsonl_stream,
    parse_live_packet_samples,
)

PINNED_CFG_MAP = "/sys/fs/bpf/kray_runtime_config_map"
FLAG_TCP_RETRANSMIT = 0x04
FLAG_SKB_DROP = 0x08


def _run_cmd(argv: list[str], *, timeout: float = 15.0, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=check)


def _wait_pinned_map(proc: subprocess.Popen[str], pin_path: str, timeout_sec: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out_s, err_s = proc.communicate(timeout=5)
            raise RuntimeError(f"tracer_daemon exited early (rc={proc.returncode}): {err_s}\n{out_s}")
        if Path(pin_path).exists():
            return
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for pinned map {pin_path}")


def _capture_with_daemon(
    daemon_bin: Path,
    extra_args: list[str],
    driver_fn: Callable[[], None],
    *,
    duration_sec: int = 3,
    instance: str = "pktverify",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    pin_path = f"/sys/fs/bpf/kray_runtime_config_map_{instance}"
    argv = [
        str(daemon_bin),
        "-P",
        "-j",
        "--instance",
        instance,
        "-d",
        str(duration_sec),
        *extra_args,
    ]
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        _wait_pinned_map(proc, pin_path)
        time.sleep(0.25)
        driver_fn()
        stdout, stderr = proc.communicate(timeout=duration_sec + 20)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
    if proc.returncode != 0:
        raise RuntimeError(f"tracer_daemon failed (rc={proc.returncode}): {stderr}")
    records, _, _, _ = parse_live_jsonl_stream(stdout)
    samples = parse_live_packet_samples(stdout)
    return records, samples, stderr


def _run_tcp_http_pair(family: int, bind_host: str, port: int, *, secret_token: str = "") -> None:
    ready = threading.Event()
    server_err: list[BaseException] = []

    def _serve() -> None:
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((bind_host, port))
            srv.listen(8)
            srv.settimeout(4.0)
            ready.set()
            for _ in range(2):
                conn, _ = srv.accept()
                try:
                    conn.settimeout(2.0)
                    _ = conn.recv(4096)
                    resp = (
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        b"Content-Length: 16\r\nConnection: close\r\n\r\nkray-live-pkt-ok"
                    )
                    conn.sendall(resp)
                finally:
                    conn.close()
        except OSError as exc:
            server_err.append(exc)
        finally:
            srv.close()

    t_srv = threading.Thread(target=_serve, daemon=True)
    t_srv.start()
    ready.wait(timeout=3.0)
    auth_hdr = f"Authorization: Bearer {secret_token}\r\n" if secret_token else ""
    req_bytes = (
        f"GET /live-check HTTP/1.1\r\nHost: {bind_host}:{port}\r\n"
        f"{auth_hdr}X-CSRF-Token: csrf_live_999\r\nConnection: close\r\n\r\n"
    ).encode()
    for _ in range(2):
        cli = socket.socket(family, socket.SOCK_STREAM)
        cli.settimeout(2.0)
        try:
            cli.connect((bind_host, port))
            cli.sendall(req_bytes)
            _ = cli.recv(4096)
        finally:
            cli.close()
    t_srv.join(timeout=3.0)
    if server_err:
        raise server_err[0]


def _run_udp_echo_pair(family: int, bind_host: str, port: int, payload: bytes) -> None:
    ready = threading.Event()
    server_err: list[BaseException] = []

    def _serve() -> None:
        srv = socket.socket(family, socket.SOCK_DGRAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((bind_host, port))
            srv.settimeout(4.0)
            ready.set()
            for _ in range(2):
                data, peer = srv.recvfrom(2048)
                srv.sendto(b"PONG:" + data, peer)
        except OSError as exc:
            server_err.append(exc)
        finally:
            srv.close()

    t_srv = threading.Thread(target=_serve, daemon=True)
    t_srv.start()
    ready.wait(timeout=3.0)
    for _ in range(2):
        cli = socket.socket(family, socket.SOCK_DGRAM)
        cli.settimeout(2.0)
        try:
            cli.sendto(payload, (bind_host, port))
            _ = cli.recvfrom(2048)
        finally:
            cli.close()
    t_srv.join(timeout=3.0)
    if server_err:
        raise server_err[0]


def _dissect_all(samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
    dissected: list[dict[str, Any]] = []
    for sample in samples:
        item = dissect_live_packet_sample(sample)
        if item is not None:
            dissected.append(item)
    return dissected


def _check_ipv4_tcp_http(daemon_bin: Path) -> dict[str, Any]:
    port = 18310
    secret = "live_bearer_secret_98765"
    records, samples, _ = _capture_with_daemon(
        daemon_bin,
        ["-p", str(port), "-i", "lo"],
        lambda: _run_tcp_http_pair(socket.AF_INET, "127.0.0.1", port, secret_token=secret),
    )
    in_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (1, 2, 3) and r.get("req_id") != "0x0"}
    out_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (5, 6) and r.get("req_id") != "0x0"}
    shared = in_reqs & out_reqs
    dissected = _dissect_all(samples)
    in_pkts = [p for p in dissected if p["dir"] == "IN"]
    out_pkts = [p for p in dissected if p["dir"] == "OUT"]
    all_text = "\n".join(format_live_packet_display(p) for p in dissected)
    has_http_in = any("HTTP" in p["summary"] and "GET /live-check" in p["summary"] for p in in_pkts)
    has_http_out = any("HTTP" in p["summary"] and "200 OK" in p["summary"] for p in out_pkts)
    redacted_ok = (secret not in all_text) and ("csrf_live_999" not in all_text)
    passed = bool(shared) and has_http_in and has_http_out and redacted_ok
    return {
        "name": "ipv4_tcp_http",
        "passed": passed,
        "correlated_in_out_reqs": len(shared),
        "in_samples": len(in_pkts),
        "out_samples": len(out_pkts),
        "has_http_in": has_http_in,
        "has_http_out": has_http_out,
        "credentials_redacted": redacted_ok,
        "preview": format_live_packet_display(in_pkts[0]) if in_pkts else "",
    }


def _check_ipv6_tcp_http(daemon_bin: Path) -> dict[str, Any]:
    port = 18311
    records, samples, _ = _capture_with_daemon(
        daemon_bin,
        ["-p", str(port), "-i", "lo"],
        lambda: _run_tcp_http_pair(socket.AF_INET6, "::1", port),
    )
    in_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (1, 2, 3) and r.get("req_id") != "0x0"}
    out_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (5, 6) and r.get("req_id") != "0x0"}
    shared = in_reqs & out_reqs
    has_v6_addr = any(r.get("src_ip") == "::1" or r.get("dst_ip") == "::1" for r in records)
    dissected = _dissect_all(samples)
    in_pkts = [p for p in dissected if p["dir"] == "IN"]
    out_pkts = [p for p in dissected if p["dir"] == "OUT"]
    passed = bool(shared) and has_v6_addr and bool(in_pkts) and bool(out_pkts)
    return {
        "name": "ipv6_tcp_http",
        "passed": passed,
        "correlated_in_out_reqs": len(shared),
        "ipv6_addr_resolved": has_v6_addr,
        "in_samples": len(in_pkts),
        "out_samples": len(out_pkts),
        "preview": format_live_packet_display(out_pkts[0]) if out_pkts else "",
    }


def _build_dns_query(domain: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def _check_ipv4_udp_echo(daemon_bin: Path) -> dict[str, Any]:
    port = 5353
    dns_payload = _build_dns_query("kray.local")
    records, samples, _ = _capture_with_daemon(
        daemon_bin,
        ["-p", str(port)],
        lambda: _run_udp_echo_pair(socket.AF_INET, "127.0.0.1", port, dns_payload),
    )
    in_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (1, 2, 3) and r.get("req_id") != "0x0"}
    out_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (5, 6) and r.get("req_id") != "0x0"}
    shared = in_reqs & out_reqs
    dissected = _dissect_all(samples)
    in_pkts = [p for p in dissected if p["dir"] == "IN"]
    out_pkts = [p for p in dissected if p["dir"] == "OUT"]
    passed = bool(shared) and bool(in_pkts) and bool(out_pkts)
    return {
        "name": "ipv4_udp_echo",
        "passed": passed,
        "correlated_in_out_reqs": len(shared),
        "in_samples": len(in_pkts),
        "out_samples": len(out_pkts),
        "preview": format_live_packet_display(in_pkts[0]) if in_pkts else "",
    }


def _check_ipv6_udp_echo(daemon_bin: Path) -> dict[str, Any]:
    port = 18313
    records, samples, _ = _capture_with_daemon(
        daemon_bin,
        ["-p", str(port)],
        lambda: _run_udp_echo_pair(socket.AF_INET6, "::1", port, b"HELLO_UDP_IPV6"),
    )
    in_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (1, 2, 3) and r.get("req_id") != "0x0"}
    out_reqs = {r["req_id"] for r in records if int(r.get("layer_type", 0)) in (5, 6) and r.get("req_id") != "0x0"}
    shared = in_reqs & out_reqs
    has_v6_addr = any(r.get("src_ip") == "::1" or r.get("dst_ip") == "::1" for r in records)
    dissected = _dissect_all(samples)
    in_pkts = [p for p in dissected if p["dir"] == "IN"]
    out_pkts = [p for p in dissected if p["dir"] == "OUT"]
    passed = bool(shared) and has_v6_addr and bool(in_pkts) and bool(out_pkts)
    return {
        "name": "ipv6_udp_echo",
        "passed": passed,
        "correlated_in_out_reqs": len(shared),
        "ipv6_addr_resolved": has_v6_addr,
        "in_samples": len(in_pkts),
        "out_samples": len(out_pkts),
    }


def _check_af_unix_stream(daemon_bin: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="kray_unix_live_") as td:
        sock_path = str(Path(td) / "kray.sock")

        def _drive_unix() -> None:
            ready = threading.Event()

            def _srv() -> None:
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    srv.bind(sock_path)
                    srv.listen(4)
                    srv.settimeout(4.0)
                    ready.set()
                    conn, _ = srv.accept()
                    try:
                        _ = conn.recv(1024)
                        conn.sendall(b"UNIX_EGRESS_REPLY_OK")
                    finally:
                        conn.close()
                finally:
                    srv.close()

            th = threading.Thread(target=_srv, daemon=True)
            th.start()
            ready.wait(timeout=3.0)
            cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cli.settimeout(2.0)
            try:
                cli.connect(sock_path)
                cli.sendall(b"UNIX_INGRESS_REQ_OK")
                _ = cli.recv(1024)
            finally:
                cli.close()
            th.join(timeout=3.0)

        records, samples, _ = _capture_with_daemon(
            daemon_bin,
            ["-p", "0", "-t", str(os.getpid())],
            _drive_unix,
        )
    unix_evs = [r for r in records if r.get("proto") == "UNIX"]
    in_reqs = {r["req_id"] for r in unix_evs if int(r.get("layer_type", 0)) == 3}
    out_reqs = {r["req_id"] for r in unix_evs if int(r.get("layer_type", 0)) == 5}
    shared = in_reqs & out_reqs
    dissected = [p for p in _dissect_all(samples) if p["proto"] == "UNIX"]
    in_pkts = [p for p in dissected if p["dir"] == "IN"]
    out_pkts = [p for p in dissected if p["dir"] == "OUT"]
    passed = bool(shared) and bool(in_pkts) and bool(out_pkts)
    return {
        "name": "af_unix_stream",
        "passed": passed,
        "unix_events": len(unix_evs),
        "correlated_in_out_reqs": len(shared),
        "in_samples": len(in_pkts),
        "out_samples": len(out_pkts),
        "preview": format_live_packet_display(out_pkts[0]) if out_pkts else "",
    }


def _check_icmp_v4(daemon_bin: Path) -> dict[str, Any]:
    ping_bin = shutil.which("ping") or "/usr/bin/ping"
    records, samples, _ = _capture_with_daemon(
        daemon_bin,
        ["-p", "0"],
        lambda: _run_cmd([ping_bin, "-4", "-c", "2", "-i", "0.2", "127.0.0.1"], timeout=5.0),
    )
    icmp_evs = [r for r in records if r.get("proto") == "ICMP"]
    dissected = [p for p in _dissect_all(samples) if p["proto"] == "ICMP"]
    passed = bool(icmp_evs) and bool(dissected)
    return {
        "name": "icmp_v4",
        "passed": passed,
        "icmp_events": len(icmp_evs),
        "icmp_samples": len(dissected),
        "preview": format_live_packet_display(dissected[0]) if dissected else "",
    }


def _check_icmp_v6(daemon_bin: Path) -> dict[str, Any]:
    ping_bin = shutil.which("ping") or "/usr/bin/ping"
    records, samples, _ = _capture_with_daemon(
        daemon_bin,
        ["-p", "0"],
        lambda: _run_cmd([ping_bin, "-6", "-c", "2", "-i", "0.2", "::1"], timeout=5.0),
    )
    icmp6_evs = [r for r in records if r.get("proto") == "ICMPv6"]
    dissected = [p for p in _dissect_all(samples) if p["proto"].upper() == "ICMPV6"]
    has_v6 = any(r.get("src_ip") == "::1" or r.get("dst_ip") == "::1" for r in icmp6_evs)
    passed = bool(icmp6_evs) and has_v6 and bool(dissected)
    return {
        "name": "icmp_v6",
        "passed": passed,
        "icmpv6_events": len(icmp6_evs),
        "ipv6_addr_resolved": has_v6,
        "icmpv6_samples": len(dissected),
        "preview": format_live_packet_display(dissected[0]) if dissected else "",
    }


def _cleanup_veth_netns(ns_name: str, veth_host: str) -> None:
    _run_cmd(["ip", "link", "del", veth_host])
    _run_cmd(["ip", "netns", "del", ns_name])


def _setup_veth_netns_vlan(ns_name: str, veth_host: str, veth_peer: str) -> None:
    _cleanup_veth_netns(ns_name, veth_host)
    _run_cmd(["ip", "netns", "add", ns_name], check=True)
    _run_cmd(["ip", "link", "add", veth_host, "type", "veth", "peer", "name", veth_peer], check=True)
    _run_cmd(["ip", "link", "set", veth_peer, "netns", ns_name], check=True)
    _run_cmd(["ip", "link", "set", veth_host, "up"], check=True)
    _run_cmd(["ip", "addr", "add", "10.201.0.1/24", "dev", veth_host], check=True)
    _run_cmd(["ip", "link", "add", "link", veth_host, "name", f"{veth_host}.100", "type", "vlan", "id", "100"], check=True)
    _run_cmd(["ip", "addr", "add", "10.201.100.1/24", "dev", f"{veth_host}.100"], check=True)
    _run_cmd(["ip", "link", "set", f"{veth_host}.100", "up"], check=True)
    _run_cmd(["ip", "netns", "exec", ns_name, "ip", "link", "set", "lo", "up"], check=True)
    _run_cmd(["ip", "netns", "exec", ns_name, "ip", "link", "set", veth_peer, "up"], check=True)
    _run_cmd(["ip", "netns", "exec", ns_name, "ip", "addr", "add", "10.201.0.2/24", "dev", veth_peer], check=True)
    _run_cmd(
        ["ip", "netns", "exec", ns_name, "ip", "link", "add", "link", veth_peer, "name", f"{veth_peer}.100", "type", "vlan", "id", "100"],
        check=True,
    )
    _run_cmd(["ip", "netns", "exec", ns_name, "ip", "addr", "add", "10.201.100.2/24", "dev", f"{veth_peer}.100"], check=True)
    _run_cmd(["ip", "netns", "exec", ns_name, "ip", "link", "set", f"{veth_peer}.100", "up"], check=True)
    # Disable software VLAN tag offload so real 4-byte 0x8100 802.1Q headers travel on the wire for XDP
    _run_cmd(["ethtool", "-K", veth_host, "txvlan", "off", "rxvlan", "off"])
    _run_cmd(["ip", "netns", "exec", ns_name, "ethtool", "-K", veth_peer, "txvlan", "off", "rxvlan", "off"])


def _check_veth_vlan_arp(daemon_bin: Path) -> dict[str, Any]:
    ns_name, veth_host, veth_peer = "kray_pkt_ns", "kveth0", "kveth1"
    port = 18314
    try:
        _setup_veth_netns_vlan(ns_name, veth_host, veth_peer)
        # Flush neighbor table so ARP is guaranteed on first packet
        _run_cmd(["ip", "neigh", "flush", "dev", veth_host])
        _run_cmd(["ip", "neigh", "flush", "dev", f"{veth_host}.100"])

        def _drive_veth() -> None:
            ready = threading.Event()

            def _srv() -> None:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    srv.bind(("10.201.100.1", port))
                    srv.listen(4)
                    srv.settimeout(4.0)
                    ready.set()
                    conn, _ = srv.accept()
                    try:
                        _ = conn.recv(1024)
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nvlan-ok")
                    finally:
                        conn.close()
                finally:
                    srv.close()

            th = threading.Thread(target=_srv, daemon=True)
            th.start()
            ready.wait(timeout=3.0)
            _run_cmd(["ip", "netns", "exec", ns_name, "ping", "-c", "1", "-W", "1", "10.201.0.1"])
            _run_cmd(
                [
                    "ip", "netns", "exec", ns_name, "python3", "-c",
                    (
                        "import socket; s=socket.create_connection(('10.201.100.1', 18314), 2); "
                        "s.sendall(b'GET /vlan100 HTTP/1.1\\r\\nHost: vlan\\r\\n\\r\\n'); "
                        "s.recv(1024); s.close()"
                    ),
                ],
                timeout=5.0,
            )
            th.join(timeout=3.0)

        records, samples, _ = _capture_with_daemon(
            daemon_bin,
            ["-p", "0", "-i", veth_host],
            _drive_veth,
            duration_sec=4,
        )
    finally:
        _cleanup_veth_netns(ns_name, veth_host)

    arp_evs = [r for r in records if r.get("proto") == "ARP"]
    vlan_tcp_evs = [r for r in records if int(r.get("dst_port", 0)) == port or int(r.get("src_port", 0)) == port]
    dissected = _dissect_all(samples)
    has_arp_pkt = any(p["proto"] == "ARP" or "ARP" in p["summary"] for p in dissected)
    has_vlan_100 = any("VLAN" in json.dumps(p["layers"]) and "100" in json.dumps(p["layers"]) for p in dissected)
    passed = bool(arp_evs) and bool(vlan_tcp_evs) and (has_arp_pkt or has_vlan_100)
    return {
        "name": "veth_vlan_arp",
        "passed": passed,
        "arp_events": len(arp_evs),
        "vlan_tcp_events": len(vlan_tcp_evs),
        "has_arp_sample": has_arp_pkt,
        "has_vlan100_sample": has_vlan_100,
    }


def _check_veth_tc_netem_loss(daemon_bin: Path) -> dict[str, Any]:
    ns_name, veth_host, veth_peer = "kray_loss_ns", "kloss0", "kloss1"
    port = 18315
    try:
        _setup_veth_netns_vlan(ns_name, veth_host, veth_peer)
        # Drop 50% of host-egress segments via tc netem so SYN+request establish immediately,
        # then response segments hit real kernel SKB_DROP_REASON_QDISC_DROP & tcp_retransmit_skb.
        _run_cmd(["tc", "qdisc", "add", "dev", veth_host, "root", "netem", "loss", "50%", "delay", "5ms"])

        def _drive_loss() -> None:
            ready = threading.Event()
            stop_flag = threading.Event()

            def _srv() -> None:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    srv.bind(("10.201.0.1", port))
                    srv.listen(16)
                    srv.settimeout(0.5)
                    ready.set()
                    while not stop_flag.is_set():
                        try:
                            conn, _ = srv.accept()
                        except socket.timeout:
                            continue
                        try:
                            conn.settimeout(3.0)
                            _ = conn.recv(4096)
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n" + (b"X" * 8192))
                        except OSError:
                            pass
                        finally:
                            conn.close()
                finally:
                    srv.close()

            th = threading.Thread(target=_srv, daemon=True)
            th.start()
            ready.wait(timeout=3.0)
            _run_cmd(
                [
                    "ip", "netns", "exec", ns_name, "python3", "-c",
                    (
                        "import socket\n"
                        "for _ in range(6):\n"
                        "  try:\n"
                        "    s=socket.create_connection(('10.201.0.1', 18315), 2.5)\n"
                        "    s.settimeout(2.5)\n"
                        "    s.sendall(b'GET /loss HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n')\n"
                        "    s.recv(16384)\n"
                        "    s.close()\n"
                        "  except OSError: pass\n"
                    ),
                ],
                timeout=12.0,
            )
            stop_flag.set()
            th.join(timeout=3.0)

        records, _, _ = _capture_with_daemon(
            daemon_bin,
            ["-p", str(port)],
            _drive_loss,
            duration_sec=6,
        )
    finally:
        _cleanup_veth_netns(ns_name, veth_host)

    retrans_evs = [r for r in records if (int(r.get("flags", 0)) & FLAG_TCP_RETRANSMIT) != 0]
    drop_evs = [r for r in records if (int(r.get("flags", 0)) & FLAG_SKB_DROP) != 0]
    passed = bool(retrans_evs) or bool(drop_evs)
    return {
        "name": "veth_tc_netem_loss",
        "passed": passed,
        "total_events": len(records),
        "retransmit_events": len(retrans_evs),
        "skb_drop_events": len(drop_evs),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify live Linux kernel Ingress/Egress packet telemetry & display.")
    parser.add_argument("--daemon", default=str(ROOT_DIR / "tracer_daemon"), help="Path to tracer_daemon binary")
    parser.add_argument("--json-out", default="", help="Optional path to write JSON report")
    parser.add_argument("--show-previews", action="store_true", help="Print decoded Wireshark-style packet previews")
    args = parser.parse_args(argv)

    if not sys.platform.startswith("linux"):
        sys.stderr.write("Error: verify_live_kernel_packets.py must run on Linux with root/CAP_BPF.\n")
        return 1
    daemon_bin = Path(args.daemon).resolve()
    if not daemon_bin.is_file():
        sys.stderr.write(f"Error: daemon binary not found: {daemon_bin}\n")
        return 1

    checks = (
        _check_ipv4_tcp_http,
        _check_ipv6_tcp_http,
        _check_ipv4_udp_echo,
        _check_ipv6_udp_echo,
        _check_af_unix_stream,
        _check_icmp_v4,
        _check_icmp_v6,
        _check_veth_vlan_arp,
        _check_veth_tc_netem_loss,
    )
    results: list[dict[str, Any]] = []
    all_ok = True
    for check_fn in checks:
        try:
            res = check_fn(daemon_bin)
        except Exception as exc:  # noqa: BLE001
            res = {"name": check_fn.__name__, "passed": False, "error": str(exc)}
        results.append(res)
        status = "PASS" if res.get("passed") else "FAIL"
        print(f"[{status}] {res['name']}: {json.dumps({k: v for k, v in res.items() if k != 'preview'})}")
        if args.show_previews and res.get("preview"):
            print(res["preview"])
        if not res.get("passed"):
            all_ok = False

    report = {
        "passed": all_ok,
        "total": len(results),
        "passed_count": sum(1 for item in results if item.get("passed")),
        "results": [{k: v for k, v in item.items() if k != "preview"} for item in results],
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[SUMMARY] Live kernel packet verification: {report['passed_count']}/{report['total']} PASSED")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
