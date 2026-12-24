# ---
# title: playground.catalog_1000
# description: 10개 계층·도메인 트랙 × 100개 = 1,000개 구조화 eBPF 장난감놀이 시나리오 생성·색인 엔진
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 기존 kray/catalog_100.py의 100개 시나리오를 넘어, L2~L7 커널 계층·Always-On 히스토그램·
#   30종 와이어 프로토콜·CLI/운영/보안까지 정확히 1,000개의 비중복 시나리오와 예상 입력·예상 출력·
#   실행 명령어를 현재 kray v2.0.4의 실제 지원 기능 범위 안에서 체계적으로 제공하기 위함이다.
# [동작] 입력: get_catalog() 호출 → 처리: 10개 트랙별(각 100건) 도메인 규칙·kray.proto.catalog·
#   kray.catalog_100을 결합해 불변 PlaygroundScenario 1,000건 생성 및 캐싱 → 출력: tuple[PlaygroundScenario, ...].
# [확인] python3 playground/play.py stats, test_cli_installable.py(고유 ID/제목/1,000건/스키마 전수 검증),
#   ruff check 및 source-header lint로 검증.
# [한계] 미구현 기능(HTTPS 평문 복호화, Go 고루틴 격리, fentry 트램펄린 등)은 의도적으로 제외하고
#   현재 kray v2.0.4이 실제 수행하는 기능과 시뮬레이션/라이브 경로만 수록한다.

"""Deterministic 1,000-scenario structured catalog across all 10 tracks of kray v2.0.4."""

from __future__ import annotations

import functools
from dataclasses import asdict, dataclass
from typing import Any

from kray.catalog_100 import SCENARIOS_100
from kray.proto.catalog import REGISTRY

__all__ = [
    "PLAYGROUND_TRACKS",
    "PlaygroundScenario",
    "get_catalog",
    "get_scenario",
    "get_track_counts",
    "search_catalog",
]

PLAYGROUND_TRACKS: tuple[tuple[str, str, str], ...] = (
    ("L2", "L2 데이터링크 · NIC · XDP · VLAN · Qdisc", "드라이버 수신(XDP) · 802.1Q/QinQ · Qdisc 송신 큐"),
    ("L3", "L3 네트워크 · IPv4 · IPv6 · Netfilter · ICMP/ARP", "IPv4/IPv6 라우팅 · 확장 헤더 언롤링 · Netfilter 비용"),
    ("L4", "L4 전송 · TCP · UDP · AF_UNIX · 드롭 · 재전송", "TCP 상태 전이 · kfree_skb 드롭 사유 · 재전송 귀속"),
    ("L4.5", "L4.5 소켓 버퍼 · sk_rcvbuf 체류 · sk_sndbuf 역압", "앱 read() 지연(dwell_ns) · 소켓 역할 분리 · 멀티 send()"),
    ("L5", "L5 시스콜 · 메모리 복사 · 페이지 폴트 · 블록 I/O", "epoll_pwait · copy_to_user · handle_mm_fault · blk-mq"),
    ("L6", "L6 스케줄러 · futex 락 · 64슬롯 핸드오프 · 런큐", "futex 경합 · 스레드 핸드오프 · runqlat · 코어 이주 · cgroup v2"),
    ("L7", "L7 유저 함수 · Uprobe · ELF · Shadow Stack", ".symtab/.dynsym 자동 해석 · On/Off-CPU 분리 · ARM64 .eh_frame"),
    ("Always-On", "Always-On 엔진 · log2 히스토그램 · Tail Exemplar", "7계층×32버킷 log2(µs) · 임계치 미만 고속 0 B 억제(통제 250+5 95.49% · 5건 84.4~91.5%) · 이상 플래그 통과 · [VERDICT]"),
    ("Proto", "와이어 프로토콜 30종 비트 해부 (오프라인 즉시 실행)", "HTTP/2 · TLS 1.3 · TCP · DNS · Redis · Postgres · Kafka · 802.1Q"),
    ("CLI", "CLI 표준 · BSD 종료코드 · 원격 SSH · 운영·감사", "kray doctor/completion/verify · POSIX/BSD sysexits · ref/prompts 검증"),
)


@dataclass(frozen=True)
class PlaygroundScenario:
    """Single executable learning scenario in the 1,000-scenario kray playground."""

    scenario_id: str
    number: int
    track: str
    track_name: str
    category: str
    title: str
    concept: str
    kernel_hook: str
    exec_mode: str  # proto_live | cli_live | sim_and_live
    command: str
    expected_input: dict[str, Any]
    expected_output: dict[str, Any]
    learning_point: str
    runner_spec: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _track_name(track_key: str) -> str:
    for key, label, _desc in PLAYGROUND_TRACKS:
        if key == track_key:
            return label
    return track_key


def _make_matrix_track(
    *,
    start_num: int,
    track: str,
    categories: tuple[tuple[str, str, str, str, str, dict[str, Any]], ...],
    variants: tuple[tuple[str, dict[str, Any]], ...],
) -> list[PlaygroundScenario]:
    """Compose 10 categories × 10 variants = exactly 100 distinct, verifiable scenarios."""  # ---- 1
    items: list[PlaygroundScenario] = []
    tname = _track_name(track)
    num = start_num
    for cat_name, hook, base_concept, base_learning, base_cmd_tmpl, cat_meta in categories:
        for var_label, var_meta in variants:
            sid = f"PLAY-{num:04d}"
            merged = {**cat_meta, **var_meta}
            cmd = base_cmd_tmpl.format(**merged)
            exp_in = {
                "track": track,
                "category": cat_name,
                "variant": var_label,
                "interface": merged.get("iface", "lo"),
                "port": merged.get("port", 8080),
                "proto": merged.get("proto", "tcp"),
                "layer_filter": merged.get("layer_arg", "all"),
                "threshold_us": merged.get("min_us", 0),
                "workload": merged.get("workload", "HTTP/1.1 /compute"),
            }
            if "symbol" in merged:
                exp_in["target_binary"] = merged.get("binary", "./mock_server")
                exp_in["target_symbol"] = merged["symbol"]
            if "sample_latency_us" in merged:
                exp_in["sample_latency_us"] = merged["sample_latency_us"]
            if "drop_reason" in merged:
                exp_in["fault_injection"] = merged["drop_reason"]

            must_contain = list(cat_meta.get("must_contain", []))
            if var_meta.get("extra_token"):
                must_contain.append(str(var_meta["extra_token"]))
            exp_out: dict[str, Any] = {
                "exit_code": 0,
                "mode_offline_mac": "sim_pipeline",
                "mode_live_linux": "kray_trace_live",
                "expected_layer": cat_meta.get("expected_layer", track),
                "must_contain": must_contain,
                "key_metrics": cat_meta.get("key_metrics", ["req_id", "total_rtt_ms"]),
                "verdict_hint": merged.get("verdict_hint", cat_meta.get("verdict_hint", "Primary Bottleneck identified")),
            }
            if "expected_bucket" in merged:
                exp_out["expected_log2_bucket"] = merged["expected_bucket"]
            if "expected_suppressed" in merged:
                exp_out["expected_ringbuf_suppressed"] = merged["expected_suppressed"]

            runner_spec: dict[str, Any] = {
                "kind": cat_meta.get("runner_kind", "sim_pipeline"),
                "net_layer": str(merged.get("sim_layer", cat_meta.get("sim_layer", "all"))),
                "proto": str(merged.get("sim_proto", merged.get("proto", "all"))),
                "port": int(merged.get("port", 8080)),
                "iface": str(merged.get("iface", "lo")),
                "simulate_drops": int(merged.get("simulate_drops", 0)),
                "fast_mode": bool(merged.get("fast_mode", False)),
                "focus_symbol": merged.get("focus_symbol"),
                "live_trace_args": cmd.replace("sudo kray trace ", "").split(),
                "proto_check": cat_meta.get("proto_check"),
                "always_on_sample_us": merged.get("sample_latency_us"),
                "always_on_threshold_us": merged.get("min_us", 10000),
                "always_on_anomaly": bool(merged.get("anomaly_flag", False)),
            }

            items.append(
                PlaygroundScenario(
                    scenario_id=sid,
                    number=num,
                    track=track,
                    track_name=tname,
                    category=cat_name,
                    title=f"[{cat_name}] {var_label}",
                    concept=f"{base_concept} (변형 조건: {var_label})",
                    kernel_hook=hook,
                    exec_mode="sim_and_live",
                    command=cmd,
                    expected_input=exp_in,
                    expected_output=exp_out,
                    learning_point=base_learning,
                    runner_spec=runner_spec,
                )
            )
            num += 1
    return items


def _build_l2_track() -> list[PlaygroundScenario]:
    cats = (
        (
            "XDP Native vs SKB Generic 폴백",
            "xdp_ingress_filter (XDP_DRV -> XDP_SKB)",
            "NIC 드라이버 수신 직후 최초 시각(xdp_ts)을 기록하고 XDP 미지원 가상 NIC/lo에서는 XDP_SKB로 안전 폴백합니다.",
            "운영 서버의 가상 NIC(virtio/veth)에서도 XDP_SKB 자동 폴백으로 L2 타임스탬프를 잃지 않습니다.",
            "sudo kray trace -L 2 -i {iface} -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["l2_in_ms", "req_id"], "key_metrics": ["xdp_ts", "l2_in_ms"], "proto_check": "eth"},
        ),
        (
            "Ethernet II 프레임 L2 수신 계측",
            "xdp_ingress_filter + tp/net/netif_receive_skb",
            "이더넷 II 14바이트 헤더의 EtherType(0x0800/0x86DD)을 판별해 64비트 req_id를 최초 채번합니다.",
            "tcpdump(AF_PACKET)보다 앞선 드라이버 수신 시점에서 패킷 도착 시각을 고정합니다.",
            "sudo kray trace -L 2 -i {iface} -p {port} -j -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["l2_in_ms", "iface"], "key_metrics": ["l2_in_ms", "req_id"], "proto_check": "eth"},
        ),
        (
            "IEEE 802.1Q VLAN (0x8100) 언래핑",
            "xdp_ingress_filter (802.1Q tag unwrap)",
            "4바이트 802.1Q 태그(TPID 0x8100, VID/PCP)를 벗겨 내어 내부 IPv4/IPv6 헤더 오프셋을 정확히 복원합니다.",
            "클라우드·Kubernetes VLAN 태깅 환경에서 L2->L3 파싱 누락을 방지합니다.",
            "sudo kray trace -L 2 -i {iface} -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["l2_in_ms", "VLAN"], "key_metrics": ["vlan_id", "l2_in_ms"], "proto_check": "vlan"},
        ),
        (
            "IEEE 802.1ad QinQ 이중 VLAN (0x88A8)",
            "xdp_ingress_filter (QinQ double-tag unwrap)",
            "서비스 프로바이더 S-TAG(0x88A8/0x9100)와 고객 C-TAG(0x8100) 이중 태그를 연속 언래핑합니다.",
            "통신망·멀티테넌트 백본의 이중 태그 패킷도 동일하게 req_id로 상관합니다.",
            "sudo kray trace -L 2 -i {iface} -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["l2_in_ms", "802.1ad"], "key_metrics": ["s_tag", "c_tag"], "proto_check": "802.1ad"},
        ),
        (
            "netif_receive_skb SoftIRQ 수신 지연",
            "tp/net/netif_receive_skb",
            "드라이버 XDP 직후 NAPI SoftIRQ가 sk_buff를 할당해 커널 네트워크 스택으로 넘기는 구간을 측정합니다.",
            "SoftIRQ CPU 포화 시 L2->L3 지연 급증으로 앱 외부 병목을 즉시 구분합니다.",
            "sudo kray trace -L 2 -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["l2_in_ms", "hop_timeline"], "key_metrics": ["netif_ts", "l2_in_ms"], "proto_check": "eth"},
        ),
        (
            "Qdisc 송신 큐 적체 (net_dev_queue)",
            "tp/net/net_dev_queue -> tp/net/net_dev_xmit",
            "패킷이 송신 트래픽 제어 큐(Qdisc)에 들어간 시각과 실제 드라이버 전송 완료 시각의 차이를 측정합니다.",
            "tc netem/htb 대역폭 제한이나 NIC 링버퍼 포화 시 qdisc_delay_ms가 증가합니다.",
            "sudo kray trace -L 2 -i {iface} -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["qdisc_delay_ms", "req_id"], "key_metrics": ["qdisc_delay_ms"], "proto_check": "eth"},
        ),
        (
            "Egress 와이어 송신 완료 (net_dev_xmit)",
            "tp/net/net_dev_xmit + skb_egress_map",
            "skb_egress_map으로 송신 sk_buff와 req_id를 매칭해 와이어 이탈 시점의 총 송신 바이트를 마감합니다.",
            "앱 send() 복귀 시각과 실제 NIC 송출 시각의 간극(Egress Blindness)을 제거합니다.",
            "sudo kray trace -L 2 -p {port} -j -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["qdisc_delay_ms", "total_rtt_ms"], "key_metrics": ["qdisc_delay_ms", "tx_bytes"], "proto_check": "eth"},
        ),
        (
            "루프백 vs 물리 NIC XDP 경계 비교",
            "xdp_ingress_filter (lo vs eth0)",
            "로컬 루프백(lo)과 VirtIO/물리 NIC(eth0)에서 XDP 부착 모드와 패킷 도달 경로 차이를 관찰합니다.",
            "마이크로서비스 동일 호스트 통신(lo)과 외부 NIC(eth0)의 L2 비용 차이를 정량화합니다.",
            "sudo kray trace -L 2 -i {iface} -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["iface", "l2_in_ms"], "key_metrics": ["iface", "l2_in_ms"], "proto_check": "eth"},
        ),
        (
            "L2 패킷 길이·GSO/GRO 병합 관측",
            "tp/net/netif_receive_skb + net_dev_xmit",
            "대용량 세그먼트가 GRO/GSO 오프로드로 병합·분할될 때 L2 프레임 바이트 누적을 추적합니다.",
            "단일 패킷 길이를 덮어쓰지 않고 누적 합산(+=)해 실제 와이어 전송량을 보존합니다.",
            "sudo kray trace -L 2 -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["total_rtt_ms", "l2_in_ms"], "key_metrics": ["wire_bytes", "l2_in_ms"], "proto_check": "stack"},
        ),
        (
            "L2 링버퍼 오버플로 방어 및 드롭 계수",
            "xdp_ingress_filter + drop_cnt_map",
            "고빈도 L2 트래픽에서 관측자 링버퍼 유실(ringbuf_drops)을 네트워크 드롭과 엄격히 분리 계수합니다.",
            "관측자 부하를 네트워크 장애로 오진하지 않도록 지표를 직교 분리합니다.",
            "sudo kray trace -L 2 -i {iface} -p {port} -d {dur}",
            {"sim_layer": "l2", "expected_layer": "L2", "must_contain": ["drop_count", "l2_in_ms"], "key_metrics": ["drop_count", "l2_in_ms"], "proto_check": "eth"},
        ),
    )
    variants = (
        ("루프백 lo · HTTP 8080 기본", {"iface": "lo", "port": 8080, "dur": 3, "proto": "tcp", "workload": "HTTP/1.1 64B"}),
        ("루프백 lo · HTTPS 443", {"iface": "lo", "port": 443, "dur": 3, "proto": "tcp", "workload": "TLS 1.3 ClientHello"}),
        ("가상 NIC eth0 · API 8080", {"iface": "eth0", "port": 8080, "dur": 5, "proto": "tcp", "workload": "REST JSON 1KB"}),
        ("가상 NIC eth0 · gRPC 50051", {"iface": "eth0", "port": 50051, "dur": 5, "proto": "tcp", "workload": "HTTP/2 gRPC frame"}),
        ("와일드카드 포트 0 전체 캡처", {"iface": "lo", "port": 0, "dur": 3, "proto": "all", "workload": "Mixed L2 traffic"}),
        ("UDP DNS 53 저지연 경로", {"iface": "lo", "port": 53, "dur": 3, "proto": "udp", "workload": "DNS A query 48B"}),
        ("Redis 6379 파이프라이닝 버스트", {"iface": "lo", "port": 6379, "dur": 5, "proto": "tcp", "workload": "RESP3 pipeline 16KB"}),
        ("PostgreSQL 5432 대용량 결과셋", {"iface": "lo", "port": 5432, "dur": 5, "proto": "tcp", "workload": "PG wire 64KB"}),
        ("링버퍼 드롭 시뮬레이션(5건)", {"iface": "lo", "port": 8080, "dur": 3, "proto": "tcp", "simulate_drops": 5, "workload": "High-rate burst"}),
        ("고속 모드(fast) 최소 지연 측정", {"iface": "lo", "port": 8080, "dur": 2, "proto": "tcp", "fast_mode": True, "workload": "Sub-ms ping"}),
    )
    return _make_matrix_track(start_num=1, track="L2", categories=cats, variants=variants)


def _build_l3_track() -> list[PlaygroundScenario]:
    cats = (
        ("IPv4 20B 기본 헤더 수신 (ip_rcv)", "kprobe/ip_rcv", "IPv4 헤더(IHL·DSCP·TTL·Protocol)를 검증하고 L2->L3 라우팅 진입 지연을 산출합니다.", "Netfilter/iptables PREROUTING 직전·직후 병목을 분리할 수 있습니다.", "sudo kray trace -L 3 -p {port} -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["req_id", "IPv4"], "proto_check": "ipv4"}),
        ("IPv6 40B 고정 헤더 수신 (ipv6_rcv)", "kprobe/ipv6_rcv", "IPv6 40바이트 고정 헤더와 Flow Label·Next Header를 파싱해 L3 지연을 기록합니다.", "IPv6 듀얼스택 클러스터에서 IPv4와 동일한 해상도로 요청을 추적합니다.", "sudo kray trace -L 3 -p {port} -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["req_id", "IPv6"], "proto_check": "ipv6"}),
        ("IPv6 확장 헤더 고정 상한 언롤링", "kprobe/ipv6_rcv (RFC 8200 unroll)", "Hop-by-Hop(0)·Routing(43)·Fragment(44)·AH(51)·DestOpt(60) 확장 헤더를 Verifier 안전 상한 루프로 건너뜁니다.", "eBPF Verifier 루프 제약을 통과하면서 RFC 8200 확장 헤더 뒤의 TCP/UDP 포트를 추출합니다.", "sudo kray trace -L 3 -p {port} -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["IPv6", "total_rtt_ms"], "proto_check": "ipv6"}),
        ("IPv4 송신 라우팅 (ip_output)", "kprobe/ip_output + skb_egress_map", "송신 패킷이 라우팅 테이블과 OUTPUT Netfilter 훅을 통과하는 시점을 skb_egress_map에 연결합니다.", "송신 방화벽(iptables OUTPUT) 지연과 NAT 변환 지연을 분리할 수 있습니다.", "sudo kray trace -L 3 -p {port} -j -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["network_layer_diagnostics", "req_id"], "proto_check": "ipv4"}),
        ("IPv6 송신 라우팅 (ip6_output)", "kprobe/ip6_output + skb_egress_map", "IPv6 송신 경로의 sk_buff를 req_id와 바인딩해 Egress 전 구간 인과성을 완성합니다.", "IPv6 아웃바운드 MTU/라우팅 문제를 요청 단위로 추적합니다.", "sudo kray trace -L 3 -p {port} -j -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["network_layer_diagnostics", "IPv6"], "proto_check": "ipv6"}),
        ("IPv4 Path MTU 단편화(Fragmentation) 감지", "kprobe/ip_rcv (MF flag / frag_off)", "DF 플래그 미설정·단편 오프셋(frag_off != 0) 패킷을 감지해 MTU 불일치 지연을 포착합니다.", "터널(VXLAN/WireGuard) 환경의 MTU 1500 초과 단편화 재조립 병목을 식별합니다.", "sudo kray trace -L 3 -p {port} -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["IPv4", "hop_timeline"], "proto_check": "ipv4"}),
        ("ICMP 제어·오류 패킷 추적 (icmp_rcv)", "kprobe/icmp_rcv", "ICMP Echo Request/Reply 및 Destination Unreachable/Time Exceeded 제어 메시지를 계측합니다.", "Path MTU Discovery(Fragmentation Needed)나 방화벽 거부 ICMP를 즉시 확인합니다.", "sudo kray trace -L 3 -p 0 -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["ICMP", "req_id"], "proto_check": "icmp"}),
        ("ARP 이웃 주소 해석 추적 (arp_rcv)", "kprobe/arp_rcv", "L2 MAC 주소와 L3 IPv4 매핑을 갱신하는 ARP 요청·응답 패킷을 관측합니다.", "첫 연결 시 ARP 캐시 미스로 발생하는 수 ms 초기 지연을 설명합니다.", "sudo kray trace -L 3 -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["ARP", "req_id"], "proto_check": "arp"}),
        ("Netfilter / iptables 규칙 평가 비용 분리", "kprobe/ip_rcv -> kprobe/tcp_v4_rcv", "ip_rcv에서 tcp_v4_rcv 도달까지의 델타로 수천 개 iptables/kube-proxy 규칙 평가 시간을 측정합니다.", "Kubernetes 서비스 수가 많아져 kube-proxy iptables 체인이 느려진 현상을 정량 진단합니다.", "sudo kray trace -L 3 -p {port} -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["network_layer_diagnostics", "total_rtt_ms"], "proto_check": "ipv4"}),
        ("IPv6 128비트 32비트 XOR 폴딩 키 + 원본 맵 보존", "fold_ipv6_addr32 (4-word XOR) + ipv6_addr_map", "128비트 IPv6 주소를 32비트 XOR 폴딩 키로 압축하고 원본 128비트 주소는 ipv6_addr_map에 별도 보존합니다(대칭 주소 충돌 한계 존재).", "64B kray_event_t 제약을 지키며 IPv6 주소를 복원하는 방식과 대칭 주소 해시 충돌 경계를 이해합니다.", "sudo kray trace -L 3 -p {port} -j -d {dur}", {"sim_layer": "l3", "expected_layer": "L3", "must_contain": ["IPv6", "req_id"], "proto_check": "ipv6"}),
    )
    variants = (
        ("기본 포트 8080 · 3초 격리", {"port": 8080, "dur": 3, "proto": "tcp", "workload": "IPv4/v6 normal"}),
        ("TLS 포트 443 · 5초 관측", {"port": 443, "dur": 5, "proto": "tcp", "workload": "HTTPS routing"}),
        ("DNS 포트 53 · UDP 라우팅", {"port": 53, "dur": 3, "proto": "udp", "workload": "UDP L3 route"}),
        ("gRPC 포트 50051 · 대용량 MTU", {"port": 50051, "dur": 5, "proto": "tcp", "workload": "MTU 1500 stream"}),
        ("DB 포트 5432 · 내부 서브넷", {"port": 5432, "dur": 5, "proto": "tcp", "workload": "VPC subnet traffic"}),
        ("캐시 포트 6379 · 초저지연", {"port": 6379, "dur": 3, "proto": "tcp", "fast_mode": True, "workload": "Sub-ms cache"}),
        ("카프카 9092 · 배치 프레이밍", {"port": 9092, "dur": 5, "proto": "tcp", "workload": "64KB produce batch"}),
        ("포트 0 와일드카드 전체 L3", {"port": 0, "dur": 3, "proto": "all", "workload": "All host L3 flows"}),
        ("패킷 손실 3건 주입 시나리오", {"port": 8080, "dur": 3, "proto": "tcp", "simulate_drops": 3, "workload": "Drop/retrans path"}),
        ("FIN/ACK 종료 가드(ip_rcv_ts!=0)", {"port": 8080, "dur": 3, "proto": "tcp", "workload": "Connection close"}),
    )
    return _make_matrix_track(start_num=101, track="L3", categories=cats, variants=variants)


def _build_l4_track() -> list[PlaygroundScenario]:
    cats = (
        ("TCP IPv4 수신 계측 (tcp_v4_rcv)", "kprobe/tcp_v4_rcv", "IPv4 TCP 세그먼트 수신 시 L3->L4 지연을 산출하고 tcp_rcv_ts를 ingress_flow_map에 기록합니다.", "소켓 수신 버퍼 체류(L4.5) 계산의 정확한 시작 기준점이 됩니다.", "sudo kray trace -L 4 -p {port} -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["TCP", "req_id"], "proto_check": "tcp"}),
        ("TCP IPv6 수신 계측 (tcp_v6_rcv)", "kprobe/tcp_v6_rcv", "IPv6 TCP 세그먼트를 파싱해 듀얼스택 환경의 L4 수신 지연을 동일하게 계측합니다.", "IPv6 리스너의 SYN 백로그 지연과 세그먼트 도달 지연을 구분합니다.", "sudo kray trace -L 4 -p {port} -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["TCP", "total_rtt_ms"], "proto_check": "tcp"}),
        ("TCP 상태 전이 수명주기 (inet_sock_set_state)", "tp/sock/inet_sock_set_state", "3-Way Handshake(SYN_SENT/SYN_RECV->ESTABLISHED)와 4-Way 종료(FIN_WAIT/TIME_WAIT/CLOSE)를 추적합니다.", "연결 수명주기와 트랜잭션 수명주기를 분리해 핸드셰이크 병목을 명확히 식별합니다.", "sudo kray trace -L 4 -p {port} -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["network_layer_diagnostics", "req_id"], "proto_check": "tcp"}),
        ("요청별 패킷 드롭 사유 귀속 (kfree_skb reason)", "tp/skb/kfree_skb (enum skb_drop_reason)", "Linux 5.17+ skb_drop_reason(reason > 2)을 읽어 어느 요청(req_id)이 무슨 사유로 버려졌는지 1:1 귀속합니다.", "netstat 전체 카운터와 달리 특정 장애 요청의 정확한 커널 드롭 원인(NETFILTER_DROP, SOCKET_RCVBUFF 등)을 특정합니다.", "sudo kray trace -L 4 -p {port} -j -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["drop_count", "req_id"], "proto_check": "tcp"}),
        ("TCP 재전송 1:1 귀속 (tcp_retransmit_skb)", "tp/tcp/tcp_retransmit_skb (CO-RE compat)", "RTO 만료나 Fast Retransmit 발생 시 FLAG_TCP_RETRANSMIT(0x04)를 해당 req_id에 부여합니다.", "200ms 단위 꼬리 지연이 앱 GC가 아니라 TCP 재전송 때문임을 즉각 입증합니다.", "sudo kray trace -L 4 -p {port} -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["TCP", "hop_timeline"], "proto_check": "tcp"}),
        ("TCP 송신 파이프라인 (__tcp_transmit_skb)", "kprobe/__tcp_transmit_skb + skb_egress_map", "TCP 세그먼트 조립 및 체크섬/시퀀스 부여 직후 Egress sk_buff를 req_id에 바인딩합니다.", "TCP 혼잡 윈도(cwnd)나 Nagle 지연으로 송출이 미뤄지는 구간을 포착합니다.", "sudo kray trace -L 4 -p {port} -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["sock_out_ms", "req_id"], "proto_check": "tcp"}),
        ("UDP IPv4/IPv6 비연결 데이터그램 추적", "kprobe/udp_rcv · udpv6_rcv · udp_sendmsg", "연결 상태 없는 UDP 패킷을 4-튜플 기반으로 추적하고 UDP 소켓 드롭과 전송 지연을 격리합니다.", "DNS, QUIC/HTTP3, 메트릭(StatsD) 같은 UDP 워크로드의 손실 원인을 규명합니다.", "sudo kray trace -L 4 -p {port} -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["UDP", "req_id"], "proto_check": "udp"}),
        ("AF_UNIX 로컬 소켓 IPC 추적", "kprobe/unix_stream_recvmsg · unix_stream_sendmsg", "네트워크 스택을 타지 않는 로컬 도메인 소켓(Nginx<->PHP-FPM/Gunicorn, Docker 소켓)의 지연을 계측합니다.", "리버스 프록시와 로컬 워커 사이 Unix 소켓 대기열 병목을 가시화합니다.", "sudo kray trace -L 4 -p 0 -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["UNIX", "req_id"], "proto_check": "unix"}),
        ("수신 소켓 rx_sk 역조회 (Linux 6.11 / RHEL 9.8 백포트)", "tp/skb/kfree_skb (rx_sk) + ingress_flow_map", "소켓 백로그/RCVBUF 포화 드롭 시 args->rx_sk로 정확한 수신 소켓과 요청을 역매칭합니다.", "RHEL/Rocky 9.5–9.8 (5.14 백포트) 기준 구현이며, 바닐라 Linux 5.8~6.10은 rx_sk 부재, 바닐라 6.11+는 tcp_recvmsg PARM5 가드(ADR-02 Step 0)가 필요합니다.", "sudo kray trace -L 4 -p {port} -j -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["network_layer_diagnostics", "drop_count"], "proto_check": "tcp"}),
        ("고빈도 L6 훅 우회 L4 단독 격리 (set_autoload)", "bpf_program__set_autoload(L6, false)", "-L 4 지정 시 sched_switch·futex를 커널 로드 단계부터 배제해 최소 오버헤드로 L4만 집중 관측합니다.", "Verifier 검증 시간과 종료 시 synchronize_rcu() 지연을 대폭 줄입니다.", "sudo kray trace -L 4 -p {port} -d {dur}", {"sim_layer": "l4", "expected_layer": "L4", "must_contain": ["total_rtt_ms", "req_id"], "proto_check": "tcp"}),
    )
    variants = (
        ("HTTP 8080 정상 3-Way Handshake", {"port": 8080, "dur": 3, "proto": "tcp", "workload": "Clean TCP connect"}),
        ("HTTPS 443 TLS 레코드 스트림", {"port": 443, "dur": 5, "proto": "tcp", "workload": "TLS 1.3 over TCP"}),
        ("SKB_DROP_REASON_NETFILTER_DROP", {"port": 8080, "dur": 3, "proto": "tcp", "simulate_drops": 2, "drop_reason": "NETFILTER_DROP"}),
        ("SKB_DROP_REASON_SOCKET_RCVBUFF", {"port": 8080, "dur": 3, "proto": "tcp", "simulate_drops": 4, "drop_reason": "SOCKET_RCVBUFF"}),
        ("SKB_DROP_REASON_NO_SOCKET", {"port": 9999, "dur": 3, "proto": "tcp", "simulate_drops": 1, "drop_reason": "NO_SOCKET"}),
        ("tc netem 5% 손실 TCP 재전송", {"port": 8080, "dur": 5, "proto": "tcp", "simulate_drops": 3, "drop_reason": "TCP_RETRANSMIT"}),
        ("UDP DNS 53 고빈도 질의", {"port": 53, "dur": 3, "proto": "udp", "workload": "UDP DNS burst"}),
        ("PostgreSQL 5432 Keep-Alive 재사용", {"port": 5432, "dur": 5, "proto": "tcp", "workload": "Pooled TCP conn"}),
        ("Redis 6379 Nagle/Delayed-ACK 점검", {"port": 6379, "dur": 3, "proto": "tcp", "workload": "Small write/read"}),
        ("고속 모드(fast) L4 최소 오버헤드", {"port": 8080, "dur": 2, "proto": "tcp", "fast_mode": True, "workload": "Minimal probe"}),
    )
    return _make_matrix_track(start_num=201, track="L4", categories=cats, variants=variants)


def _build_l45_track() -> list[PlaygroundScenario]:
    cats = (
        ("sk_rcvbuf 수신 버퍼 체류 시간 (dwell_ns)", "kprobe/tcp_v4_rcv -> kprobe/tcp_recvmsg", "패킷이 커널에 도착한 시각(tcp_rcv_ts)과 앱이 read()/recv()로 꺼낸 시각의 차이(dwell_ns)를 계산합니다.", "클라이언트는 100ms 느린데 앱 로그는 2ms일 때 범인이 소켓 큐 방치임을 입증합니다.", "sudo kray trace -L 5 -p {port} -j -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["hop_timeline", "req_id"]}),
        ("Java Spring JVM Stop-the-World GC 멈춤 진단", "tcp_v4_rcv -> tcp_recvmsg (dwell_ns spike)", "JVM GC가 모든 앱 스레드를 멈추면 커널은 패킷을 이미 받았지만 tcp_recvmsg 호출이 멈춤 시간만큼 지연됩니다.", "Spring Tomcat/Netty의 P99 급증이 네트워크가 아니라 JVM STW GC 때문임을 커널 증거로 분리합니다.", "sudo kray trace -L 5 -p {port} -m {min_us} -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["bottleneck_summary", "total_rtt_ms"]}),
        ("Python FastAPI async def 동기 블로킹 탐지", "tcp_v4_rcv -> tcp_recvmsg (asyncio loop stall)", "단일 asyncio 이벤트 루프 안에서 time.sleep()이나 동기 DB 호출을 실행하면 후속 요청들이 sk_rcvbuf에 줄줄이 쌓입니다.", "FastAPI/Uvicorn에서 비동기 루프 정지를 코드 수정 없이 커널 레벨로 탐지합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["req_id", "total_rtt_ms"]}),
        ("Tomcat/워커 스레드 풀 고갈 대기열 진단", "tcp_v4_rcv -> tcp_recvmsg (pool saturation)", "모든 워커 스레드가 점유되면 신규 HTTP 요청 데이터가 커널 수신 큐에서 워커 반납을 기다립니다.", "max-threads 부족과 순수 CPU 포화를 L4.5 dwell_ns vs L7 On-CPU로 구분합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["hop_timeline", "bottleneck_summary"]}),
        ("sk_sndbuf 송신 버퍼 역압 (Slow Consumer)", "kprobe/tcp_sendmsg -> kretprobe/tcp_sendmsg", "클라이언트가 응답을 느리게 읽어 송신 버퍼가 가득 차면 tcp_sendmsg가 sk_stream_wait_memory에서 블로킹됩니다.", "서버 앱 코드가 느린 게 아니라 느린 클라이언트(Slow Consumer) 역압 때문임을 규명합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["sock_out_ms", "req_id"]}),
        ("인바운드 서버 vs 아웃바운드 클라이언트 소켓 분리", "inet_csk_accept (ROLE_SERVER) vs tcp_v4_connect (ROLE_CLIENT)", "워커가 응답 전 Redis/Postgres로 아웃바운드 호출할 때 sock_role_map으로 부모 요청 컨텍스트 삭제를 방지합니다.", "-p 0 와일드카드 추적 시 마이크로서비스 다운스트림 RPC가 부모 HTTP 요청을 끊는 버그를 차단합니다.", "sudo kray trace -L 5 -p {port} -j -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["req_id", "sock_out_ms"]}),
        ("멀티 send() / writev() 스트리밍 응답 바이트 누적", "sock_req_map[(u64)sk] + tcp_sendmsg sum", "HTTP 헤더 send() + 본문 chunked send()가 여러 번 호출돼도 sock_req_map이 응답 완료까지 req_id를 유지하고 바이트를 합산합니다.", "512KB 스트리밍 응답이 마지막 62B 세그먼트로 덮어쓰이거나 u16(65535B) 절단되는 오류를 방지합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["sock_out_ms", "total_rtt_ms"]}),
        ("SO_RCVBUF / SO_SNDBUF 커널 2배 확장 경계", "socket(7) SO_RCVBUF/SO_SNDBUF semantics", "리눅스 커널이 북키핑을 위해 사용자 요청 버퍼의 2배를 할당하는 특성과 실제 수신 대기열 체류를 연계 관찰합니다.", "tcp_rmem/tcp_wmem 튜닝 효과를 dwell_ns와 sock_out_ms 실측치로 검증합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["sock_out_ms", "hop_timeline"]}),
        ("HTTP Keep-Alive 동일 소켓 다중 요청 경계 전환", "tcp_recvmsg -> sock_req_map overwrite", "Keep-Alive 연결에서 2번째 요청이 도착하면 sock_req_map이 새 req_id로 안전 전환하고 이전 요청 컨텍스트를 닫습니다.", "지속 연결(Persistent Connection)에서 앞뒤 요청의 지연이 섞이지 않게 경계를 분리합니다.", "sudo kray trace -L 5 -p {port} -j -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["req_id", "total_rtt_ms"]}),
        ("kretprobe maxactive(r2048) 동시 블로킹 무손실", "kray_attach_kernel_program (r2048 pool)", "128개 이상 동시 블로킹 tcp_recvmsg 소켓에서도 kretprobe 인스턴스 풀 고갈(nmissed=0) 없이 전원 복귀를 포착합니다.", "기본 maxactive=10에서 발생하던 nmissed=54 유실을 0건으로 제거한 실커널 하드닝을 검증합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L4.5", "must_contain": ["drop_count", "req_id"]}),
    )
    variants = (
        ("정상 고속 수신 (< 1ms)", {"port": 8080, "dur": 3, "min_us": 0, "workload": "Normal fast read"}),
        ("경미한 버퍼 체류 (5ms 임계치)", {"port": 8080, "dur": 3, "min_us": 5000, "workload": "5ms rcvbuf dwell"}),
        ("GC/이벤트루프 스톨 (20ms 임계치)", {"port": 8080, "dur": 5, "min_us": 20000, "workload": "20ms STW stall"}),
        ("심각한 백로그 포화 (50ms 임계치)", {"port": 8080, "dur": 5, "min_us": 50000, "workload": "50ms queue backlog"}),
        ("느린 클라이언트 64KB 응답 역압", {"port": 8080, "dur": 5, "min_us": 1000, "workload": "64KB slow consumer"}),
        ("512KB 대용량 청크 스트리밍", {"port": 8080, "dur": 5, "min_us": 1000, "workload": "512KB chunked TX"}),
        ("포트 0 다운스트림 Redis(6379) 혼합", {"port": 0, "dur": 5, "min_us": 0, "workload": "Server+Client mixed"}),
        ("PostgreSQL 5432 커넥션 풀 재사용", {"port": 5432, "dur": 5, "min_us": 1000, "workload": "PG Keep-Alive"}),
        ("HTTPS 443 TLS 레코드 분할 수신", {"port": 443, "dur": 5, "min_us": 1000, "workload": "TLS split recvmsg"}),
        ("고속 모드(fast) 최소 체류 측정", {"port": 8080, "dur": 2, "min_us": 0, "fast_mode": True, "workload": "Minimal dwell"}),
    )
    return _make_matrix_track(start_num=301, track="L4.5", categories=cats, variants=variants)


def _build_l5_track() -> list[PlaygroundScenario]:
    cats = (
        ("epoll_pwait / epoll_wait 이벤트 루프 대기", "tp/syscalls/sys_enter_epoll_pwait · sys_exit_epoll_pwait", "ARM64 전용 epoll_pwait와 x86_64 epoll_wait 양쪽을 조건부 부착해 I/O 멀티플렉서 깨어남 지연을 측정합니다.", "Netty/Uvicorn/Nginx 이벤트 루프의 폴링 주기와 준비 이벤트 처리 지연을 확인합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["hop_timeline", "req_id"]}),
        ("커널->유저 버퍼 복사 (skb_copy_datagram_iter)", "kretprobe/skb_copy_datagram_iter + tp/skb/skb_copy_datagram_iovec", "소켓 커널 버퍼에서 사용자 공간 힙/버퍼로 실제 복사된 바이트 수와 복사 소요 시간을 귀속합니다.", "대용량 JSON/Protobuf 페이로드 수신 시 copy_to_user CPU 비용을 정량화합니다.", "sudo kray trace -L 5 -p {port} -j -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["total_rtt_ms", "req_id"]}),
        ("요구 페이징·페이지 폴트 귀속 (handle_mm_fault)", "kprobe/handle_mm_fault", "요청 처리 도중 새 힙 메모리 접근·스왑 인으로 발생하는 페이지 폴트 횟수를 req_id에 누적합니다.", "Jackson/Pydantic 대용량 직렬화 중 메모리 할당 스파이크로 인한 미세 스톨을 포착합니다.", "sudo kray trace -L 5 -m {min_us} -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["req_id", "hop_timeline"]}),
        ("블록 디스크 I/O (blk-mq insert->issue->complete)", "tp/block/block_rq_insert · issue · complete", "요청 스레드가 발생시킨 디스크 읽기·쓰기가 블록 큐에 들어가 디바이스 완료까지 걸린 시간을 귀속합니다.", "동기 로깅(Logback fsync), SQLite/RocksDB WAL 플러시로 인한 꼬리 지연을 네트워크 지연과 분리합니다.", "sudo kray trace -L 5 -m {min_us} -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["bottleneck_summary", "total_rtt_ms"]}),
        ("read / write 시스템 콜 진입·복귀 추적", "tp/syscalls/sys_enter_read · sys_enter_write", "소켓·파일 디스크립터 읽기/쓰기 시스템 콜 빈도와 요청 컨텍스트 연계를 관찰합니다.", "불필요하게 1바이트씩 수천 번 write()를 호출하는 버퍼링 누락(N+1 syscall) 안티패턴을 탐지합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["req_id", "sock_out_ms"]}),
        ("UDP 수신/송신 시스콜 경계 (udp_recvmsg/sendmsg)", "kprobe/udp_recvmsg · kretprobe/udp_recvmsg", "UDP 데이터그램의 커널->유저 복사 및 비동기 DNS/캐시 호출의 시스템 콜 지연을 측정합니다.", "DNS 리졸버 지연이 전체 HTTP 응답 시간을 잡아먹는 현상을 L5에서 분리합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["req_id", "total_rtt_ms"]}),
        ("동기 파일 로깅(fsync/O_SYNC) 스톨 규명", "block_rq_issue -> block_rq_complete + active_ctx_map", "요청 처리 스레드가 동기 디스크 플러시를 호출할 때 발생하는 멀티-ms 블록 I/O 대기를 동일 req_id에 묶습니다.", "비동기 로거(AsyncAppender) 전환 전후 지연 감소 효과를 정량 검증합니다.", "sudo kray trace -L 5 -p {port} -j -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["total_rtt_ms", "bottleneck_summary"]}),
        ("Zero-Copy(sendfile) vs 일반 copy_to_user 비교", "skb_copy_datagram_iter vs tcp_sendmsg", "정적 파일 서빙에서 유저 공간 복사 경로와 커널 직접 송신 경로의 복사 바이트·지연 차이를 비교합니다.", "Nginx sendfile on/off 튜닝의 실제 커널 효과를 수치로 확인합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["sock_out_ms", "req_id"]}),
        ("메모리 압박·메이저 페이지 폴트 경보", "kprobe/handle_mm_fault + cgroup memory.current", "컨테이너 메모리 한계 근접 시 파일 캐시 축출 후 재적재되는 메이저 폴트 급증을 추적합니다.", "OOM Kill 직전 성능 급락 구간을 사전 탐지하는 지표로 활용합니다.", "sudo kray trace -L 5 -p {port} -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["hop_timeline", "total_rtt_ms"]}),
        ("L5 멀티-레이어 JSON Lines 기계 판독 파이프라인", "tracer_l5_syscall.bpf.c (-j JSONL)", "L5 복사·폴트·디스크 I/O 이벤트를 순수 JSON Lines로 스트리밍해 jq·AIOps 파이프라인에 직접 연동합니다.", "표준출력(stdout)은 순수 데이터, 진단 요약은 표준오류(stderr)로 분리한 POSIX 규격을 검증합니다.", "sudo kray trace -L 5 -p {port} -j -d {dur}", {"sim_layer": "l5", "expected_layer": "L5", "must_contain": ["req_id", "network_layer_diagnostics"]}),
    )
    variants = (
        ("소형 페이로드 128B · 저지연", {"port": 8080, "dur": 3, "min_us": 0, "workload": "128B JSON API"}),
        ("중형 페이로드 16KB · 직렬화", {"port": 8080, "dur": 3, "min_us": 100, "workload": "16KB JSON payload"}),
        ("대용량 페이로드 256KB · 폴트 유발", {"port": 8080, "dur": 5, "min_us": 500, "workload": "256KB buffer fault"}),
        ("초대용량 512KB · 멀티 청크 복사", {"port": 8080, "dur": 5, "min_us": 1000, "workload": "512KB streaming"}),
        ("디스크 fsync 스톨 10ms", {"port": 8080, "dur": 5, "min_us": 1000, "workload": "fsync_disk_mm"}),
        ("ARM64 epoll_pwait 이벤트 루프", {"port": 8080, "dur": 3, "min_us": 0, "workload": "ARM64 epoll_pwait"}),
        ("PostgreSQL 5432 디스크 스캔", {"port": 5432, "dur": 5, "min_us": 500, "workload": "PG disk read"}),
        ("Kafka 9092 페이지 캐시 플러시", {"port": 9092, "dur": 5, "min_us": 500, "workload": "Kafka segment IO"}),
        ("UDP 53 비동기 리졸버 호출", {"port": 53, "dur": 3, "min_us": 0, "proto": "udp", "workload": "UDP syscall"}),
        ("고속 모드(fast) L5 기준선", {"port": 8080, "dur": 2, "min_us": 0, "fast_mode": True, "workload": "Fast baseline"}),
    )
    return _make_matrix_track(start_num=401, track="L5", categories=cats, variants=variants)


def _build_l6_track() -> list[PlaygroundScenario]:
    cats = (
        ("futex(2) 사용자 공간 락 대기 (FUTEX_WAIT/WAKE)", "tp/syscalls/sys_enter_futex · sys_exit_futex", "뮤텍스·조건변수·JVM 모니터·Python GIL 경합으로 스레드가 futex에서 잠든 시간을 req_id에 귀속합니다.", "CPU 사용률은 낮은데 처리량이 안 오를 때 락 경합(Lock Contention)을 즉시 입증합니다.", "sudo kray trace -L 6 -p {port} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["hop_timeline", "req_id"]}),
        ("64-슬롯 락프리 FIFO 스레드 핸드오프 링", "pending_handoff_map (HANDOFF_RING_SIZE=64)", "이벤트 루프 스레드가 워커 풀에 작업을 넘길 때 64-슬롯 락프리 링으로 배치 버스트(<=64)의 req_id 순서를 보존합니다.", "단일 슬롯 덮어쓰기(Context Bleed)와 만료 슬롯 Head-of-Line 교착을 모두 방지합니다.", "sudo kray trace -L 6 -p {port} -j -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["req_id", "total_rtt_ms"]}),
        ("sched_waking O(1) 직접 워커 컨텍스트 승계", "tp/sched/sched_waking (waker -> target_tid)", "깨우는 스레드(current)와 깨어나는 워커(args->pid)를 직접 매칭해 8,192개 동시 스레드까지 O(1)로 req_id를 전파합니다.", "수백 개 워커 스레드 풀 환경에서도 링 경합 없이 100% 정확한 요청 승계를 보장합니다.", "sudo kray trace -L 6 -p {port} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["hop_timeline", "bottleneck_summary"]}),
        ("스케줄러 런큐 대기 시간 (runqlat = switch - wakeup)", "tp/sched/sched_wakeup -> tp/sched/sched_switch", "워커 스레드가 실행 가능(RUNNABLE) 상태가 된 후 실제 CPU 코어를 배정받기까지의 대기 시간을 나노초 단위로 측정합니다.", "CPU 과부하나 이웃 컨테이너 노이지 네이버로 인한 스케줄러 지연(runqlat)을 규명합니다.", "sudo kray trace -L 6 -p {port} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["total_rtt_ms", "req_id"]}),
        ("CPU 코어 마이그레이션(이주) 및 캐시 미스 포착", "tp/sched/sched_switch (prev_cpu_id -> target_cpu_id)", "요청 처리 스레드가 깨어날 때 이전과 다른 CPU 코어로 옮겨간 사건을 기록합니다.", "코어 이주 빈발로 L1/L2 캐시가 매번 무효화되는 성능 저하와 CPU pinning 효과를 검증합니다.", "sudo kray trace -L 6 -p {port} -j -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["req_id", "hop_timeline"]}),
        ("Off-CPU 선점 시간 누적 (acc_off_cpu_ns)", "tp/sched/sched_switch (active_ctx_map)", "활성 요청 스레드가 CPU에서 밀려난 모든 구간을 acc_off_cpu_ns에 누적해 L7이 순수 On-CPU와 분리하게 합니다.", "함수 벽시계 시간이 길 때 알고리즘 문제인지 스케줄러 선점인지 판가름하는 핵심 기준입니다.", "sudo kray trace -L 6 -p {port} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["bottleneck_summary", "total_rtt_ms"]}),
        ("Python GIL 경합 futex 직결 진단", "sys_enter_futex · sys_exit_futex (Python threads)", "멀티스레드 Python 서버에서 GIL 획득 대기가 커널 futex 대기로 직결되는 패턴을 관측합니다.", "스레드 증설 대신 멀티프로세스(Uvicorn/Gunicorn workers) 전환이 필요한 근거를 수치로 제시합니다.", "sudo kray trace -L 6 -p {port} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["req_id", "hop_timeline"]}),
        ("Java HikariCP / ReentrantLock 경합 진단", "sys_enter_futex (Java monitor / AQS park)", "Java 스레드가 DB 커넥션 풀 대기나 ReentrantLock(Unsafe.park)으로 블로킹될 때의 futex 대기 시간을 계측합니다.", "애플리케이션 코드 수정 없이 스레드 풀·커넥션 풀 병목을 커널에서 확인합니다.", "sudo kray trace -L 6 -p {port} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["total_rtt_ms", "req_id"]}),
        ("cgroup v2 cpu.max 컨테이너 CPU 스로틀링", "sched_wakeup -> sched_switch (CFS/EEVDF quota)", "Kubernetes limits.cpu(cpu.max) 할당량 소진으로 스레드가 다음 주기까지 강제 정지되는 runqlat 급증을 포착합니다.", "노드 전체 CPU는 여유로운데 특정 파드만 100ms 주기로 멈추는 CFS/EEVDF 스로틀링을 진단합니다.", "sudo kray trace -L 6 -p {port} -m {min_us} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["bottleneck_summary", "hop_timeline"]}),
        ("스레드 포크/생성 상속 (sched_process_fork)", "tp/sched/sched_process_fork", "요청 처리 도중 새 자식 스레드를 생성(pthread_create)할 때 부모의 req_id를 자식 스레드로 자동 상속합니다.", "요청당 동적 스레드 생성 모델에서도 끝까지 컨텍스트가 끊기지 않습니다.", "sudo kray trace -L 6 -p {port} -d {dur}", {"sim_layer": "l6", "expected_layer": "L6", "must_contain": ["req_id", "total_rtt_ms"]}),
    )
    variants = (
        ("단일 워커 핸드오프 (배치 1)", {"port": 8080, "dur": 3, "min_us": 0, "workload": "1-worker handoff"}),
        ("소규모 버스트 (동시 4 스레드)", {"port": 8080, "dur": 3, "min_us": 100, "workload": "4-thread barrier"}),
        ("중규모 버스트 (동시 20 스레드)", {"port": 8080, "dur": 5, "min_us": 500, "workload": "20-thread condvar"}),
        ("대규모 버스트 (동시 64 스레드 풀슬롯)", {"port": 8080, "dur": 5, "min_us": 1000, "workload": "64-slot ring full"}),
        ("강한 mutex 경합 (10ms futex 대기)", {"port": 8080, "dur": 5, "min_us": 5000, "workload": "Heavy futex lock"}),
        ("CPU 포화 노이지 네이버 (runqlat 급증)", {"port": 8080, "dur": 5, "min_us": 2000, "workload": "CPU contention"}),
        ("cgroup v2 cpu.max=20000 100000 스로틀", {"port": 8080, "dur": 5, "min_us": 5000, "workload": "20% CPU quota"}),
        ("4코어 NUMA/코어 이주 빈발", {"port": 8080, "dur": 5, "min_us": 100, "workload": "Cross-core migration"}),
        ("FastAPI 8000 Python GIL 경합", {"port": 8000, "dur": 5, "min_us": 1000, "workload": "Python GIL futex"}),
        ("고속 모드(fast) 최소 핸드오프 기준선", {"port": 8080, "dur": 2, "min_us": 0, "fast_mode": True, "workload": "Fast handoff"}),
    )
    return _make_matrix_track(start_num=501, track="L6", categories=cats, variants=variants)


def _build_l7_track() -> list[PlaygroundScenario]:
    cats = (
        ("ELF .symtab 네이티브 함수 자동 심볼 해석", "uprobe/trace_uprobe_entry + resolve_elf_symbol_offset", "바이너리의 ELF .symtab에서 C/C++ 함수명(-s)의 정확한 파일 오프셋을 자동 계산해 Uprobe를 부착합니다.", "주소 오프셋을 수동 계산하지 않고 함수 이름만으로 즉시 L7 프로파일링을 시작합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "bottleneck_summary"]}),
        ("스트립된 공유 라이브러리(.so .dynsym) 블랙박스 감사", "uprobe + SHT_DYNSYM (.dynsym)", "디버그 심볼(.symtab)이 제거된 서드파티 .so(libcrypto, orjson, numpy 등)의 .dynsym 심볼을 소스 없이 계측합니다.", "외부 라이브러리 내부의 숨은 암호화·직렬화 병목을 코드 수정 없이 규명합니다.", "sudo kray trace -L 7 -p {port} -b ./libcrypto_mock.so -s verify_request_token -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "req_id"]}),
        ("순수 On-CPU 연산 vs Off-CPU 선점 정밀 분리", "16-Slot Shadow Stack (wall - off_cpu_delta)", "함수 진입 시점의 acc_off_cpu_ns 스냅샷과 복귀 시점의 차이를 벽시계 시간에서 빼 순수 ALU 연산만 분리합니다.", "30ms 걸린 함수가 느린 알고리즘(On-CPU)인지 CPU를 뺏긴 것(Off-CPU)인지 오진 없이 판정합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -j -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "total_rtt_ms"]}),
        ("16단계 Shadow Stack 중첩 콜스택 추적", "active_ctx_map[tid].fn_entry_ts[0..15]", "A()->B()->C() 최대 16단계 중첩 함수 호출의 진입·복귀 시각을 커널 그림자 스택으로 정밀 기록합니다.", "단일 요청 안에서 어느 하위 함수가 지연의 몇 %를 차지하는지 호출 트리별로 분해합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "hop_timeline"]}),
        ("깊은 재귀(> 16단계) 포화 가드 및 허구 이벤트 억제", "call_depth > MAX_CALL_DEPTH + SP watermark", "재귀 깊이가 16을 초과해도 배열 덮어쓰기나 0x0/0ns 허구 이벤트를 내지 않고 SP 비교로 안전 복귀합니다.", "재귀 파서·트리 탐색 함수에 Uprobe를 걸어도 커널·유저 텔레메트리가 오염되지 않습니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "req_id"]}),
        ("ARM64 .eh_frame FDE 기반 언와인드 안전 리턴 uprobe", "trace_uprobe_ret_insn (RET/RETAA/RETAB/tail-call)", "ARM64에서 uretprobe가 X30(LR)을 덮어써 C++ 예외 시 SIGABRT가 나는 문제를 .eh_frame FDE + 리턴 명령어 uprobe로 해결합니다.", "C++ try/catch 예외가 날아다니는 ARM64 프로덕션 바이너리도 크래시 0건으로 안전 추적합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "stripped_assembly_evidence"]}),
        ("bpf_get_attach_cookie() 예외 언와인드 스택 복구", "bpf_get_attach_cookie() + cookie-matched pop", "내부 함수가 예외를 던져 RET를 건너뛰어도 상위 함수 복귀 시 attach cookie 일치 스캔으로 누수 프레임을 원자 정리합니다.", "C++ 예외나 longjmp 이후 Shadow Stack이 영구 꼬이는 문제를 원천 차단합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "source_code_evidence"]}),
        ("초당 10,000호출 적응형 Uprobe 속도 제한 가드", "uprobe_rate_limit_map (10k/s per-CPU)", "루프 안의 핫 함수에 Uprobe가 걸려 트랩 폭주가 날 때 초당 1만 회 초과 호출을 커널에서 자동 스로틀링합니다.", "프로덕션 핫패스에 실수로 Uprobe를 걸어도 서비스 장애로 번지지 않게 보호합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["app_hops", "drop_count"]}),
        ("활성 네트워크 요청 상관 필터 (tctx->req_id != 0)", "trace_uprobe_entry (req_id correlation)", "백그라운드 타이머/헬스체크 호출은 무시하고 실제 네트워크 요청(req_id != 0)과 연결된 함수 호출만 방출합니다.", "수천 건의 무관한 내부 호출 노이즈 없이 요청별 코드 실행만 정밀 추출합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -j -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["req_id", "app_hops"]}),
        ("소스 코드 역매핑 및 스트립 어셈블리 증거 생성", "kray.symbolicator (ELF + DWARF/objdump)", "관측된 L7 명령어 포인터(IP)를 원본 파일·줄 번호 또는 스트립 바이너리 역어셈블리 증거로 자동 변환합니다.", "병목 함수의 실제 코드 위치까지 한 번에 연결해 디버깅 시간을 단축합니다.", "sudo kray trace -L 7 -p {port} -b {binary} -s {symbol} -d {dur}", {"sim_layer": "l7", "expected_layer": "L7", "must_contain": ["source_code_evidence", "stripped_assembly_evidence"]}),
    )
    variants = (
        ("execute_storage_query 기본 연산", {"port": 8080, "dur": 3, "binary": "./mock_server", "symbol": "execute_storage_query", "focus_symbol": "execute_storage_query"}),
        ("verify_request_token (.so .dynsym)", {"port": 8080, "dur": 3, "binary": "./libcrypto_mock.so", "symbol": "verify_request_token", "focus_symbol": "verify_request_token"}),
        ("handle_request 진입점 (깊이 1)", {"port": 8080, "dur": 3, "binary": "./mock_server", "symbol": "handle_request"}),
        ("순수 ALU 30ms CPU 바운드", {"port": 8080, "dur": 5, "binary": "./mock_server", "symbol": "execute_storage_query", "workload": "pure_alu 30ms"}),
        ("Off-CPU 선점 80% + On-CPU 20%", {"port": 8080, "dur": 5, "binary": "./mock_server", "symbol": "execute_storage_query", "workload": "preempted 80%"}),
        ("C++ try/catch 예외 언와인드", {"port": 8080, "dur": 5, "binary": "./mock_server", "symbol": "execute_storage_query", "workload": "C++ exception unwind"}),
        ("재귀 깊이 20단계 포화 테스트", {"port": 8080, "dur": 5, "binary": "./mock_server", "symbol": "execute_storage_query", "workload": "recursion depth=20"}),
        ("초당 30,000호출 핫함수 스로틀", {"port": 8080, "dur": 3, "binary": "./mock_server", "symbol": "execute_storage_query", "workload": "30k calls/sec"}),
        ("HTTPS 443 OpenSSL 심볼 상관", {"port": 443, "dur": 5, "binary": "/usr/lib64/libssl.so.3", "symbol": "SSL_read"}),
        ("고속 모드(fast) L7 저지연 확인", {"port": 8080, "dur": 2, "binary": "./mock_server", "symbol": "execute_storage_query", "fast_mode": True}),
    )
    return _make_matrix_track(start_num=601, track="L7", categories=cats, variants=variants)


def _build_always_on_track() -> list[PlaygroundScenario]:
    cats = (
        ("log2(µs) 32-버킷 Per-CPU 커널 히스토그램", "layer_hist_map (BPF_MAP_TYPE_PERCPU_ARRAY)", "모든 계층 지연을 b[0]=<1µs, b[k]=[2^(k-1), 2^k)µs 32개 버킷에 락 없이 O(1) 누적합니다.", "고정 메모리만으로 수백만 RPS 전체 지연 분포(p50/p95/p99/p999/max)를 유실 없이 보존합니다.", "sudo kray trace --always-on -p {port} -m {min_us} -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["log2_bucket", "total_rtt_ms"]}),
        ("정상 고속 트래픽 100% RingBuf 0B 억제 (통제 95.49%)", "emit_kray_event (always_on suppression)", "임계치(-m) 미만의 정상 고속 요청은 커널 히스토그램만 갱신하고 링버퍼 전송 0바이트로 억제합니다.", "프로덕션 상시 관측 시 링버퍼 드롭과 사용자 공간 데몬 CPU 사용률을 극소화합니다.", "sudo kray trace --always-on -p {port} -m {min_us} -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["suppressed", "suppression_ratio_ok"]}),
        ("꼬리 지연 Tail Exemplar 다계층 백필", "req_exemplar_map + bpf_ringbuf_reserve", "임계치(-m)를 초과한 느린 요청이 감지되면 L2~L7 누적 대표 샘플(Tail Exemplar)만 링버퍼로 방출합니다.", "P99.9 꼬리 지연이 터진 바로 그 요청의 계층별 상세 분해도를 놓치지 않고 확보합니다.", "sudo kray trace --always-on -p {port} -m {min_us} -j -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["exemplar_emitted", "req_id"]}),
        ("패킷 드롭(FLAG_SKB_DROP) 임계치 무관 강제 통과", "emit_kray_event (anomaly bypass)", "지연이 임계치 미만이라도 FLAG_SKB_DROP(0x08)이 찍힌 요청은 억제를 우회해 즉시 방출합니다.", "짧게 실패하고 끝난 패킷 드롭 장애가 정상 억제로 숨겨지지 않게 보장합니다.", "sudo kray trace --always-on -p {port} -m {min_us} -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["exemplar_emitted", "anomaly_bypass"]}),
        ("TCP 재전송(FLAG_TCP_RETRANSMIT) 강제 통과", "emit_kray_event (retrans bypass)", "재전송 플래그(0x04) 발생 시 임계치 설정과 무관하게 Tail Exemplar를 방출합니다.", "간헐적 네트워크 패킷 유실을 상시 모드에서 100% 포착합니다.", "sudo kray trace --always-on -p {port} -m {min_us} -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["exemplar_emitted", "anomaly_bypass"]}),
        ("TCP RST 비정상 연결 종료 강제 통과", "emit_kray_event (RST bypass)", "상대방 또는 로드밸런서가 보낸 RST 비정상 종료를 상시 억제 모드에서도 즉시 경보 추출합니다.", "502 Bad Gateway / Connection Reset by Peer의 커널 시점을 즉시 잡아냅니다.", "sudo kray trace --always-on -p {port} -m {min_us} -j -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["exemplar_emitted", "anomaly_bypass"]}),
        ("7계층 분위수 산출 및 [VERDICT] 자동 병목 판정", "daemon/daemon_hist.h (p50/p95/p99/p999/max)", "종료 시 모든 CPU 슬롯을 합산해 계층별 분위수와 최상위 병목 계층([VERDICT])을 자동 출력합니다.", "운영자가 그래프를 해석하기 전 어느 계층(L2~L7)이 주범인지 1줄 판정을 받습니다.", "sudo kray trace --always-on -p {port} -m {min_us} -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["bottleneck_summary", "log2_bucket"]}),
        ("cgroup v2 저메모리 RingBuf 자동 축소 (4MiB->1MiB)", "tracer_daemon.c (s_cgroup_low_headroom)", "컨테이너 memory.max 여유가 부족할 때 4 MiB 기본 링버퍼를 1~2 MiB로 동적 축소해 OOM을 방지합니다.", "저사양 사이드카 파드(MemoryMax=96M)에서도 안전하게 Always-On 데몬을 띄웁니다.", "sudo kray trace --always-on --ringbuf-mb 1 -p {port} -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["log2_bucket", "req_id"]}),
        ("ARM64 메모리 배리어 Acquire 일관성 보장", "daemon_formatter.h (__atomic_thread_fence)", "약한 메모리 순서(ARM64) 환경에서 링버퍼 읽기 일관성을 __ATOMIC_ACQUIRE 펜스로 보장합니다.", "Apple Silicon VM 및 AWS Graviton 프로덕션 서버에서 텔레메트리 필드 깨짐을 방지합니다.", "sudo kray trace --always-on -p {port} -m {min_us} -j -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["req_id", "log2_bucket"]}),
        ("기계 판독용 JSON(-j) Prometheus/AIOps 연동", "daemon_hist.h (type: kernel_histogram)", "Always-On 종료 시 type=kernel_histogram JSON 레코드를 출력해 외부 모니터링·알람 파이프라인과 결합합니다.", "kray_trace 및 capture_parser가 일반 이벤트와 히스토그램 요약을 깨짐 없이 분리 파싱합니다.", "sudo kray trace --always-on -p {port} -m {min_us} -j -d {dur}", {"runner_kind": "always_on_sim", "expected_layer": "Always-On", "must_contain": ["log2_bucket", "total_rtt_ms"]}),
    )
    variants = (
        ("초저지연 0µs (<1µs -> 버킷 0, 억제)", {"port": 8080, "dur": 5, "min_us": 10000, "sample_latency_us": 0, "expected_bucket": 0, "expected_suppressed": True}),
        ("정상 50µs (버킷 6, 정상 억제)", {"port": 8080, "dur": 5, "min_us": 10000, "sample_latency_us": 50, "expected_bucket": 6, "expected_suppressed": True}),
        ("정상 500µs (버킷 9, 정상 억제)", {"port": 8080, "dur": 5, "min_us": 10000, "sample_latency_us": 500, "expected_bucket": 9, "expected_suppressed": True}),
        ("정상 4,000µs (버킷 12, 정상 억제)", {"port": 8080, "dur": 5, "min_us": 10000, "sample_latency_us": 4000, "expected_bucket": 12, "expected_suppressed": True}),
        ("임계 초과 12,000µs (버킷 14, Exemplar 방출)", {"port": 8080, "dur": 5, "min_us": 10000, "sample_latency_us": 12000, "expected_bucket": 14, "expected_suppressed": False}),
        ("고지연 55,000µs (버킷 16, Exemplar 방출)", {"port": 8080, "dur": 10, "min_us": 50000, "sample_latency_us": 55000, "expected_bucket": 16, "expected_suppressed": False}),
        ("심각 스톨 250,000µs (버킷 18, Exemplar 방출)", {"port": 8080, "dur": 10, "min_us": 10000, "sample_latency_us": 250000, "expected_bucket": 18, "expected_suppressed": False}),
        ("초장기 타임아웃 1,500,000µs (버킷 21)", {"port": 443, "dur": 10, "min_us": 10000, "sample_latency_us": 1500000, "expected_bucket": 21, "expected_suppressed": False}),
        ("저지연 200µs + 이상 플래그 강제 통과", {"port": 8080, "dur": 5, "min_us": 10000, "sample_latency_us": 200, "anomaly_flag": True, "expected_bucket": 8, "expected_suppressed": False}),
        ("초엄격 SLA -m 1000µs (1ms 초과 전수 추출)", {"port": 6379, "dur": 5, "min_us": 1000, "sample_latency_us": 1500, "expected_bucket": 11, "expected_suppressed": False}),
    )
    return _make_matrix_track(start_num=701, track="Always-On", categories=cats, variants=variants)


def _build_proto_track() -> list[PlaygroundScenario]:
    """Generate exactly 100 real live-executable protocol dissection scenarios from REGISTRY (30 specs)."""  # ---- 2
    specs = list(REGISTRY.all_specs())  # 30 specs
    items: list[PlaygroundScenario] = []
    tname = _track_name("Proto")
    num = 801

    # 30 specs × 3 core modes = 90 + 10 deep edge/auto-detect scenarios = exactly 100!
    mode_defs = (
        (
            "canonical",
            "표준 프레임 전체 비트 해부",
            "kray proto inspect {pid}",
            "표준 샘플 바이트열을 디섹터에 통과시켜 OSI 계층·헤더 필드·요약 문장을 정확히 추출합니다.",
        ),
        (
            "hexdump",
            "Hex 덤프 및 민감 필드 마스킹 검증",
            "kray proto inspect {pid} --json",
            "원시 바이트 Hex 덤프와 제어문자 이스케이프·자격증명 마스킹 안전성을 함께 확인합니다.",
        ),
        (
            "truncated",
            "절단/비정상 4바이트 프레임 방어력 검증",
            "kray proto inspect {pid}",
            "패킷이 헤더 중간에서 잘려 도착해도 예외 크래시 없이 안전하게 요약/경고를 반환하는지 검증합니다.",
        ),
    )

    for spec in specs:
        for mode_key, mode_label, cmd_tmpl, concept in mode_defs:
            sid = f"PLAY-{num:04d}"
            sample = spec.sample_builder()
            in_len = 4 if mode_key == "truncated" else len(sample)
            items.append(
                PlaygroundScenario(
                    scenario_id=sid,
                    number=num,
                    track="Proto",
                    track_name=tname,
                    category=f"{spec.osi} · {spec.name}",
                    title=f"[{spec.name}] {mode_label}",
                    concept=f"{spec.description} — {concept}",
                    kernel_hook=f"kray.proto.catalog.REGISTRY['{spec.proto_id}']",
                    exec_mode="proto_live",
                    command=cmd_tmpl.format(pid=spec.proto_id),
                    expected_input={
                        "protocol_id": spec.proto_id,
                        "transport": spec.transport,
                        "default_ports": list(spec.default_ports),
                        "mode": mode_key,
                        "input_bytes": in_len,
                    },
                    expected_output={
                        "exit_code": 0,
                        "protocol_id": spec.proto_id,
                        "osi_layer": spec.osi,
                        "must_contain": [spec.proto_id],
                    },
                    learning_point=f"{spec.name}({spec.osi}) 프레임 구조를 macOS/Linux 어디서나 오프라인으로 1ms 안에 해부·검증합니다.",
                    runner_spec={"kind": "proto_live", "proto_id": spec.proto_id, "mode": mode_key},
                )
            )
            num += 1

    # Add 10 special auto-detection / multi-protocol / secret-redaction scenarios -> total 100
    special_proto_cases = (
        ("자동 탐지: HTTP/1.1 vs MQTT 첫 바이트('H'=0x48) 충돌 회귀", "http1", 8080, "HTTP/1.1 200 OK가 MQTT PUBLISH(0x40)로 오탐되지 않는지 검증"),
        ("자동 탐지: HTTP/2 매직 프리페이스(PRI * HTTP/2.0)", "http2", 443, "HTTP/2 9바이트 바이너리 프레임과 매직 프리페이스 자동 식별"),
        ("자동 탐지: TLS 1.3 ClientHello 레코드(0x16 0x03)", "tls", 443, "TLS 핸드셰이크 레코드 헤더 및 SNI 호스트명 추출"),
        ("자동 탐지: DNS 표준 질의(UDP 53)", "dns", 53, "DNS 12바이트 헤더 트랜잭션 ID 및 도메인 라벨 디코딩"),
        ("자동 탐지: Redis RESP 프로토콜(TCP 6379)", "redis", 6379, "Redis 직렬화 프로토콜 명령어 프레임 자동 판별"),
        ("자동 탐지: PostgreSQL 와이어 프로토콜(TCP 5432)", "postgres", 5432, "PostgreSQL Startup/Query 프레임 및 포트 힌트 판별"),
        ("자동 탐지: MySQL 패킷 프레이밍(TCP 3306)", "mysql", 3306, "MySQL 3바이트 페이로드 길이 + 시퀀스 번호 해부"),
        ("자동 탐지: Kafka 바이너리 요청 헤더(TCP 9092)", "kafka", 9092, "Kafka API Key/Version/Correlation ID 해부"),
        ("자동 탐지: 풀 스택 캡슐화 (Eth+IPv4+TCP+HTTP)", "stack", 80, "L2부터 L7까지 중첩된 단일 패킷 전체 스택 일괄 해부"),
        ("자동 탐지: IEEE 802.1ad QinQ 이중 태그 프레임", "qinq", 0, "S-TAG(0x88A8) + C-TAG(0x8100) 중첩 프레임 식별"),
    )
    for title, pid, port_hint, desc in special_proto_cases:
        sid = f"PLAY-{num:04d}"
        spec = REGISTRY.lookup(pid)
        assert spec is not None
        canon_pid = spec.proto_id
        items.append(
            PlaygroundScenario(
                scenario_id=sid,
                number=num,
                track="Proto",
                track_name=tname,
                category="자동 프로토콜 판별 (detect_protocol)",
                title=title,
                concept=desc,
                kernel_hook="kray.proto.detector.detect_protocol",
                exec_mode="proto_live",
                command=f"kray proto inspect {canon_pid}",
                expected_input={"protocol_id": canon_pid, "port_hint": port_hint, "mode": "autodetect"},
                expected_output={"exit_code": 0, "detected_protocol": canon_pid, "must_contain": [canon_pid]},
                learning_point="포트 번호에만 의존하지 않고 페이로드 시그니처와 포트 힌트를 결합해 오탐을 방지합니다.",
                runner_spec={"kind": "proto_live", "proto_id": canon_pid, "mode": "autodetect", "port_hint": port_hint},
            )
        )
        num += 1
    return items


def _build_cli_track() -> list[PlaygroundScenario]:
    """Generate exactly 100 real live-executable CLI, BSD exit code, ref, prompt, and catalog-100 scenarios."""
    items: list[PlaygroundScenario] = []
    tname = _track_name("CLI")
    num = 901

    direct_cli_cases: tuple[tuple[str, str, str, list[str], int, list[str], str], ...] = (
        ("버전·도움말", "kray --version 표준출력 검증", "kray --version", ["bin/kray", "--version"], 0, ["kray 2.0"], "stdout 전용 버전 출력과 stderr 0B 계약을 확인합니다."),
        ("버전·도움말", "kray --help 메인 도움말 출력", "kray --help", ["bin/kray", "--help"], 0, ["kray", "trace", "doctor"], "최상위 서브커맨드 목록과 종료 코드 0을 확인합니다."),
        ("버전·도움말", "kray help trace 계층 추적 가이드", "kray help trace", ["bin/kray", "help", "trace"], 0, ["trace", "--always-on"], "트레이스 플래그 상세 문서를 오프라인으로 조회합니다."),
        ("버전·도움말", "kray help doctor 사전 진단 가이드", "kray help doctor", ["bin/kray", "help", "doctor"], 0, ["doctor"], "커널 사전 점검 서브커맨드 문서를 조회합니다."),
        ("버전·도움말", "kray help proto 프로토콜 해부 가이드", "kray help proto", ["bin/kray", "help", "proto"], 0, ["proto"], "프로토콜 해부 서브커맨드 문서를 조회합니다."),
        ("버전·도움말", "kray help install 설치 가이드", "kray help install", ["bin/kray", "help", "install"], 0, ["install"], "독립 설치/제거 서브커맨드 문서를 조회합니다."),
        ("버전·도움말", "kray trace --help 옵션 요약", "kray trace --help", ["bin/kray", "trace", "--help"], 0, ["--always-on"], "trace 옵션 도움말을 확인합니다."),
        ("버전·도움말", "kray doctor --help 옵션 요약", "kray doctor --help", ["bin/kray", "doctor", "--help"], 0, ["--json"], "doctor 옵션 도움말을 확인합니다."),
        ("버전·도움말", "kray proto --help 옵션 요약", "kray proto --help", ["bin/kray", "proto", "--help"], 0, ["inspect"], "proto 옵션 도움말을 확인합니다."),
        ("버전·도움말", "kray bench --help 벤치마크 도움말", "kray bench --help", ["bin/kray", "bench", "--help"], 0, ["bench"], "SLA 벤치마크 옵션 도움말을 확인합니다."),
        ("진단·자동완성", "kray doctor --json 로컬 환경 진단 JSON", "kray doctor --json", ["bin/kray", "doctor", "--json"], -1, ["kray_version", "mode"], "macOS/Linux 호스트의 진단 보고서를 순수 JSON으로 확인합니다."),
        ("진단·자동완성", "kray completion zsh 자동완성 생성", "kray completion zsh", ["bin/kray", "completion", "zsh"], 0, ["#compdef kray"], "zsh 셸 자동완성 스크립트 출력을 검증합니다."),
        ("진단·자동완성", "kray completion bash 자동완성 생성", "kray completion bash", ["bin/kray", "completion", "bash"], 0, ["complete -F"], "bash 셸 자동완성 스크립트 출력을 검증합니다."),
        ("진단·자동완성", "kray completion fish 자동완성 생성", "kray completion fish", ["bin/kray", "completion", "fish"], 0, ["complete -c kray"], "fish 셸 자동완성 스크립트 출력을 검증합니다."),
        ("프로토콜 CLI", "kray proto list 22종 카탈로그 조회", "kray proto list", ["bin/kray", "proto", "list"], 0, ["HTTP/2", "TLS"], "지원 프로토콜 전체 목록을 터미널에서 조회합니다."),
        ("프로토콜 CLI", "kray proto ports IANA 포트 매핑표", "kray proto ports", ["bin/kray", "proto", "ports"], 0, ["80", "443", "5432"], "RFC 6335 / IANA 기본 포트-프로토콜 매핑표를 조회합니다."),
        ("프로토콜 CLI", "kray proto test 전체 디섹터 자가 검증", "kray proto test", ["bin/kray", "proto", "test"], 0, ["PASS"], "모든 내장 프로토콜 디섹터를 한 번에 자가 검증합니다."),
        ("BSD 종료코드", "알 수 없는 서브커맨드 -> EX_CLI_USAGE_ERROR(2)", "kray __unknown_cmd__", ["bin/kray", "__unknown_cmd__"], 2, ["Unknown"], "잘못된 명령 입력 시 POSIX 종료 코드 2와 stderr 안내를 검증합니다."),
        ("BSD 종료코드", "--host 값 누락 -> EX_USAGE(64)", "kray --host", ["bin/kray", "--host"], 64, ["Missing"], "필수 인자 누락 시 BSD sysexits EX_USAGE(64)를 반환하는지 검증합니다."),
        ("BSD 종료코드", "--daemon 값 누락 -> EX_USAGE(64)", "kray --daemon", ["bin/kray", "--daemon"], 64, ["Missing"], "데몬 경로 인자 누락 시 EX_USAGE(64)를 반환하는지 검증합니다."),
        ("BSD 종료코드", "doctor 미지원 플래그 -> 종료코드 2", "kray doctor --bogus", ["bin/kray", "doctor", "--bogus"], 2, ["Unknown"], "doctor 알 수 없는 플래그 거부 계약을 검증합니다."),
        ("BSD 종료코드", "completion 미지원 셸 -> 종료코드 2", "kray completion csh", ["bin/kray", "completion", "csh"], 2, ["Unsupported"], "미지원 셸 이름 입력 시 즉시 에러 종료하는지 검증합니다."),
        ("원전·아카이브", "ref/sync_ref.py status 전체 원전 현황", "python3 ref/sync_ref.py status", ["ref/sync_ref.py", "status"], 0, ["ref/sources.tsv", "Doc/Raw snaps:"], "공식 원전(스냅샷 + OSS) 로컬 확보 상태를 오프라인 확인합니다."),
        ("원전·아카이브", "ref/sync_ref.py list faster-ebpf-docs", "python3 ref/sync_ref.py list --group faster-ebpf-docs", ["ref/sync_ref.py", "list", "--group", "faster-ebpf-docs"], 0, ["rfc9669_bpf_isa"], "고도화 eBPF 원전 15종 목록을 조회합니다."),
        ("원전·아카이브", "ref/sync_ref.py list oss-faster-ebpf", "python3 ref/sync_ref.py list --group oss-faster-ebpf", ["ref/sync_ref.py", "list", "--group", "oss-faster-ebpf"], 0, ["oss_grafana_beyla"], "프로덕션 오픈소스 10종(Beyla·OTel·Coroot·Parca 등) 목록을 조회합니다."),
        ("원전·아카이브", "ref/sync_ref.py search MAX_BPF_STACK", "python3 ref/sync_ref.py search MAX_BPF_STACK", ["ref/sync_ref.py", "search", "MAX_BPF_STACK"], 0, ["MAX_BPF_STACK"], "커널 원본 헤더(filter.h L100) 오프라인 검색을 검증합니다."),
        ("원전·아카이브", "ref/sync_ref.py search BPF_MAP_TYPE_SK_STORAGE", "python3 ref/sync_ref.py search BPF_MAP_TYPE_SK_STORAGE", ["ref/sync_ref.py", "search", "BPF_MAP_TYPE_SK_STORAGE"], 0, ["BPF_MAP_TYPE_SK_STORAGE"], "소켓 로컬 스토리지 공식 문서를 오프라인 검색합니다."),
        ("원전·아카이브", "프롬프트 아카이브 프라이버시 무결성 검증", "python3 scripts/export_prompts_archive.py verify", ["scripts/export_prompts_archive.py", "verify"], 0, ["0 secrets"], "5개 세션 프롬프트/출력 아카이브의 민감정보 0건 무결성을 검증합니다."),
        ("원전·아카이브", "프롬프트 아카이브 오프라인 검색(DRAFT-3)", "python3 scripts/export_prompts_archive.py search DRAFT-3", ["scripts/export_prompts_archive.py", "search", "DRAFT-3"], 0, ["05_cli_release_ref_c98dc3dd.md"], "전체 5개 세션 대화록에서 핵심 키워드를 즉시 검색합니다."),
        ("통합 kray CLI", "kray verify list 100대 랩 목록 조회", "kray verify list", ["bin/kray", "verify", "list"], 0, ["SCENARIOS", "1"], "통합 kray CLI에서 100대 랩 목록 출력을 검증합니다."),
        ("통합 kray CLI", "kray verify incidents 실무 장애 20선 조회", "kray verify incidents", ["bin/kray", "verify", "incidents"], 0, ["INCIDENT", "inc"], "실무 장애 20선(inc1..inc20) 카탈로그 출력을 검증합니다."),
        ("통합 kray CLI", "kray --help 통합 도움말", "kray --help", ["bin/kray", "--help"], 0, ["verify", "trace"], "kray 메인 도움말 출력을 검증합니다."),
        ("통합 kray CLI", "kray verify --help 검증 옵션 안내", "kray verify --help", ["bin/kray", "verify", "--help"], 0, ["--live"], "verify --live 및 시나리오별 실행 안내를 검증합니다."),
        ("통합 kray CLI", "kray proto list 통합 프로토콜 조회", "kray proto list", ["bin/kray", "proto", "list"], 0, ["HTTP/2"], "kray 경유 프로토콜 목록 출력을 검증합니다."),
        ("통합 kray CLI", "kray status --help 상태 점검 도움말", "kray status --help", ["bin/kray", "status", "--help"], 0, ["status"], "kray status 도움말을 검증합니다."),
        ("통합 kray CLI", "kray selftest --help 셀프테스트 안내", "kray selftest --help", ["bin/kray", "selftest", "--help"], 0, ["selftest"], "7개 BPF 스켈레톤 C 셀프테스트 도움말을 확인합니다."),
        ("통합 kray CLI", "kray dashboard --help 대시보드 안내", "kray dashboard --help", ["bin/kray", "dashboard", "--help"], 0, ["dashboard"], "웹 대시보드 생성 도움말을 확인합니다."),
        ("통합 kray CLI", "kray claims --help 6대 실증 안내", "kray claims --help", ["bin/kray", "claims", "--help"], 0, ["claims"], "6대 하드웨어·커널 실증 도움말을 확인합니다."),
        ("통합 kray CLI", "kray sync --help VM 동기화 안내", "kray sync --help", ["bin/kray", "sync", "--help"], 0, ["sync"], "원격 VM rsync 동기화 도움말을 확인합니다."),
        ("통합 kray CLI", "kray build --help VM 빌드 안내", "kray build --help", ["bin/kray", "build", "--help"], 0, ["build"], "원격 VM eBPF 빌드 도움말을 확인합니다."),
    )

    for cat, title, cmd, argv, expected_rc, must_contain, learning in direct_cli_cases:
        sid = f"PLAY-{num:04d}"
        items.append(
            PlaygroundScenario(
                scenario_id=sid,
                number=num,
                track="CLI",
                track_name=tname,
                category=cat,
                title=title,
                concept=f"실제 저장소 CLI/도구 명령({cmd})을 오프라인으로 실행하고 종료 코드·표준출력 계약을 검증합니다.",
                kernel_hook=argv[0],
                exec_mode="cli_live",
                command=cmd,
                expected_input={"argv": argv},
                expected_output={
                    "exit_code": expected_rc if expected_rc >= 0 else "0_or_69_on_macos",
                    "must_contain": must_contain,
                },
                learning_point=learning,
                runner_spec={"kind": "cli_live", "argv": argv, "expected_rc": expected_rc, "must_contain": must_contain},
            )
        )
        num += 1

    # Add 60 curated catalog_100 briefing scenarios (Lab #1..#60) -> 40 + 60 = exactly 100!
    for sc in SCENARIOS_100[:60]:
        sid = f"PLAY-{num:04d}"
        lab_id = int(sc["id"])
        items.append(
            PlaygroundScenario(
                scenario_id=sid,
                number=num,
                track="CLI",
                track_name=tname,
                category=f"실전 100대 랩 브리핑 ({sc['layer']})",
                title=f"[Lab #{lab_id:03d}] {sc['title']}",
                concept=f"장애 증상: {sc['symptom']} | 커널 프로브: {sc['probe']}",
                kernel_hook=str(sc["probe"])[:90],
                exec_mode="cli_live",
                command=f"kray verify {lab_id}",
                expected_input={"lab_id": lab_id, "layer": sc["layer"], "live_cmd": sc["manual_cmd"]},
                expected_output={
                    "exit_code": 0,
                    "must_contain": [sc["title"][:24], f"kray verify {lab_id} --live"],
                    "live_expect_stdout": list(sc.get("expect_stdout", [])),
                },
                learning_point=f"로컬에서는 브리핑·예상 출력을 즉시 확인하고, 리눅스 VM 연결 시 `kray verify {lab_id} --live`로 실커널 검증을 실행합니다.",
                runner_spec={
                    "kind": "cli_live",
                    "argv": ["bin/kray", "verify", str(lab_id)],
                    "expected_rc": 0,
                    "must_contain": [f"verify {lab_id} --live"],
                },
            )
        )
        num += 1
    return items


@functools.lru_cache(maxsize=1)
def get_catalog() -> tuple[PlaygroundScenario, ...]:
    """Build and cache the exact 1,000-scenario playground catalog."""
    all_items: list[PlaygroundScenario] = []
    all_items.extend(_build_l2_track())
    all_items.extend(_build_l3_track())
    all_items.extend(_build_l4_track())
    all_items.extend(_build_l45_track())
    all_items.extend(_build_l5_track())
    all_items.extend(_build_l6_track())
    all_items.extend(_build_l7_track())
    all_items.extend(_build_always_on_track())
    all_items.extend(_build_proto_track())
    all_items.extend(_build_cli_track())
    if len(all_items) != 1000:
        raise RuntimeError(f"Expected exactly 1000 scenarios, got {len(all_items)}")
    return tuple(all_items)


@functools.lru_cache(maxsize=1)
def _catalog_index() -> dict[str, PlaygroundScenario]:
    return {item.scenario_id: item for item in get_catalog()}


def get_scenario(token: str) -> PlaygroundScenario | None:
    """Lookup scenario by 'PLAY-0001' or integer number '1'..'1000'."""
    norm = token.strip().upper()
    if norm.isdigit():
        norm = f"PLAY-{int(norm):04d}"
    return _catalog_index().get(norm)


def get_track_counts() -> dict[str, int]:
    """Return scenario counts per track."""
    counts: dict[str, int] = {key: 0 for key, _n, _d in PLAYGROUND_TRACKS}
    for item in get_catalog():
        counts[item.track] = counts.get(item.track, 0) + 1
    return counts


def _normalize_filter(value: str | None) -> str | None:
    if not value:
        return None
    lowered = value.lower()
    return None if lowered == "all" else lowered


def _scenario_matches_filters(
    item: PlaygroundScenario,
    track_filter: str | None,
    category_filter: str | None,
    mode_filter: str | None,
    query_lower: str,
) -> bool:
    if track_filter is not None and item.track.lower() != track_filter:
        return False
    if category_filter is not None and item.category.lower() != category_filter:
        return False
    if mode_filter is not None and item.exec_mode != mode_filter:
        return False
    if not query_lower:
        return True
    haystack = (
        f"{item.scenario_id} {item.track} {item.category} {item.title} "
        f"{item.concept} {item.kernel_hook} {item.command} {item.learning_point}"
    ).lower()
    return query_lower in haystack


def search_catalog(
    *,
    track: str | None = None,
    query: str | None = None,
    category: str | None = None,
    exec_mode: str | None = None,
) -> list[PlaygroundScenario]:
    """Filter scenarios by track, category, exec_mode, and case-insensitive keyword."""
    query_lower = (query or "").strip().lower()
    track_filter = _normalize_filter(track)
    category_filter = _normalize_filter(category)
    mode_filter = _normalize_filter(exec_mode)
    return [
        item
        for item in get_catalog()
        if _scenario_matches_filters(item, track_filter, category_filter, mode_filter, query_lower)
    ]


# ======== 노트 ========
# 1 10x10 결정론적 매트릭스 생성
#   설명: 10개 카테고리 × 10개 변형 조합으로 트랙당 정확히 100개(총 1,000개)의 비중복 시나리오를 결정론적으로 생성한다.
# 2 정본 프로토콜 레지스트리 직접 순회
#   설명: kray.proto.catalog.REGISTRY의 실제 등록 프로토콜 30종을 직접 순회해 허구 프로토콜이 섞이지 않도록 보장한다.
