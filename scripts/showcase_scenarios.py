#!/usr/bin/env python3
# ---
# title: scripts.showcase_scenarios
# description: kray GitHub Pages 쇼케이스의 6종 실사용 VHS 시나리오 · 7계층 커널 훅 지도 · 5대 기술 명세 기둥 정적 메타데이터
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 선언형 VHS 시나리오 정의, L2~L7 커널 훅 계층 카드, 5대 엔지니어링 명세 링크 메타데이터를
#   데이터 조립·보안 검증 코어(scripts/site_data.py)에서 분리해 단일 책임과 유지보수성을 유지한다.
# [동작] 입력: 없음(정적 상수 모듈) → 처리: 시나리오·계층·참고 기둥 불변 튜플 제공 →
#   출력: SCENARIO_DEFINITIONS, KERNEL_LAYER_CARDS, REFERENCE_PILLARS.
# [확인] scripts/build_site.py --check --strict --json, tests/test_showcase_site.py, ruff check, source-header lint.
# [한계] 동적 카운트(BPF 프로그램·맵·프로토콜·100대 랩·116건 원전)는 이 모듈에 하드코딩하지 않고 site_data.py가 코드에서 직접 계산한다.

"""Static scenario, kernel-layer, and reference-pillar metadata for the kray GitHub Pages showcase."""

from __future__ import annotations

from typing import Any

REPO_URL = "https://github.com/coralstay/ebpf-wire-to-code-tracer"
PAGES_URL = "https://coralstay.github.io/ebpf-wire-to-code-tracer/"
BLOB_BASE = f"{REPO_URL}/blob/main"

SCENARIO_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "id": "01-doctor-and-version",
        "order": 1,
        "category": "preflight",
        "category_label": "사전 진단",
        "title": "원격 리눅스 커널 사전 진단 (BTF · BPF JIT · tracefs · kray-daemon)",
        "summary": "macOS 운영 단말에서 원격 Rocky Linux 9.8 커널의 BTF 메타데이터, BPF JIT 컴파일러, tracefs, 권한 및 정적 데몬 준비 상태를 1회 명령으로 점검합니다.",
        "tools": ["kray --version", "kray doctor", "SSH ControlMaster"],
        "command": "kray --version && kray doctor --host ebpf-vm",
        "followup_command": "kray doctor --host ebpf-vm --json | jq '{status, checks}'",
        "gif_path": "assets/gifs/01-doctor-and-version.gif",
        "tape_path": "tapes/01-doctor-and-version.tape",
    },
    {
        "id": "02-always-on-node-keepalive",
        "order": 2,
        "category": "kernel-live",
        "category_label": "실커널 계측",
        "title": "실제 Node.js Keep-Alive 분할 쓰기 Always-On 히스토그램 및 6계층 역추적",
        "summary": "모의 서버 없이 실제 Node.js HTTP/1.1 Keep-Alive 분할 쓰기 서버(35ms 지연 경로)를 추적해 SKB Drops 0건, L7 App Processing Gap 정확 귀속, 7계층 log2 히스토그램 억제를 실증합니다.",
        "tools": ["kray trace --always-on", "Node.js HTTP/1.1", "Tail Exemplar"],
        "setup_command": "python3 scripts/showcase_workload.py start-node --host ebpf-vm --port 18201",
        "command": "kray --host ebpf-vm trace --always-on -p 18201 -m 10000 -d 4",
        "followup_command": "python3 scripts/showcase_workload.py stop-node --host ebpf-vm --port 18201",
        "gif_path": "assets/gifs/02-always-on-node-keepalive.gif",
        "tape_path": "tapes/02-always-on-node-keepalive.tape",
    },
    {
        "id": "03-native-c-uprobe-json",
        "order": 3,
        "category": "kernel-live",
        "category_label": "실커널 계측",
        "title": "네이티브 C 바이너리 L7 Uprobe On-CPU vs L6 Off-CPU 단일 req_id 분리",
        "summary": "즉석 컴파일한 C 서버의 real_app_compute 함수에 ELF 심볼 자동 해석 Uprobe를 부착해 순수 On-CPU 연산과 Off-CPU 수면 시간을 동일 req_id JSON Lines로 분리합니다.",
        "tools": ["kray trace -b -s", "L7 Uprobe", "jq JSONL"],
        "setup_command": "python3 scripts/showcase_workload.py start-c --host ebpf-vm --port 18202",
        "command": "kray --host ebpf-vm trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000))'",
        "followup_command": "python3 scripts/showcase_workload.py stop-c --host ebpf-vm --port 18202",
        "gif_path": "assets/gifs/03-native-c-uprobe-json.gif",
        "tape_path": "tapes/03-native-c-uprobe-json.tape",
    },
    {
        "id": "04-agent-live-diagnosis",
        "order": 4,
        "category": "ai-diagnosis",
        "category_label": "진단 · 대시보드",
        "title": "실제 Python HTTP 서버 대상 kray agent --mode live 진단 JSON 및 대시보드",
        "summary": "실커널 텔레메트리와 원격 /proc/<pid>/maps를 수집해 7계층 병목 진단 JSON(ai_diagnosis.json)과 계층 필터 SVG가 포함된 HTML 대시보드를 자동 생성합니다.",
        "tools": ["kray agent --mode live", "Python http.server", "HTML Dashboard"],
        "setup_command": "mkdir -p /tmp/kray_vhs_agent && python3 scripts/showcase_workload.py start-py --host ebpf-vm --port 18203",
        "command": "KRAY_HOST=ebpf-vm kray agent --mode live --port 18203 --iface lo --out /tmp/kray_vhs_agent/trace --ai-report /tmp/kray_vhs_agent/ai.json --html-out /tmp/kray_vhs_agent/dash.html",
        "followup_command": "jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_vhs_agent/ai.json && python3 scripts/showcase_workload.py stop-py --host ebpf-vm --port 18203 && rm -rf /tmp/kray_vhs_agent",
        "gif_path": "assets/gifs/04-agent-live-diagnosis.gif",
        "tape_path": "tapes/04-agent-live-diagnosis.tape",
    },
    {
        "id": "05-proto-dissector-pipe",
        "order": 5,
        "category": "proto-cli",
        "category_label": "프로토콜 · CLI",
        "title": "오프라인 22종 핵심(30종 카탈로그) 통신 프로토콜 와이어 프레임 비트 해부",
        "summary": "리눅스 커널 없이 macOS·Linux 어디서나 표준 JSON 파이프 목록 조회와 RFC 9113 HTTP/2 9바이트 이진 프레임·TLS 1.3·IEEE 802 헤더를 즉시 해부합니다.",
        "tools": ["kray proto list --json", "kray proto inspect", "jq"],
        "command": "kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}'",
        "followup_command": "kray proto inspect http2 && kray proto test",
        "gif_path": "assets/gifs/05-proto-dissector-pipe.gif",
        "tape_path": "tapes/05-proto-dissector-pipe.tape",
    },
    {
        "id": "06-cli-guardrails-and-labs",
        "order": 6,
        "category": "proto-cli",
        "category_label": "프로토콜 · CLI",
        "title": "프로덕션 실패 닫힘 가드레일(EX_USAGE 64) 및 100대 커널 검증 랩 조회",
        "summary": "프로덕션 trace 모드에 데모 전용 플래그(--proto 등)를 전달하면 조용히 무시하지 않고 EX_USAGE(64)로 즉시 차단하며, 100대 실무 검증 랩 카탈로그를 즉시 조회합니다.",
        "tools": ["kray trace EX_USAGE(64)", "kray verify 1", "POSIX Contract"],
        "command": "kray trace -p 8080 --proto tcp; echo \"exit_code=$?\"",
        "followup_command": "kray verify 1 && kray verify list",
        "gif_path": "assets/gifs/06-cli-guardrails-and-labs.gif",
        "tape_path": "tapes/06-cli-guardrails-and-labs.tape",
    },
)

KERNEL_LAYER_CARDS: tuple[dict[str, Any], ...] = (
    {
        "layer": "L2",
        "name": "데이터링크 · NIC 수신 및 송신 (XDP · Netif · Qdisc)",
        "source_path": "progs/tracer_l2_xdp.bpf.c",
        "hooks": ["xdp_ingress_filter", "tp/net/netif_receive_skb", "tp/net/net_dev_queue", "tp/net/net_dev_xmit"],
        "maps": ["ingress_flow_map", "skb_egress_map"],
        "metrics": "802.1Q/802.1ad VLAN 언래핑, 64비트 req_id 최초 채번, Qdisc 송신 큐 지연",
        "isolate_cmd": "sudo kray trace -L 2 -i lo -p 8080 -d 5",
        "limit": "-i 미지정 시 트레이스포인트 전용(Interface: none); 가상 NIC는 XDP_SKB 자동 폴백",
    },
    {
        "layer": "L3",
        "name": "네트워크 계층 (IPv4 / IPv6 라우팅 · 넷필터 · ICMP · ARP)",
        "source_path": "progs/tracer_l3_ip.bpf.c",
        "hooks": ["kprobe/ip_rcv", "kprobe/ipv6_rcv", "kprobe/ip_output", "kprobe/ip6_output", "kprobe/icmp_rcv", "kprobe/arp_rcv"],
        "maps": ["ingress_flow_map", "ipv6_addr_map", "skb_egress_map"],
        "metrics": "L2->L3 라우팅·넷필터 지연, RFC 8200 IPv6 확장 헤더 고정 언롤링, 단편화 감지",
        "isolate_cmd": "sudo kray trace -L 3 -p 8080 -d 5",
        "limit": "Verifier 루프 제약을 지키기 위해 IPv6 확장 헤더 탐색 깊이를 고정 상한으로 제한",
    },
    {
        "layer": "L4",
        "name": "전송 계층 (TCP / UDP / AF_UNIX · 드롭 사유 · 재전송)",
        "source_path": "progs/tracer_l4_tcp.bpf.c",
        "hooks": ["tcp_v4_rcv", "tcp_v6_rcv", "__tcp_transmit_skb", "tp/skb/kfree_skb", "tp/tcp/tcp_retransmit_skb", "tp/sock/inet_sock_set_state"],
        "maps": ["ingress_flow_map", "egress_flow_map", "sock_role_map"],
        "metrics": "요청별 패킷 드롭 사유(CO-RE QUEUE_PURGE 정상 종료 제외), 재전송, TCP 상태 전이",
        "isolate_cmd": "sudo kray trace -L 4 -p 8080 -d 5",
        "limit": "skb:kfree_skb rx_sk 필드가 있는 업스트림 Linux 6.11+ 또는 RHEL/Rocky 9(5.14 백포트) 필요",
    },
    {
        "layer": "L4.5 / L5",
        "name": "소켓 수신 큐(sk_rcvbuf) · 시스템 콜 · 메모리 복사 · 블록 I/O",
        "source_path": "progs/tracer_l5_syscall.bpf.c",
        "hooks": ["tcp_recvmsg", "tcp_sendmsg", "skb_copy_datagram_iter", "handle_mm_fault", "epoll_pwait", "block_rq_issue/complete"],
        "maps": ["active_ctx_map", "sock_req_map", "inflight_bio_map"],
        "metrics": "sk_rcvbuf 체류 시간(dwell_ns), 복사 바이트, 페이지 폴트, 디스크 블록 I/O, sk_sndbuf 역압",
        "isolate_cmd": "sudo kray trace -L 5 -p 8080 -d 5",
        "limit": "단일 TCP 소켓 다중 스트림 인터리빙(HTTP/2 Multiplexing)은 현행 1-sock:1-req 매핑 범위 밖",
    },
    {
        "layer": "L6",
        "name": "스케줄러 · futex 락 대기 · 64슬롯 무잠금 스레드 핸드오프",
        "source_path": "progs/tracer_l6_sched.bpf.c",
        "hooks": ["sys_enter_futex", "sys_exit_futex", "sched_process_fork", "sched_waking", "sched_wakeup", "sched_switch"],
        "maps": ["pending_handoff_map", "zero_ring_map", "active_ctx_map"],
        "metrics": "futex 대기, 64슬롯 FIFO 핸드오프, 런큐 대기(runqlat), 코어 이주, 누적 Off-CPU",
        "isolate_cmd": "sudo kray trace -L 6 -p 8080 -d 5",
        "limit": "sched_waking에서 kray-daemon 16B comm 제외; M:N 유저 코루틴 내부 전환은 런타임 Uprobe 추가 필요",
    },
    {
        "layer": "L7",
        "name": "사용자 공간 함수(Uprobe) · 앱 처리 구간(recv->send) 분리",
        "source_path": "progs/tracer_l7_uprobe.bpf.c",
        "hooks": ["trace_uprobe_entry", "trace_uprobe_ret_insn (AArch64)", "trace_uprobe_return"],
        "maps": ["active_ctx_map", "uprobe_rate_limit_map"],
        "metrics": "16단계 Shadow Stack On-CPU/Off-CPU 분리, -b/-s 미지정 시 L7 App Processing Gap(슬롯 8) 집계",
        "isolate_cmd": "sudo kray trace -L 7 -p 8080 -b /path/to/app -s handle_req -d 5",
        "limit": "Uprobe 트랩 비용 보호를 위해 초당 10,000회 적응형 속도 제한 가드 적용",
    },
    {
        "layer": "Always-On",
        "name": "커널 내 7계층×32버킷 log2 히스토그램 + Tail Exemplar 역추적",
        "source_path": "progs/kray_always_on.h",
        "hooks": ["emit_kray_event", "kray_always_on_handle", "kray_emit_backfill_stage"],
        "maps": ["layer_hist_map", "req_exemplar_map", "always_on_cfg_map", "always_on_stats_map", "events (RingBuf 4 MiB)"],
        "metrics": "정상 요청 94~98% 링버퍼 억제, 임계치 초과·DROP·RETRANS·RST 시 6계층 인과 역추적 방출",
        "isolate_cmd": "sudo kray trace --always-on -p 8080 -m 10000 -d 10",
        "limit": "log2 버킷 보간 해상도 대가 존재; 정확한 나노초 실측값은 방출된 Tail Exemplar로 확인",
    },
)

REFERENCE_PILLARS: tuple[dict[str, str], ...] = (
    {
        "id": "specifications",
        "badge": "Pillar 1 · 규격 · ADR",
        "title": "프로토콜 RFC · 텔레메트리 계약 · 아키텍처 결정 기록",
        "path": "docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md",
        "summary": "64바이트 바이너리 ABI, W3C Trace Context, IANA 포트 매트릭스, ADR-01 Always-On 로드맵 및 명시적 비목표 경계.",
    },
    {
        "id": "kernel-architecture",
        "badge": "Pillar 2 · 커널 물리 모델",
        "title": "sk_buff 생명주기 · TCP 호출 그래프 · RHEL 9.8 드롭 사유",
        "path": "docs/kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md",
        "summary": "SoftIRQ vs 프로세스 실행 문맥 경계, kfree_skb QUEUE_PURGE 필터링, 서버/클라이언트 소켓 역할 구분, 분할 송신 회계.",
    },
    {
        "id": "ebpf-internals",
        "badge": "Pillar 3 · 검증기 · 링버퍼",
        "title": "eBPF Verifier 제약 · 링버퍼 동시성 · RCU 탈착 프루닝",
        "path": "docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md",
        "summary": "512바이트 스택 회피, bpf_program__set_autoload 프루닝, 64슬롯 무잠금 핸드오프 링, 충돌 회피 IPv6 해시.",
    },
    {
        "id": "runtime-abi",
        "badge": "Pillar 4 · 사용자 공간 ABI",
        "title": "ELF/DWARF 심볼 해석 · ARM64 .eh_frame 예외 안전 Uprobe",
        "path": "docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md",
        "summary": ".symtab/.dynsym 자동 오프셋 해석, AArch64 RET/RETAA/RETAB 명령어 스캔, 비동기 코루틴 경계 분석.",
    },
    {
        "id": "audit-sla",
        "badge": "Pillar 5 · 실측 감사 · SLA",
        "title": "실커널 BPF CPU% · 잠금 메모리 · Open-Loop Zero-Drop SLA 성적표",
        "path": "docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md",
        "summary": "1,000 RPS 정격 2.209% BPF CPU, 21.21 MiB memlock, kretprobe nmissed=0, ABABAB 교차 지터 실측 보고서.",
    },
    {
        "id": "complete-archive",
        "badge": "10권 마스터 아카이브",
        "title": "통합 10권 학습·명세·포스트모템 레퍼런스 (Book I~X)",
        "path": "docs/COMPLETE_LEARNING_REFERENCE.md",
        "summary": "최신 v2.0.3 동기화 Book I부터 UTM 설치(Book II), TLPI/POSIX CLI(Book VI), 8대 실패 조건(Book VIII), 원전 감사 기록(Book X)까지 수록.",
    },
)
