#!/usr/bin/env python3
# ---
# title: scripts.showcase_scenarios
# description: kray GitHub Pages 쇼케이스의 8종 실사용 VHS 시나리오 · 7계층 커널 훅 지도 · 5대 기술 명세 기둥 정적 메타데이터
# authors: [coralstay, ai-antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 선언형 VHS 시나리오 정의(8종: 사전 진단 · Node.js · 자바 가상 머신 OpenJDK 25 · 네이티브 C · Python ·
#   100/100 실커널 검증 · 7계층 셀프테스트/프로토콜 · 프로덕션 가드레일), L2~L7 커널 훅 계층 카드,
#   5대 엔지니어링 명세 링크 메타데이터를 데이터 조립 코어(scripts/site_data.py)에서 분리해 유지보수성을 높인다.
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
VM_HOST_NAME = "ebpf-wire-to-code-tracer"

SCENARIO_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "id": "01-doctor-and-version",
        "order": 1,
        "category": "preflight",
        "category_label": "사전 진단",
        "title": "원격 리눅스 가상 머신 사전 진단 (BTF · BPF JIT · tracefs · kray-daemon)",
        "summary": "macOS 제어 단말에서 원격 Rocky Linux 9.8 가상 머신(ebpf-wire-to-code-tracer)의 커널 BTF, BPF JIT 컴파일러, tracefs, 권한 및 glibc 기반 kray-daemon 준비 상태를 1회 명령으로 점검합니다.",
        "tools": ["kray --version", "kray doctor", "SSH ControlMaster"],
        "command": "kray --version && kray doctor --host ebpf-wire-to-code-tracer",
        "followup_command": "kray doctor --host ebpf-wire-to-code-tracer --json | jq '{ready, checks: (.checks | length)}'",
        "gif_path": "assets/gifs/01-doctor-and-version.gif",
        "tape_path": "tapes/01-doctor-and-version.tape",
    },
    {
        "id": "02-always-on-node-keepalive",
        "order": 2,
        "category": "kernel-live",
        "category_label": "실커널 · 비모의",
        "title": "실제 Node.js (v24) 순차 Keep-Alive 분할 쓰기 Always-On 히스토그램 및 7슬롯 역추적",
        "summary": "모의 서버 없이 실제 Node.js 순차 HTTP/1.1 Keep-Alive 분할 쓰기 미니 서버(정상 /fast + 35ms /slow)를 추적해 SKB Drops 0건, L7 App Processing Gap 귀속, 7계층 log2 히스토그램 억제(커널 억제 91.5% · 링버퍼 순감소 84.6%)를 확인합니다. (동시 M:N libuv 소켓 0교차오염은 Phase 1 검증 완료 · 비소켓 Phase 2 보류)",
        "tools": ["kray trace --always-on", "Node.js v24", "Tail Exemplar"],
        "setup_command": "python3 scripts/showcase_workload.py start-node --host ebpf-wire-to-code-tracer --port 18201",
        "command": "kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4",
        "followup_command": "python3 scripts/showcase_workload.py stop-node --host ebpf-wire-to-code-tracer --port 18201",
        "gif_path": "assets/gifs/02-always-on-node-keepalive.gif",
        "tape_path": "tapes/02-always-on-node-keepalive.tape",
    },
    {
        "id": "03-jvm-runtime-always-on",
        "order": 3,
        "category": "kernel-live",
        "category_label": "실커널 · 비모의",
        "title": "실제 자바 가상 머신 (OpenJDK 25.0.5 LTS) 1:1 HttpServer 스레드 풀 Always-On 관측",
        "summary": "자바 에이전트(-javaagent)나 코드 수정 없이 실제 OpenJDK 25.0.5 HttpServer 미니 서버(1:1 OS 플랫폼 스레드 풀 4개, 35ms /slow)를 커널에서 직접 추적해 SKB Drops 0건과 L7 App Processing Gap · 7계층 히스토그램(커널 억제 84.4% · 링버퍼 순감소 69.8%)을 확인합니다. (NIO M:N L2–L5 0교차오염은 Phase 1 검증 완료 · 비소켓 Phase 2 및 perf-map-agent 심볼은 보류·미검증)",
        "tools": ["kray trace --always-on", "OpenJDK 25.0.5 JVM", "FixedThreadPool(4)"],
        "setup_command": "python3 scripts/showcase_workload.py start-jvm --host ebpf-wire-to-code-tracer --port 18204",
        "command": "kray --host ebpf-wire-to-code-tracer trace --always-on -p 18204 -m 10000 -d 4",
        "followup_command": "python3 scripts/showcase_workload.py stop-jvm --host ebpf-wire-to-code-tracer --port 18204",
        "gif_path": "assets/gifs/03-jvm-runtime-always-on.gif",
        "tape_path": "tapes/03-jvm-runtime-always-on.tape",
    },
    {
        "id": "04-native-c-uprobe-json",
        "order": 4,
        "category": "kernel-live",
        "category_label": "실커널 · 비모의",
        "title": "즉석 컴파일 네이티브 C 바이너리 L7 Uprobe On-CPU vs L6 Off-CPU 단일 req_id 분리",
        "summary": "가상 머신에서 직접 gcc로 컴파일한 C 서버의 real_app_compute 함수에 ELF 심볼 자동 해석 Uprobe를 부착해 순수 On-CPU 연산과 Off-CPU 수면을 동일 req_id JSON Lines로 분리합니다.",
        "tools": ["kray trace -b -s", "L7 Uprobe", "jq JSONL"],
        "setup_command": "python3 scripts/showcase_workload.py start-c --host ebpf-wire-to-code-tracer --port 18202",
        "command": "kray --host ebpf-wire-to-code-tracer trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'",
        "followup_command": "python3 scripts/showcase_workload.py stop-c --host ebpf-wire-to-code-tracer --port 18202",
        "gif_path": "assets/gifs/04-native-c-uprobe-json.gif",
        "tape_path": "tapes/04-native-c-uprobe-json.tape",
    },
    {
        "id": "05-agent-live-diagnosis",
        "order": 5,
        "category": "ai-diagnosis",
        "category_label": "진단 · 대시보드",
        "title": "실제 Python 3 순차 HTTP 서버 대상 kray agent --mode live 진단 JSON 및 대시보드",
        "summary": "실커널 텔레메트리와 원격 /proc/<pid>/maps를 수집해 25ms 지연의 주원인을 L7_APP_PROCESSING_GAP으로 판정하는 진단 JSON(ai.json)과 계층 필터 SVG가 포함된 HTML 대시보드를 자동 생성합니다. (Python asyncio L2–L5 0교차오염은 Phase 1 검증 완료 · 비소켓 Phase 2 보류)",
        "tools": ["kray agent --mode live", "Python 3 http.server", "HTML Dashboard"],
        "setup_command": "mkdir -p /tmp/kray_vhs_agent && python3 scripts/showcase_workload.py start-py --host ebpf-wire-to-code-tracer --port 18203",
        "command": "KRAY_HOST=ebpf-wire-to-code-tracer kray agent --mode live --port 18203 --iface lo --out /tmp/kray_vhs_agent/trace --ai-report /tmp/kray_vhs_agent/ai.json --html-out /tmp/kray_vhs_agent/dash.html",
        "followup_command": "jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_vhs_agent/ai.json && python3 scripts/showcase_workload.py stop-py --host ebpf-wire-to-code-tracer --port 18203 && rm -rf /tmp/kray_vhs_agent",
        "gif_path": "assets/gifs/05-agent-live-diagnosis.gif",
        "tape_path": "tapes/05-agent-live-diagnosis.tape",
    },
    {
        "id": "06-verify-live-100-and-always-on",
        "order": 6,
        "category": "verify-100",
        "category_label": "100/100 전수 검증",
        "title": "100대 단일 가상 머신 랩 실커널 검증 (Lab #59 Always-On 라이브 실행 + 100/100 증빙)",
        "summary": "단일 가상 머신 100개 시나리오(mock_server 추적 59 · 오프라인 프로토콜 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5) 중 Always-On 랩(#59)을 실시간 실행하고 계층별 분류 증빙 JSON을 확인합니다.",
        "tools": ["kray verify 59 --live", "kray verify all-100 --live", "100/100 PASS"],
        "command": "NO_COLOR=1 kray --host ebpf-wire-to-code-tracer verify 59 --live",
        "followup_command": "jq '{host, kernel, total, passed, breakdown}' docs/assets/verify_100_live_report.json",
        "gif_path": "assets/gifs/06-verify-live-100-and-always-on.gif",
        "tape_path": "tapes/06-verify-live-100-and-always-on.tape",
    },
    {
        "id": "07-selftest-and-proto-pipe",
        "order": 7,
        "category": "proto-cli",
        "category_label": "셀프테스트 · 프로토콜",
        "title": "네이티브 C 7계층 BPF 검증기 셀프테스트 (7/7 PASS) 및 오프라인 프로토콜 해부",
        "summary": "Rocky Linux 9.8 커널에서 54개 BPF 프로그램과 28개 맵의 실제 검증기·맵 공유를 점검하는 test_progs all(7/7)과, 커널 없이 동작하는 22종 핵심(30종 카탈로그) 프로토콜 JSON 파이프를 함께 실증합니다.",
        "tools": ["sudo ./test_progs all", "kray proto list --json", "kray proto inspect http2"],
        "command": "ssh -o LogLevel=ERROR ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all' | tail -n 14",
        "followup_command": "kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:3][] | {id, name, osi}]}' && kray proto inspect http2 | head -n 10",
        "gif_path": "assets/gifs/07-selftest-and-proto-pipe.gif",
        "tape_path": "tapes/07-selftest-and-proto-pipe.tape",
    },
    {
        "id": "08-cli-guardrails-and-doctor-json",
        "order": 8,
        "category": "proto-cli",
        "category_label": "계약 · 가드레일",
        "title": "프로덕션 실패 닫힘 가드레일 (EX_USAGE 64) · doctor JSON · 랩 브리핑",
        "summary": "프로덕션 trace 모드에 데모 전용 플래그(--proto 등)를 전달하면 EX_USAGE(64)로 즉시 차단하고, kray doctor --json(ready 키) 및 100대 랩 카탈로그의 canonical kray 명령을 확인합니다.",
        "tools": ["EX_USAGE (64)", "kray doctor --json", "kray verify 1"],
        "command": "kray trace -p 8080 --proto tcp; printf 'exit_code=%s\\n' \"$?\"",
        "followup_command": "kray doctor --host ebpf-wire-to-code-tracer --json | jq '{ready, checks: (.checks | length)}' && kray verify 1 | head -n 14",
        "gif_path": "assets/gifs/08-cli-guardrails-and-doctor-json.gif",
        "tape_path": "tapes/08-cli-guardrails-and-doctor-json.tape",
    },
)

KERNEL_LAYER_CARDS: tuple[dict[str, Any], ...] = (
    {
        "layer": "L2",
        "name": "데이터링크 · 네트워크 인터페이스 카드 수신·송신 (XDP · Netif · Qdisc)",
        "source_path": "progs/tracer_l2_xdp.bpf.c",
        "hooks": ["xdp_ingress_filter", "tp/net/netif_receive_skb", "tp/net/net_dev_queue", "tp/net/net_dev_xmit"],
        "maps": ["ingress_flow_map", "skb_egress_map"],
        "metrics": "802.1Q/802.1ad VLAN 언래핑, 64비트 req_id 최초 채번, Qdisc 송신 큐 지연",
        "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 2 -i lo -p 8080 -d 5",
        "limit": "-i 미지정 시 트레이스포인트 전용(Interface: none); 가상 NIC는 XDP_SKB 자동 폴백",
    },
    {
        "layer": "L3",
        "name": "네트워크 계층 (IPv4 / IPv6 라우팅 · 넷필터 · ICMP · ARP)",
        "source_path": "progs/tracer_l3_ip.bpf.c",
        "hooks": ["kprobe/ip_rcv", "kprobe/ipv6_rcv", "kprobe/ip_output", "kprobe/ip6_output", "kprobe/icmp_rcv", "kprobe/arp_rcv"],
        "maps": ["ingress_flow_map", "ipv6_addr_map", "skb_egress_map"],
        "metrics": "L2->L3 라우팅·넷필터 지연, RFC 8200 IPv6 확장 헤더 고정 언롤링, 단편화 감지",
        "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 3 -p 8080 -d 5",
        "limit": "검증기 루프 제약을 지키기 위해 IPv6 확장 헤더 탐색 깊이를 고정 상한으로 제한(IPv6 키는 32비트 XOR 폴딩)",
    },
    {
        "layer": "L4",
        "name": "전송 계층 (TCP / UDP / AF_UNIX · 드롭 사유 · 재전송)",
        "source_path": "progs/tracer_l4_tcp.bpf.c",
        "hooks": ["tcp_v4_rcv", "tcp_v6_rcv", "__tcp_transmit_skb", "tp/skb/kfree_skb", "tp/tcp/tcp_retransmit_skb", "tp/sock/inet_sock_set_state"],
        "maps": ["ingress_flow_map", "egress_flow_map", "sock_role_map"],
        "metrics": "요청별 패킷 드롭 사유(CO-RE QUEUE_PURGE 정상 종료 제외), 재전송, TCP 상태 전이",
        "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 4 -p 8080 -d 5",
        "limit": "ADR-02 Step 0 CO-RE 가드(rx_sk·reason·tcp_recvmsg PARM4/PARM5)를 적용했으나 실부팅 검증은 RHEL/Rocky 9.8(5.14 백포트) 단일 VM 기준(Ubuntu/Debian/AL2023 실부팅 미검증); 라이브 기본 64B 모드는 80/8080 포트 휴리스틱 표기, -P 옵션 시 전용 pkt_events 링버퍼로 최대 160B 입출력 해부",
    },
    {
        "layer": "L4.5 / L5",
        "name": "소켓 수신 큐(sk_rcvbuf) · 시스템 콜 · 메모리 복사 · 블록 입출력",
        "source_path": "progs/tracer_l5_syscall.bpf.c",
        "hooks": ["tcp_recvmsg", "tcp_sendmsg", "skb_copy_datagram_iovec/iter", "handle_mm_fault", "epoll_pwait", "block_rq_issue/complete"],
        "maps": ["active_ctx_map", "sock_req_map", "tid_inflight_map", "req_async_meta_map", "user_stack_map", "inflight_bio_map"],
        "metrics": "sk_rcvbuf 체류 시간(dwell_ns), M:N 소켓 귀속(60초 TTL · MULTIPLEXED_TID), 꼬리 사용자 스택, 복사 바이트, 페이지 폴트, 블록 입출력",
        "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 5 -p 8080 -d 5",
        "limit": "HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리는 보류(1-sock:1-req, 60초 TTL); tcp_recvmsg PARM4/PARM5와 block_rq_complete는 CO-RE Step 0 가드 적용",
    },
    {
        "layer": "L6",
        "name": "스케줄러 · futex 락 대기 · 64슬롯 무잠금 스레드 핸드오프",
        "source_path": "progs/tracer_l6_sched.bpf.c",
        "hooks": ["sys_enter_futex", "sys_exit_futex", "sched_process_fork", "sched_waking", "sched_wakeup", "sched_switch"],
        "maps": ["pending_handoff_map", "zero_ring_map", "active_ctx_map"],
        "metrics": "futex 대기, 64슬롯 선입선출 핸드오프, 런큐 대기(runqlat), 코어 이주, 누적 Off-CPU",
        "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 6 -p 8080 -d 5",
        "limit": "sched_waking에서 8B comm 접두사('kray-dae'/'tracer_d')로 데몬 제외 + 16B same_comm 매칭; M:N 동시 부하 시 L2–L5 소켓은 Phase 1 0교차오염 검증 완료이나 L6 비소켓 훅 정밀 코루틴 귀속은 MULTIPLEXED_TID 강등 표기(Phase 2 OTEP 4947 · Go/Tokio 보류)",
    },
    {
        "layer": "L7",
        "name": "사용자 공간 함수(Uprobe) · 앱 처리 구간(recv->send) 분리",
        "source_path": "progs/tracer_l7_uprobe.bpf.c",
        "hooks": ["trace_uprobe_entry", "trace_uprobe_ret_insn (AArch64)", "trace_uprobe_return"],
        "maps": ["active_ctx_map", "uprobe_rate_limit_map"],
        "metrics": "16단계 Shadow Stack On-CPU/Off-CPU 분리, -b/-s 미지정 시 L7 App Processing Gap(슬롯 8) 집계",
        "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 7 -p 8080 -b /tmp/app -s handle_req -d 5",
        "limit": "네이티브 ELF 실행 파일·.so 전용(Java JIT · V8 · Python 함수 직접 부착 불가); 초당 10,000회 초과 시 1초 적응형 속도 제한 적용",
    },
    {
        "layer": "Always-On",
        "name": "커널 내 7계층×32버킷 log2 히스토그램 + Tail Exemplar 역추적",
        "source_path": "progs/kray_always_on.h",
        "hooks": ["emit_kray_event", "kray_always_on_handle", "kray_emit_backfill_stage"],
        "maps": [
            "always_on_cfg_map",
            "always_on_stats_map",
            "layer_hist_map",
            "req_exemplar_map",
            "zero_exemplar_map",
            "always_on_scratch_map",
            "events (RingBuf 4 MiB)",
            "pkt_events (RingBuf 1 MiB, -P)",
        ],
        "metrics": "정상 고속 요청 100% 억제(0 B; 통제 250+5·-m 25000 실험 95.49% / 링버퍼 순감소 95.18%), 임계치 초과·DROP·RETRANS·RST 시 7슬롯 인과 역추적 방출 + 전용 pkt_events 링버퍼 격리",
        "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace --always-on -p 8080 -m 10000 -d 10",
        "limit": "log2 버킷 선형 보간 근사 및 req_exemplar_map 8,192(저메모리 2,048) LRU 상한; 전용 pkt_events 링버퍼는 -P 미사용 시에도 기본 +1 MiB(저메모리 256 KiB) 예약",
    },
)

REFERENCE_PILLARS: tuple[dict[str, Any], ...] = (
    {
        "id": "blueprint-219",
        "badge": "반증 기반 코드베이스 해부 · 219파일 100%",
        "title": "219파일 의존성 역추적 해부도 (1차 목표 → 2차 목표 → 3차 목표 · AST 전방 임포트 0건)",
        "path": "references/05_full_follow_along_blueprint.md",
        "summary": "progs/Makefile 선행 배치, 계층별 즉시 .bpf.o · 번역 단위별 make daemon/<name>.o 컴파일 명령, 1차 목표(66파일)→2차 목표(120파일)→3차 목표(33파일) 의존성 역추적·복원 검증 체크리스트.",
        "embed_markdown": True,
    },
    {
        "id": "tradeoffs-unverified",
        "badge": "감사 정본 · 트레이드오프 · 미검증 경계",
        "title": "과대포장 제거 · 트레이드오프(T-01~T-09) · 미검증 경계(U-01 종결 · U-02~U-08) 원장",
        "path": "references/01_claim_and_metric_audit.md",
        "summary": "이중 링버퍼(+1 MiB), 16슬롯 LRU(17+ PID 축출), BPF_F_NO_COMMON_LRU 코어별 슬롯 분할, --profile low-overhead L6 트레이드오프 및 타 배포판·외부 k3s 미검증 경계 원장.",
        "embed_markdown": True,
    },
    {
        "id": "specifications",
        "badge": "Pillar 1 · 규격 · 아키텍처 결정 기록",
        "title": "프로토콜 RFC · 텔레메트리 계약 · Always-On 및 ADR-02 Phase 1 완료 명세",
        "path": "docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md",
        "summary": "64바이트 바이너리 ABI, ADR-01 Always-On, ADR-02 Step 0 CO-RE + Phase 1 M:N 소켓 귀속·꼬리 스택 완료 및 Phase 2/3 보류·미검증 경계.",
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
        "title": "eBPF 검증기 제약 · 링버퍼 동시성 · RCU 탈착 프루닝",
        "path": "docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md",
        "summary": "320바이트 스택 회피, bpf_program__set_autoload 프루닝, 64슬롯 무잠금 핸드오프 링, 32비트 XOR IPv6 폴딩 경계.",
    },
    {
        "id": "runtime-abi",
        "badge": "Pillar 4 · 사용자 공간 ABI",
        "title": "ELF/DWARF 심볼 해석 · ARM64 .eh_frame 예외 안전 Uprobe",
        "path": "docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md",
        "summary": ".symtab/.dynsym 자동 오프셋 해석, AArch64 RET/RETAA/RETAB 명령어 스캔, 비동기 코루틴(M:N) 보류 경계 분석.",
    },
    {
        "id": "audit-sla",
        "badge": "Pillar 5 · 실측 감사 · 서비스 수준 협약",
        "title": "실커널 29맵 BPF CPU% · 잠금 메모리 · Open-Loop Zero-Drop SLA 성적표",
        "path": "docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md",
        "summary": "29맵(28+.kconfig) 실측 25.99 MiB, 8,000 RPS 전 구간 무손실, kretprobe nmissed=0, Service p95 포함 공식 SLA 성적표 정본.",
    },
    {
        "id": "p95-overhead-repro",
        "badge": "Pillar 5 · K-Doc & K-Opt 정본",
        "title": "53훅 p95/p99 오버헤드 7대 병목 분석, K-Opt 최적화 전후 및 재현 가이드",
        "path": "docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md",
        "summary": "BPF_F_NO_COMMON_LRU·BPF_RB_NO_WAKEUP/FORCE_WAKEUP·배치 fflush·--profile low-overhead 전후 4모드 비교(1,000 RPS 1.514% -> 1.092%, 드롭 0) 및 반증 시험 F-01..F-04 재현 정본.",
    },
    {
        "id": "complete-archive",
        "badge": "10권 마스터 아카이브",
        "title": "통합 10권 학습·명세·포스트모템 레퍼런스 (Book I~X)",
        "path": "docs/COMPLETE_LEARNING_REFERENCE.md",
        "summary": "최신 v2.0.4 동기화 Book I부터 UTM 설치(Book II), TLPI/POSIX CLI(Book VI), 8대 실패 조건(Book VIII), 원전 감사 기록(Book X)까지 수록.",
    },
)
