# [이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본

> **학습 단계**: **Stage 1 · 이론 (2/3장 · 전체 2/9장)** — 패킷 1개가 네트워크 인터페이스 카드 수신(`L2`)부터 커널 스택(`L3~L6`), 사용자 함수(`L7`), 송신 완료(`Egress`)까지 흐를 때 `kray`의 `54`개 커널 BPF 프로그램과 `24`개 맵이 단일 `req_id`를 유지하는 물리 메커니즘과 64바이트 바이너리 규격을 정본 코드와 1:1 대조합니다.
>
> **이전 장**: [[이론 01] 왜 유령 지연이 생기는가: Extended Berkeley Packet Filter (eBPF) 핵심 원리와 kray 설계 경계](01_theory_ebpf_and_phantom_latency.md) · **다음 장**: [[이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템](03_theory_always_on_arm64_and_postmortems.md)

---

## 1. 6개 커널 마이크로 모듈 (`54`개 프로그램 · `24`개 맵) 전체 지도

| 계층 | 커널 소스 모듈 | 프로그램 수 | 핵심 훅 (`SEC` / `TRACEPOINT_PROBE`) | 핵심 상관 맵 |
| :--- | :--- | :---: | :--- | :--- |
| **`L2` 데이터링크** | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | `4` | `xdp`, `tp/net/netif_receive_skb`, `tp/net/net_dev_queue`, `tp/net/net_dev_xmit` | `ingress_flow_map`, `skb_egress_map` |
| **`L3` 네트워크** | [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | `6` | `kprobe/ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | `ingress_flow_map`, `ipv6_addr_map`, `skb_egress_map` |
| **`L4` 전송 계층** | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | `14` | `tcp_v4_rcv`, `tcp_v6_rcv`, `__tcp_transmit_skb`, `udp_*`, `unix_stream_*`, `tp/sock/inet_sock_set_state`, `tp/tcp/tcp_retransmit_skb`, `tp/skb/kfree_skb` | `ingress_flow_map`, `egress_flow_map`, `sock_role_map` |
| **`L4.5`·`L5` 소켓·시스콜** | [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | `21` | `tcp_recvmsg`/`tcp_sendmsg` 진입·복귀, `skb_copy_datagram_iovec`/`iter`, `handle_mm_fault`, `epoll_pwait`/`read`/`write`, `block_rq_insert`/`issue`/`complete` | `active_ctx_map`, `sock_req_map`, `inflight_bio_map` |
| **`L6` 스케줄러·락** | [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | `6` | `sys_enter_futex`, `sys_exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` | `pending_handoff_map`, `zero_ring_map`, `active_ctx_map` |
| **`L7` 유저 함수** | [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | `3` | `trace_uprobe_entry`, `trace_uprobe_ret_insn` (`AArch64`), `trace_uprobe_return` (`x86_64` 및 `AArch64` 경계 부재 시 폴백) | `active_ctx_map`, `uprobe_rate_limit_map` |

---

## 2. 패킷 입구부터 출구까지: 단일 `req_id` 6단계 인계 사슬과 3가지 예외

소프트웨어 인터럽트 (Software Interrupt, SoftIRQ) 패킷 수신 문맥에서는 `bpf_get_current_pid_tgid()`가 대상 애플리케이션의 프로세스·스레드 식별자 (Process ID / Thread ID, PID/TID)를 가리키지 않으므로, 패킷이 커널 안을 통과하며 자료구조가 바뀔 때마다 **4-튜플 → 스레드(`tid`)·소켓(`sock *`) → 송신 패킷(`sk_buff *`)** 순으로 같은 64비트 번호표(`req_id`)를 넘깁니다([실행 문맥 경계 상세](../kernel_architecture/03_execution_context_boundaries.md)).

```text
[SoftIRQ 수신 문맥 — current PID/TID 신뢰 금지]
  1) L2 xdp_ingress_filter (-i 지정 시) 또는 netif_receive_skb (기본 tracepoint-only)
       └─▶ 출발지·목적지 IP:Port 4-튜플 flow_key_t로 ingress_flow_map[flow_key] = { req_id, xdp_ts } 생성
  2) L3 ip_rcv / ipv6_rcv  ➔  L4 tcp_v4_rcv / tcp_v6_rcv
       └─▶ ingress_flow_map[flow_key] 조회 -> L2->L3, L3->L4 지연 계산 및 tcp_rcv_ts 기록
       └─▶ 패킷 드롭 시 kfree_skb가 reason(정상 종료 QUEUE_PURGE 제외)과 req_id를 귀속

[프로세스 문맥 합류점 — 여기서부터 current PID/TID 유효, 서버 앱 로그 시계 시작]
  3) L4.5/L5 consume_tcp_recvmsg_ingress (tcp_recvmsg)
       └─▶ dwell_ns = now - tcp_rcv_ts 산출 (소켓 수신 버퍼 sk_rcvbuf 체류 시간)
       └─▶ active_ctx_map[tid] 및 sock_req_map[(u64)sk]에 req_id 바인딩
       └─▶ Keep-Alive 다음 요청 도착 시 이전 req_exemplar_map[old_rid] 정리

[스레드 풀 전달 및 CPU 스케줄링 (1:1 OS 스레드 모델; M:N 다중화는 아직 미지원·보류)]
  4) L6 sys_enter/exit_futex · sched_waking · sched_wakeup · sched_switch
       └─▶ 64-슬롯 무잠금 선입선출 링(pending_handoff_map[tgid]) 및 sched_waking O(1) 직접 전파
       └─▶ sched_waking은 8바이트 comm 접두사("kray-dae"/"tracer_d")로 데몬 자기 깨움을 제외하고, 16바이트 same_comm으로 같은 프로세스 스레드 간 깨움만 연결

[사용자 공간 실행 & 송신 인과 완결]
  5) L7 Uprobe (-b -s 지정 시) 또는 L7 앱 처리 구간 (-b -s 미지정 시)
       └─▶ Uprobe 지정(네이티브 ELF 전용): 16단계 Shadow Stack에서 wall_ns - delta_off_cpu_ns = 순수 On-CPU 분리
       └─▶ Uprobe 미지정: kprobe__tcp_sendmsg 진입에서 recv->send 간격을 슬롯 8(L7 App Processing Gap)로 분리
  6) Egress 동기 송신: kprobe/tcp_sendmsg -> __tcp_transmit_skb -> ip_output -> net_dev_queue -> net_dev_xmit -> kretprobe/tcp_sendmsg
       └─▶ 물리 커널 인과 불변식: net_dev_xmit은 항상 kretprobe__tcp_sendmsg보다 먼저 발생
       └─▶ skb_egress_map[(u64)skb]로 물리 네트워크 인터페이스 송신 완료까지 req_id 유지
```

> **단일 `req_id`가 끊기거나 예외로 처리되는 3가지 정직한 경계**:
> 1. **연결 제어 패킷 (`SYN`/`FIN`/`ACK`, 페이로드 `0 B`)**: 응용 요청이 아니라 TCP 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다.
> 2. **`sock_req_map` 5초 보존 시간 (TTL)**: 수신 후 `tcp_sendmsg` 응답 시작까지 `5초`를 초과하는 초장기 대기는 `v2.0.3`에서 소켓-요청 매핑이 만료될 수 있습니다.
> 3. **`M:N` 사용자 공간 다중화 (아직 미지원)**: 단일 `TID` 위에서 두 개 이상의 동시 요청이 겹치는 Go `goroutine`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux/Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴에서는 `active_ctx_map[tid]`가 덮어쓰여 교차 오염이 발생합니다.

---

## 3. 64바이트 고정 바이너리 인터페이스 정본 (`struct kray_event_t`)

커널 BPF 링버퍼(`events`)에서 사용자 공간 데몬(`kray-daemon`)으로 전달되는 모든 이벤트는 [`struct kray_event_t`](../../progs/kray_abi.h#L172-L189) (`sizeof == 64`, C ↔ Python `ctypes` 1:1 패킹 일치) 단일 구조체를 사용합니다.

| 바이트 오프셋 | 필드명 (`C` 타입) | 정본 의미 (`progs/kray_abi.h`) |
| :---: | :--- | :--- |
| `0..7` | `req_id` (`u64`) | L2~L7·Egress 전 구간을 관통하는 64비트 상관 요청 식별자 |
| `8..15` | `ip` (`u64`) | L7 명령어 포인터(Instruction Pointer, IP) 또는 패킷 길이·드롭 사유(`skb_drop_reason`)·`futex`/CPU 패킹 메타데이터 |
| `16..23` | `timestamp` (`u64`) | `bpf_ktime_get_ns()` 단조 나노초 타임스탬프 |
| `24..31` | `duration_ns` (`u64`) | 계층 구간 지연, `sk_rcvbuf dwell_ns`, `runqlat`, 블록 입출력, 또는 함수 실행 시간(ns) |
| `32..35` | `pid` (`u32`) | 프로세스 식별자 (`tgid`) |
| `36..39` | `tid` (`u32`) | 커널 스레드 식별자 (`tid`) |
| `40..43` | `parent_tid` (`u32`) | 핸드오프 시 깨워 준 원본 스레드 식별자 (`waker_tid`, 없으면 `0`) |
| `44..47` | `src_ip` (`u32`) | 출발지 IPv4(네트워크 바이트 순서) 또는 32비트 배타적 논리합(XOR) 폴딩 IPv6 키([`fold_ipv6_addr32`](../../progs/kray_abi.h#L125) · `ipv6_addr_map` 역조회) |
| `48..51` | `dst_ip` (`u32`) | 목적지 IPv4(네트워크 바이트 순서) 또는 32비트 XOR 폴딩 IPv6 키 |
| `52..53` | `src_port` (`u16`) | 출발지 포트(호스트 바이트 순서) |
| `54..55` | `dst_port` (`u16`) | 목적지 포트(호스트 바이트 순서) |
| `56` | `layer_type` (`u8`) | `enum kray_layer_e` (`1` Ingress NIC, `2` Kernel Net, `3` User Entry, `4` User Func, `5` User Exit, `6` Egress NIC) |
| `57` | `is_return` (`u8`) | `0`: 진입/단발 이벤트, `1`: 함수 복귀(`uprobe` ret / `uretprobe`) |
| `58` | `call_depth` (`u8`) | `layer_type == 4`일 때 방출 이벤트 Uprobe 호출 깊이(`0..15`, `MAX_CALL_DEPTH=16`; 내부 `tid_ctx_t.call_depth`는 `u8` `0..255` 포화), 그 외 [`enum kray_osi_layer_e`](../../progs/kray_abi.h#L136-L144) 코드 (`2..8`) |
| `59` | `flags` (`u8`) | [`enum kray_flags_e`](../../progs/kray_abi.h#L146-L160) 비트마스크 (`HANDOFF`, `RST`/`STRIPPED`, `RETRANS`, `SKB_DROP`, `SYN/ACK/PSH/FIN`) |
| `60..63` | `drop_count` (`u32`) | 링버퍼 오버런 누적 드롭 카운터 스냅샷 |

> **알려진 표현 한계**: [`fold_ipv6_addr32`](../../progs/kray_abi.h#L125)는 128비트 IPv6 주소를 4워드 XOR로 32비트 키에 접어 `ipv6_addr_map`에 저장하므로 대칭 워드 쌍에서 이론적 해시 충돌 가능성이 남아 있습니다([RHEL 9.8 상세 문서](../ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md)). 또한 `kray-daemon` 라이브 스트림은 커널에서 L7 페이로드 바이트를 복호화하지 않으므로 `80`/`8080` 포트만 휴리스틱 `HTTP`로 표기하며, 바이트 단위 RFC 판별은 오프라인 `kray proto` 해부기가 담당합니다.

---

## 4. L5 소켓 체류 vs L7 앱 처리 구간 귀속 분리 원리

Uprobe(`-b <bin> -s <sym>`, 네이티브 ELF 실행 파일·`.so` 전용 · 초당 `10,000`건 속도 제한)를 붙이지 않은 상태에서 1:1 운영체제 스레드 또는 순차 HTTP/1.1 모드의 Node.js · 자바 가상 머신 (`OpenJDK 25`) · Python 서버를 추적할 때, 두 시간 구간을 반드시 갈라내야 합니다:

1. **`L5 (Socket sk_rcvbuf Dwell & Copy)`**: 패킷이 TCP 스택에 도착한 시각(`tcp_rcv_ts`)부터 앱 스레드가 `tcp_recvmsg`로 꺼낼 때까지 커널 버퍼에 방치된 시간 (`consume_tcp_recvmsg_ingress`).
2. **`L7 (App Processing Gap: recv->send)`**: 앱이 요청을 꺼낸 뒤 비즈니스 로직·외부 대기·수면을 거쳐 `tcp_sendmsg`로 응답을 쓰기 시작할 때까지 걸린 시간 (`LAYER_USER_EXIT`, `is_return == 0`).

[`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (슬롯 `8`), [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L492), Python 라이브 진단기([`kray/runtime/diagnostics_builder.py`](../../kray/runtime/diagnostics_builder.py)), 그리고 Always-On 히스토그램([`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41))의 `L7_APP` 슬롯(`6U`)은 이 둘을 일관되게 분리해 느린 애플리케이션 로직이 소켓 버퍼(`L5`) 병목으로 오인되지 않게 합니다.

다음 [[이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템](03_theory_always_on_arm64_and_postmortems.md)에서는 정상 요청을 커널 안에서 억제하는 2단 엔진과 실사용에서 찾아낸 8대 결함의 근본 원인을 확인합니다.
