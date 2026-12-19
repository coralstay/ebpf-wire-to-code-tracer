# 02. Wire-to-Code L2~L7 커널 물리 경로와 64바이트 이벤트 규격 해부

> **학습 목표**: 패킷 1개가 네트워크 인터페이스 카드(`L2`)에서 커널 스택(`L3~L6`)과 사용자 공간 함수(`L7`)를 거쳐 응답 송신(`Egress`)까지 흐를 때, `kray`의 `6`개 eBPF 마이크로 모듈(`54`개 프로그램)과 `24`개 커널 맵이 단일 `req_id`를 어떻게 유지·연결하는지 실제 코드 줄 단위로 이해합니다.
>
> **이전 장**: [01. eBPF 핵심 원리와 제작 의도](01_ebpf_fundamentals_and_design_intent.md) · **다음 장**: [03. Always-On 히스토그램과 Tail Exemplar 역추적](03_always_on_histogram_and_backfill.md)

---

## 1. 전체 계층 훅·소스 모듈·맵 지도 (`54`개 BPF 프로그램 · `24`개 맵)

| 계층 | 커널 소스 모듈 | 프로그램 수 | 핵심 부착 지점 (`SEC` / `TRACEPOINT_PROBE`) | 측정 지표 및 핵심 커널 맵 | 단독 격리 명령 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`L2` 데이터링크** | [`tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | `4` | `xdp`, `tp/net/netif_receive_skb`, `net_dev_queue`, `net_dev_xmit` | 가상 근거리 통신망(`802.1Q`/`802.1ad`) 언래핑, `req_id` 최초 채번, 송신 큐 지연 (`ingress_flow_map`, `skb_egress_map`) | `sudo kray trace -L 2 -i lo -p 8080` |
| **`L3` 네트워크** | [`tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | `6` | `kprobe/ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | IPv4/IPv6 라우팅·넷필터 지연, IPv6 확장 헤더 고정 언롤링, 단편화 감지 | `sudo kray trace -L 3 -p 8080` |
| **`L4` 전송 계층** | [`tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | `14` | `tcp_v4_rcv`, `tcp_v6_rcv`, `__tcp_transmit_skb`, `udp_rcv`, `unix_stream_*`, `tp/sock/inet_sock_set_state`, `tp/tcp/tcp_retransmit_skb`, `tp/skb/kfree_skb` | TCP 상태 전이, 요청별 패킷 드롭 사유(`reason`, 정상 소켓 종료 `QUEUE_PURGE` 필터링), 재전송 귀속 | `sudo kray trace -L 4 -p 8080` |
| **`L4.5`·`L5` 소켓·시스콜** | [`tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | `21` | `tcp_recvmsg`/`tcp_sendmsg` 진입·복귀, `skb_copy_datagram_iter`, `handle_mm_fault`, `epoll_pwait`/`read`/`write`, `block_rq_insert`/`issue`/`complete` | 소켓 수신 버퍼 체류(`sk_rcvbuf dwell_ns`), 복사 바이트, 페이지 폴트, 블록 입출력, 송신 버퍼 역압 (`sock_req_map`, `active_ctx_map`, `inflight_bio_map`) | `sudo kray trace -L 5 -p 8080` |
| **`L6` 스케줄러·락** | [`tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | `6` | `sys_enter_futex`, `sys_exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` | `futex` 락 대기, 64슬롯 무잠금 스레드 핸드오프(`pending_handoff_map`), 런큐 대기(`runqlat`), 코어 이주, `Off-CPU` 누적 | `sudo kray trace -L 6 -p 8080` |
| **`L7` 유저 함수** | [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | `3` | `uprobe` (`trace_uprobe_entry`), `uprobe` (`trace_uprobe_ret_insn`), `uretprobe` (`trace_uprobe_return`) | 16단계 그림자 호출 스택, `On-CPU` vs `Off-CPU` 분리, 초당 10,000회 적응형 속도 제한 (`uprobe_rate_limit_map`) | `sudo kray trace -L 7 -p 8080 -b <bin> -s <sym>` |

---

## 2. 단일 64비트 `req_id`가 커널 경계를 건너는 6단계 전파 사슬

서로 다른 실행 문맥(소프트웨어 인터럽트 `SoftIRQ` vs 프로세스 문맥)에서는 `bpf_get_current_pid_tgid()`를 그대로 믿을 수 없습니다. `kray`는 실행 문맥이 바뀔 때마다 아래 5개 상관 맵을 다리 삼아 `req_id`를 전달합니다.

```text
[SoftIRQ 수신 문맥]
  1) L2 xdp_ingress_filter / netif_receive_skb
       └─▶ 4-튜플 키로 ingress_flow_map[flow_key] = { req_id, xdp_ts } 기록
  2) L3 ip_rcv / ipv6_rcv  ➔  L4 tcp_v4_rcv / tcp_v6_rcv
       └─▶ ingress_flow_map[flow_key] 조회 · L2->L3, L3->L4 지연 계산 및 tcp_rcv_ts 갱신

[프로세스 문맥 전환점]
  3) L4.5/L5 consume_tcp_recvmsg_ingress (tcp_recvmsg)
       └─▶ dwell_ns = now - tcp_rcv_ts 계산 (소켓 수신 버퍼 체류 시간!)
       └─▶ active_ctx_map[tid] = { req_id, 4-tuple, last_stage_ts } 바인딩
       └─▶ sock_req_map[(u64)sk] = { req_id } 바인딩 (Keep-Alive 다음 요청 시 이전 req_exemplar 정리)

[워커 스레드 풀 핸드오프]
  4) L6 sys_enter_futex / sched_waking ➔ sched_switch
       └─▶ pending_handoff_map[tgid] (64-슬롯 무잠금 FIFO 링) 및 sched_waking O(1) 직접 전파
       └─▶ 단, kray-daemon/tracer_daemon 깨움은 16바이트 comm 비교로 제외하여 자기 관측 오염 차단

[사용자 공간 실행 & 송신 완결]
  5) L7 Uprobe (-b -s 지정 시) 또는 recv->send 앱 처리 구간 (Uprobe 미지정 시)
       └─▶ Uprobe: 16-슬롯 Shadow Stack에서 wall_ns - delta_off_cpu_ns = 순수 On-CPU 분리
       └─▶ 앱 처리 구간: kprobe__tcp_sendmsg에서 now - last_stage_ts를 L7 App Gap(슬롯 8)으로 별도 집계
  6) Egress: tcp_sendmsg ➔ __tcp_transmit_skb ➔ ip_output ➔ net_dev_queue ➔ net_dev_xmit
       └─▶ skb_egress_map[(u64)skb]와 egress_flow_map으로 물리 송신 완료까지 req_id 유지
```

---

## 3. 계층별 핵심 구현 원리와 최근 실커널 교정 사항

### 3.1 L2 데이터링크 — 선택적 `XDP`와 트레이스포인트 기본 모드
- [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136)는 드라이버 링버퍼 직후 `sk_buff` 할당 전에 도착 시각을 찍습니다.
- 다만 프로덕션 서버에서 `-i <iface>`를 지정하지 않고 실행할 때 임의의 인터페이스를 건드리지 않도록 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352)는 **`Interface: none (tracepoint-only; pass -i <dev> for XDP)`** 로 동작합니다. 이때는 [`netif_receive_skb`](../../progs/tracer_l2_xdp.bpf.c#L338) 트레이스포인트가 `L2` 진입 채번을 맡습니다.
- `-i <iface>`를 명시했을 때 가상 네트워크 인터페이스 카드나 루프백(`lo`)이 네이티브 드라이버 `XDP`를 지원하지 않으면 [`XDP_FLAGS_SKB_MODE`](../../daemon/tracer_daemon.c#L658) (Generic 모드)로 자동 폴백합니다.

### 3.2 L4 전송 계층 — 진짜 패킷 드롭과 정상 소켓 종료의 구별
- [`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L479) 트레이스포인트는 커널이 `sk_buff`를 해제할 때마다 발화하며 `args->reason`에 `enum skb_drop_reason` 값을 담습니다.
- 정상 소비(`SKB_NOT_DROPPED_YET = 0`, `SKB_CONSUMED = 1`, `NOT_SPECIFIED = 2`) 외에도, 리눅스 커널은 정상적인 TCP 연결 종료 시 수신 큐에 남은 잔여 버퍼를 비우며 **`SKB_DROP_REASON_QUEUE_PURGE`** (Rocky Linux 9.8에서 값 `97`)를 호출합니다.
- [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L654)는 `bpf_core_enum_value_exists()` / `bpf_core_enum_value()` Compile Once – Run Everywhere (CO-RE) 조회로 `SKB_DROP_REASON_QUEUE_PURGE`를 커널 버전 독립적으로 필터링해, 정상 종료에서는 `SKB Drops: 0`을 유지하면서 실제 방화벽 차단(`SKB_DROP_REASON_NETFILTER_DROP = 11`)이나 버퍼 초과 드롭은 100% 포착합니다.

### 3.3 L5 소켓 수신 vs L7 애플리케이션 처리 구간 분리
- [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180)는 패킷이 커널 소켓 수신 버퍼(`sk_rcvbuf`)에서 애플리케이션 스레드로 꺼내지기까지 기다린 시간(`dwell_ns`)을 `L5:SOCKET_RECV`로 기록합니다.
- 반면 애플리케이션이 요청을 읽은 뒤 응답을 쓰기까지(`recv` ➔ `send`) 소요된 시간은 [`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390) 진입 시 `LAYER_USER_EXIT` (`is_return == 0`)로 측정됩니다.
- 과거에는 이 구간을 `L5` 통계 슬롯에 합산해, Uprobe(`-b -s`) 없이 느린 Node.js·Python 서버를 추적할 때 커널 소켓 버퍼(`L5`)가 느린 것처럼 오인하는 문제가 있었습니다. 현재 [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (슬롯 `8`)과 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L492)는 이 구간을 **`L7 (App Processing Gap: recv->send)`** 으로 엄격히 분리 집계합니다.

### 3.4 L6 스케줄러 — 자기 관측(`kray-daemon`) 깨움 오염 차단
- 커널 프로브가 `bpf_ringbuf_submit()`을 호출하면 커널은 링버퍼를 기다리던 `kray-daemon` 프로세스를 깨우며 `sched_waking` 트레이스포인트가 발화합니다.
- [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L176)은 대상 태스크의 16바이트 프로세스 이름(`comm`)을 `bpf_probe_read_kernel()`로 읽어 2회 `u64` 비교로 `kray-daemon`·`tracer_daemon`을 명시 제외함으로써, 데몬 자신의 깨움이 애플리케이션의 `req_id`를 가로채지 못하도록 보호합니다.

---

## 4. 64바이트 고정 바이너리 규격 (`struct kray_event_t`)

커널 링버퍼(`events`)에서 사용자 공간 데몬(`kray-daemon`)으로 전달되는 모든 이벤트는 [`struct kray_event_t`](../../progs/kray_abi.h#L12) (`64`바이트 캐시라인 정렬 구조체) 단일 형식을 따릅니다.

| 바이트 오프셋 | 필드명 (`C` 타입) | 의미 |
| :---: | :--- | :--- |
| `0..7` | `req_id` (`u64`) | L2~L7·Egress 전 구간을 관통하는 단일 64비트 요청 식별자 |
| `8..15` | `seq_id` (`u64`) | 이벤트 순서 번호 (사용자 공간 단조 증가 검사용) |
| `16..23` | `timestamp` (`u64`) | `bpf_ktime_get_ns()` 단조 나노초 타임스탬프 |
| `24..31` | `duration_ns` (`u64`) | 구간 지연 시간, `dwell_ns`, `runqlat`, 블록 I/O, 또는 함수 실행 시간(ns) |
| `32..35` | `pid` (`u32`) | 프로세스 스레드 그룹 식별자 (`tgid`) |
| `36..39` | `tid` (`u32`) | 커널 스레드 식별자 (`tid`) |
| `40..43` | `parent_tid` (`u32`) | 핸드오프 시 깨워 준 원본 스레드 식별자 (`waker_tid`) |
| `44..47` | `src_ip` (`u32`) | 출발지 IPv4 주소 또는 충돌 회피 IPv6 해시 키 (`ipv6_addr_map` 역조회) |
| `48..51` | `dst_ip` (`u32`) | 목적지 IPv4 주소 또는 IPv6 해시 키 |
| `52..55` | `src_port` / `dst_port` (`u16` × 2) | 호스트 바이트 순서 출발지/목적지 포트 번호 |
| `56..58` | `layer_type`, `call_depth`, `is_return` (`u8` × 3) | 계층 코드(`L2..L7`), Uprobe 호출 깊이, 진입(`0`)/복귀(`1`) 구분 |
| `59` | `flags` (`u8`) | [`enum kray_flags_e`](../../progs/kray_abi.h#L146): `SYN/FIN/RST/RETRANS/DROP/HANDOFF/OFF_CPU` 비트마스크 |
| `60..63` | `cpu_id`, `proto_or_reason` 등 (`u8` × 4) | 실행 코어 번호 및 프로토콜/`skb_drop_reason` 부가 코드 |
