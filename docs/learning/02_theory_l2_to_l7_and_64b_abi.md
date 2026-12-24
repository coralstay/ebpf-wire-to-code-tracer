# [이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격

> 학습 단계: Stage 1 · 이론 (2/3장 · 전체 2/9장) — 패킷 한 장이 네트워크 카드 수신(L2)부터 커널 스택(L3~L6), 사용자 공간(L7), 송신(Egress)까지 통과할 때 6개 모듈(54개 훅)과 28개 맵(이중 링버퍼 events + pkt_events 포함)이 어떻게 문맥을 인계하고 64바이트 이벤트와 200바이트 패킷 샘플·비동기 메타를 기록하는지 정리합니다.

**이전 장**: [[이론 01] 패킷 한 장의 일생으로 보는 유령 지연과 219개 파일 전체 지도](01_theory_ebpf_and_phantom_latency.md) · **다음 장**: [[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)

---

## 1. 1단계 — 네트워크 카드(L2) 수신과 요청 번호 최초 발급

패킷이 네트워크 인터페이스 카드에 도착하면 가장 먼저 [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c)의 Express Data Path (고속 패킷 처리 경로, `xdp_ingress_filter`) 또는 `netif_receive_skb` 훅이 실행됩니다. 이 단계는 소프트웨어 인터럽트(`SoftIRQ`) 문맥이므로 어느 서버 프로세스가 이 패킷을 읽을지 알 수 없고, 오직 패킷 헤더의 출발지·목적지 주소와 포트, 프로토콜, 주소 체계를 묶은 16바이트 `flow_key_t`만이 유일한 식별자입니다. 훅은 이더넷과 최대 2단 가상 근거리 통신망(`VLAN`) 태그를 경계 검증하며 벗겨낸 뒤 페이로드가 있는 요청 패킷에 64비트 `req_id`를 최초 발급하고, 수신 시각(`xdp_ts`)을 `ingress_flow_map`에 저장합니다.

```text
[SoftIRQ 수신 L2~L4]  flow_key_t(4-튜플) -> ingress_flow_map (req_id 발급, xdp_ts/ip_rcv_ts/tcp_rcv_ts)
         │
[프로세스 경계 L4.5]  tcp_recvmsg() -> dwell_ns = now - tcp_rcv_ts
         ├──> active_ctx_map[tid]    (현재 스레드 문맥 + 16단계 Uprobe 그림자 스택)
         └──> sock_req_map[(u64)sk]  (소켓 포인터 -> req_id, 60초 TTL · tid_inflight_map 동시성 추적)
         │
[워커 풀 인계 L6]     futex / sched_waking -> pending_handoff_map[tgid] (64슬롯 FIFO 링)
         └──> 워커 스레드 active_ctx_map[worker_tid]로 req_id 인계
         │
[송신 완결 Egress]    tcp_sendmsg() -> egress_flow_map[4-튜플] -> ip_output() -> skb_egress_map[skb] -> net_dev_xmit()
```

---

## 2. 2단계 — 네트워크(L3)와 전송(L4) 구간의 소프트웨어 인터럽트 추적

`L2`를 통과한 패킷이 커널 네트워크 스택으로 올라오면 [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c)의 `ip_rcv`·`ipv6_rcv`와 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c)의 `tcp_v4_rcv`·`tcp_v6_rcv`·`udp_rcv`가 같은 `flow_key_t`로 `ingress_flow_map`을 조회해 `L2->L3` 라우팅·넷필터 지연과 `L3->L4` 전송 계층 진입 시각(`tcp_rcv_ts`)을 순서대로 누적합니다. 동시에 `L4` 모듈은 TCP 연결 상태 전이(`inet_sock_set_state`), 재전송(`tcp_retransmit_skb`), 커널 패킷 폐기(`kfree_skb`)까지 추적해 네트워크 손실과 이상 징후를 동일 `req_id`에 귀속시킵니다.

| 모듈 파일 | 훅 수 | 핵심 부착 지점 | 패킷 흐름상 담당 구간 |
| :--- | :-: | :--- | :--- |
| [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | 4 | `xdp`, `netif_receive_skb`, `net_dev_queue`, `net_dev_xmit` | L2 수신 입구, VLAN 언래핑, Egress 물리 송신 완료 |
| [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | 6 | `ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | L3 라우팅·넷필터 지연, 송신 `skb` 바인딩 |
| [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | 14 | `tcp_v4_rcv`, `tcp_v6_rcv`, `tcp_retransmit_skb`, `kfree_skb`, UDP/UNIX | L4 전송 상태·재전송·드롭 사유 필터링 |
| [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | 21 | `tcp_recvmsg/ret`, `tcp_sendmsg/ret`, `handle_mm_fault`, `epoll_*`, `block_rq_*` | L4.5 소켓 체류(`dwell_ns`), L5 시스콜·메모리·디스크, L7 App Gap |
| [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | 6 | `sys_enter/exit_futex`, `sched_process_fork`, `sched_waking`, `sched_switch` | L6 락 대기, 64슬롯 워커 인계, `runqlat` 및 `Off-CPU` |
| [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | 3 | `uprobe` (`entry`, ARM64 `ret_insn`), `uretprobe` | L7 함수 16단계 그림자 스택 및 `On-CPU`/`Off-CPU` 분리 |

---

## 3. 3단계 — 소켓 수신 경계(L4.5)와 시스템 콜·메모리·디스크(L5) 전환

패킷이 소프트웨어 인터럽트 문맥을 떠나 실제 서버 스레드로 넘어가는 핵심 경계가 [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c)의 `tcp_recvmsg`입니다. 서버 스레드가 소켓 읽기를 호출하면 훅은 소켓 구조체(`struct sock *`)에서 4-튜플을 복원해 `ingress_flow_map`의 `req_id`를 인수받고, `now - tcp_rcv_ts`로 소켓 수신 버퍼 방치 시간(`dwell_ns`)을 계산합니다. 인수가 끝나면 같은 `req_id`를 현재 스레드 키(`active_ctx_map[tid]`)와 소켓 포인터 키(`sock_req_map[(u64)sk]`) 양쪽에 기록해, 이후 발생하는 버퍼 복사(`skb_copy_datagram_iter`), 페이지 폴트(`handle_mm_fault`), 디스크 입출력(`block_rq_complete`)까지 끊김 없이 연결합니다.

---

## 4. 4단계 — 락·스케줄러·워커 인계(L6)와 함수 그림자 스택(L7)

서버 스레드가 요청을 처리하는 동안 다른 워커 스레드에 작업을 넘기거나 락 대기에 들어가면 [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c)가 흐름을 이어받습니다. `sys_enter_futex`와 `sched_waking`은 프로세스 단위 64슬롯 선입선출 링(`pending_handoff_map[tgid]`)에 `req_id`를 게시해 깨어난 워커 스레드의 `active_ctx_map[worker_tid]`로 문맥을 인계하고, `sched_switch`는 중앙 처리 장치 실행 대기 시간(`runqlat`)과 누적 비실행 시간(`acc_off_cpu_ns`)을 기록합니다. 네이티브 실행 파일에 `-b -s`를 지정하면 [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c)가 최대 16단계 그림자 스택에 진입 시각과 누적 `Off-CPU`를 저장해 복귀 시 순수 `On-CPU` 연산 시간을 분리합니다.

---

## 5. 5단계 — 응답 송신(Egress) 완결과 `L7 앱 처리 구간` 분리 판정

애플리케이션 처리가 끝나 서버가 응답을 보내기 위해 `tcp_sendmsg`를 호출하면, `L5` 모듈은 `sock_req_map[(u64)sk]`에서 원래 요청의 `req_id`를 찾아내고 `tcp_recvmsg` 완료 시점부터 `tcp_sendmsg` 진입 시점까지의 간격을 `L7 앱 처리 구간`(`App Processing Gap`)으로 계산합니다. [`progs/kray_always_on.h`](../../progs/kray_always_on.h#L41-L46)와 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h)는 이 간격을 소켓(`L5`)이 아니라 `L7_APP` 슬롯으로 분리 집계하므로 Uprobe가 없는 Node.js·Java·Python 서버에서도 비즈니스 로직 지연을 소켓 체류와 구분할 수 있습니다. 이후 응답 패킷은 `egress_flow_map`과 `ip_output`의 `skb_egress_map[(u64)skb]`를 거쳐 `L2` `net_dev_xmit`에서 물리 송신 완료로 닫힙니다.

---

## 6. 64바이트 이벤트와 200바이트 패킷 샘플 이중 링버퍼 정본 규격

커널 28개 맵([`progs/kray_maps.h`](../../progs/kray_maps.h))은 64바이트 텔레메트리 전용 `events`(`4 MiB`)와 `-P`/`--packets` 선택 시에만 쓰이는 200바이트 패킷 샘플 전용 `pkt_events`(`1 MiB`) 두 개의 독립 링버퍼로 분리되며, 데몬은 `ring_buffer__new()`와 `ring_buffer__add()`로 단일 `epoll` 루프에서 크기 분기 없이 각 콜백을 실행합니다([`progs/kray_abi.h`](../../progs/kray_abi.h), [`kray/abi/events.py`](../../kray/abi/events.py)). `ADR-02 Phase 1`의 동시성 메타(`req_async_meta_map`)와 꼬리 사용자 스택(`user_stack_map`)도 사이드카 맵으로 분리해 64바이트 자연 정렬 정본 규격을 보존합니다.

| 구조체 | 크기 | 방출 조건 | 핵심 필드 구성 |
| :--- | :-: | :--- | :--- |
| `struct kray_runtime_cfg_t` | `16 B` | 설정 맵(`runtime_config_map`) | `target_pid`, `target_port`, `capture_enabled`, `filter_flags`, `config_epoch` |
| `struct kray_event_t` | `64 B` | 상시 또는 꼬리 지연·이상 시 | `req_id`, `ip`, `timestamp`, `duration_ns`, `pid/tid/parent_tid`, 4-튜플, `layer/depth/flags`, `drop_count` |
| `struct kray_pkt_sample_t` | `200 B` | `-P` / `--packets` 선택 활성화 시 | `magic(0x4B525054)`, `orig_len/cap_len`, `req_id`, `timestamp`, 4-튜플, `direction/encap/family/proto`, `data[160]` |

---

## 7. 단일 요청 번호 추적의 3가지 예외와 정직한 한계

패킷 추적기를 정확히 이해하려면 `req_id` 연결이 의도적으로 끊기거나 제한되는 세 가지 경계를 알아야 합니다. 첫째, 페이로드가 `0`바이트인 `SYN`, `FIN`, 순수 `ACK` 제어 패킷은 응용 요청이 아니라 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다. 둘째, [`progs/l5_send_helpers.h`](../../progs/l5_send_helpers.h)의 `sock_req_map` 수명은 `60`초(`KRAY_SOCK_REQ_TTL_NS`)로 확장되었으나 60초를 넘는 초장기 작업은 송신 시 만료됩니다. 셋째, `M:N` 동시 요청에서 `L2–L5` 소켓 귀속은 정확하지만 비소켓 커널 훅은 `MULTIPLEXED_TID`로 정직하게 표기하며, IPv6 32비트 XOR 폴딩 충돌과 HTTP/2 단일 소켓 다중 스트림 경계가 남아 있습니다.

- **2장 자가 점검 질문**: (1) `L2` `SoftIRQ` 단계에서 `bpf_get_current_pid_tgid()` 대신 4-튜플 맵(`ingress_flow_map`)을 써야 하는 이유는 무엇인가? (2) `events`(`64 B`)와 `pkt_events`(`200 B`)를 별도 링버퍼로 분리한 이점과 메모리 대가는 무엇인가? (3) `req_id = 0x0`이 부여되는 패킷과 `sock_req_map` `60초` 만료 조건은 무엇인가?

다음 [[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)에서는 패킷 이벤트가 링버퍼와 사용자 공간 데몬으로 넘어갈 때의 비용 절감 엔진, `glibc` 채택 근거, ARM64 안전 장치와 실전 결함 교훈을 정리합니다.
