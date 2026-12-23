# [이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본

> 학습 단계: Stage 1 · 이론 (2/3장 · 전체 2/9장) — 패킷 1개가 네트워크 인터페이스 카드 수신(L2)부터 커널 스택(L3~L6), 사용자 공간(L7), 송신(Egress)까지 이동할 때 6개 커널 모듈(54개 훅)과 24개 맵, 그리고 64바이트 kray_event_t가 어떻게 맞물리는지 코드 기준으로 해부합니다.

**이전 장**: [[이론 01] 왜 이 프로그램을 만들고, 어떤 순서로 모든 코드를 따라칠 것인가](01_theory_ebpf_and_phantom_latency.md) · **다음 장**: [[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)

---

## 1. 이 장을 읽는 이유 (Why): 문맥이 바뀔 때마다 번호표 키가 바뀐다

리눅스 커널 네트워크 경로를 처음 추적할 때 가장 많이 막히는 지점은 **실행 문맥 단절**입니다.

- 패킷이 네트워크 카드에서 커널로 들어오는 `L2~L4` 구간은 **소프트웨어 인터럽트 (`SoftIRQ`) 문맥**에서 실행됩니다. 이때 `bpf_get_current_pid_tgid()`를 호출하면 대상 서버 프로세스가 아니라 그 순간 CPU에 우연히 올라와 있던 아무 프로세스나 `pid=0`이 나옵니다.
- 반대로 서버가 `read()`를 호출하는 `L4.5~L7` 구간은 **프로세스 문맥**이지만, 여기서는 원래 이더넷 프레임 포인터가 사라지고 `struct sock *`와 스레드 식별자(`tid`)만 남습니다.

따라서 단일 `req_id`를 끝까지 유지하려면 **문맥이 바뀔 때마다 키를 갈아타는 5개 커널 맵 사슬**이 필요합니다.

```text
[SoftIRQ 수신 L2~L4]   4-튜플 (saddr, daddr, sport, dport, proto, family)
                           └──▶ ingress_flow_map  (req_id 채번, xdp_ts, ip_rcv_ts, tcp_rcv_ts)
                                     │
[프로세스 경계 L4.5]    tcp_recvmsg()에서 소켓 4-튜플로 조회 -> dwell_ns = now - tcp_rcv_ts
                           ├──▶ active_ctx_map[tid]      (현재 스레드 문맥, 16슬롯 Uprobe 그림자 스택)
                           └──▶ sock_req_map[(u64)sk]    (소켓 포인터 -> req_id, 5초 TTL)
                                     │
[워커 풀 인계 L6]       futex / sched_waking -> pending_handoff_map[tgid] (64슬롯 FIFO 링)
                           └──▶ 워커 스레드 active_ctx_map[worker_tid]로 req_id 인계
                                     │
[송신 완결 Egress]      tcp_sendmsg()에서 sock_req_map[sk] 조회 -> egress_flow_map[4-튜플] 기록
                           └──▶ ip_output()에서 skb_egress_map[(u64)skb] 연결 -> net_dev_xmit() 완결
```

---

## 2. 6개 커널 모듈(54개 프로그램)과 24개 맵 한눈에 보기

| 모듈 파일 | 훅 개수 | 핵심 부착 지점 | 담당 구간과 산출 지표 |
| :--- | :-: | :--- | :--- |
| [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | 4 | `xdp`, `tp/net/netif_receive_skb`, `net_dev_queue`, `net_dev_xmit` | VLAN 언래핑, `req_id` 최초 채번, Qdisc 큐잉·물리 송신 완료 |
| [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | 6 | `ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | L2→L3 라우팅·넷필터 지연, 송신 `skb_egress_map` 연결 |
| [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | 14 | `tcp_v4_rcv`, `tcp_v6_rcv`, `inet_sock_set_state`, `tcp_retransmit_skb`, `kfree_skb`, `__tcp_transmit_skb`, UDP/UNIX | TCP 상태 전이, 드롭 사유(`QUEUE_PURGE` 제외), 재전송 귀속 |
| [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | 21 | `tcp_recvmsg/ret`, `tcp_sendmsg/ret`, `skb_copy_datagram_*`, `handle_mm_fault`, `epoll_*`, `block_rq_*`, `udp_recvmsg` | `sk_rcvbuf` 체류 시간(`dwell_ns`), 복사 바이트, 페이지 폴트, 블록 입출력, `L7 App Gap` |
| [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | 6 | `sys_enter/exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` | `futex` 대기, 64슬롯 워커 핸드오프, `runqlat`, 누적 `Off-CPU` |
| [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | 3 | `uprobe` (`entry`, ARM64 `ret_insn`), `uretprobe` | 16단계 그림자 스택(`active_ctx_map` 내부), `On-CPU`/`Off-CPU` 분리 |

[`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L46)에 선언된 `24`개 맵은 다음 4종류로 구성됩니다.

- **`BPF_LRU_HASH` 12개**: `ingress_flow_map`, `active_ctx_map`, `pending_handoff_map`, `egress_flow_map`, `skb_egress_map`, `inflight_bio_map`, `ipv6_addr_map`, `req_meta_map`, `flow_meta_map`, `sock_req_map`, `sock_role_map`, `req_exemplar_map`.
- **`BPF_PERCPU_ARRAY` 7개**: `zero_ctx_map`, `zero_ring_map`, `zero_exemplar_map`(스택 `320`B 한도 회피용 0-초기화 템플릿), `kprobe_recursion_guard`, `always_on_stats_map`, `layer_hist_map`, `always_on_scratch_map`.
- **`BPF_ARRAY` 4개**: `runtime_config_map`, `drop_cnt_map`, `uprobe_rate_limit_map`, `always_on_cfg_map`.
- **`BPF_MAP_TYPE_RINGBUF` 1개**: `events` (기본 `4 MiB`, `--ringbuf-mb` 또는 `cgroup v2` 저메모리 시 `1 MiB`로 축소).

---

## 3. 커널 ↔ 사용자 공간 64바이트 정본 계약 (`struct kray_event_t`)

커널 C 코드([`progs/kray_abi.h`](../../progs/kray_abi.h#L172-L189)), C 데몬([`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h)), 파이썬 `ctypes`([`kray/abi/events.py`](../../kray/abi/events.py#L63-L83))는 **정확히 64바이트 리틀 엔디언 레이아웃**을 공유합니다.

| 바이트 오프셋 | C 타입 | 필드명 | 의미 |
| :---: | :---: | :--- | :--- |
| `0..7` | `u64` | `req_id` | 단일 64비트 요청 식별자 (`SYN/FIN/ACK` 연결 제어는 `0x0`) |
| `8..15` | `u64` | `ip` | 함수 명령 포인터(Uprobe) 또는 패킷 길이·CPU·VLAN·드롭 사유 비트 인코딩 |
| `16..23` | `u64` | `timestamp` | `bpf_ktime_get_ns()` 단조 시계 나노초 |
| `24..31` | `u64` | `duration_ns` | 구간 지연(`dwell_ns`, `runqlat`, `App Gap`, `On-CPU` 연산 시간 등) |
| `32..43` | `u32 x 3` | `pid`, `tid`, `parent_tid` | 프로세스(TGID), 스레드(TID), 핸드오프 시 깨운 스레드(Waker TID) |
| `44..55` | `u32 x 2`, `u16 x 2` | `src_ip`, `dst_ip`, `src_port`, `dst_port` | IPv4 주소(또는 IPv6 32비트 XOR 폴딩 해시) 및 포트 |
| `56..59` | `u8 x 4` | `layer_type`, `is_return`, `call_depth`, `flags` | 이벤트 종류(1..6), 진입/복귀, 호출 깊이 또는 OSI 계층, 이상 플래그 비트마스크 |
| `60..63` | `u32` | `drop_count` | 누적 링버퍼 드롭 카운터 스냅샷 |

모든 필드가 `8B → 4B → 2B → 1B` 자연 정렬을 만족해 암묵적 패딩이 0바이트입니다. 따라서 파이썬 `kray/abi/events.py`에서도 `ctypes.LittleEndianStructure`만으로 Python 3.9~3.15+에서 경고 없이 1:1 매핑됩니다.

---

## 4. `L5 소켓 체류` vs `L7 앱 처리 구간`을 가르는 기준 (Verify)

`Uprobe`(`-b -s`)를 붙이지 않은 Node.js·Java·Python 서버에서 병목이 커널인지 앱 코드인지 가르는 핵심은 두 시점의 차이입니다.

- **`L5:SOCKET_RECV` (`dwell_ns`)**: `tcp_recvmsg` 진입 시각 − `tcp_v4_rcv` 패킷 도착 시각. 이 값이 크면 서버 스레드가 제때 `read()`를 못 불렀거나 이벤트 루프가 멈춘 것입니다.
- **`L7:App Processing Gap` (`recv->send`)**: `tcp_sendmsg` 진입 시각 − `tcp_recvmsg` 완료 시각. [`progs/kray_always_on.h`](../../progs/kray_always_on.h#L43-L46)와 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h)가 이 구간을 소켓(`L5`)이 아니라 **`L7_APP` 슬롯**으로 분리 집계해, 느린 비즈니스 로직이 소켓 병목으로 오판되지 않게 막습니다.

---

## 5. 이 설계의 3가지 정직한 예외와 한계 (Limit)

1. **연결 제어 패킷(`0x0`)**: 페이로드가 `0`바이트인 `SYN`, `FIN`, 순수 `ACK`는 응용 요청이 아니라 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다.
2. **소켓 매핑 수명(`5초` TTL)**: [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c#L421-L423)의 `sock_req_map` 보존 시간은 `5초`입니다. 요청 수신 후 응답 시작까지 `5초`를 넘는 초장기 작업은 송신 시 `req_id`가 만료됩니다.
3. **1:1 매핑 전제와 알려진 제약**: `active_ctx_map[tid]`는 스레드당 1개, `sock_req_map[sk]`는 소켓당 1개만 보관합니다. 또한 128비트 IPv6 주소는 32비트 XOR 폴딩([`progs/kray_abi.h`](../../progs/kray_abi.h#L125))을 사용하므로 대칭 주소(`a:b::a:b`)가 `0`으로 접힐 수 있는 해시 한계가 있습니다.

다음 [[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)에서는 전수 스트리밍의 오버헤드를 줄이는 2단 상시 관측 엔진과 `glibc` 채택 이유, 그리고 무맥락 감사로 발견한 실전 커널 결함 교훈을 다룹니다.
