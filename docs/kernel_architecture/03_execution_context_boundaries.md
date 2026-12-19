# 실행 문맥 경계: 프로세스 문맥(Process Context) vs SoftIRQ 문맥

> **대상 커널 소스**: `kernel/softirq.c`, `include/linux/interrupt.h`, `net/core/dev.c`  
> **핵심 문제**: 인터럽트(SoftIRQ) 문맥에서는 `bpf_get_current_pid_tgid()`로 대상 애플리케이션 프로세스를 식별할 수 없음.

---

## 1. 두 실행 세계의 물리적 차이

| 항목 | 프로세스 문맥 (Process / Thread Context) | SoftIRQ 문맥 (Interrupt Context) |
| :--- | :--- | :--- |
| **대표 커널 훅** | `sys_enter_*`, `tcp_recvmsg`, `tcp_sendmsg`, `handle_mm_fault`, `uprobe` | `xdp`, `netif_receive_skb`, `ip_rcv`, `tcp_v4_rcv`, `kfree_skb`(RX) |
| **`current` 태스크** | 실제 실행 중인 애플리케이션 `task_struct` | 임의 선점 스레드, `ksoftirqd/N`, 또는 `swapper/0` |
| **`bpf_get_current_pid_tgid()`** | **유효**: 실제 사용자 프로세스 `tgid`/`tid` 반환 | **무효**: `0` 또는 패킷과 무관한 스레드 ID 반환 |
| **수면·유저 메모리 접근** | 페이지 폴트 헬퍼 제한적 허용 | 절대 수면 불가(원자적 실행), 커널 패킷/맵만 접근 |

---

## 2. `kray v2.0.4`의 문맥 경계 상관 해법 (4-튜플 맵 ➔ 소켓·스레드 바인딩)

일반 교과서 예제에서는 `TC`/`sk_lookup` 프로그램에서 `bpf_sk_lookup_tcp()`를 사용하기도 하지만, **`tracepoint/net/netif_receive_skb`와 `kprobe/ip_rcv`에서는 `bpf_sk_lookup_tcp()`를 호출할 수 없습니다.**

따라서 `kray`는 커널 전역에서 안전하게 동작하는 **2단계 맵 인계**를 사용합니다:

1. **SoftIRQ 수신 구간 (`L2` ➔ `L3` ➔ `L4`)**:
   - [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c)가 패킷 헤더에서 정규화 4-튜플 키(`struct flow_key_t`)를 추출해 [`ingress_flow_map`](../../progs/kray_maps.h#L21)에 `{ req_id, xdp_ts }`를 기록합니다.
   - `L3` (`ip_rcv`/`ipv6_rcv`)와 `L4` (`tcp_v4_rcv`/`tcp_v6_rcv`)는 같은 `flow_key_t`로 조회해 `ip_rcv_ts`, `tcp_rcv_ts`를 이어서 갱신합니다(`bpf_get_current_pid_tgid()` 미신뢰).
2. **프로세스 문맥 합류점 (`L4.5` `tcp_recvmsg`)**:
   - 실제 애플리케이션 스레드가 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13-L71)에 진입하면 `struct sock *sk`에서 4-튜플을 복원해 `ingress_flow_map`에서 `req_id`와 `tcp_rcv_ts`를 수령합니다.
   - 이 시점이 비로소 `current`가 신뢰할 수 있는 프로세스 문맥이므로, `active_ctx_map[tid]`와 `sock_req_map[(u64)sk]`에 `req_id`를 바인딩합니다 *(1:1 운영체제 스레드 `tid` 기준; 동일 `tid` 내 `M:N` 코루틴 동시 다중화는 `ADR-02` 보류 경계)*.

---

## 3. 스레드 깨움 및 핸드오프 추적 (`L6`)

- `L4` 수신 후 소켓 대기 스레드가 깨어나거나 이벤트 루프 스레드가 워커 풀에 작업을 넘길 때, [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c)는 `sys_enter/exit_futex`, `sched_waking`, `sched_wakeup`, `sched_switch`를 통해 `req_id`를 워커 `tid`로 승계하고 `runqlat = t_switch - t_wakeup`을 계측합니다.
- 이때 링버퍼 제출(`bpf_ringbuf_submit`)로 깨어나는 `kray-daemon`/`tracer_daemon` 자신은 8바이트 `comm` 접두사 비교(`"kray-dae"` / `"tracer_d"`)로 제외하고, 깨우는 쪽과 대상 스레드 매칭은 16바이트 `comm` 비교(`same_comm`)로 수행해 자기 관측 오염을 차단합니다.
