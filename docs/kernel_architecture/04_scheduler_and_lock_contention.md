# 리눅스 커널 스케줄러(`L6`) 및 락 경합 서브시스템 (`kray` 구현 정본)

> **대상 커널 소스**: `kernel/sched/core.c`, `kernel/futex/core.c`  
> **`kray v2.0.4` 구현 위치**: [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) (`6`개 트레이스포인트 · `pending_handoff_map` 64슬롯 링)

---

## 1. 스케줄러 상태 전이와 런큐 지연 (`runqlat`)

네트워크가 정상이어도 CPU 포화, `cgroup v2 cpu.max` 스로틀링, 또는 워커 스레드 풀 핸드오프 대기 때문에 꼬리 지연이 급증합니다.

```text
[패킷 수신 / 워커 큐 적재]
          |
          +-----> tracepoint/sched/sched_waking  (깨우는 스레드에서 대상 TID로 O(1) 문맥 전파)
          |
          +-----> tracepoint/sched/sched_wakeup  (대상 스레드가 실행 대기열 Runqueue에 진입: T1)
          |
          |       <--- 런큐 대기 지연: runqlat = T2 - T1 --->
          v
   tracepoint/sched/sched_switch (대상 스레드가 실제 CPU 코어 점유: T2)
          |
          v
   애플리케이션 스레드 실행 재개 (Off-CPU 누적 acc_off_cpu_ns 정산)
```

- **코어 이주(CPU Migration) 패널티**: 이전 실행 코어(`prev_cpu_id`)와 새 코어(`target_cpu_id`)가 다르면 L1/L2 캐시 라인이 무효화됩니다.
- **자기 관측 오염 방지**: `bpf_ringbuf_submit()`이 사용자 공간 데몬을 깨울 때 `sched_waking`이 데몬으로 `req_id`를 넘기지 않도록, [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L118-L133)은 8바이트 `comm` 접두사(`"kray-dae"` / `"tracer_d"`)로 데몬을 명시 제외하고 16바이트 `comm` 일치(`same_comm`)로 대상 스레드를 판별합니다.

---

## 2. Fast Userspace Mutex (`futex`) 락 경합과 64슬롯 무잠금 핸드오프

- `tracepoint/syscalls/sys_enter_futex` / `sys_exit_futex`: 사용자 공간 원자적 락 획득에 실패해 커널 수면에 들어간 대기 시간과, 워커 깨움(`FUTEX_WAKE`) 시점의 64슬롯 무잠금 FIFO 링([`pending_handoff_map`](../../progs/kray_maps.h#L24)) 적재·인출을 추적합니다.
- **이벤트 인코딩 ([`progs/kray_abi.h`](../../progs/kray_abi.h#L136-L144))**:
  - `layer_type == 3` (`LAYER_USER_ENTRY`), `call_depth == 8` (`OSI_L6_PRE_COMPUTE`):
  - `ip >> 16`: `futex` 대기 시간(ns)
  - `(ip >> 8) & 0xff`: 이전 CPU ID
  - `ip & 0xff`: 실행 CPU ID (`prev != target` 시 `MIGRATED` 표시)
  - 출력 형식: `[futex:12.4us cpu:2->3 MIGRATED]`
- **적용 경계 (`M:N` 보류)**: `L6` 훅은 운영체제 커널 스레드(`TID`) 스케줄링을 계측합니다. 커널 스케줄러 개입 없이 동일 `TID` 위에서 사용자 공간 코루틴이 교체되는 `M:N` 다중화는 현행 `v2.0.4`에서 보류(`ADR-02 Proposed`) 상태입니다.
