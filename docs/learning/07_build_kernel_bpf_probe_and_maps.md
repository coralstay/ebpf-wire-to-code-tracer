# [제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부

> 학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장 · 1차 목표 핵심 뼈대) — 0단계 최소 실행 1훅 파이프부터 시작해 progs/Makefile을 먼저 세운 뒤, 패킷의 커널 물리 경로(L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress)와 #include 의존성 순서에 맞춰 progs/ Modern C17 29개 파일(6,714줄 · 54훅 · 28맵)을 계층별 즉시 컴파일과 1줄 파괴 실험으로 역추적·복원 검증합니다.

**이전 장**: [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부](08_build_static_daemon_and_uprobe.md)

---

## 1. Modern C17 전방 선언과 29개 소형 고응집 모듈의 설계 원칙

`progs/`의 모든 커널 소스는 `ISO/IEC 9899:2018 (-std=gnu17)` 기준으로 파일당 `400`줄 이하(`최대 379줄`), 함수당 확장 순환 복잡도 `<= 18` 상한(`FF-10`)을 지키는 29개 소형 모듈(`6,714`줄)로 분해되어 있습니다. 각 파일은 맨 위에 `static` 전방 선언(Forward Declarations)을 모으고 핵심 훅 진입점(`SEC("xdp")`, `kprobe__*`, `TRACEPOINT_PROBE`)을 먼저 배치한 뒤 세부 `static __always_inline` 헬퍼를 아래에 두는 탑다운 읽기 순서를 따릅니다. `progs/Makefile`을 맨 앞(`Step 1`)에 두고 공통 바닥 헤더 10개를 쌓은 뒤 `L2 -> L7` 각 모듈을 마칠 때마다 즉시 개별 `.bpf.o` 컴파일로 오타와 검증기 경고를 잡습니다.

---

## 2. 0단계 워밍업 — 40줄짜리 표준 `libbpf` 1훅과 링버퍼 컴파일

`kray` 전용 호환 매크로를 열기 전에 표준 `libbpf` 문법만으로 실행 중인 커널의 BTF 헤더(`vmlinux.h`)를 뽑고 링버퍼 1개와 트레이스포인트 1개를 컴파일한 뒤 `bpftool gen skeleton`으로 C 스켈레톤 헤더까지 생성해 기본 파이프 구조를 체득합니다. 아래 40줄 예제를 컴파일한 뒤 일부러 함수 내부에 `char big[600];`을 넣어 `-Wframe-larger-than=320` 오류가 어떻게 차단하는지 확인하면, 본 코드가 왜 수백 바이트 구조체를 스택이 아닌 코어별 배열(`zero_ctx_map`, `zero_ring_map`)에서 빌려 초기화하는지 바로 이해됩니다.

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/min_vmlinux.h
```

```c
/* /tmp/min_read_probe.bpf.c — 표준 libbpf CO-RE 최소 1훅 + 링버퍼 */
#include "min_vmlinux.h"
#include <bpf/bpf_helpers.h>

struct min_event_t { __u64 timestamp; __u32 pid; __u32 tid; };
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 256 * 1024); } min_events SEC(".maps");

SEC("tp/syscalls/sys_enter_read")
int handle_enter_read(void *ctx) {
    struct min_event_t *ev = bpf_ringbuf_reserve(&min_events, sizeof(*ev), 0);
    if (!ev) return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    ev->timestamp = bpf_ktime_get_ns();
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->tid = (__u32)pid_tgid;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
```

```bash
clang -target bpf -mcpu=v3 -std=gnu17 -O2 -g -I/tmp -Wframe-larger-than=320 -Wall -Werror -c /tmp/min_read_probe.bpf.c -o /tmp/min_read_probe.bpf.o
bpftool gen skeleton /tmp/min_read_probe.bpf.o > /tmp/min_read_probe.skel.h
rm -f /tmp/min_vmlinux.h /tmp/min_read_probe.bpf.c /tmp/min_read_probe.bpf.o /tmp/min_read_probe.skel.h
```

---

## 3. 빌드 규칙과 공통 기반 헤더 10개 (`Step 1` ~ `Step 11`)

가장 먼저 [`progs/Makefile`](../../progs/Makefile)(`66`줄)을 작성해야 이후 `L2`~`L7` 모듈을 하나 완성할 때마다 `make -C progs tracer_l2_xdp.bpf.o`처럼 개별 즉시 컴파일로 피드백을 받을 수 있습니다. 이어지는 바닥 헤더 10개는 꼬리 포함(tail-included) 구조를 정확히 이해해야 합니다. `kray_abi_always_on.h`는 `kray_abi.h` 말미에서 포함되고, `kray_pkt_sample.h`·`kray_sock_handoff.h`·`kray_async_meta.h`는 `kray_maps.h` 말미에서 `28`개 맵 선언 직후에 포함되므로, 자식 조각 파일을 먼저 써 둔 뒤 부모 헤더를 완성하면 전방 누락 없이 `Step 11`(`kray_common.h`)에서 바닥이 닫힙니다.

| 순서 | 파일 | 줄 수 | 핵심 심볼과 역추적·복원 시 확인할 불변식 |
| :-: | :--- | :-: | :--- |
| **Step 1** | [`progs/Makefile`](../../progs/Makefile) | 66 | `-std=gnu17 -Wframe-larger-than=320 -Wall -Werror`, 개별 `%.bpf.o`·`%.skel.h` 빌드 규칙 |
| **Step 2** | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) | 192 | `TRACEPOINT_PROBE`, `BPF_LRU_HASH`(`BPF_F_NO_COMMON_LRU`), `BPF_STACK_TRACE`, `block_rq_completion/complete` CO-RE 분기 |
| **Step 3** | [`progs/kray_abi_always_on.h`](../../progs/kray_abi_always_on.h) | 112 | Always-On `32`버킷 히스토그램, `tid_inflight_t`(32B), `kray_async_meta_t`(32B), `KRAY_SOCK_REQ_TTL_NS`(60초) *(꼬리 포함)* |
| **Step 4** | [`progs/kray_abi.h`](../../progs/kray_abi.h) | 379 | [`kray_runtime_cfg_t`](../../progs/kray_abi.h#L173), [`kray_event_t`](../../progs/kray_abi.h#L182)(64B), [`kray_pkt_sample_t`](../../progs/kray_abi.h#L202)(200B), [`sock_req_state_t`](../../progs/kray_abi.h#L323)(`inflight_counted`) |
| **Step 5** | [`progs/kray_pkt_sample.h`](../../progs/kray_pkt_sample.h) | 264 | [`emit_kray_pkt_sample_xdp`](../../progs/kray_pkt_sample.h#L17), [`emit_kray_pkt_sample_skb`](../../progs/kray_pkt_sample.h#L20) 전용 `pkt_events` 캡처 *(kray_maps.h 말미 꼬리 포함)* |
| **Step 6** | [`progs/kray_sock_handoff.h`](../../progs/kray_sock_handoff.h) | 354 | [`populate_sock_flow_key`](../../progs/kray_sock_handoff.h#L27), [`record_sock_req`](../../progs/kray_sock_handoff.h#L29)(제자리 갱신), [`publish_handoff_slot_ex`](../../progs/kray_sock_handoff.h#L32), `record_meta_maps` 빠른 경로 *(꼬리 포함)* |
| **Step 7** | [`progs/kray_async_meta.h`](../../progs/kray_async_meta.h) | 266 | [`kray_async_track_recv`](../../progs/kray_async_meta.h#L19), [`kray_async_track_send_complete`](../../progs/kray_async_meta.h#L20), [`kray_maybe_capture_user_stack`](../../progs/kray_async_meta.h#L23) *(꼬리 포함)* |
| **Step 8** | [`progs/kray_maps.h`](../../progs/kray_maps.h) | 123 | `28`개 BPF 맵 선언(`events` 4MiB + `pkt_events` 1MiB · `M:N`/스택 3맵), [`kprobe_enter_guard`](../../progs/kray_maps.h#L61), Step 5~7 꼬리 포함 |
| **Step 9** | [`progs/kray_always_on_backfill.h`](../../progs/kray_always_on_backfill.h) | 264 | [`kray_log2_u64`](../../progs/kray_always_on_backfill.h#L65), [`kray_latency_bucket`](../../progs/kray_always_on_backfill.h#L64), [`kray_emit_backfill_stage`](../../progs/kray_always_on_backfill.h#L61)(`BPF_RB_NO_WAKEUP`/`FORCE_WAKEUP`) *(꼬리 포함)* |
| **Step 10** | [`progs/kray_always_on.h`](../../progs/kray_always_on.h) | 267 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L21)(`weak`), [`kray_ringbuf_submit_flags`](../../progs/kray_always_on.h#L42), [`emit_kray_event`](../../progs/kray_always_on.h#L68) |
| **Step 11** | [`progs/kray_common.h`](../../progs/kray_common.h) | 35 | Step 4·8·10을 묶는 우산 헤더. 완료 직후부터 `L2`~`L7` 모듈별 독립 컴파일 가능 |

---

## 4. 수신 입구와 네트워크 경로 — `L2 XDP` 3파일과 `L3 IP` 2파일 (`Step 12` ~ `Step 16`)

공통 헤더가 준비되면 패킷이 네트워크 카드에 처음 닿는 순서 그대로 `L2` 3파일과 `L3` 2파일을 역추적·복원합니다. `L2`는 흐름 필터링과 `req_id` 발급([`record_l2_ingress_flow`](../../progs/l2_flow_helpers.h#L41))을 담은 [`progs/l2_flow_helpers.h`](../../progs/l2_flow_helpers.h)(`220`줄), 2단 VLAN 언래핑과 경계 증명 파서 [`progs/l2_parse_helpers.h`](../../progs/l2_parse_helpers.h)(`305`줄, `40 B` `v4_tcp` 단일 읽기·지연 `vlan_tci`), 그리고 4개 훅 진입점([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L21), [`net_dev_xmit`](../../progs/tracer_l2_xdp.bpf.c#L163))을 최상단에 배치한 [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c)(`200`줄)로 나뉩니다. `Step 14` 직후 `make -C progs tracer_l2_xdp.bpf.o`로 첫 컴파일을 통과시킨 뒤 `L3` 2파일(`l3_helpers.h` `288`줄 -> `tracer_l3_ip.bpf.c` `328`줄)을 마치고 `make -C progs tracer_l3_ip.bpf.o`를 즉시 확인합니다.

---

## 5. 전송 계층과 프로세스 전환 심장 — `L4` 4파일과 `L5` 5파일 (`Step 17` ~ `Step 25`)

네트워크 계층 다음은 소켓과 서버 스레드 전환을 다루는 `L4` 4파일과 `L5` 5파일입니다. `L4`는 `l4_tcp_helpers.h`(`217`줄), [`is_benign_skb_drop_reason`](../../progs/l4_drop_helpers.h#L32)의 `l4_drop_helpers.h`(`204`줄), `AF_UNIX` `peer` 정규화의 `l4_udp_unix_helpers.h`(`335`줄), 14훅 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c)(`357`줄)을 완성하고 즉시 `make -C progs tracer_l4_tcp.bpf.o`로 검증합니다. 이어 `L5`는 `l5_recv`/`send`/`udp_recv`/`io_epoll` 4헬퍼와 21훅 [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c)(`342`줄)을 마친 뒤 `make -C progs tracer_l5_syscall.bpf.o`로 `320 B` 스택 한도를 점검합니다.

---

## 6. 스레드 인계, 함수 스택, 합본 빌드 — `L6`, `L7`, 합본 (`Step 26` ~ `Step 30`)

마지막 커널 단계는 워커 스레드 인계의 `L6` 2파일([`progs/l6_sched_helpers.h`](../../progs/l6_sched_helpers.h) `204`줄 -> [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) `179`줄 · `6`훅)과 그림자 스택의 `L7` 2파일([`progs/l7_uprobe_helpers.h`](../../progs/l7_uprobe_helpers.h) `270`줄 -> [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) `78`줄 · `3`훅)입니다. 각 모듈 직후 `make -C progs tracer_l6_sched.bpf.o`와 `tracer_l7_uprobe.bpf.o`를 통과시킨 뒤 합본 [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c)(`37`줄)을 작성하고 `make -C progs all`로 6모듈 링크와 C 스켈레톤 생성을 완결합니다.

```bash
# 계층 완성 직후 개별 컴파일(즉시 피드백) -> 전체 링크 및 스켈레톤 생성
make -C progs tracer_l2_xdp.bpf.o && make -C progs tracer_l3_ip.bpf.o
make -C progs tracer_l4_tcp.bpf.o && make -C progs tracer_l5_syscall.bpf.o
make -C progs tracer_l6_sched.bpf.o && make -C progs tracer_l7_uprobe.bpf.o
make -C progs all && ls -lh progs/*.bpf.o progs/tracer_modular_combined.bpf.o progs/*.skel.h
```

---

## 7. 1줄 의도적 파괴 실험 4종과 자가 점검

코드를 다 친 뒤 원리를 체화하려면 핵심 안전 가드를 의도적으로 1줄씩 빼 보고 컴파일러, 리눅스 커널 검증기, 단위 테스트가 정확히 어느 지점에서 실패를 잡아내는지 직접 관찰한 다음 원복해야 합니다. 아래 4가지 실험은 `progs/`에서 가장 자주 실수하는 패킷 경계 증명, `320 B` 스택 한도, 정상 종료 드롭 필터, `M:N` 분할 송신 카운터 불변식을 손끝으로 검증하게 해 줍니다. 실험을 마친 뒤에는 반드시 변경한 1줄을 되돌리고 `make -C progs all`과 `sudo ./test_progs all`, `tests/test_phase1_mn_and_stack.py` 통과를 다시 확인합니다.

| 실험 | 임시 파괴 위치 (1줄) | 기대되는 실패 신호 | 확인하는 커널 불변식 |
| :-: | :--- | :--- | :--- |
| **B7-1** | `progs/l2_parse_helpers.h`에서 `if (data + nh_off > data_end)` 경계 검사 1줄 주석 처리 | 실커널 `sudo ./test_progs all` 적재 시 BPF 검증기 `invalid access to packet` 거부 | XDP 직접 패킷 접근은 매 오프셋 전진마다 `data_end` 증명 필수 |
| **B7-2** | `progs/l5_send_helpers.h` `record_tcp_sendmsg_egress()` 내부 중괄호 스코프 제거 | `make -C progs tracer_l5_syscall.bpf.o` 또는 `ADV-TEST-03` `320 B` 스택 초과 경고 | BPF 스택 `512 B`(프로젝트 가드 `320 B`)와 지역 변수 수명 분리 |
| **B7-3** | `progs/l4_drop_helpers.h`에서 `SKB_DROP_REASON_QUEUE_PURGE` 분기 제거 | 정상 HTTP 연결 종료 시 `SKB Drops > 0` 오탐 발생 | 정상 TCP 소켓 정리 드롭을 네트워크 손실로 오판하지 않기 |
| **B7-4** | `progs/kray_async_meta.h`에서 `sreq->inflight_counted` 중복 차감 가드 제거 | `tests/test_phase1_mn_and_stack.py` `T1-06`(2-chunk 분할 `send()`) 실패 | 다중 청크 응답에서 `tid_inflight_map` 카운터 언더플로 차단 |

- **7장 자가 점검 질문**: (1) `kray_pkt_sample.h`가 `#include "kray_maps.h"`를 상단에 쓰지 않고 `kray_maps.h` 말미에서 꼬리 포함되는 이유는 무엇인가? (2) `kprobe__tcp_recvmsg`에서 Linux `5.14`와 `5.19+`의 `flags` 인자 레지스터가 어떻게 달라지는가? (3) `kray_always_on_handle`에서 64B 정렬 뷰(`kray_event_aligned_t`)가 필요한 이유는 무엇인가?

다음 [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부](08_build_static_daemon_and_uprobe.md)에서는 생성한 `tracer_kernel.skel.h`를 커널에 올리고 이중 링버퍼를 소비하는 `daemon/` 30개 Modern C17 파일과 `tests/native/` 5개 파일을 역추적·복원 검증합니다.
