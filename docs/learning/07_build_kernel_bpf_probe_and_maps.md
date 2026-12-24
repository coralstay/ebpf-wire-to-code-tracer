# [제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 전체 따라치기

> 학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장) — 0단계 최소 실행 1훅 파이프부터 시작해 패킷의 커널 물리 경로(L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress)와 #include 의존성 위상 순서에 맞춰 모든 파일이 379줄 이하인 Modern C17(-std=gnu17) 전방 선언 커널 모듈 29개(6,483줄 · 54개 프로그램 · 28개 맵)와 progs/Makefile을 따라치고 빌드합니다.

**이전 장**: [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 따라치기](08_build_static_daemon_and_uprobe.md)

---

## 1. Modern C17 전방 선언과 29개 소형 고응집 모듈의 설계 원칙

`progs/`의 모든 커널 소스는 `ISO/IEC 9899:2018 (-std=gnu17)` 기준으로 파일당 `400`줄 이하(`최대 379줄`), 함수당 확장 순환 복잡도 `<= 18` 상한(`FF-10`)을 지키는 29개 소형 모듈로 분해되어 있습니다. 각 파일은 맨 위에 `static` 전방 선언(Forward Declarations)을 모으고 핵심 훅 진입점(`SEC("xdp")`, `kprobe__*`, `TRACEPOINT_PROBE`)을 먼저 배치한 뒤 세부 `static __always_inline` 헬퍼를 아래에 두는 탑다운 읽기 순서를 따릅니다. 공통 바닥 헤더 10개를 먼저 쌓은 뒤 `L2 -> L7` 헬퍼와 훅 모듈 18개 순서로 작성하면 매 단계 `-std=gnu17 -Wframe-larger-than=320 -Wall -Werror` 빌드가 통과합니다.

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

## 3. 패킷이 밟을 바닥 깔기 — 공통 기반 헤더 10개 (`Step 1` ~ `Step 10`)

6개 계층 모듈이 공통으로 의존하는 바닥 헤더 10개는 역할별로 잘게 분리되어 각각 `35`~`379`줄에 불과합니다. `kray_bpf_core_compat.h`로 호환 매크로와 `BPF_STACK_TRACE`를 세운 뒤 `kray_abi_always_on.h`와 `kray_abi.h`에서 16B 설정·64B 이벤트·200B 패킷·32B 비동기 메타와 `_Static_assert` 크기 검증을 확정합니다. 이어 `kray_pkt_sample.h`·`kray_sock_handoff.h`·`kray_async_meta.h`·`kray_maps.h`로 이중 링버퍼(`events` 4MiB + `pkt_events` 1MiB) 포함 `28`개 맵과 `M:N`·꼬리 스택 헬퍼를 구성하고, `kray_always_on_backfill.h`·`kray_always_on.h`·`kray_common.h`로 상시 집계를 완결합니다.

| 순서 | 파일 | 줄 수 | 핵심 심볼과 따라칠 때 확인할 불변식 |
| :-: | :--- | :-: | :--- |
| **Step 1** | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) | 188 | `TRACEPOINT_PROBE`, `BPF_LRU_HASH`, `BPF_STACK_TRACE`, `block_rq_completion/complete` CO-RE 분기 |
| **Step 2** | [`progs/kray_abi_always_on.h`](../../progs/kray_abi_always_on.h) | 112 | Always-On `32`버킷 히스토그램, `tid_inflight_t`(32B), `kray_async_meta_t`(32B), `KRAY_SOCK_REQ_TTL_NS`(60초) |
| **Step 3** | [`progs/kray_abi.h`](../../progs/kray_abi.h) | 379 | [`kray_runtime_cfg_t`](../../progs/kray_abi.h#L173), [`kray_event_t`](../../progs/kray_abi.h#L182), [`kray_pkt_sample_t`](../../progs/kray_abi.h#L202), [`sock_req_state_t`](../../progs/kray_abi.h#L323)(`inflight_counted`) |
| **Step 4** | [`progs/kray_pkt_sample.h`](../../progs/kray_pkt_sample.h) | 264 | [`emit_kray_pkt_sample_xdp`](../../progs/kray_pkt_sample.h#L17), [`emit_kray_pkt_sample_skb`](../../progs/kray_pkt_sample.h#L20) 전용 `pkt_events` 200B 패킷 캡처 헬퍼 |
| **Step 5** | [`progs/kray_sock_handoff.h`](../../progs/kray_sock_handoff.h) | 319 | [`populate_sock_flow_key`](../../progs/kray_sock_handoff.h#L26), [`record_sock_req`](../../progs/kray_sock_handoff.h#L28), [`publish_handoff_slot_ex`](../../progs/kray_sock_handoff.h#L31), [`claim_handoff_slot`](../../progs/kray_sock_handoff.h#L35) |
| **Step 6** | [`progs/kray_async_meta.h`](../../progs/kray_async_meta.h) | 266 | [`kray_async_track_recv`](../../progs/kray_async_meta.h#L19), [`kray_async_track_send_complete`](../../progs/kray_async_meta.h#L20), [`kray_async_track_close`](../../progs/kray_async_meta.h#L22), [`kray_maybe_capture_user_stack`](../../progs/kray_async_meta.h#L23) |
| **Step 7** | [`progs/kray_maps.h`](../../progs/kray_maps.h) | 123 | `28`개 BPF 맵 선언(`events` 4MiB + `pkt_events` 1MiB 이중 링버퍼·`tid_inflight_map`·`req_async_meta_map`·`user_stack_map`), [`kprobe_enter_guard`](../../progs/kray_maps.h#L61) |
| **Step 8** | [`progs/kray_always_on_backfill.h`](../../progs/kray_always_on_backfill.h) | 254 | [`kray_log2_u64`](../../progs/kray_always_on_backfill.h#L65), [`kray_latency_bucket`](../../progs/kray_always_on_backfill.h#L64), [`kray_emit_backfill_stage`](../../progs/kray_always_on_backfill.h#L61) |
| **Step 9** | [`progs/kray_always_on.h`](../../progs/kray_always_on.h) | 243 | [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L101), [`kray_ringbuf_emit_raw`](../../progs/kray_always_on.h#L231), [`kray_always_on_handle`](../../progs/kray_always_on.h#L21), [`emit_kray_event`](../../progs/kray_always_on.h#L42) |
| **Step 10** | [`progs/kray_common.h`](../../progs/kray_common.h) | 35 | Step 2~9를 한 번에 포함하는 우산 헤더. Step 10 완료 후 6개 계층 모듈 독립 컴파일 가능 |

---

## 4. 수신 입구와 네트워크 경로 — `L2 XDP` 3파일과 `L3 IP` 2파일 (`Step 10` ~ `Step 14`)

공통 헤더가 준비되면 패킷이 네트워크 카드에 처음 닿는 순서 그대로 `L2` 3파일과 `L3` 2파일을 따라칩니다. `L2`는 흐름 필터링과 `req_id` 발급([`record_l2_ingress_flow`](../../progs/l2_flow_helpers.h#L41))을 담은 [`progs/l2_flow_helpers.h`](../../progs/l2_flow_helpers.h)(`220`줄), 2단 VLAN 언래핑과 경계 증명 파서 [`progs/l2_parse_helpers.h`](../../progs/l2_parse_helpers.h)(`253`줄), 그리고 4개 훅 진입점([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L21), [`net_dev_xmit`](../../progs/tracer_l2_xdp.bpf.c#L173))을 최상단에 배치한 [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c)(`210`줄)로 나뉩니다. 이어 `L3`는 [`progs/l3_helpers.h`](../../progs/l3_helpers.h)(`288`줄)와 6개 훅 진입점([`kprobe__ip_rcv`](../../progs/tracer_l3_ip.bpf.c#L21), [`kprobe__ip_output`](../../progs/tracer_l3_ip.bpf.c#L152))을 담은 [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c)(`317`줄)로 완성합니다.

---

## 5. 전송 계층과 프로세스 전환 심장 — `L4` 4파일과 `L5` 5파일 (`Step 15` ~ `Step 23`)

네트워크 계층 다음은 소켓과 서버 스레드 전환을 다루는 `L4` 4파일과 `L5` 5파일입니다. `L4`는 `l4_tcp_helpers.h`(`217`줄), [`is_benign_skb_drop_reason`](../../progs/l4_drop_helpers.h#L32)의 `l4_drop_helpers.h`(`204`줄), `AF_UNIX` `unix_sock->peer` 정규화의 `l4_udp_unix_helpers.h`(`335`줄), 14훅 진입점([`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L26), [`kprobe____tcp_transmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L235))의 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c)(`357`줄)으로 나눕니다. `L5`는 [`consume_tcp_recvmsg_ingress`](../../progs/l5_recv_helpers.h#L34)의 `l5_recv_helpers.h`·`l5_send_helpers.h`(`228`줄)·`l5_udp_recv_helpers.h`·`l5_io_epoll_helpers.h` 4헬퍼와 21훅 [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c)(`342`줄)로 완성합니다.

---

## 6. 스레드 인계, 함수 스택, 합본 빌드 — `L6`, `L7`, `Makefile` (`Step 24` ~ `Step 29`)

마지막 커널 단계는 워커 스레드 인계의 `L6` 2파일([`progs/l6_sched_helpers.h`](../../progs/l6_sched_helpers.h) `204`줄 -> [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) `174`줄 · `6`훅)과 그림자 스택의 `L7` 2파일([`progs/l7_uprobe_helpers.h`](../../progs/l7_uprobe_helpers.h) `254`줄 -> [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) `87`줄 · `3`훅)입니다. `L6`에서 [`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L20)·[`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L118)·[`sched_switch`](../../progs/tracer_l6_sched.bpf.c#L156)를, `L7`에서 [`trace_uprobe_entry`](../../progs/tracer_l7_uprobe.bpf.c#L19)와 [`handle_uprobe_return_common`](../../progs/l7_uprobe_helpers.h#L113)을 작성한 뒤, 합본 [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c)(`37`줄)과 `-std=gnu17` 자동 헤더 추적 규칙이 담긴 [`progs/Makefile`](../../progs/Makefile)(`66`줄)로 전체 링크와 스켈레톤 생성을 확인합니다.

```bash
# 리눅스 호스트: Modern C17 6개 마이크로 모듈 컴파일 -> 합본 링크 -> C 스켈레톤 생성
make -C progs clean && make -C progs all
ls -lh progs/*.bpf.o progs/tracer_modular_combined.bpf.o progs/*.skel.h
```

다음 [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 따라치기](08_build_static_daemon_and_uprobe.md)에서는 생성한 `tracer_kernel.skel.h`를 커널에 올리고 이중 링버퍼를 소비하는 `daemon/` 30개 Modern C17 파일과 `tests/native/` 5개 파일을 따라칩니다.
