# [제작하기 07] 패킷의 커널 경로대로 progs/ 12개 파일 전체 따라치기

> 학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장) — 0단계 최소 실행 1훅 파이프부터 시작해 패킷의 커널 물리 경로(L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress)와 헤더 의존성 위상 순서에 맞춰 progs/ 12개 C·헤더 파일(5,540줄 · 54개 프로그램 · 24개 맵)과 progs/Makefile을 직접 따라치고 빌드합니다.

**이전 장**: [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc C 데몬과 네이티브 하네스 따라치기](08_build_static_daemon_and_uprobe.md)

---

## 1. 커널 소스 12개 파일의 의존성 위상 순서와 순환 복잡도 설계 원칙

`progs/` 12개 파일을 알파벳 순으로 열면 커널 맵 매크로, `kray_event_t`, `emit_kray_event`의 선언 위치를 찾지 못해 컴파일 단계에서 막히기 쉽습니다. 따라서 공통 기반 헤더 5개를 바닥부터 쌓아 올린 뒤 패킷의 물리 흐름 순서 그대로 `L2 -> L3 -> L4 -> L5 -> L6 -> L7` 마이크로 모듈 6개와 합본 래퍼를 작성해야 매 단계 `-Wframe-larger-than=320 -Wall -Werror` 빌드가 통과합니다. 또한 모든 커널 함수는 확장 순환 복잡도 `<= 18` 상한(`FF-10`)을 만족하도록 경계 증명을 보존하는 `static __always_inline` 헬퍼로 분해되어 있어 한 함수씩 따라치기 쉽습니다.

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
clang -target bpf -mcpu=v3 -O2 -g -I/tmp -Wframe-larger-than=320 -Wall -Werror -c /tmp/min_read_probe.bpf.c -o /tmp/min_read_probe.bpf.o
bpftool gen skeleton /tmp/min_read_probe.bpf.o > /tmp/min_read_probe.skel.h
rm -f /tmp/min_vmlinux.h /tmp/min_read_probe.bpf.c /tmp/min_read_probe.bpf.o /tmp/min_read_probe.skel.h
```

---

## 3. 패킷이 밟을 바닥 깔기 — 공통 헤더 5개 (`Step 1` ~ `Step 5`)

6개 계층 모듈이 공통으로 의존하는 바닥 헤더 5개는 `kray_bpf_core_compat.h -> kray_abi.h -> kray_maps.h -> kray_always_on.h -> kray_common.h` 순서로 따라칩니다. `kray_abi.h`에서 16바이트 설정, 64바이트 이벤트, 200바이트 패킷 샘플(`kray_pkt_sample_t`) 정본을 확정한 뒤, `kray_maps.h`에서 `24`개 맵과 200바이트 패킷 캡처 헬퍼(`emit_kray_pkt_sample_*`)를 정의합니다. 이어 `kray_always_on.h`에서 64바이트 자연 정렬 뷰(`kray_event_aligned_t`)와 전역 약결합(`weak`) 서브프로그램 `kray_always_on_handle`을 작성해 Linux 5.14 검증기 1회 검증과 `320 B` 스택 한도를 함께 만족시킵니다.

| 순서 | 파일 | 줄 수 | 핵심 심볼과 따라칠 때 확인할 불변식 |
| :-: | :--- | :-: | :--- |
| **Step 1** | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) | 168 | `TRACEPOINT_PROBE`, `BPF_LRU_HASH`, `BPF_PERCPU_ARRAY`, `BPF_RINGBUF_OUTPUT` 매크로, 23종 `tp_args_*` 구조체 |
| **Step 2** | [`progs/kray_abi.h`](../../progs/kray_abi.h) | 432 | [`kray_runtime_cfg_t`](../../progs/kray_abi.h#L172), [`kray_event_t`](../../progs/kray_abi.h#L181), [`kray_pkt_sample_t`](../../progs/kray_abi.h#L201), [`flow_key_t`](../../progs/kray_abi.h#L222), [`tid_ctx_t`](../../progs/kray_abi.h#L270), [`handoff_ring_t`](../../progs/kray_abi.h#L345) |
| **Step 3** | [`progs/kray_maps.h`](../../progs/kray_maps.h) | 544 | `24`개 BPF 맵, [`kprobe_enter_guard`](../../progs/kray_maps.h#L49), [`emit_kray_pkt_sample_xdp`](../../progs/kray_maps.h#L101), [`emit_kray_pkt_sample_skb`](../../progs/kray_maps.h#L244), [`populate_sock_flow_key`](../../progs/kray_maps.h#L351), [`publish_handoff_slot_ex`](../../progs/kray_maps.h#L415), [`claim_handoff_slot`](../../progs/kray_maps.h#L475) |
| **Step 4** | [`progs/kray_always_on.h`](../../progs/kray_always_on.h) | 435 | [`kray_log2_u64`](../../progs/kray_always_on.h#L18), [`kray_latency_bucket`](../../progs/kray_always_on.h#L30), [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41), [`kray_ringbuf_emit_raw`](../../progs/kray_always_on.h#L122), [`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L139), [`kray_always_on_handle`](../../progs/kray_always_on.h#L344), [`emit_kray_event`](../../progs/kray_always_on.h#L394) |
| **Step 5** | [`progs/kray_common.h`](../../progs/kray_common.h) | 35 | Step 2~4를 한 번에 포함하는 우산 헤더. Step 5 완료 후 6개 계층 모듈 독립 컴파일 가능 |

---

## 4. 수신 입구와 네트워크 경로 — `L2 XDP`와 `L3 IP` (`Step 6` ~ `Step 7`)

공통 헤더가 준비되면 패킷이 네트워크 카드에 처음 닿는 순서 그대로 [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c)(`611`줄 · `4`훅)과 [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c)(`564`줄 · `6`훅)을 따라칩니다. `L2` 모듈의 [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L331)에서는 매 헤더 오프셋마다 `(void *)(hdr + 1) > data_end` 경계 증명과 2단 VLAN 언래핑, [`record_l2_ingress_flow`](../../progs/tracer_l2_xdp.bpf.c#L137)의 0바이트 제어 패킷 분리, `-P` 활성화 시 XDP 패킷 샘플링, 그리고 송신 끝점 [`net_dev_xmit`](../../progs/tracer_l2_xdp.bpf.c#L574)까지 구현합니다. 이어 `L3` 모듈에서 [`kprobe__ip_rcv`](../../progs/tracer_l3_ip.bpf.c#L78)의 `L2->L3` 지연과 [`kprobe__ip_output`](../../progs/tracer_l3_ip.bpf.c#L362)의 `skb_egress_map` 바인딩을 완성합니다.

---

## 5. 전송 계층과 프로세스 전환 심장 — `L4 TCP/UDP`와 `L5 시스콜` (`Step 8` ~ `Step 9`)

네트워크 계층 다음은 패킷이 소켓과 서버 스레드로 넘어가는 핵심 구간인 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c)(`1,093`줄 · `14`훅)과 [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c)(`949`줄 · `21`훅)입니다. `L4` 모듈에서는 [`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L88), `inet_sock_set_state`, `tcp_retransmit_skb`, 정상 종료를 거르는 [`is_benign_skb_drop_reason`](../../progs/tracer_l4_tcp.bpf.c#L534) CO-RE 가드, [`kprobe____tcp_transmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L595)와 UDP·`AF_UNIX` 훅을 작성합니다. `L5` 모듈에서는 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13)와 [`kprobe__tcp_recvmsg`](../../progs/tracer_l5_syscall.bpf.c#L186)로 `dwell_ns`와 `active_ctx_map` 인계를, [`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L526)로 `L7 App Gap`을, [`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L369)와 블록 입출력 훅으로 메모리·디스크 지연을 기록합니다.

---

## 6. 스레드 인계, 함수 스택, 합본 빌드 — `L6`, `L7`, `Makefile` (`Step 10` ~ `Step 12`)

마지막 커널 단계에서는 워커 스레드 인계와 스케줄러 지연을 다루는 [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c)(`359`줄 · `6`훅)과 함수 내부 `On-CPU`/`Off-CPU` 분리를 맡는 [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c)(`313`줄 · `3`훅)을 따라칩니다. `L6`에서는 [`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L48), 데몬 자기 깨움을 제외하는 [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L245), `runqlat`과 `acc_off_cpu_ns`를 누적하는 [`sched_switch`](../../progs/tracer_l6_sched.bpf.c#L341)를 작성하고, `L7`에서는 [`trace_uprobe_entry`](../../progs/tracer_l7_uprobe.bpf.c#L114)와 [`handle_uprobe_return_common`](../../progs/tracer_l7_uprobe.bpf.c#L236)의 16단계 그림자 스택을 구현합니다. 끝으로 합본 래퍼 [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c)(`37`줄)과 `ARCH=arm64` 가드가 들어간 [`progs/Makefile`](../../progs/Makefile)(`66`줄)을 작성해 6개 `.bpf.o` 링크와 `.skel.h` 생성을 확인합니다.

```bash
# 리눅스 호스트: 6개 마이크로 모듈 컴파일 -> 합본 링크 -> C 스켈레톤 생성
make -C progs clean && make -C progs all
ls -lh progs/*.bpf.o progs/tracer_modular_combined.bpf.o progs/*.skel.h
```

다음 [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc C 데몬과 네이티브 하네스 따라치기](08_build_static_daemon_and_uprobe.md)에서는 생성한 `tracer_kernel.skel.h`를 커널에 올리고 링버퍼를 소비하는 `daemon/` 7개 파일과 `tests/native/` 5개 파일을 따라칩니다.
