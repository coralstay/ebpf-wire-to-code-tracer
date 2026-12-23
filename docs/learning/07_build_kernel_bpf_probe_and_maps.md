# [제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기

> 학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장) — 0단계 최소 실행 1훅 파이프부터 시작해 progs/ 아래 12개 커널 C·헤더 파일(5,033줄 · 54개 프로그램 · 24개 맵)과 progs/Makefile을 정확한 의존성 순서로 한 파일씩 직접 따라치고 빌드·검증하는 제작 가이드입니다.

**이전 장**: [[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기](08_build_static_daemon_and_uprobe.md)

---

## 1. 따라치기 설계도 (`Why · How · Verify · Limit`)

- **왜 이 순서로 따라치는가 (Why)**: `progs/` 12개 파일을 알파벳 순으로 열면 `BPF_LRU_HASH`, `TRACEPOINT_PROBE`, `struct kray_event_t`, `emit_kray_event`가 어디서 정의되었는지 몰라 막힙니다. 먼저 0단계에서 **표준 `libbpf` 최소 1훅 + 링버퍼**로 커널 파이프 원리를 체득한 뒤, 5개 공통 헤더 → 6개 계층 모듈 → 1개 합본 래퍼 순으로 따라쳐야 매 단계 컴파일이 통과합니다.
- **어떻게 구성되는가 (How)**: `vmlinux.h` → `kray_bpf_core_compat.h` → `kray_abi.h` → `kray_maps.h` → `kray_always_on.h` → `kray_common.h` → `tracer_l2..l7_*.bpf.c` → `tracer_kernel.c`.
- **무엇으로 확인하는가 (Verify)**: `clang -target bpf -mcpu=v3 -DKRAY_BPF_CORE -O2 -g -Wframe-larger-than=320 -Wall -Werror` 0경고 컴파일 + `bpftool gen object` + `bpftool gen skeleton` + `sudo ./test_progs all`.
- **적용 경계 (Limit)**: `progs/tracer_l4_tcp.bpf.c`의 `args->rx_sk`(업스트림 Linux 6.11+ 커밋 `c53795d48ee8` · RHEL 9.5+ 백포트)와 `progs/tracer_l5_syscall.bpf.c`의 `tcp_recvmsg` `PARM5`(<5.19) 조합으로 인해 비수정 원형은 `Rocky/RHEL 9.5–9.8 (5.14 백포트)` 기준입니다. `x86_64`나 다른 커널에서는 호스트 `/sys/kernel/btf/vmlinux`로 `vmlinux.h`를 새로 덤프해야 합니다.

---

## 2. 0단계 워밍업: 40줄짜리 최소 실행 커널 프로브 (표준 `libbpf` 문법)

`kray`의 커스텀 호환 매크로(`kray_bpf_core_compat.h`)를 보기 전에, 표준 `libbpf` 문법만으로 `vmlinux.h` 추출 → 링버퍼 1개 → 트레이스포인트 1개를 직접 컴파일해 원리를 잡습니다.

```bash
# 리눅스 호스트에서 실행 중인 커널 BTF를 단일 헤더로 추출
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/min_vmlinux.h
```

```c
/* /tmp/min_read_probe.bpf.c — 표준 libbpf CO-RE 최소 1훅 + 링버퍼 */
#include "min_vmlinux.h"
#include <bpf/bpf_helpers.h>

struct min_event_t {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} min_events SEC(".maps");

SEC("tp/syscalls/sys_enter_read")
int handle_enter_read(void *ctx)
{
    struct min_event_t *ev = bpf_ringbuf_reserve(&min_events, sizeof(*ev), 0);
    if (!ev)
        return 0;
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
clang -target bpf -mcpu=v3 -O2 -g -I/tmp -Wframe-larger-than=320 -Wall -Werror \
  -c /tmp/min_read_probe.bpf.c -o /tmp/min_read_probe.bpf.o
bpftool gen skeleton /tmp/min_read_probe.bpf.o > /tmp/min_read_probe.skel.h
rm -f /tmp/min_vmlinux.h /tmp/min_read_probe.bpf.c /tmp/min_read_probe.bpf.o /tmp/min_read_probe.skel.h
```

여기서 일부러 함수 안에 `char big[600];`을 넣어 `-Wframe-larger-than=320` 경고가 어떻게 막는지 직접 눈으로 확인해 두면, 아래 `zero_ctx_map`의 존재 이유가 바로 이해됩니다.

---

## 3. `progs/` 12개 파일 전체 따라치기 순서 (의존성 0충돌 위상 순서)

### A. 공통 기반 헤더 5개 (Step 1 ~ Step 5)

| 순서 | 파일 | 줄 수 | 핵심 내용과 따라칠 때 주의할 점 |
| :-: | :--- | :-: | :--- |
| **Step 1** | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) | 152 | `TRACEPOINT_PROBE`, `BPF_LRU_HASH`, `BPF_PERCPU_ARRAY`, `BPF_RINGBUF_OUTPUT` 매크로가 내부적으로 표준 `SEC(".maps")` + `__attribute__((weak))` 심볼(`__bpf_map_*`)을 생성합니다. 23종 `tp_args_*` 구조체와 31종 `SEC(...)` 전방 선언을 정의합니다. |
| **Step 2** | [`progs/kray_abi.h`](../../progs/kray_abi.h) | 400 | 3가지 빌드 모드(`KRAY_BPF_CORE`, `KRAY_USER_SIM`, `KRAY_USER_DAEMON`)의 공통 진입점. [`kray_runtime_cfg_t`](../../progs/kray_abi.h#L163), [`kray_event_t`](../../progs/kray_abi.h#L172), [`flow_key_t`](../../progs/kray_abi.h#L222), [`tid_ctx_t`](../../progs/kray_abi.h#L270), [`handoff_ring_t`](../../progs/kray_abi.h#L345) 구조체를 선언합니다. |
| **Step 3** | [`progs/kray_maps.h`](../../progs/kray_maps.h) | 311 | `24`개 BPF 맵 정본과 공용 인라인 헬퍼([`kprobe_enter_guard`](../../progs/kray_maps.h#L49), [`get_target_port`](../../progs/kray_maps.h#L303), [`populate_sock_flow_key`](../../progs/kray_maps.h#L351), [`record_sock_req`](../../progs/kray_maps.h#L396), [`publish_handoff_slot_ex`](../../progs/kray_maps.h#L415), [`claim_handoff_slot`](../../progs/kray_maps.h#L475)). 수백 바이트 구조체는 스택에 만들지 않고 `zero_ctx_map`/`zero_ring_map` per-CPU 템플릿으로 초기화합니다. |
| **Step 4** | [`progs/kray_always_on.h`](../../progs/kray_always_on.h) | 435 | [`kray_log2_u64`](../../progs/kray_always_on.h#L18), [`kray_latency_bucket`](../../progs/kray_always_on.h#L30), [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41), [`kray_ringbuf_emit_raw`](../../progs/kray_always_on.h#L122), [`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L139), [`kray_always_on_handle`](../../progs/kray_always_on.h#L344), [`emit_kray_event`](../../progs/kray_always_on.h#L394). `KRAY_NOINLINE`와 전역 약결합(weak) BPF 서브프로그램으로 분리해 각 호출자 스택을 320B 이내로 억제하고 커널 검증기가 1회만 검증하도록 유지합니다. |
| **Step 5** | [`progs/kray_common.h`](../../progs/kray_common.h) | 35 | Step 2~4를 한 번에 포함하는 우산 헤더. Step 5까지 치면 이후 6개 계층 모듈을 각각 독립 `.bpf.o`로 컴파일할 수 있습니다. |

### B. 6개 계층 마이크로 모듈 + 합본 래퍼 + 빌드 파일 (Step 6 ~ Step 12)

| 순서 | 파일 | 훅 수 | 따라치며 집중할 핵심 함수·불변식 |
| :-: | :--- | :-: | :--- |
| **Step 6** | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | 4 | [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L334)의 매 단계 `(void *)(hdr + 1) > data_end` 경계 증명, VLAN 2단 언롤링, [`record_l2_ingress_flow`](../../progs/tracer_l2_xdp.bpf.c#L137)의 0바이트 제어 패킷 `req_id=0x0` 분리, [`netif_receive_skb`](../../progs/tracer_l2_xdp.bpf.c#L486) · [`net_dev_xmit`](../../progs/tracer_l2_xdp.bpf.c#L570) 송신 완료 |
| **Step 7** | [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | 6 | [`kprobe__ip_rcv`](../../progs/tracer_l3_ip.bpf.c#L78)의 `L2->L3` 지연 계산, [`kprobe__ip_output`](../../progs/tracer_l3_ip.bpf.c#L362)의 `skb_egress_map[(u64)skb]` 바인딩, `ipv6_rcv`/`ip6_output`/`icmp_rcv`/`arp_rcv` |
| **Step 8** | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | 14 | [`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L88), `inet_sock_set_state`, `tcp_retransmit_skb`, [`is_benign_skb_drop_reason`](../../progs/tracer_l4_tcp.bpf.c#L534) CO-RE `QUEUE_PURGE` 가드, [`kprobe____tcp_transmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L595), UDP/AF_UNIX 훅 |
| **Step 9** | [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | 21 | **전체 프로젝트의 심장**: [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13)와 [`kprobe__tcp_recvmsg`](../../progs/tracer_l5_syscall.bpf.c#L186)에서 SoftIRQ `ingress_flow_map`을 `active_ctx_map[tid]`·`sock_req_map[sk]`로 인계하며 `dwell_ns` 계산. [`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L526)의 `L7 App Processing Gap`, [`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L369), `skb_copy_datagram_*`, `epoll_*`, `block_rq_*` |
| **Step 10** | [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | 6 | [`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L48) 대기 및 64슬롯 링 게시/수거, `sched_process_fork`, [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L157)의 데몬 자기 깨움(`kray-dae`/`tracer_d`) 제외, [`sched_switch`](../../progs/tracer_l6_sched.bpf.c#L341)의 `runqlat` 및 `acc_off_cpu_ns` 누적 |
| **Step 11** | [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | 3 | [`trace_uprobe_entry`](../../progs/tracer_l7_uprobe.bpf.c#L114)의 16단계 그림자 스택(Per-TID `active_ctx_map` 내부) 푸시, [`handle_uprobe_return_common`](../../progs/tracer_l7_uprobe.bpf.c#L236)의 쿠키 매칭 팝과 `wall_dur - off_cpu_delta` 순수 `On-CPU` 계산 |
| **Step 12** | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) + [`progs/Makefile`](../../progs/Makefile) | 합본 | 6개 `.bpf.c`를 단일 번역 단위로 묶는 래퍼(`KRAY_USER_SIM` 시뮬레이터 공유). `progs/Makefile`은 `ifeq ($(ARCH),arm64)` 가드로 `aarch64` 참조 `vmlinux.h`를 보호하고 `x86`에서는 호스트 `/sys/kernel/btf/vmlinux` 덤프를 요구하며, 6개 `.bpf.o` 컴파일 → `bpftool gen object` 링크 → `bpftool gen skeleton` 생성 규칙을 정의합니다(루트 [`Makefile`](../../Makefile)과 함께 작성). |

---

## 4. 단계별 빌드·검증 명령 (Verify)

```bash
# 리눅스 호스트에서 6개 모듈 컴파일 -> 단일 오브젝트 링크 -> C 스켈레톤 생성 (7장 완료 직후 독립 실행 가능)
make -C progs clean
make -C progs all
ls -lh progs/*.bpf.o progs/tracer_modular_combined.bpf.o progs/*.skel.h

# 기존 저장소 체크아웃 또는 8~9장(daemon_hist.h · tests/native/ · tests/) 완료 후 macOS/Linux 무캐시 C 시뮬레이터 검증:
make clean && make sim-lib
PYTHONDONTWRITEBYTECODE=1 python3 -B tests/test_failure_conditions.py
```

다음 [[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기](08_build_static_daemon_and_uprobe.md)에서는 방금 생성한 `tracer_kernel.skel.h`를 커널에 올리고 이벤트를 소비하는 `daemon/` 7개 파일 전체를 따라칩니다.
