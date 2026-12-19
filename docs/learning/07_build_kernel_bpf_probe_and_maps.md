# [제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기

> **학습 단계**: **Stage 3 · 제작하기 (1/3장 · 전체 7/9장)** — 이제 도구를 쓰는 사용자를 넘어, `kray`의 커널 평면(`progs/`) 설계 패턴 그대로 **64바이트 바이너리 인터페이스, 스택 한도(`320`B) 회피 맵, 실행 문맥 인계 사슬, `Compile Once - Run Everywhere (CO-RE)` 재배치 커널 프로브**를 직접 작성하고 `clang -target bpf` 및 `bpftool gen skeleton`으로 빌드·검증하는 제작 가이드입니다.
>
> **이전 장**: [[사용하기 06] 100대 검증 랩 전수 실행, 6단계 비모의 종단 간 (End-to-End) 게이트, 7계층 셀프테스트 및 서비스 수준 협약 벤치마크](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기](08_build_static_daemon_and_uprobe.md)

> **Stage 3 제작 실습 전제 조건**: 이 장과 `08`·`09`장의 빌드·검증 명령은 소스 저장소를 클론(`git clone`)한 뒤 `kray sync`로 가상 머신 `ebpf-wire-to-code-tracer`의 `~/ebpf-wire-to-code-tracer` 디렉터리에 소스를 동기화한 상태에서 실행합니다.

---

## 1. 제작 설계도 (`Why · How · Verify · Limit`)

- **왜 이렇게 설계하는가 (Why)**: 커널 버전마다 `struct sk_buff`·`struct sock` 오프셋이 다르고, 검증기(Verifier)는 `512`바이트 스택 초과나 경계 미증명 패킷 접근을 적재 즉시 거부합니다.
- **어떻게 구성하는가 (How)**: `vmlinux.h`(커널 `BPF Type Format, BTF` 덤프) → [`progs/kray_abi.h`](../../progs/kray_abi.h) (64바이트 이벤트/맵 키 규격) → [`progs/kray_maps.h`](../../progs/kray_maps.h) (`24`개 맵 단일 정본) → `progs/tracer_l2..l7_*.bpf.c` (계층별 6개 마이크로 모듈) → `bpftool gen object` + `bpftool gen skeleton`.
- **무엇으로 확인하는가 (Verify)**: `clang -target bpf -mcpu=v3 -Wframe-larger-than=320 -Wall -Werror` 0경고 컴파일 + `sudo ./test_progs all` `7/7 PASSED`.
- **경계 (Limit)**: 컴파일된 `.bpf.o`가 대상 커널에서 CO-RE 재배치되려면 대상 커널에 `/sys/kernel/btf/vmlinux`가 있어야 합니다. 또한 현행 `kfree_skb` 훅은 `args->rx_sk`를 직접 참조하므로 백포트가 없는 바닐라 `Linux 5.8~6.10` 커널에서는 적재가 실패하며, `active_ctx_map[tid]`/`sock_req_map[sk]` 설계상 `M:N` 사용자 공간 다중화와 HTTP/2 다중 스트림 인터리빙은 아직 미지원(`ADR-02 Proposed`)입니다.

---

## Step 1. 실행 중 리눅스 커널에서 `vmlinux.h` 추출하기

리눅스 가상 머신 **`ebpf-wire-to-code-tracer`** 에서 커널 헤더 패키지 대신 BTF 단일 헤더(`vmlinux.h`)를 생성합니다([Makefile BTF 생성 규칙](../../Makefile#L63-L75)):

```bash
ssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/my_vmlinux.h && ls -lh /tmp/my_vmlinux.h && rm -f /tmp/my_vmlinux.h'
```

---

## Step 2. 커널 ↔ 사용자 공간 64바이트 고정 ABI (`progs/kray_abi.h`) 설계 규칙

1. **암묵적 패딩 제거**: 모든 필드를 `8B → 4B → 2B → 1B` 순서(또는 명시적 패딩)로 정렬해 `C` 구조체와 Python `ctypes.Structure`([`kray/abi/events.py`](../../kray/abi/events.py))가 정확히 `64`바이트로 1:1 일치하게 만듭니다.
2. **스택 320바이트 방어 규칙**: [`struct tid_ctx_t`](../../progs/kray_abi.h#L239) 나 [`struct handoff_ring_t`](../../progs/kray_abi.h#L313)처럼 수백 바이트에 이르는 구조체는 절대로 BPF 함수 지역 변수로 초기화하지 말고, 0으로 채워진 `BPF_PERCPU_ARRAY` 템플릿([`zero_ctx_map`](../../progs/kray_maps.h#L23))을 조회해 `bpf_map_update_elem()`에 넘깁니다.

```c
/* progs/tracer_l5_syscall.bpf.c 패턴: BPF 512B(강제 320B) 스택을 쓰지 않는 안전한 맵 초기화 */
u32 zero_key = 0;
struct tid_ctx_t *zero_ctx = zero_ctx_map.lookup(&zero_key);
if (!zero_ctx)
    return 0;
active_ctx_map.update(&tid, zero_ctx);
```

---

## Step 3. SoftIRQ → 프로세스 문맥 인계와 CO-RE 열거형 가드 작성

1. **패킷 경계 증명 (`L2 XDP`)**: [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136)에서 Ethernet·VLAN·IPv4/IPv6·TCP 헤더를 한 단계 읽을 때마다 반드시 `(void *)(hdr + 1) > data_end`를 검사해 검증기 증명을 통과합니다.
2. **SoftIRQ → 프로세스 인계 (`L4` → `L5`)**: SoftIRQ에서 `ingress_flow_map[flow_key]`에 `{ req_id, tcp_rcv_ts }`를 저장하고, 프로세스 문맥의 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13-L71)가 4-튜플로 이를 꺼내 `dwell_ns = now - tcp_rcv_ts`를 계산한 뒤 `active_ctx_map[tid]`와 `sock_req_map[(u64)sk]`에 바인딩합니다.
3. **커널 버전 독립적 `QUEUE_PURGE` 드롭 필터 (`CO-RE`)**: RHEL 9(`5.14` 백포트)와 업스트림 `Linux 6.11+`에서 `SKB_DROP_REASON_QUEUE_PURGE` 열거형 숫자 값이 달라질 수 있으므로 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L641-L664)처럼 무시 접미사(`___kray`) CO-RE 열거형과 `is_benign_skb_drop_reason()`으로 런타임 해석합니다:

```c
/* progs/tracer_l4_tcp.bpf.c#L641-L664 실제 CO-RE 패턴 */
enum skb_drop_reason___kray {
    SKB_DROP_REASON_QUEUE_PURGE___kray = 97,
};

static __always_inline bool is_benign_skb_drop_reason(int reason)
{
    if (reason <= 2)
        return true;
    if (bpf_core_enum_value_exists(enum skb_drop_reason___kray, SKB_DROP_REASON_QUEUE_PURGE___kray)) {
        if ((u64)reason == bpf_core_enum_value(enum skb_drop_reason___kray, SKB_DROP_REASON_QUEUE_PURGE___kray))
            return true;
    }
    return false;
}
```

---

## Step 4. 6개 마이크로 모듈 컴파일 · 단일 오브젝트 링크 · 스켈레톤 생성 실습

실제 `ebpf-wire-to-code-tracer` 가상 머신에서 `-Wframe-larger-than=320 -Wall -Werror` 엄격 규칙으로 6개 `.bpf.c`를 컴파일하고 통합 `tracer_kernel_bpf.o` 및 `tracer_kernel.skel.h`를 생성해 확인합니다:

```bash
ssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && rm -f tracer_kernel_bpf.o tracer_kernel.skel.h && make -C progs clean && make bpf skeleton && ls -lh progs/*.bpf.o tracer_kernel_bpf.o tracer_kernel.skel.h'
```

### 정상 기대 출력 판정
- `clang -target bpf -mcpu=v3 -D__TARGET_ARCH_arm64 -DKRAY_BPF_CORE -O2 -g ... -Wframe-larger-than=320 -Wall -Werror` 0경고 통과.
- `progs/tracer_l2_xdp.bpf.o` ~ `progs/tracer_l7_uprobe.bpf.o` 6개 오브젝트, 통합 `tracer_kernel_bpf.o`, 생성된 C 스켈레톤 `tracer_kernel.skel.h`가 오류 없이 생성됩니다.

다음 [[제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기](08_build_static_daemon_and_uprobe.md)에서는 이 스켈레톤을 로드해 링버퍼 이벤트를 소비하는 정적 C 데몬을 직접 제작·빌드합니다.
