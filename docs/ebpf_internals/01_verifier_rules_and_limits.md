# eBPF 검증기(Verifier) 규칙, 안전성 불변식 및 리소스 상한

> **대상 커널 소스**: `kernel/bpf/verifier.c`, `include/linux/filter.h` (`MAX_BPF_STACK = 512`)  
> **`kray v2.0.4` 컴파일 게이트**: `-Wframe-larger-than=320 -Wall -Werror` 0경고, Rocky Linux 9.8 가상 머신 `ebpf-wire-to-code-tracer` (`5.14.0-687.10.1.el9_8.0.1.aarch64` 백포트 커널) 실커널 검증기 통과 *(주의: `tracepoint/skb/kfree_skb`의 `args->rx_sk`는 업스트림 `Linux 6.11+` 도입 및 RHEL 9.5+ 백포트 필드이며 `kprobe__tcp_recvmsg`의 `PT_REGS_PARM5`는 업스트림 `<5.19` 시그니처이므로, 비수정 원형은 RHEL/Rocky 9.5–9.8 `5.14` 백포트 기준입니다. 바닐라 Linux `5.8`~`6.10`은 `rx_sk` 부재로 적재 실패하며 바닐라 `6.11+`에는 `PARM5` CO-RE 가드가 필요하고, Ubuntu는 로컬 가상 머신 미보유로 미검증)*.

---

## 1. 정적 경로 시뮬레이션 (DAG 검증)

eBPF 검증기는 프로그램을 실행하지 않고 모든 분기 경로에서 레지스터(`R0`~`R10`)의 타입·값 범위·메모리 경계를 정적 시뮬레이션합니다. 하나의 분기라도 미검증 패킷 접근, 비유계 루프, 또는 512바이트 스택 초과가 있으면 커널 적재를 거부합니다.

---

## 2. `kray`가 강제하는 4대 검증기 안전 규칙

1. **명시적 패킷 경계 증명 (`data + offset > data_end`)**:
   - [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c#L136)에서 Ethernet · VLAN(`802.1Q`/`802.1ad`) · IP · TCP/UDP 헤더를 읽을 때마다 포인터 이동 직후 `(void *)(hdr + 1) > data_end` 검사로 경계를 증명합니다.
2. **고정 상한 유계 루프**:
   - IPv6 확장 헤더 탐색([`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c))과 64슬롯 핸드오프 링 스캔([`progs/kray_maps.h`](../../progs/kray_maps.h))은 모두 컴파일 타임 상수 상한을 둡니다.
3. **512바이트(빌드 강제 `320`바이트) 스택 한도 회피**:
   - `struct tid_ctx_t`, `struct handoff_ring_t`, `struct kray_req_exemplar_t` 같은 대형 구조체는 스택에 선언하지 않고 [`zero_ctx_map`](../../progs/kray_maps.h#L23), `zero_ring_map`, `zero_exemplar_map` (`BPF_PERCPU_ARRAY`)에서 0-초기화 템플릿을 조회해 사용합니다.
4. **BTF & CO-RE 재배치**:
   - 빌드 시 `clang -target bpf -g`가 리로케이션을 기록하고, 실행 시 `libbpf`가 대상 커널의 `/sys/kernel/btf/vmlinux`를 읽어 구조체 필드 오프셋 및 `SKB_DROP_REASON_QUEUE_PURGE` 같은 enum 값을 자동 재배치합니다([`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h)).

---

## 3. eBPF 검증기 · 바이트코드 · BTF 직접 확인 명령어 (Linux 타깃)

> 아래 명령어는 **Rocky Linux 9.8 (`aarch64`) 타깃 커널** 기준이며 로컬 macOS 호스트에서는 미검증입니다.

```bash
# 1. 컴파일된 BPF 목적 파일(.bpf.o)의 BPF 명령어 · 소스 줄 · 스택 프레임 크기 확인
llvm-objdump -S --no-show-raw-insn progs/tracer_l2_xdp.bpf.o | head -n 60

# 2. 커널에 적재된 BPF 프로그램 목록 및 검증기 통과 후 변환된 명령어(xlated) 덤프
sudo bpftool prog list
sudo bpftool prog dump xlated id <PROG_ID> linum

# 3. 실행 커널의 vmlinux BTF에서 CO-RE 재배치 대상 구조체·enum 레이아웃 확인
bpftool btf dump file /sys/kernel/btf/vmlinux format c | grep -A 25 "struct sk_buff {"
bpftool btf dump file /sys/kernel/btf/vmlinux format c | grep -A 20 "enum skb_drop_reason"
```
