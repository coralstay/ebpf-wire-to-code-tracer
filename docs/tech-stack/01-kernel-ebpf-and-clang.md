---
title: ebpf-wire-to-code-tracer 기술 스택 — 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층
description: 'Linux eBPF 검증기(RFC 9669), libbpf CO-RE/BTF, BPF Ring Buffer·Per-CPU 히스토그램, XDP·네트워크 스택(L2~L4), Tracepoint/Kprobe/Uprobe/Stack Trace, LLVM Clang BPF 백엔드와 bpftool 계층'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층 영역의 기술 근거·코드·공식 문서 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 실행으로 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층

> 상위 허브: [ebpf-wire-to-code-tracer 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

Linux eBPF 검증기(RFC 9669), libbpf CO-RE/BTF, BPF Ring Buffer·Per-CPU 히스토그램, XDP·네트워크 스택(L2~L4), Tracepoint/Kprobe/Uprobe/Stack Trace, LLVM Clang BPF 백엔드와 bpftool 계층

---

## Linux eBPF & Verifier (IETF RFC 9669) (`Linux 5.14+ (Rocky Linux 9.8) · RFC 9669`)

- **분류**: 커널 가상 머신 · 안전성 검증
- **역할**: 6개 커널 마이크로 모듈 54개 프로그램을 정적 경계 증명(512B 스택·유계 루프) 통과 상태로 커널 공간에 안전 적재
- **공식 문서 루트**: [https://docs.kernel.org/bpf/verifier.html](https://docs.kernel.org/bpf/verifier.html)
- **오픈소스 · 표준 저장소**: [https://github.com/torvalds/linux](https://github.com/torvalds/linux) (`457f44363a88`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`progs/kray_abi.h`](../../progs/kray_abi.h) | 64B 정본 kray_event_t 바이너리 인터페이스 정의 |
| [`progs/kray_always_on.h`](../../progs/kray_always_on.h) | 상시 관측 7x32 log2 히스토그램 및 꼬리 임계치 억제 로직 |
| [`docs/ebpf_internals/01_verifier_rules_and_limits.md`](../../docs/ebpf_internals/01_verifier_rules_and_limits.md) | 검증기 320B 스택·유계 루프·BTF/CO-RE 규칙 정리 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Linux Kernel eBPF Verifier | [링크](https://docs.kernel.org/bpf/verifier.html) | DAG/CFG 정적 분석으로 포인터 경계·스택 상한·무한 루프를 적재 전 증명 |
| IETF RFC 9669: BPF ISA | [링크](https://datatracker.ietf.org/doc/html/rfc9669) | 64비트 레지스터·ALU64/ALU32 명령어 집합과 호출 규약 표준 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| torvalds/linux commit 457f44363a88 (BPF Ring Buffer) | [참조](https://github.com/torvalds/linux/commit/457f44363a88) | Linux 5.8 BPF_MAP_TYPE_RINGBUF 도입 커밋 |

---

## libbpf & BPF CO-RE (BTF) (`libbpf 1.x · CO-RE vmlinux.h`)

- **분류**: 커널 이식성 · 스켈레톤 로더
- **역할**: BTF 타입 정보와 Clang 재배치 기록으로 컴파일 1회 바이너리를 타깃 커널 구조체 오프셋에 자동 재배치
- **공식 문서 루트**: [https://docs.kernel.org/bpf/libbpf/libbpf_overview.html](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html)
- **오픈소스 · 표준 저장소**: [https://github.com/libbpf/libbpf](https://github.com/libbpf/libbpf) (`v1.5.0`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`progs/Makefile`](../../progs/Makefile) | BPF CO-RE 오브젝트(.bpf.o) 및 스켈레톤 헤더 빌드 규칙 |
| [`daemon/daemon_attach.c`](../../daemon/daemon_attach.c) | libbpf 스켈레톤 적재·autoload 프루닝·훅 부착 생명주기 관리 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| libbpf Overview & CO-RE | [링크](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) | 컴파일 시점 BTF 오프셋 기록을 로드 시점 타깃 커널 BTF로 재배치 |
| BPF Type Format (BTF) | [링크](https://docs.kernel.org/bpf/btf.html) | /sys/kernel/btf/vmlinux 메타데이터로 커널 구조체 레이아웃 인코딩 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| libbpf/libbpf v1.5.0 릴리스 태그 | [참조](https://github.com/libbpf/libbpf/releases/tag/v1.5.0) | CO-RE 로더 및 정적 libbpf.a 기준선 |

---

## BPF Ring Buffer & Per-CPU Maps (`28 Maps · events 4MiB + pkt_events 1MiB`)

- **분류**: 커널-사용자 무복사 통신 · 집계
- **역할**: 이중 링버퍼(events·pkt_events)와 무잠금 Per-CPU 배열 맵으로 고속 요청 0B 억제 및 8,000 RPS 드롭 0 달성
- **공식 문서 루트**: [https://docs.kernel.org/bpf/ringbuf.html](https://docs.kernel.org/bpf/ringbuf.html)
- **오픈소스 · 표준 저장소**: [https://github.com/torvalds/linux](https://github.com/torvalds/linux) (`457f44363a88`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`progs/kray_abi_always_on.h`](../../progs/kray_abi_always_on.h) | 7계층 x 32버킷 log2 히스토그램 및 슬롯 구조 정의 |
| [`progs/kray_always_on_backfill.h`](../../progs/kray_always_on_backfill.h) | 임계치 초과 꼬리 이상치 역추적 전송 로직 |
| [`docs/ebpf_internals/02_ringbuf_and_concurrency.md`](../../docs/ebpf_internals/02_ringbuf_and_concurrency.md) | 링버퍼 메모리 배리어(AArch64 dmb ishld)와 동시성 계약 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| BPF Ring Buffer | [링크](https://docs.kernel.org/bpf/ringbuf.html) | 다중 CPU 생산자-단일 소비자 공유 링으로 이벤트 시간순 보존과 메모리 절감 |
| BPF_MAP_TYPE_ARRAY & PERCPU_ARRAY | [링크](https://docs.kernel.org/bpf/map_array.html) | CPU별 독립 슬롯으로 원자 락 경합 없이 히스토그램 누적 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| torvalds/linux commit 457f44363a88 | [참조](https://github.com/torvalds/linux/commit/457f44363a88) | BPF_MAP_TYPE_RINGBUF 커널 원천 커밋 |

---

## XDP & Linux Networking Stack (L2~L4) (`L2 XDP · sk_buff · kfree_skb_reason`)

- **분류**: 커널 네트워크 계측
- **역할**: L2 NIC 수신(XDP)에서 4-튜플 req_id를 채번하고 IP/TCP 드롭 사유·재전송·소켓 수신 버퍼 체류 지연을 추적
- **공식 문서 루트**: [https://docs.kernel.org/networking/af_xdp.html](https://docs.kernel.org/networking/af_xdp.html)
- **오픈소스 · 표준 저장소**: [https://github.com/torvalds/linux](https://github.com/torvalds/linux) (`c504e5c2f964`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`docs/kernel_architecture/01_skb_lifecycle_and_memory.md`](../../docs/kernel_architecture/01_skb_lifecycle_and_memory.md) | sk_buff 선형·비선형 메모리 및 QUEUE_PURGE 필터 설계 |
| [`docs/kernel_architecture/02_tcp_call_graph_and_execution.md`](../../docs/kernel_architecture/02_tcp_call_graph_and_execution.md) | TCP 송수신 SoftIRQ·프로세스 호출 그래프 인과 정리 |
| [`docs/kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md`](../../docs/kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md) | RHEL 9.8 드롭 사유 및 소켓 역할 귀속 명세 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| AF_XDP and XDP_SKB Generic Mode | [링크](https://docs.kernel.org/networking/af_xdp.html) | 네이티브 드라이버 XDP와 제네릭 XDP_SKB 폴백 경로에서 sk_buff 할당 전 L2 패킷 채번 |
| Scaling in the Linux Networking Stack | [링크](https://docs.kernel.org/networking/scaling.html) | NAPI·SoftIRQ·RSS/RPS 실행 문맥 경계에서 패킷 지연을 분해 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| torvalds/linux commit c504e5c2f964 (kfree_skb_reason) | [참조](https://github.com/torvalds/linux/commit/c504e5c2f964) | enum skb_drop_reason 기반 패킷 드롭 사유 추적 원천 |
| torvalds/linux commit c53795d48ee8 (trace_kfree_skb rx_sk) | [참조](https://github.com/torvalds/linux/commit/c53795d48ee8) | 수신 소켓(rx_sk) 귀속 백포트 기준 커밋 |

---

## Tracepoints · Kprobes · Uprobes · BPF Stack Trace (`Linux 5.14+ · bpf_get_attach_cookie · BPF_F_USER_STACK`)

- **분류**: 커널·사용자 함수 후킹
- **역할**: 정적 Tracepoint, 동적 Kprobe/Kretprobe(r2048 풀), 사용자 공간 Uprobe 및 꼬리 전용 사용자 스택 추적을 결합
- **공식 문서 루트**: [https://docs.kernel.org/trace/tracepoints.html](https://docs.kernel.org/trace/tracepoints.html)
- **오픈소스 · 표준 저장소**: [https://github.com/torvalds/linux](https://github.com/torvalds/linux) (`7adfc6c9b315`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`daemon/daemon_attach.c`](../../daemon/daemon_attach.c) | Tracepoint·Kprobe·Uprobe 선택적 부착 및 쿠키 바인딩 |
| [`daemon/daemon_aarch64_ret.c`](../../daemon/daemon_aarch64_ret.c) | AArch64 예외 안전 RET Uprobe 오프셋 계산 |
| [`progs/kray_async_meta.h`](../../progs/kray_async_meta.h) | Phase 1 M:N 소켓 귀속 및 꼬리 사용자 스택 메타 구조 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Linux Kernel Tracepoints | [링크](https://docs.kernel.org/trace/tracepoints.html) | 안정적 정적 계측 지점으로 스케줄러·소켓·블록 I/O 이벤트 수집 |
| Kprobes & Uprobe-tracer | [링크](https://docs.kernel.org/trace/uprobetracer.html) | 사용자 바이너리 ELF 오프셋에 브레이크포인트 트랩을 걸어 L7 함수 진입·반환 계측 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| torvalds/linux commit 7adfc6c9b315 (bpf_get_attach_cookie) | [참조](https://github.com/torvalds/linux/commit/7adfc6c9b315) | 단일 프로그램 멀티 부착 식별용 어태치 쿠키 도입 커밋 |

---

## LLVM Clang (BPF Backend) & bpftool (`Clang BPF Target · bpftool v7.5.0`)

- **분류**: BPF 툴체인 · 스켈레톤 생성
- **역할**: C17 BPF 커널 소스를 -target bpf로 컴파일하고 vmlinux.h BTF 덤프 및 C 스켈레톤 헤더를 자동 생성
- **공식 문서 루트**: [https://clang.llvm.org/docs/](https://clang.llvm.org/docs/)
- **오픈소스 · 표준 저장소**: [https://github.com/libbpf/bpftool](https://github.com/libbpf/bpftool) (`v7.5.0`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Makefile`](../../Makefile) | LLVM Clang BPF 백엔드 탐색 및 아키텍처별(__TARGET_ARCH) 빌드 |
| [`progs/Makefile`](../../progs/Makefile) | bpftool gen skeleton 및 .bpf.o 컴파일 규칙 |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | Ubuntu 24.04 러너 호스트 BTF 기반 make bpf 검증 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Clang Compiler User's Manual | [링크](https://clang.llvm.org/docs/UsersManual.html) | -target bpf -g 옵션으로 BTF 디버그 정보와 CO-RE 재배치 섹션 생성 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| libbpf/bpftool v7.5.0 릴리스 태그 | [참조](https://github.com/libbpf/bpftool/releases/tag/v7.5.0) | BTF vmlinux.h 및 스켈레톤 생성기 기준 버전 |
