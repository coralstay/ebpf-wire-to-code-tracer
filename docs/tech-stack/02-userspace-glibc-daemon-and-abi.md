---
title: ebpf-wire-to-code-tracer 기술 스택 — 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층
description: 'Modern C17·glibc 2.34+ 멀티 번역 단위 데몬, ELF·DWARF 5·AArch64 .eh_frame 언와인드 안전 Uprobe, /tmp/perf-<pid>.map JIT 심볼 해석, CFS/futex/cgroup v2, Clang ASan/UBSan 하네스 계층'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층 영역의 기술 근거·코드·공식 문서 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 실행으로 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층

> 상위 허브: [ebpf-wire-to-code-tracer 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

Modern C17·glibc 2.34+ 멀티 번역 단위 데몬, ELF·DWARF 5·AArch64 .eh_frame 언와인드 안전 Uprobe, /tmp/perf-<pid>.map JIT 심볼 해석, CFS/futex/cgroup v2, Clang ASan/UBSan 하네스 계층

---

## Modern C17 & GNU C Library (glibc 2.34+) (`GNU17 · glibc 2.34+ · 19 .c + 11 .h`)

- **분류**: 사용자 공간 데몬 런타임
- **역할**: 가변 정적 전역 0개(struct kray_daemon_ctx *) 멀티 번역 단위 데몬을 PIE/Full RELRO 하드닝으로 실행
- **공식 문서 루트**: [https://www.gnu.org/software/libc/manual/](https://www.gnu.org/software/libc/manual/)
- **오픈소스 · 표준 저장소**: [https://sourceware.org/git/glibc.git](https://sourceware.org/git/glibc.git) (`glibc-2.34`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`daemon/daemon_cli.c`](../../daemon/daemon_cli.c) | 명령줄 옵션 파싱 및 kray_daemon_ctx 생명주기 진입점 |
| [`daemon/daemon_attach.c`](../../daemon/daemon_attach.c) | 이중 링버퍼 소비 및 시그널 안전 종료 루프 |
| [`Makefile`](../../Makefile) | C17 멀티 번역 단위 컴파일 및 glibc 링크 규칙 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| GNU C Library Reference Manual | [링크](https://www.gnu.org/software/libc/manual/) | POSIX 스레드·시그널·동적 심볼/런타임 호환을 제공하는 리눅스 표준 C 라이브러리 |
| GCC __atomic Builtins | [링크](https://gcc.gnu.org/onlinedocs/gcc/_005f_005fatomic-Builtins.html) | 약순서 AArch64 CPU에서 acquire/release 메모리 순서 보장 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| GNU Binutils ld 보안 링크 옵션 | [참조](https://sourceware.org/binutils/docs/ld/Options.html) | -Wl,-z,relro,-z,now,-z,noexecstack ELF 바이너리 하드닝 기준 |

---

## ELF · DWARF 5 · AArch64 .eh_frame (`ELF64 · DWARF 5 · PT_GNU_STACK`)

- **분류**: 바이너리 ABI · 심볼 역매핑
- **역할**: /proc/<pid>/maps PIE/ASLR 역매핑과 .symtab/.dynsym/.eh_frame 파싱으로 AArch64 예외 안전 RET Uprobe 구현
- **공식 문서 루트**: [https://man7.org/linux/man-pages/man5/elf.5.html](https://man7.org/linux/man-pages/man5/elf.5.html)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`daemon/daemon_aarch64_ret.c`](../../daemon/daemon_aarch64_ret.c) | ARM64 함수 에필로그 및 .eh_frame 기반 안전 반환 지점 탐색 |
| [`docs/runtime_abi/01_elf_dwarf_symbol_mapping.md`](../../docs/runtime_abi/01_elf_dwarf_symbol_mapping.md) | ELF 심볼 테이블과 PIE/ASLR 가상 주소 역산 명세 |
| [`docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md`](../../docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md) | ARM64 예외 언와인드 안전 Uprobe 설계 문서 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| man7.org elf(5) | [링크](https://man7.org/linux/man-pages/man5/elf.5.html) | ELF 섹션 헤더(.symtab/.dynsym) 및 PT_GNU_STACK 세그먼트 바이너리 규격 |
| DWARF Version 5 Standard | [링크](https://dwarfstd.org/dwarf5std.html) | Call Frame Information(.eh_frame FDE)을 통한 함수 범위·언와인드 정보 해석 |

---

## Linux perf JIT Map Interface (/tmp/perf-<pid>.map) (`16-slot Multi-PID LRU Cache`)

- **분류**: JIT · 인터프리터 심볼 해석
- **역할**: Node.js V8·OpenJDK·Python -X perf가 내보내는 /tmp/perf-<pid>.map을 16슬롯 멀티 PID LRU 캐시로 해석
- **공식 문서 루트**: [https://docs.python.org/3/howto/perf_profiling.html](https://docs.python.org/3/howto/perf_profiling.html)
- **오픈소스 · 표준 저장소**: [https://github.com/jvm-profiling-tools/perf-map-agent](https://github.com/jvm-profiling-tools/perf-map-agent) (`v1.0`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md`](../../docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) | ADR-02 Phase 1 꼬리 스택 및 16슬롯 멀티 PID perf-map LRU 설계 |
| [`scripts/verify_phase1_live_e2e.py`](../../scripts/verify_phase1_live_e2e.py) | Rocky Linux 9.8 실커널 Phase 1 8/8 종단 검증 스크립트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Python perf Profiler Support | [링크](https://docs.python.org/3/howto/perf_profiling.html) | START SIZE symbolname 형식의 /tmp/perf-<pid>.map 트램펄린 심볼 규약 |
| OpenJDK JEP 444 (Virtual Threads) | [링크](https://openjdk.org/jeps/444) | M:N 캐리어 스레드 스케줄링과 소켓 귀속 경계 근거 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| Node.js CLI --perf-basic-prof 문서 | [참조](https://nodejs.org/api/cli.html) | V8 JIT 심볼 perf-map 내보내기 옵션 규약 |

---

## Linux Scheduler (CFS/EEVDF) · Futex · Control Group v2 (`L6 runqlat · futex(2) · cgroup v2`)

- **분류**: OS 스케줄링 · 락 · 자원 격리
- **역할**: L6 스케줄러 실행 대기(runqlat), 64슬롯 워커 풀 futex 경합 추적 및 cgroup v2 저메모리 자동 링버퍼 축소 구현
- **공식 문서 루트**: [https://docs.kernel.org/scheduler/sched-design-CFS.html](https://docs.kernel.org/scheduler/sched-design-CFS.html)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`docs/kernel_architecture/04_scheduler_and_lock_contention.md`](../../docs/kernel_architecture/04_scheduler_and_lock_contention.md) | runqlat·futex 64슬롯 핸드오프·데몬 자가 제외 규칙 |
| [`docs/GUIDE.md`](../../docs/GUIDE.md) | cgroup v2 memory.max 감지 시 저메모리 256 KiB 축소 동작 명세 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Linux Kernel CFS Scheduler | [링크](https://docs.kernel.org/scheduler/sched-design-CFS.html) | sched_waking → sched_switch 구간에서 CPU 실행 대기 지연 계측 |
| Linux Control Group v2 | [링크](https://docs.kernel.org/admin-guide/cgroup-v2.html) | memory.max/memory.current 여분을 확인해 컨테이너 OOM을 방지 |
| man7.org futex(2) | [링크](https://man7.org/linux/man-pages/man2/futex.2.html) | FUTEX_WAIT/FUTEX_WAKE 커널 진입 경합 구간을 L6 락 지연으로 계측 |

---

## Clang ASan · UBSan & Native C/C++ Harnesses (`Clang -fsanitize=address,undefined -Werror`)

- **분류**: 메모리 안전 · 네이티브 테스트
- **역할**: CI 매 PR마다 C 데몬 파서·커널 시뮬레이터·모의 서버를 AddressSanitizer·UndefinedBehaviorSanitizer로 강제 검증
- **공식 문서 루트**: [https://clang.llvm.org/docs/AddressSanitizer.html](https://clang.llvm.org/docs/AddressSanitizer.html)
- **오픈소스 · 표준 저장소**: [https://github.com/llvm/llvm-project](https://github.com/llvm/llvm-project) (`llvmorg-18.1.8`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`tests/native/kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) | 사용자 공간 커널 이벤트 시뮬레이션 공유 라이브러리 하네스 |
| [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp) | 10종 분기 워크로드 비모의 C++ 테스트 서버 |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | ASan+UBSan -fno-sanitize-recover=all 컴파일 및 실행 게이트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Clang AddressSanitizer | [링크](https://clang.llvm.org/docs/AddressSanitizer.html) | 힙·스택 버퍼 오버플로 및 해제 후 사용(UAF)을 런타임 즉시 중단 |
| Clang UndefinedBehaviorSanitizer | [링크](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html) | 정수 오버플로·정렬 위반 등 C/C++ 미정의 동작을 즉시 검출 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| llvm/llvm-project llvmorg-18.1.8 태그 | [참조](https://github.com/llvm/llvm-project/releases/tag/llvmorg-18.1.8) | Ubuntu 24.04 기본 LLVM/Clang 18 기준선 |
