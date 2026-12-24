# 더 빠르고 나은 eBPF 시스템을 만들기 위한 시행착오 복기 및 핵심 지식 플레이북

> 본 문서는 `ebpf-wire-to-code-tracer (kray)`의 `L2 ~ L7` 7계층 커널 계측 엔진(54개 Extended Berkeley Packet Filter 프로그램, 24개 맵, ARM64·x86_64 멀티 아키텍처, `GNU C Library (glibc 2.34+)` 바이너리 배포)을 직접 구현·디버깅·벤치마크하며 겪은 **9가지 핵심 시행착오**를 복기하고, **"이 지식·커널 기능·오픈소스 도구를 미리 알았더라면 훨씬 빠르고 단단한 결과를 만들 수 있었다"** 는 실무 지식을 공식 원전 및 로컬 저장소(`ref/snapshots/`, `ref/oss/`)와 1:1로 묶어 정리한 문서입니다.

---

## 한눈에 보는 9대 시행착오 ➔ 단축 해법 지도

| # | 우리가 실제로 겪은 시행착오 (Actual Pain in `kray`) | 미리 알았으면 훨씬 빨랐을 지식 · 커널 프리미티브 · 오픈소스 | 관련 원전 식별자 (`ref/sources.tsv`) |
| :---: | :--- | :--- | :--- |
| **1** | 훅 ~50개 순차 해제 시 `synchronize_rcu()` 누적으로 종료가 **8~15초** 지연됨 | `bpf_program__set_autoload(false)` + **`kprobe.multi` / `uprobe.multi`** 단일 `bpf_link` 일괄 부착·해제 | `kernel_libbpf_prog_types`, `ebpfio_prog_kprobe` |
| **2** | 128개 동시 블로킹 `tcp_recvmsg`에서 `kretprobe` 풀 고갈(`maxactive=10`)로 **`nmissed=54` 유실** | **`fentry` / `fexit` BPF 트램펄린 (`BPF_PROG_TYPE_TRACING`)** — 풀 고갈 0 · 낮은 호출 비용 · 진입 인자 보존 | `ebpfio_prog_tracing`, `kernel_libbpf_prog_types` |
| **3** | `ARM64` `uretprobe`가 Link Register(`X30`)를 덮어써 C++ 예외 시 **`SIGABRT (-6)` 크래시** | `DWARF 5` `.eh_frame` FDE 직접 파싱 + 명령어 수준 리턴 `uprobe` + **`Parca Agent`** 커널 내 DWARF 스택 언와인딩 | `dwarf5_std`, `linux_hdr_arm64_brk`, `oss_parca_agent` |
| **4** | `Rocky 9.8` (`5.14`)에 `5.15`/`5.17`/`6.11` 기능이 백포트되어 커널 버전 번호 분기가 무력화됨 | **`CO-RE` 런타임 기능 탐지** (`bpf_core_field_exists`, `___flavor` 무시 접미사 규칙) + 구형 커널용 **`BTFHub Archive`** | `nakryiko_core_reference`, `ebpfio_core`, `oss_btfhub_archive` |
| **5** | 총 24개 BPF 맵(그중 `LRU_HASH` 12개) 수동 관리, 퇴거(Eviction)·좀비 스위퍼 구현, 18맵 기준선 `21.21 MiB` 고정 메모리 소모 | 커널이 자동 회수(Garbage Collection)하는 **`BPF_MAP_TYPE_SK_STORAGE`** · **`BPF_MAP_TYPE_TASK_STORAGE`** + **`BPF_PROG_TYPE_SOCK_OPS`** | `kernel_map_sk_storage`, `ebpfio_map_task_storage`, `ebpfio_prog_sock_ops` |
| **6** | `512 B` 스택 상한, Verifier 1M 명령어 압박, 64-슬롯 링 초기화(`zero_ring_map`)·수동 루프 언롤링 | `.rodata` `const volatile` 기반 **Verifier 죽은 코드 제거 (Dead-Code Elimination)** + **`bpf_loop()`** + **`kfuncs`** + **`RFC 9669` BPF 명령어 집합 표준** | `nakryiko_core_reference`, `ebpfio_helper_bpf_loop`, `kernel_bpf_kfuncs`, `rfc9669_bpf_isa` |
| **7** | VM 부팅·`rsync`·빌드·재실행의 긴 피드백 루프와 관측자 효과(`+2.9ms Δp99.9`) 튜닝 | **`bpftrace`** 30초 가설 검증 ➔ **`BPF_PROG_RUN` (`BPF_PROG_TEST_RUN`)** 밀리초 단위 테스트 ➔ **`virtme-ng`** 2초 멀티 커널 부팅 + `veristat` | `oss_bpftrace`, `kernel_bpf_prog_run`, `oss_virtme_ng` |
| **8** | `glibc` 배포판 종속·이중 C 런타임 괴리, `PT_GNU_STACK RWE`, `sudo` 루트 소유 `__pycache__`로 제거 실패 | `Rocky Linux 9` `GNU C Library (glibc 2.34+)` 단일화(`libbpf.a` 정적 내장)·링커 하드닝(`NX/RELRO`)·3-게이트 CI·`SLSA` 증명, 그리고 다음 프로젝트용 **`cilium/ebpf` (Go)** · **`aya` (Rust)** 선택 기준 | `binutils_ld_options`, `slsa_overview`, `oss_cilium_ebpf`, `oss_aya` |
| **9** | OS 스레드(`TID`) 기준 추적이 `Go goroutine`·`asyncio`에서 오염(`Context Bleed`) & TLS 페이로드 불투명 | **`Grafana Beyla`** · **`OpenTelemetry eBPF`** · **`Coroot`** · **`Cilium Tetragon`** 의 코루틴 레지스터 추적 및 `SSL_read`/`SSL_write` 평문 Uprobe | `oss_grafana_beyla`, `oss_otel_ebpf`, `oss_coroot_node_agent`, `oss_cilium_tetragon` |

---

## 시행착오 1. 다중 훅 해제 시 `synchronize_rcu()` 누적 8~15초 지연

### 우리가 겪은 문제 (Actual Pain)
- [docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md](../docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md)에 기록된 대로, `tracer_daemon`이 ~48개 개별 `kprobe`/`tracepoint`를 `bpf_program__attach()`로 붙이고 종료 시 `bpf_link__destroy()`를 직렬 루프로 호출하자 각 해제마다 커널의 `synchronize_rcu()` 유예 기간(약 150~250ms)이 누적되어 **종료에만 8~15초**가 걸렸고 상위 CLI 타임아웃을 유발했습니다.

### 미리 알았으면 빨랐을 지식 · 커널 기능
1. **로드 전 `bpf_program__set_autoload(prog, false)` 차단**: 부착(`attach`)만 생략하면 여전히 Verifier 검증 시간과 파일 디스크립터를 소비합니다. 로드(`load`) 이전에 비활성 계층·프로토콜 프로그램을 `set_autoload(false)`로 끄면 검증·메모리·해제 RCU 비용이 동시에 0이 됩니다(현재 [daemon/tracer_daemon.c](../daemon/tracer_daemon.c#L508-L514)에 적용).
2. **`kprobe.multi` / `uprobe.multi` (`BPF_TRACE_KPROBE_MULTI` · `BPF_TRACE_UPROBE_MULTI`)**: Linux 5.18(`kprobe.multi`)과 Linux 6.6(`uprobe.multi`)에서 도입된 다중 부착 인터페이스는 수십~수백 개 커널·유저 함수를 **단 하나의 `bpf_link`와 단 한 번의 RCU 유예 기간**으로 일괄 부착·해제하며, 함수 식별은 `bpf_get_attach_cookie()`로 O(1) 분기합니다.
- **로컬 원전**: `ref/snapshots/kernel_libbpf_prog_types.txt` (`L612`, `L623`), `ref/snapshots/ebpfio_prog_kprobe.txt` (`bpf_program__attach_kprobe_multi_opts`, `bpf_program__attach_uprobe_multi`)

---

## 시행착오 2. `kretprobe` 인스턴스 풀 고갈(`nmissed=54`)과 높은 트랩 비용

### 우리가 겪은 문제 (Actual Pain)
- [docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md](../docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)에서 `64`/`128`개 동시 블로킹 `tcp_recvmsg` 소켓을 열었을 때 기본 `kretprobe` 인스턴스 풀(`maxactive=10`)이 고갈되어(`@64` 기준) **`54`건의 복귀 이벤트가 유실(`nmissed=54`)** 되었습니다.
- [daemon/daemon_sweeper.h](../daemon/daemon_sweeper.h#L159-L222)에서 `r2048` 튜닝으로 임시 해결했지만, `kprobe`/`kretprobe` 자체의 호출당 평균 실행 시간(`tcp_recvmsg` ~4,070 ns, `tcp_sendmsg` ~4,220 ns)이 여전히 컸습니다.

### 미리 알았으면 빨랐을 지식 · 커널 기능
- **`fentry` / `fexit` BPF 트램펄린 (`BPF_PROG_TYPE_TRACING`)**:
  - `kprobe`는 레지스터 전체(`struct pt_regs`)를 저장·복원하는 무거운 경로를 타지만, `fentry`/`fexit`은 커널 함수 진입부에 생성된 **JIT 네이티브 BPF 트램펄린**을 통해 직접 호출되어 오버헤드가 대폭 낮습니다.
  - 특히 **`fexit`은 함수 진입 인자(예: `struct sock *sk`)와 반환값(`ret`)을 한 훅에서 동시에 직접 읽을 수 있어**, `kprobe`에서 진입 인자를 임시 해시 맵에 저장했다가 `kretprobe`에서 다시 꺼내는 왕복 자체와 **`maxactive` 풀 고갈 문제가 근본적으로 사라집니다**.
  - **적용 경계 (`Limit`)**: `x86_64`는 Linux 5.5+, **`ARM64`는 Linux 5.18+** 부터 BPF 트램펄린이 지원됩니다. 따라서 `Rocky 9.8`(`5.14` ARM64)처럼 구형 커널을 지원해야 한다면 런타임 프로브로 `fentry`/`fexit`을 우선 시도하고 미지원 커널에서만 `kprobe`/`kretprobe`로 자동 폴백하는 이중 섹션 패턴이 최적입니다.
- **로컬 원전**: `ref/snapshots/ebpfio_prog_tracing.txt` (`L3328-L3332`), `ref/snapshots/kernel_libbpf_prog_types.txt` (`BPF_TRACE_FENTRY`), `ref/oss/oss_libbpf_bootstrap/examples/c/fentry.bpf.c`

---

## 시행착오 3. `ARM64` `uretprobe`의 C++ 예외 크래시(`SIGABRT`)와 스트립된 심볼 복원

### 우리가 겪은 문제 (Actual Pain)
- [docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md](../docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md)에서 확인했듯, `ARM64`에서 커널 `uretprobe`는 함수 진입 시 Link Register(`X30`)를 `[uprobes]` 커널 트램펄린 주소로 치환합니다. 이때 C++ 예외가 발생하면 `libgcc_s` 언와인더가 `[uprobes]` 주소에 해당하는 `.eh_frame` Frame Description Entry (프레임 기술 항목, FDE)를 찾지 못해 대상 프로세스를 **`SIGABRT (-6)`으로 강제 종료**시켰습니다.
- 이를 해결하기 위해 [daemon/daemon_elf_ehframe.h](../daemon/daemon_elf_ehframe.h)에 `.eh_frame` 파서와 `RET`/`RETAA`/`RETAB` 및 꼬리 호출(Tail-Call) 분기 명령어 스캐너를 직접 구현했습니다.

### 미리 알았으면 빨랐을 지식 · 오픈소스
1. **`DWARF 5` Call Frame Information (호출 프레임 정보, `.eh_frame`)의 불변성**: `.symtab`이 제거된 스트립 바이너리라도 예외를 지원하는 C++/Rust 바이너리는 실행 메모리에 `PT_GNU_EH_FRAME`(`.eh_frame` + `.eh_frame_hdr`)을 반드시 유지합니다. 처음부터 `.eh_frame`을 함수 경계 복원의 1차 정본으로 설계했다면 `uretprobe` 크래시와 스트립 `.so` 경계 탐색을 한 번에 해결할 수 있었습니다.
2. **`Parca Agent`의 커널 내 DWARF 언와인딩 (`ref/oss/oss_parca_agent`)**: 프레임 포인터(`-fno-omit-frame-pointer`) 없이 컴파일된 프로덕션 바이너리의 스택을 `BPF` 맵에 올린 컴팩트 `.eh_frame` 테이블로 커널 안에서 직접 복원하는 기법의 정본 구현입니다.
- **로컬 원전**: `ref/snapshots/dwarf5_std.txt`, `ref/snapshots/linux_hdr_arm64_brk.txt`, `ref/oss/oss_parca_agent/`

---

## 시행착오 4. 엔터프라이즈 배포판 백포트 함정과 `CO-RE` 런타임 기능 탐지

### 우리가 겪은 문제 (Actual Pain)
- 타겟 테스트 서버인 `Rocky Linux 9.8`은 `uname -r`이 `5.14.0-687.10.1.el9_8.0.1`이지만, 실제로는 업스트림 `Linux 5.15`(`bpf_get_attach_cookie`), `5.17`(`kfree_skb_reason`), `6.11`(`trace_kfree_skb`의 `rx_sk`)가 Red Hat 백포트로 섞여 있었습니다. 커널 버전 숫자(`LINUX_VERSION_CODE`) 기준 조건부 컴파일은 엔터프라이즈 리눅스에서 완전히 틀린 판정을 내립니다.

### 미리 알았으면 빨랐을 지식 · 도구
1. **Andrii Nakryiko의 `BPF CO-RE Reference Guide` 3대 레시피**:
   - 버전 숫자가 아니라 **`bpf_core_field_exists()` · `bpf_core_type_exists()` · `bpf_core_enum_value_exists()`** 로 실제 커널 BTF의 구조체·필드·열거형 존재 여부를 런타임에 판별합니다.
   - 구조체 필드가 커널 버전마다 이름이나 위치가 바뀐 경우, **무시 접미사 규칙(Ignored Suffix Rule, `___old` / `___new`)** 으로 같은 커널 구조체의 구·신 정의를 하나의 C 파일에 공존시켜 분기합니다.
   - `BPF_CORE_READ()` 실패나 필드 부재 분기는 Verifier가 **죽은 코드(Dead Code)** 로 제거하므로 구형 커널에 없는 헬퍼 호출이 같은 분기 안에 있어도 로드 오류가 나지 않습니다.
2. **`BTFHub Archive` (`ref/oss/oss_btfhub_archive.url`)**: `CONFIG_DEBUG_INFO_BTF=y`가 꺼진 구형 클라우드 커널(예: Ubuntu 18.04/20.04 초기, Amazon Linux 2)에서도 외부 소형 `.btf` 파일을 번들링해 `libbpf`에 주입하면 동일한 `CO-RE` 바이너리를 그대로 실행할 수 있습니다.
- **로컬 원전**: `ref/snapshots/nakryiko_core_reference.txt` (`L313-L319`, `L481-L485`), `ref/snapshots/ebpfio_core.txt`, `ref/oss/oss_btfhub_archive.url`

---

## 시행착오 5. 총 24개 수동 BPF 맵(`LRU_HASH` 12개) · 스위퍼 · 고정 메모리 대신 커널 로컬 스토리지

### 우리가 겪은 문제 (Actual Pain)
- `kray`는 소켓별 요청 ID(`sock_req_map`), 소켓 역할(`sock_role_map`), 스레드별 컨텍스트(`active_ctx_map`)를 모두 `BPF_MAP_TYPE_LRU_HASH`로 직접 관리합니다. 이 때문에 (a) 동시 접속 급증 시 LRU 퇴거(Eviction) 위험, (b) 연결·스레드 종료 시 누수 방지를 위한 사용자 공간 스위퍼([daemon/daemon_sweeper.h](../daemon/daemon_sweeper.h)), (c) 총 24개 BPF 맵(그중 `LRU_HASH` 12개; `DRAFT-2` 18맵 기준선 기준 `20.82 MiB`, 프로그램 합산 `21.21 MiB`)이 상시 잠그는 커널 고정 메모리(`bytes_memlock`)를 직접 떠안았습니다.

### 미리 알았으면 빨랐을 지식 · 커널 기능
1. **`BPF_MAP_TYPE_SK_STORAGE` (Linux 5.2+)**:
   - 데이터를 별도 해시 테이블이 아니라 **커널 `struct sock` 객체 자체에 직접 부착**합니다. 소켓이 닫혀 해제(`sk_free`)되면 **커널이 자동으로 메모리를 회수(GC)** 하므로 해시 충돌, LRU 퇴거, 사용자 공간 스위퍼가 전부 사라집니다.
2. **`BPF_MAP_TYPE_TASK_STORAGE` (Linux 5.11+, 트레이싱 프로그램 확대 Linux 6.1+)**:
   - 데이터를 커널 `struct task_struct`에 직접 부착합니다. 스레드가 종료되면 커널이 자동 정리하고 조회가 포인터 직접 역참조 수준으로 빠릅니다.
3. **`BPF_PROG_TYPE_SOCK_OPS` (Linux 4.13+)**:
   - TCP 연결 수립(`ACTIVE_ESTABLISHED` / `PASSIVE_ESTABLISHED`), 재전송, 상태 전이, RTT 샘플을 `kprobe` 대신 cgroup 단위 소켓 콜백으로 저비용 수집할 수 있습니다.
- **로컬 원전**: `ref/snapshots/kernel_map_sk_storage.txt` (`L154-L160`), `ref/snapshots/ebpfio_map_task_storage.txt` (`L3268-L3272`), `ref/snapshots/ebpfio_prog_sock_ops.txt` (`L3528-L3532`)

---

## 시행착오 6. `512 B` 스택 · Verifier 1M 명령어 압박을 정면 돌파하는 최신 BPF 패턴

### 우리가 겪은 문제 (Actual Pain)
- `MAX_BPF_STACK = 512 B` 제한 때문에 64-슬롯 핸드오프 링을 스택에 초기화할 수 없어 `zero_ring_map` per-CPU 템플릿 우회를 썼고, IPv6 확장 헤더 탐색과 64-슬롯 스캔을 수동 고정 상한 루프로 작성하며 Verifier 상태 폭발을 피해 다녀야 했습니다.

### 미리 알았으면 빨랐을 지식 · 커널 기능 · 표준
1. **`.rodata` `const volatile` 설정 변수와 Verifier 죽은 코드 제거 (Dead-Code Elimination, DCE)**:
   - 현재 `kray`는 설정을 `BPF_MAP_TYPE_ARRAY`(`config_map`)에서 런타임 조회합니다. 만약 `const volatile u16 cfg_target_port = 0;`처럼 읽기 전용 전역 변수(`.rodata`)에 두고 `skel__load()` 직전에 `skel->rodata->cfg_target_port = 8080;`으로 채우면, 로드 시점에 Verifier가 해당 값을 **컴파일 타임 상수**로 취급해 미사용 분기를 기계어(JIT) 단계에서 통째로 삭제합니다.
2. **`bpf_loop()` 헬퍼 (Linux 5.17+)**:
   - 고정 언롤링 대신 정적 콜백 함수(`callback_fn`)를 최대 `BPF_MAX_LOOPS` (800만 회)까지 호출하면서 Verifier는 **콜백 본문을 단 한 번만 검증**합니다. 64-슬롯 링 스캔이나 페이로드 파싱 시 Verifier 명령어 폭발을 원천 차단합니다.
3. **`BPF Kernel Functions (kfuncs)`**:
   - 기존 `bpf_helpers` UAPI가 동결된 이후 커널이 새로 제공하는 고수준 기능(동적 포인터 `bpf_dynptr`, 커널 자료구조 조작, 암호화·문자열 처리 등)은 모두 `kfuncs`로 노출됩니다.
4. **`IETF RFC 9669` (BPF Instruction Set Architecture 표준, 2024년 10월 공식 채택)**:
   - Verifier가 왜 특정 부호 있는 비교(`s64`/`u64`)나 레지스터 스필(Spill)에서 경계 증명을 잃어버리는지 이해하려면 `bpftool prog dump xlated` 출력과 **RFC 9669 명령어 집합 명세**를 함께 읽는 것이 가장 빠릅니다.
- **로컬 원전**: `ref/snapshots/nakryiko_core_reference.txt`, `ref/snapshots/ebpfio_helper_bpf_loop.txt` (`L3276-L3282`), `ref/snapshots/kernel_bpf_kfuncs.txt` (`L152-L156`), `ref/snapshots/rfc9669_bpf_isa.txt` (`L145-L150`), `ref/snapshots/kernel_bpf_design_qa.txt` (`L434-L436`)

---

## 시행착오 7. 느린 VM 수동 반복 루프 ➔ 밀리초 단위 테스트 & 2초 커널 부팅 자동화

### 우리가 겪은 문제 (Actual Pain)
- 커널 코드를 한 줄 고칠 때마다 `rsync` ➔ VM `clang` 빌드 ➔ `mock_server` 기동 ➔ `kray` 실행 ➔ 종료 대기(8~15초) 루프를 반복했고, `kray_sla_benchmark.py`에서야 비로소 `kernel.bpf_stats_enabled=1` 정량 프로파일링으로 어떤 훅(`netif_receive_skb`, `skb_copy_datagram_iter`, `sched_switch`)이 CPU를 먹는지 가시화할 수 있었습니다.

### 미리 알았으면 빨랐을 지식 · 워크플로우 (3단 고속 피드백 루프)
1. **1단계 — `bpftrace` 30초 가설 검증 (`ref/oss/oss_bpftrace`)**:
   - C로 `CO-RE` 스켈레톤을 짜기 전에, 먼저 `bpftrace` 한 줄로 "이 커널 함수가 실제로 호출되는가? 인자 값이 예상대로인가? 초당 빈도는 얼마인가?"를 30초 만에 확인하면 불필요한 훅 구현(예: `ARM64`에 없는 `epoll_wait`)을 원천 예방할 수 있습니다.
2. **2단계 — `BPF_PROG_RUN` (`BPF_PROG_TEST_RUN`) 밀리초 단위 테스트 (`ref/snapshots/kernel_bpf_prog_run.txt`)**:
   - `XDP`, `TC`, `Socket Filter` 프로그램은 실제 NIC나 트래픽 발생기 없이 사용자 공간에서 합성 패킷 바이트 배열(예: 802.1Q VLAN, IPv6 확장 헤더, 단편화 패킷)을 `bpf(BPF_PROG_RUN)` 시스템 콜에 바로 밀어 넣어 **밀리초 단위로 파싱 정확도와 반환값(`XDP_PASS`)을 결정론적으로 단위 테스트**할 수 있습니다.
3. **3단계 — `virtme-ng` 2초 멀티 커널 부팅 (`ref/oss/oss_virtme_ng`) + `veristat`**:
   - 무거운 디스크 이미지 VM 대신 호스트 파일시스템을 그대로 마운트해 **약 2초 만에 지정한 커널(`5.14`, `6.1`, `6.6`, `6.12`)로 부팅**해 테스트 커맨드만 실행하고 빠져나오는 `virtme-ng`를 쓰면, 로컬과 CI 모두에서 커널 버전별 Verifier 회귀(`veristat`으로 검증 상태 수·명령어 수 전수 비교)를 자동화할 수 있습니다.
- **로컬 원전**: `ref/snapshots/kernel_bpf_prog_run.txt` (`L159-L175`), `ref/oss/oss_bpftrace/`, `ref/oss/oss_virtme_ng/`

---

## 시행착오 8. 정적 배포 · 공급망 검증과 언어 스택 선택 (`C libbpf` vs `Go cilium/ebpf` vs `Rust aya`)

### 우리가 겪은 문제 (Actual Pain)
- `kray`는 `C (libbpf)` 커널 데몬 + `Python 3.9+` 제어 평면의 2계층 구조로 시작했기 때문에, 배포 단계에서 (a) 과거 Alpine `musl -static` 실험과 로컬 `glibc` 빌드 간 이중 런타임 괴리 ➔ `Rocky Linux 9` `GNU C Library (glibc 2.34+)` + `libbpf.a` 정적 내장 단일화, (b) `PT_GNU_STACK RWE` ➔ `-Wl,-z,noexecstack -Wl,-z,relro,-z,now`, (c) `sudo` 실행 시 루트 소유 `__pycache__` 생성으로 비권한 제거 실패 ➔ `sys.dont_write_bytecode = True`, (d) 3-게이트 배포 전 CI 및 `SLSA` 증명 파이프라인 구축까지 적지 않은 패키징 엔지니어링이 필요했습니다.

### 다음 eBPF 프로젝트의 언어·로더 선택 비교 (`Why · How · Verify · Limit`)

- **왜 결정이 필요한가 (`Why`)**: 커널 쪽은 대부분 `C (Clang -target bpf)`로 작성하지만, 사용자 공간 제어 평면·로더·CLI를 무엇으로 짜느냐에 따라 **단일 바이너리 배포 난이도, 개발 속도, 메모리 안전성**이 크게 갈립니다.

| 선택지 | 어떻게 동작하는가 (`How`) | 무엇으로 확인하는가 (`Verify`) | 대가 · 한계 (`Limit & Trade-off`) | 로컬 오픈소스 참조 |
| :--- | :--- | :--- | :--- | :--- |
| **A안: `C (libbpf)` + `Python CLI` (현재 `kray`)** | `bpftool gen skeleton`으로 생성한 `.skel.h`를 `Rocky Linux 9` `GNU C Library (glibc 2.34+)` C 데몬(`libbpf.a`/`libelf.a`/`libz.a`/`libzstd.a` 정적 내장)에 링크하고, Python 제어 평면이 바이너리를 호출 | `readelf -l/-d/-V` `glibc <= 2.34`·`NX/RELRO` 검사, 3종 `glibc` 배포판 E2E, `test_cli_installable.py`, `gh attestation verify` | 작은 데몬 크기와 커널 업스트림 100% 1차 지원. 대신 타겟에 Python 3.9+ 및 `glibc 2.34+`가 필요하고(`Alpine musl` 미지원) C 문자열/ELF 파싱을 직접 안전 관리해야 함 | `ref/oss/oss_libbpf/`, `ref/oss/oss_libbpf_bootstrap/` |
| **B안: `Go (cilium/ebpf)` 단일 바이너리** *(프로덕션 에이전트 추천)* | `bpf2go`가 `.bpf.o` 바이트코드를 Go 소스 안에 `embed`하고 순수 Go 로더가 `CO-RE` 리로케이션 수행 (`CGO_ENABLED=0`) | `go test` + `BPF_PROG_TEST_RUN` + `ldd` (`not a dynamic executable`) | **단일 정적 바이너리(Python·libbpf·CGO 0의존)** 로 배포·HTTP/gRPC/Prometheus/OTLP 연동이 압도적으로 빠름. 대신 바이너리 크기가 `10~20 MiB`로 커지고 Go GC 메모리 점유가 발생 | `ref/oss/oss_cilium_ebpf/`, `ref/oss/oss_grafana_beyla/`, `ref/oss/oss_coroot_node_agent/` |
| **C안: `Rust (aya)` 커널+유저 통합** | 커널 BPF와 사용자 공간 로더 모두를 Rust로 작성(`aya-ebpf` + `aya`), `musl` 타겟으로 단일 정적 바이너리 빌드 | `cargo test`, `clippy`, `BPF_PROG_TEST_RUN` | 메모리 안전성과 초저오버헤드(GC 0)를 동시에 달성. 대신 Rust nightly/LLVM BPF 툴체인 학습 곡선이 높고 커널 최신 `CO-RE` 매크로 반영이 `libbpf`보다 한 박자 느릴 수 있음 | `ref/oss/oss_aya/` |

---

## 시행착오 9. OS 스레드(`TID`) 중심 추적의 한계와 프로덕션 L7 · TLS · 코루틴 관측

### 우리가 겪은 문제 (Actual Pain)
- `kray`의 `active_ctx_map`은 리눅스 커널 스레드 ID(`TID`) 기준이므로, 하나의 OS 스레드 위에서 수백 개 요청을 번갈아 실행하는 **`Go goroutine`**, **`Python asyncio`**, **`Java 21+ Virtual Threads`** 에서는 요청 컨텍스트가 섞이는 `Context Bleed` 한계가 있습니다. 또한 `HTTPS/TLS` 구간은 소켓 계층에서 암호문만 보이므로 평문 HTTP/gRPC 경로·상태 코드를 직접 읽지 못합니다.

### 미리 알았으면 빨랐을 프로덕션 오픈소스 4대장의 해법 (`ref/oss/`에서 바로 코드 열람 가능)
1. **TLS 평문 L7 관측 (`SSL_read` / `SSL_write` · Go `crypto/tls` Uprobe)**:
   - 커널 TCP 계층이 아니라 사용자 공간 암호화 라이브러리(`libssl.so`의 `SSL_read`/`SSL_write`, Go `crypto/tls.(*Conn).Read`/`Write`) 직전·직후에 Uprobe를 걸어 **키 교환이나 프록시 없이 평문 요청·응답 헤더를 추출**합니다.
   - 코드 참조: `ref/oss/oss_coroot_node_agent/`, `ref/oss/oss_grafana_beyla/`
2. **Go Goroutine (`runtime.g`) · 비동기 코루틴 추적**:
   - `TID` 대신 Go 런타임이 현재 고루틴 포인터(`g`)를 보관하는 아키텍처 레지스터(`x86_64`의 `FS` 베이스 오프셋 또는 `R14`, `ARM64`의 `R28`)와 `goid` 오프셋을 ELF DWARF/심볼에서 읽어 **`goid` 단위로 요청을 1:1 격리**합니다.
   - 코드 참조: `ref/oss/oss_grafana_beyla/`, `ref/oss/oss_otel_ebpf/`
3. **W3C Trace Context (`traceparent`) 커널-유저 분산 추적 연계**:
   - HTTP/gRPC 요청에서 `traceparent` 헤더를 추출하거나 자동 주입해, 단일 호스트 커널 지연(`L2~L7`)을 마이크로서비스 전체 분산 트레이스(OpenTelemetry)와 연결합니다.
   - 코드 참조: `ref/oss/oss_otel_ebpf/`
4. **대규모 프로덕션 프로세스·컨테이너 수명주기 및 Verifier 최적화 기법**:
   - `Cilium Tetragon`은 수천 개 컨테이너·포드 환경에서 Verifier 한계를 넘기 위해 **Tail Call (`bpf_tail_call`) 파이프라인 분할**과 `cgroup`/`execve` 계층 캐싱을 어떻게 설계하는지 보여주는 교과서입니다.
   - 코드 참조: `ref/oss/oss_cilium_tetragon/`

---

## `kray v3.0` 또는 차기 eBPF 프로젝트 적용 우선순위 로드맵

| 단계 | 적용 항목 | 기대 효과 | 난이도 · 커널 요구 |
| :---: | :--- | :--- | :---: |
| **1단계 (즉시 적용)** | `.rodata` `const volatile` DCE 도입 + `BPF_PROG_RUN` XDP/L2/L3 자동 단위 테스트 추가 | Verifier 명령어 수·런타임 분기 비용 축소, VM 없이 밀리초 파서 회귀 검증 | 낮음 · `Linux 5.8+` |
| **2단계 (성능 도약)** | `fentry`/`fexit` 우선 부착(+ 구형 커널 `kprobe` 자동 폴백) & `BPF_MAP_TYPE_SK_STORAGE` 전환 | `kretprobe maxactive` 고갈 원천 제거, `sock_req_map` 스위퍼·고정 메모리 대폭 축소 | 중간 · `x86_64 5.5+` / `ARM64 5.18+` |
| **3단계 (운영 확장)** | `kprobe.multi`/`uprobe.multi` + `virtme-ng` 멀티 커널 CI + `SSL_read`/`SSL_write` Uprobe | 종료 지연 `8~15s ➔ <1s`, 커널 `5.14/6.1/6.6/6.12` 자동 회귀, TLS L7 경로 상관 | 중간~높음 · `Linux 5.18+ / 6.6+` |
| **4단계 (차세대 확장)** | Go `runtime.g` 코루틴 추적 + `W3C traceparent` OTLP 내보내기 + `Parca`식 DWARF 언와인딩 | Go/비동기 런타임 `Context Bleed` 해소, 분산 트레이싱 플랫폼 직접 연동 | 높음 · 런타임 ABI 결합 |
