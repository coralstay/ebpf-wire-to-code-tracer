# eBPF로 커널에서 애플리케이션 비동기 스레드 컨텍스트 · 스택을 확인하기 위한 원문 · 실제 소스코드 조사 보고서

> **목적**: 구현에 앞서 **"리눅스 커널 `eBPF`에서 애플리케이션 단의 비동기 스레드(`M:N` 코루틴·고루틴·Virtual Thread) 컨텍스트와 콜스택을 확인하려면 실제로 무엇이 필요한가?"** 를 최신 공식 표준(2025~2026)과 프로덕션 오픈소스 실제 C/eBPF 소스코드 원문으로 직접 확인하고 판단하기 위한 조사 문서입니다.
>
> **로컬 확보 완료**: 본 문서에 인용된 모든 원문 명세·커널 소스는 `ref/snapshots/`에, 모든 프로덕션 오픈소스 코드는 `ref/oss/`에 이미 내려받아 두었습니다(`python3 ref/sync_ref.py status`로 확인).

---

## 0. 먼저 문제를 두 축으로 분리해야 합니다

"커널 `eBPF`로 어플단의 비동기 스레드 스택을 본다"는 목표는 실제로 **서로 다른 두 개의 문제**가 합쳐져 있습니다. 프로덕션 생태계도 두 도구를 아예 분리해 만들고 `OTEP 4719 + OTEP 4947`로 둘을 연결합니다.

| 축 | 해결하려는 질문 | 대표 프로덕션 오픈소스 (로컬 확보됨) | 핵심 난관 |
| :---: | :--- | :--- | :--- |
| **축 A: 비동기 컨텍스트 상관 (`Context Attribution`)** | "지금 OS 스레드 `TID=100`이 처리 중인 작업이 **요청 A인가 요청 B인가**? 다른 스레드 `TID=101`로 옮겨간 뒤에도 이어지는가?" | `OpenTelemetry eBPF Instrumentation (OBI)` (`ref/oss/oss_otel_ebpf/`), `Grafana Beyla` (`ref/oss/oss_grafana_beyla/`) | 사용자 공간 코루틴 전환은 시스템 콜 0회(커널 불가시). 런타임 내부 Uprobe 또는 ELF `TLS`/메모리 공유 계약이 필요 |
| **축 B: 비동기·네이티브 스택 언와인딩 (`Stack Unwinding`)** | "지금 인터럽트/훅이 걸린 순간, **프레임 포인터 없는 네이티브 + 인터프리터/JIT/코루틴의 실제 콜스택**은 무엇인가?" | `OpenTelemetry eBPF Profiler` (`ref/oss/oss_otel_ebpf_profiler/`), `Parca Agent` (`ref/oss/oss_parca_agent/`), Linux `unwind_user` + `SFrame` | `DWARF .eh_frame`은 커널 안에서 해석하기 무겁고, Python/JVM/Go는 네이티브 스택과 별도의 가상 스택·프레임 체인을 가짐 |

---

## 1. 원문 자료 1 — OpenTelemetry 공식 표준: `OTEP 4719` + `OTEP 4947` + `Polar Signals Custom Labels v1`

### 확보된 원문 스냅샷 · 실제 소스코드
- **OTEP 4719 (프로세스 컨텍스트 공유 원문)**: `ref/snapshots/otep_4719_process_ctx.txt` ([GitHub 원문](https://raw.githubusercontent.com/open-telemetry/opentelemetry-specification/main/oteps/profiles/4719-process-ctx.md))
- **OTEP 4947 (ELF `TLS` 스레드 컨텍스트 원문)**: `ref/snapshots/otep_4947_thread_ctx.txt` ([GitHub 원문](https://raw.githubusercontent.com/open-telemetry/opentelemetry-specification/main/oteps/profiles/4947-thread-ctx.md))
- **Polar Signals Custom Labels v1 ABI 원문**: `ref/oss/oss_custom_labels/custom-labels-v1.md`
- **실제 커널 eBPF `prctl` 감지 코드**: `ref/oss/oss_otel_ebpf_profiler/support/ebpf/prctl_monitor.ebpf.c`
- **실제 커널 eBPF `ELF TLS / DTV` 읽기 코드**: `ref/oss/oss_otel_ebpf_profiler/support/ebpf/tsd.h`
- **OTel Custom Labels 설계 문서**: `ref/oss/oss_otel_ebpf_profiler/design-docs/00002-custom-labels/README.md`

### 핵심 원문 내용 & 실전 함정 (소스코드 근거)

1. **프로세스 컨텍스트 발행 프로토콜 (`OTEP 4719`, `otep_4719_process_ctx.txt:L38-45, L130-158`)**:
   - 앱 SDK가 `memfd_create("OTEL_CTX", ...)` + `mmap` + `madvise(MADV_DONTFORK)` 후 **32바이트 헤더**(`"OTEL_CTX"` 8B 시그니처 · `version` 4B · `payload_size` 4B · `monotonic_published_at_ns` 8B · `payload` 포인터 8B)를 기록하고 마지막에 `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, len, "OTEL_CTX")`를 호출합니다.
   - `prctl_monitor.ebpf.c` 실제 코드에서 드러난 핵심 커널 함정 3가지:
     - **`sys_enter_prctl`이 아니라 `sys_exit_prctl`에 부착 (`L21-27`)**: 진입 시점에 유저 공간에 통지하면 커널이 VMA 이름을 붙이기 전에 `/proc/<pid>/maps`를 읽어 놓칠 수 있습니다.
     - **`ARM64` 레지스터 보존 (`L50-56`)**: `sys_exit` 시 `regs.regs[0]`이 반환값으로 덮어쓰이므로 첫 번째 인자(`option`)는 반드시 **`regs.orig_x0`** 에서 읽어야 합니다.
     - **구형 커널 폴백 (`L71-106`)**: `Linux < 5.17`이나 `CONFIG_ANON_VMA_NAME`이 꺼진 커널에서는 `prctl(PR_SET_VMA)`가 에러를 반환하지만, eBPF가 호출 시도 자체를 감지하고 `bpf_probe_read_user(&signature, 8, addr)`로 `"OTEL_CTX"` 시그니처를 직접 확인합니다.

2. **스레드 로컬 컨텍스트 레코드 레이아웃 (`OTEP 4947`, `otep_4947_thread_ctx.txt:L114-138`)**:
   - 단순 8바이트 슬롯을 넘어 OpenTelemetry가 표준화 중인 **28바이트 고정 헤더 + 가변 속성** 구조입니다:
     ```text
     Offset  Size  Field
     0       16B   trace_id        (W3C Trace Context 128-bit)
     16      8B    span_id         (W3C Trace Context 64-bit)
     24      1B    valid           (1=유효, 그 외=무시)
     25      1B    trace_flags     (W3C flags + 2바이트 정렬)
     26      2B    attrs_data_size (커스텀 속성 버퍼 크기, 총 640B 이하 권장)
     28      N B   attrs_data      ([key_idx:u8, len:u8, utf8_bytes[len]] 연속 패킹)
     ```
   - **캐시라인 설계 근거 (`L136-138`)**: 고정 헤더 28B + 속성 1~2개(`http_route`, `http_method`)를 합쳐도 **64바이트 CPU 캐시라인 1개**에 들어가므로 `bpf_probe_read_user()` 비용을 최소화합니다.
   - **동시성 모델의 핵심 통찰 (`L202-207`)**: 스레드 로컬 레코드는 **자기 스레드만 쓰고, eBPF가 읽을 때는 해당 스레드가 커널 인터럽트/트랩으로 멈춘 상태(Signal-handler semantics)** 입니다. 따라서 CPU 메모리 배리어(`seq_cst`)가 불필요하고 **런타임 비용 0인 컴파일러 펜스(`atomic_signal_fence`)** 만으로 충분합니다.

3. **커널 eBPF에서 `ELF TLS`를 읽을 때 마주치는 진짜 복잡도 (`tsd.h:L69-143`, `custom-labels-v1.md:L29-46`)**:
   - `task_struct`에서 스레드 포인터 기준(`x86_64` `thread.fsbase`, `ARM64` `tp_value`)을 읽기 위해 `tpbase_offset`을 런타임에 주입합니다(`tsd.h:L129-135`).
   - 메인 실행 파일의 정적 TLS(`dtv_pos == 0`)는 `tsd_base + tls_offset` 1회 읽기로 끝나지만, 동적 공유 라이브러리(`.so`, `Global Dynamic / TLSDESC`)는 **`tsd_base + dtv_offset` ➔ `DTV (Dynamic Thread Vector)` ➔ `dtv + dtv_pos` (`musl` 8B vs `glibc` 16B!) ➔ `tls_block + tls_offset`** 의 3단 역참조가 필요하며, `glibc`의 지연 할당(`TLS_DTV_UNALLOCATED == (void*)-1`) 예외까지 처리해야 합니다(`tsd.h:L87-105`).
   - **OTEP 4947이 직접 밝힌 언어별 한계 (`otep_4947_thread_ctx.txt:L308-343`)**:
     - **ELF TLS 적합**: C/C++, Rust, Java(JNI/FFM), .NET, Python(3.14+ `PyContext_WatchCallback`, 구버전은 몽키패칭), Ruby
     - **ELF TLS 부적합(제외 결정)**: **Go** (초미세 고루틴 전환 + cgo/FFI 비용 때문에 대신 `go_pprof_labels_v1` 사용) · **Node.js** (Node-API 경계 비용 때문에 런타임 내부 디스커버리 사용, 메모리 레코드 포맷만 재사용)

---

## 2. 원문 자료 2 — 리눅스 커널 · ELF 스택 언와인딩 진화 (`.eh_frame` ➔ `.sframe` / `unwind_user`)

### 확보된 원문 스냅샷 · 커널 소스코드
- **GNU Binutils SFrame 공식 명세**: `ref/snapshots/gnu_sframe_spec.txt` ([Sourceware 원문](https://sourceware.org/binutils/docs/sframe-spec.html))
- **업스트림 리눅스 커널 `unwind_user` 헤더 & 구현**: `ref/snapshots/linux_hdr_unwind_user.txt`, `ref/snapshots/linux_src_unwind_user.txt` (`kernel/unwind/user.c`)
- **리눅스 커널 `rseq` & `prctl` UAPI 헤더**: `ref/snapshots/linux_hdr_rseq.txt`, `ref/snapshots/linux_hdr_prctl.txt`
- **현역 eBPF 네이티브 `.eh_frame` 언와인더 실제 코드**: `ref/oss/oss_otel_ebpf_profiler/support/ebpf/native_stack_trace.ebpf.c`, `ref/oss/oss_otel_ebpf_profiler/support/ebpf/native_stack_trace.h`

### 핵심 확인 사실
1. **왜 `.sframe` (`PT_GNU_SFRAME`, `SHT_GNU_SFRAME`)가 등장했는가**:
   - `DWARF .eh_frame`은 C++ 예외 복원을 위한 튜링 완전 바이트코드 인터프리터가 필요해 커널 내부에서 직접 실행할 수 없습니다.
   - `SFrame`은 스택 추적에 필요한 3가지(**`CFA` · `FP` · `RA`**)만 고정 오프셋 테이블로 저장해 커널이 바이너리 로드 시(`PT_GNU_SFRAME`) 직접 파싱할 수 있게 합니다(`x86_64`, `ARM64`, `s390x`).
2. **현재 업스트림 리눅스 커널(`kernel/unwind/user.c`)의 실제 상태**:
   - `linux_src_unwind_user.txt:L85-161`을 직접 확인하면, 범용 사용자 공간 스택 워커(`unwind_user()`)와 `UNWIND_USER_TYPE_FP`가 머지되어 있고 `switch (type)` 구조에 `.sframe` 백엔드가 플러그인되는 단계입니다.
   - **현실적 시사점**: `Rocky Linux 9.8` (`5.14`)이나 현재 대다수 운영 커널(`5.15 ~ 6.12`)에는 커널 내장 `SFrame` 언와인더가 아직 없으므로, 지금 당장 프레임 포인터 없는 바이너리의 스택을 eBPF로 얻으려면 `OTel eBPF Profiler`처럼 **유저 공간에서 `.eh_frame`을 2단계 델타 테이블(`exe_id_to_X_stack_deltas`)로 압축해 BPF 맵에 올리고 eBPF 안에서 이진 탐색**하거나(`native_stack_trace.ebpf.c:L78-80`), 대상 바이너리에 `-fno-omit-frame-pointer` + `bpf_get_stack(..., BPF_F_USER_STACK)`을 쓰는 것이 현실적입니다.

---

## 3. 원문 자료 3 — 4대 비동기 런타임 실제 eBPF 소스코드 비교 (로컬에서 바로 열람 가능)

| 런타임 | 로컬 원문 · 소스코드 경로 | 컨텍스트 추적 방식 (축 A) | 스택 걷기 방식 (축 B) | 핵심 난관 · 유지보수 비용 |
| :--- | :--- | :--- | :--- | :--- |
| **Python `asyncio` / `uvloop`** | `ref/oss/oss_otel_ebpf/devdocs/python-asyncio-context-propagation.md`<br>`ref/oss/oss_otel_ebpf_profiler/support/ebpf/python_tracer.ebpf.c` | `_asyncio_Task___init__` · `task_step` · `PyContext_CopyCurrent`(`context_new_from_vars`) · `context_run` · `context_tp_dealloc` **5대 CPython 내부 심볼 Uprobe** + `TaskObj*`/`PyContext*` 세대 번호 검증 | `PyThreadState` ➔ `PyFrameObject` (`f_code` · `f_back` · `f_lasti`) 체인을 `bpf_probe_read_user`로 순회 (10~15프레임씩 `tail_call` 분할) | CPython 3.9~3.14 매 버전 구조체 오프셋 변동(3.14는 `_PyStackRef` 하위 1비트 `~1ULL` 마스킹 필요), 무료 스레드(free-threaded) 빌드 미지원 |
| **Go (`goroutine`)** | `ref/oss/oss_otel_ebpf_profiler/support/ebpf/go_runtime.h`<br>`ref/oss/oss_otel_ebpf/devdocs/runtimes/go.md`<br>`ref/oss/oss_otel_ebpf_profiler/design-docs/00002-custom-labels/README.md` | `TLS (tsd_base + tls_offset)` 또는 `ARM64` `!iscgo`의 `r28` 레지스터로 `runtime.g` 포인터 획득 ➔ `g.goid` · `g.labels` (`pprof labels`, Go 1.23 맵 vs 1.24+ 정렬 리스트) | 네이티브 스택 + `runtime.morestack` 중 `g0` 스택 전환 시 `gobuf`에서 호출자 `sp/pc/bp` 복구(`go_runtime.h:L125-130`) + `.gopclntab` 심볼 복원 | Go 마이너 버전마다 `g`/`m`/`labels` 오프셋 변동, 스트립 바이너리는 기계어 명령어 패턴 매칭(`MOV [RIP+disp]`)까지 동원 |
| **Java / JVM (`Virtual Threads`)** | `ref/oss/oss_otel_ebpf/devdocs/runtimes/jvm.md`<br>`ref/oss/oss_otel_ebpf/devdocs/java-agent-design.md`<br>`ref/oss/oss_otel_ebpf_profiler/support/ebpf/hotspot_tracer.ebpf.c` | **순수 eBPF만으로 안 함**: HotSpot 동적 Attach로 경량 Java Agent 주입 + `ioctl` 채널(`java-tls-ioctl-security.md`) 또는 OTEP 4947 ELF TLS(JNI/FFM) | `hotspot_tracer.ebpf.c` (`36 KB`!) — HotSpot JIT 컴파일 프레임과 인터프리터 프레임을 구분해 혼합 언와인딩 | HotSpot 빌드(Corretto/GraalVM/Zulu ARM64)마다 `.note.stapsdt` 유무 상이, JIT 코드 캐시 역매핑 난이도 최상 |
| **HTTP/2 · gRPC 다중 스트림** | `ref/oss/oss_otel_ebpf/devdocs/context-propagation.md` (`L44-79`)<br>`ref/oss/oss_otel_ebpf/devdocs/grpc-context-propagation.md` | 단일 TCP 소켓에 N개 스트림이 겹치므로 TCP Option(kind 25) 불가(미들박스 `RST` 위험) ➔ HPACK `HEADERS` 프레임 단위 `traceparent` 파싱/주입 | 네이티브/런타임 스택과 스트림 ID 결합 | TLS 암호화 시 `SSL_read`/`SSL_write` Uprobe 병행 필수 |

---

## 4. 판단을 위한 핵심 정리 (읽어보시고 결정하실 3가지 갈림길)

실제 프로덕션 소스코드(`OTel eBPF Profiler`의 eBPF C 코드만 `~250 KB`, 런타임별 Go/C 오프셋 테이블 수만 줄)를 열어 보면 **"왜 이 영역이 어려운가"** 가 명확해집니다. 구현 전에 아래 3가지를 판단하시면 방향이 깔끔하게 잡힙니다.

### 판단 포인트 1: 우리가 진짜 얻고 싶은 것은 무엇인가?
- **선택 1-A (축 A 중심 — `M:N` 요청 상관 + `kray` 7계층 정확도)**: "1개의 OS 스레드에서 여러 비동기 요청이 겹칠 때 `L2~L7`과 다운스트림 DB 호출의 지연이 서로 섞이지 않게 격리하는 것"
- **선택 1-B (축 B 중심 — 커널에서 비동기 앱 콜스택 캡처)**: "특정 시점(느린 시스콜, `Off-CPU`, `futex`, `sk_rcvbuf` 대기)에 파이썬/Go/C++의 **함수 콜스택 전체**를 커널 eBPF로 떠오는 것"
- **선택 1-C (축 A + 축 B 단계적 결합)**: 먼저 축 A로 요청 단위 격리를 완성한 뒤, 축 B(네이티브 `bpf_get_stack`/`.eh_frame` ➔ 특정 런타임 1종 선택)로 확장

### 판단 포인트 2: "무수정(Zero-Touch)" vs "표준 컨텍스트 계약(`OTEP 4719/4947` · 경량 슬롯)"
- **무수정(Zero-Touch)** 은 Go/Python/JVM 런타임별로 Uprobe 5~10개 + 버전별 구조체 오프셋 유지보수가 반드시 따라옵니다(실제로 `OTel OBI`도 Python `asyncio` 하나를 위해 5개 내부 심볼과 `PyContext*` 세대 관리 맵 3개를 두고, Java는 아예 Java Agent를 주입합니다).
- **표준 컨텍스트 계약 (`OTEP 4719` + `OTEP 4947` 28B 레코드 또는 단순 8B `prctl` 슬롯)** 은 언어별 내부 구조체를 몰라도 **단 하나의 커널 메커니즘**으로 C/C++/Rust/Java/Python/Go(미들웨어)를 관통하지만, 대상 앱에 10줄 내외의 얇은 어댑터(또는 OTel SDK 설정)가 필요합니다.

### 판단 포인트 3: 첫 번째 실증 타겟을 하나로 좁힌다면?
1. **언어 중립 1단계 + 표준 계약 (`prctl` + `OTEP 4947` 28B 호환 레코드)** + `Python asyncio` 실커널(`ebpf-wire-to-code-tracer`) 검증 *(향후 `ADR-02 Proposed` 검토안; `v2.0.4` 미구현)*
2. **무수정(Zero-Touch) `Python asyncio` 1종 심층 구현** (`ref/oss/oss_otel_ebpf/devdocs/python-asyncio-context-propagation.md` + `python_tracer.ebpf.c` 패턴 직접 구현·실증)
3. **무수정(Zero-Touch) `Go goroutine` 1종 심층 구현** (`go_runtime.h` `r28`/`TLS` + `goid` + `.gopclntab` 직접 구현·실증)
4. **네이티브 스택 언와인딩 (`bpf_get_stack` + `.eh_frame` 압축 테이블 / `SFrame` 실험)** 으로 `L5/L6 Off-CPU` 지점의 유저 콜스택 자동 수집

---

## 5. 바로 열어볼 추천 원문 TOP 6 (로컬 경로)

1. `ref/snapshots/otep_4947_thread_ctx.txt` — OpenTelemetry ELF TLS 스레드 컨텍스트 공식 초안 전문
2. `ref/snapshots/otep_4719_process_ctx.txt` — OpenTelemetry `mmap` + `prctl(PR_SET_VMA)` 프로세스 컨텍스트 전문
3. `ref/oss/oss_otel_ebpf_profiler/support/ebpf/prctl_monitor.ebpf.c` — `sys_exit_prctl` 감지 실제 eBPF C 코드 (114줄)
4. `ref/oss/oss_otel_ebpf_profiler/support/ebpf/tsd.h` — `x86_64`/`ARM64` `ELF TLS` + `DTV` 읽기 실제 eBPF C 코드 (143줄)
5. `ref/oss/oss_otel_ebpf/devdocs/python-asyncio-context-propagation.md` — Python `asyncio`/`uvloop` 무수정 eBPF 컨텍스트 전파 아키텍처
6. `ref/oss/oss_otel_ebpf_profiler/support/ebpf/go_runtime.h` & `python_tracer.ebpf.c` — Go `runtime.g`/`morestack` 및 Python `PyFrameObject` 실제 eBPF C 코드
