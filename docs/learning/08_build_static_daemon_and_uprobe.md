# [제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부

> 학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장 · 1차 목표 핵심 뼈대 완료) — 7장에서 생성한 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 이중 링버퍼(64B events + 200B pkt_events)와 16슬롯 멀티 PID LRU perf-map 캐시를 명시적 kray_daemon_ctx로 구동하는 daemon/ 30개 Modern C17 파일(5,712줄)과 tests/native/ 5개 하네스를 파일별 즉시 .o 컴파일과 파괴 실험으로 역추적·복원하고 1차 목표를 완료합니다.

**이전 장**: [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부](09_build_python_cli_and_verification_gates.md)

---

## 1. 사용자 공간 C17 멀티 번역 단위 구조와 가변 정적 전역 `0`개 원칙

커널 이중 링버퍼 출구에서 초당 수만 건의 이벤트를 손실 없이 읽고, `cgroup v2` 저메모리 맵 축소·`autoload` 프루닝·`r2048:` `kretprobe` 등록·`ELF` `.eh_frame` 파싱·16슬롯 멀티 PID LRU perf-map 해석을 수행하는 일은 저오버헤드 C 바이너리가 맡습니다. `daemon/`은 가변 정적 전역 변수를 완전히 없애고(`POSIX` 시그널 전용 `g_kray_exiting` 1개만 유지) 명시적 `struct kray_daemon_ctx *`를 주고받는 `11`개 공개 헤더와 `19`개 독립 `.c` 번역 단위로 컴파일되어 `glibc` 실행 파일 `tracer_daemon`으로 링크되며, 모든 파일이 `<= 392`줄(`FF-10 <= 400`줄), 모든 함수가 순환 복잡도 `<= 15`를 지킵니다.

| 순서 | 파일 | 줄 수 | 선행 의존 | 핵심 역할 |
| :-: | :--- | :-: | :--- | :--- |
| **Step 1** | [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | 200 | `progs/kray_common.h` | `32`버킷 `log2(us)` 히스토그램 ([`kray_hist_layer_label`](../../daemon/daemon_hist.h#L31), [`kray_hist_quantile_us`](../../daemon/daemon_hist.h#L88)) |
| **Step 2** | [`daemon/daemon_perfmap_parse.h`](../../daemon/daemon_perfmap_parse.h) · [`daemon_perfmap_parse.c`](../../daemon/daemon_perfmap_parse.c) | 45 · 214 | 표준 C17 | 순수 `/tmp/perf-<pid>.map` 줄·16진수·오버플로·ANSI(CWE-117) 정제 파서 |
| **Step 3** | [`daemon/daemon_perfmap.h`](../../daemon/daemon_perfmap.h) · [`daemon_perfmap.c`](../../daemon/daemon_perfmap.c) · [`daemon_perfmap_lru.c`](../../daemon/daemon_perfmap_lru.c) | 78 · 275 · 140 | `daemon_perfmap_parse.h` | `O_NOFOLLOW`(CWE-59)·`NSpid`·핫리로드 로더 + 16슬롯 멀티 PID LRU 캐시 |
| **Step 4** | [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 176 | `kray_common.h`, `.skel.h`, `perfmap.h` | 명시적 `struct kray_daemon_ctx`, `KRAY_PROFILE_FULL`/`LOW_OVERHEAD`, `extern volatile sig_atomic_t g_kray_exiting`, `<sysexits.h>` |
| **Step 5** | [`daemon/daemon_cli.h`](../../daemon/daemon_cli.h) · [`daemon_cli.c`](../../daemon/daemon_cli.c) · [`daemon_cli_usage.c`](../../daemon/daemon_cli_usage.c) | 30 · 374 · 93 | `daemon_types.h` | `getopt_long` 파서([`parse_cli_args`](../../daemon/daemon_cli.c#L36)), `-P`·`--capture-stack`·`--profile`, 도움말·배너 |
| **Step 6** | [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) · [`daemon_elf_symbols.c`](../../daemon/daemon_elf_symbols.c) · [`daemon_dwarf_decode.c`](../../daemon/daemon_dwarf_decode.c) · [`daemon_dwarf_ehframe.c`](../../daemon/daemon_dwarf_ehframe.c) · [`daemon_aarch64_ret.c`](../../daemon/daemon_aarch64_ret.c) | 71 · 219 · 163 · 283 · 343 | `daemon_types.h` | `libelf` 심볼([`resolve_elf_symbol_offset`](../../daemon/daemon_elf_symbols.c#L62)), DWARF `.eh_frame`, ARM64 `RET` 스캔([`scan_aarch64_ret_offsets`](../../daemon/daemon_aarch64_ret.c#L238)) |
| **Step 7** | [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) · [`daemon_preflight.c`](../../daemon/daemon_preflight.c) | 19 · 271 | `daemon_types.h` | 권한([`has_ebpf_capabilities`](../../daemon/daemon_preflight.c#L72)), `cgroup v2`, 사전 진단([`check_system_prerequisites`](../../daemon/daemon_preflight.c#L28)) |
| **Step 8** | [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) · [`daemon_sweeper.c`](../../daemon/daemon_sweeper.c) | 39 · 322 | `daemon_types.h` | 30초 TTL 정리([`sweep_stale_flows`](../../daemon/daemon_sweeper.c#L46)), `r2048:` 부착·회수([`kray_attach_kernel_program`](../../daemon/daemon_sweeper.c#L104), [`kray_cleanup_kretprobe_registry`](../../daemon/daemon_sweeper.c#L126)) |
| **Step 9** | [`daemon/daemon_uprobe.h`](../../daemon/daemon_uprobe.h) · [`daemon_uprobe.c`](../../daemon/daemon_uprobe.c) | 39 · 293 | `daemon_types.h`, `elf_ehframe.h` | 사용자 공간 Uprobe 및 AArch64 `RET` Uprobe 부착·링크 관리 |
| **Step 10** | [`daemon/daemon_attach.h`](../../daemon/daemon_attach.h) · [`daemon_attach.c`](../../daemon/daemon_attach.c) | 52 · 265 | `sweeper.h`, `uprobe.h` | [`apply_bpf_autoload_filters`](../../daemon/daemon_attach.c#L20)(`--profile low-overhead` 프루닝 포함), [`attach_kernel_programs`](../../daemon/daemon_attach.c#L104), [`cleanup_daemon_state`](../../daemon/daemon_attach.c#L198) |
| **Step 11** | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) · [`daemon_fmt_labels.c`](../../daemon/daemon_fmt_labels.c) · [`daemon_fmt_packet.c`](../../daemon/daemon_fmt_packet.c) · [`daemon_fmt_async.c`](../../daemon/daemon_fmt_async.c) · [`daemon_fmt_event.c`](../../daemon/daemon_fmt_event.c) · [`daemon_fmt_summary.c`](../../daemon/daemon_fmt_summary.c) | 67 · 313 · 146 · 198 · 332 · 260 | `daemon_types.h`, `daemon_hist.h` | 이중 링버퍼 콜백([`handle_telemetry_event`](../../daemon/daemon_fmt_event.c#L50), [`handle_packet_sample_event`](../../daemon/daemon_fmt_packet.c#L28)), LRU 스택 해석, [`print_always_on_kernel_histogram`](../../daemon/daemon_fmt_summary.c#L74) |
| **Step 12** | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 392 | 공개 헤더 6종 | [`main`](../../daemon/tracer_daemon.c#L82) 최상단, `kray_daemon_ctx`, [`apply_bpf_map_sizing`](../../daemon/tracer_daemon.c#L268), `ring_buffer__poll(..., 10)` + `ring_buffer__consume()` + 배치 `fflush(stdout)` |

---

## 2. 히스토그램·16슬롯 멀티 PID LRU perf-map·컨텍스트·CLI·ELF 스캐너 (`Step 1` ~ `Step 6`)

데몬 의존성 역추적·복원은 `libbpf` 의존성이 없는 리프 모듈인 [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h)(`200`줄)와 3종 perf-map 번역 단위(`daemon_perfmap_parse.c`, `daemon_perfmap.c`, `daemon_perfmap_lru.c`)에서 출발하며, 이 4개 파일은 macOS와 Linux 시뮬레이터 공유 라이브러리(`libtracer_kernel_sim`)에도 그대로 컴파일되어 멀티 PID 캐시 스래싱 차단을 단위 테스트로 직접 증명합니다. 이어 [`daemon/daemon_types.h`](../../daemon/daemon_types.h)에서 모든 상태를 `struct kray_daemon_ctx`에 담고, 명령줄 파서(`daemon_cli.c`·`daemon_cli_usage.c`)와 ELF/DWARF/ARM64 `RET` 4개 `.c` 번역 단위를 차례대로 작성합니다.

---

## 3. 커널 사전 점검, 고아 플로우 정리, Uprobe 및 훅 부착 (`Step 7` ~ `Step 10`)

일곱 번째부터 열 번째 모듈 쌍은 커널 적재 전의 안전성 검증, 실행 중 맵 위생, 그리고 전 계층 훅 부착과 역순 회수를 명시적 `daemon_ctx`로 수행합니다. [`daemon/daemon_preflight.c`](../../daemon/daemon_preflight.c)(`271`줄)는 `CAP_BPF`·`CAP_PERFMON`·`CAP_NET_ADMIN` 권한과 `/sys/kernel/btf/vmlinux`를 점검하고 `cgroup v2` 여유 메모리 `< 64 MiB` 시 `daemon_ctx->cgroup_low_headroom`을 켭니다. 이어 [`daemon/daemon_sweeper.c`](../../daemon/daemon_sweeper.c)(`322`줄)가 30초 TTL 정리와 `r2048:` 부착·회수를, [`daemon/daemon_uprobe.c`](../../daemon/daemon_uprobe.c)(`293`줄)와 [`daemon/daemon_attach.c`](../../daemon/daemon_attach.c)(`244`줄)가 `autoload` 프루닝·부착·정리를 분담합니다.

---

## 4. 이중 링버퍼 포매터 5개 `.c`와 `main()` 최상단 수명 주기 (`Step 11` ~ `Step 12`)

포매터 계층은 라벨·태그(`daemon_fmt_labels.c`), 전용 `pkt_events` 200B 콜백(`daemon_fmt_packet.c`), 16슬롯 멀티 PID LRU 스택 포매터(`daemon_fmt_async.c`), 전용 `events` 64B 콜백과 ARM64 `__ATOMIC_ACQUIRE` 배리어(`daemon_fmt_event.c`), 종료 요약·Prometheus 출력(`daemon_fmt_summary.c`) 5개 `.c` 번역 단위로 나눕니다. 마지막 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c)(`392`줄)는 `main()`에서 `kray_daemon_ctx`를 초기화한 뒤 `ring_buffer__new()`와 `ring_buffer__add()`로 두 링버퍼를 단일 `10 ms` `epoll` + `ring_buffer__consume()` 배치 `fflush(stdout)` 루프에 등록해 크기 분기 없이 7단계 수명 주기를 완결합니다.

```text
1. kray_daemon_ctx_init()      -- tracer_daemon.c: 설정·맵 FD·카운터·16슬롯 LRU 캐시 명시 초기화
2. parse_cli_args()            -- daemon_cli.c: -P/--packets · --capture-stack 포함 getopt_long, EX_USAGE(64)
3. check_system_prerequisites  -- daemon_preflight.c: 권한(EX_NOPERM=77), BTF, cgroup v2 저메모리 판정
4. apply_bpf_map_sizing()      -- tracer_daemon.c: 저메모리 시 events(1MiB)·pkt_events(256KiB)·LRU 10맵 축소
   apply_bpf_autoload_filters  -- daemon_attach.c: -L/-i/-b 미사용 프로브 적재 전 set_autoload(false) 프루닝
5. tracer_kernel_bpf__load()   -- tracer_daemon.c: 커널 검증기 통과 및 28개 맵 생성
6. attach_kernel_programs()    -- daemon_attach.c + daemon_uprobe.c: kretprobe r2048:, XDP, Uprobe(.eh_frame RET)
7. ring_buffer__new + __add    -- tracer_daemon.c: events(64B) + pkt_events(200B) 단일 epoll 폴링 후 역순 정리
```

---

## 5. `GNU C Library (glibc 2.34+)` 파일별 `.o` 빌드와 `1차 목표` 완료 판정

루트 [`Makefile`](../../Makefile)(`220`줄)에는 `daemon/%.o: daemon/%.c` 규칙이 정의되어 있으므로 `daemon/`의 19개 `.c` 번역 단위는 전체를 기다리지 말고 한 파일을 칠 때마다 즉시 `make daemon/<이름>.o`로 `-std=gnu17 -Wall -Werror` 컴파일을 통과시켜야 합니다. 19개 `.o`를 링크해 `tracer_daemon`과 `verify_release_gate.py elf`를 확인한 뒤 Phase 3의 `tests/native/` 5개 파일([`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) -> [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) -> [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) -> [`mock_server.cpp`](../../tests/native/mock_server.cpp) -> [`test_progs.c`](../../tests/native/test_progs.c))까지 마치면 `1차 목표 핵심 뼈대`(`66`파일)가 완료됩니다.

```bash
# 번역 단위 1개 완성 직후 즉시 컴파일 예시 -> 전체 링크 및 1차 목표 핵심 뼈대 통과 확인
make daemon/daemon_cli.o && make daemon/daemon_fmt_packet.o && make tracer_daemon
ls -1 daemon/*.o | wc -l
python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs
make sim-lib mock-binaries test_progs && sudo ./test_progs all
```

---

## 6. 1줄 의도적 파괴 실험 4종과 자가 점검

`daemon/`의 30개 파일이 왜 멀티 번역 단위, 명시적 컨텍스트, 보안 `perf-map` 로더, 이중 링버퍼 구조로 나뉘었는지 손끝으로 체감하려면 아래 4가지 1줄 의도적 파괴 실험을 실행한 뒤 원복합니다. 각 실험은 심볼릭 링크 공격 차단(`CWE-59`), 다중 프로세스 `perf-map` 캐시 스래싱 방지, 가변 정적 전역 `0`건 계약, 그리고 `-P` 패킷 전용 링버퍼 다중화 불변식이 실제로 깨지는 장면을 즉시 보여 줍니다. 실험을 마친 뒤에는 반드시 1줄을 원복하고 `make tracer_daemon`과 `tests/test_phase1_mn_and_stack.py`(`19/19`) 통과를 다시 확인합니다.

| 실험 | 임시 파괴 위치 (1줄) | 기대되는 실패 신호 | 확인하는 데몬 불변식 |
| :-: | :--- | :--- | :--- |
| **B8-1** | `daemon/daemon_perfmap.c` `open()`에서 `O_NOFOLLOW` 플래그 제거 | `tests/test_phase1_mn_and_stack.py` `T0-05` / `T1-03` 심볼릭 링크 거부 테스트 실패 | `/tmp/perf-<pid>.map` 심볼릭 링크 탈출(`CWE-59`) 차단 |
| **B8-2** | `daemon/daemon_perfmap.h`에서 `KRAY_PERFMAP_LRU_SLOTS`를 `16U` -> `1U`로 임시 축소 | `tests/test_phase1_mn_and_stack.py` `T1-08` 16-PID 적중/축출 테스트 실패 | `-t 0` 다중 PID 환경에서 `perf-map` 재파싱 스래싱 방지 |
| **B8-3** | `daemon/daemon_fmt_event.c` 상단에 `static int dummy_state = 0;` 추가 | `tests/test_phase1_mn_and_stack.py` `T1-10` 가변 정적 전역 `0`건 계약 실패 | `g_kray_exiting` 외 모든 상태는 `struct kray_daemon_ctx *` 경유 |
| **B8-4** | `daemon/tracer_daemon.c`에서 `ring_buffer__add(rb, pkt_fd, ...)` 호출 주석 처리 | 실커널 `verify_live_kernel_packets.py` `-P` 패킷 레코드 `0`건으로 실패 | 단일 `epoll` 루프에서 `events`(64B)와 `pkt_events`(200B) 병행 소비 |

- **8장 자가 점검 질문**: (1) `daemon/daemon_perfmap*.c` 3개 번역 단위가 리눅스 전용 `libbpf` 없이 macOS 시뮬레이터 공유 라이브러리에도 링크되는 이유는 무엇인가? (2) `ring_buffer__new` + `ring_buffer__add`가 단일 링버퍼 크기 분기(`sz == 200`)보다 안전한 이유는 무엇인가? (3) `g_kray_exiting`만 유일한 전역 변수(`volatile sig_atomic_t`)로 남겨 둔 POSIX 규격 이유는 무엇인가?

다음 [[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부](09_build_python_cli_and_verification_gates.md)에서는 데몬 출력을 해석·시각화·검증하는 Python 제어 평면과 스크립트·테스트 전체를 역추적·복원 검증합니다.
