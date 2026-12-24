# [제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 데몬 21개 파일과 하네스 따라치기

> 학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장) — 7장에서 생성한 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 64바이트 이벤트·200바이트 패킷 샘플·비동기 메타·꼬리 사용자 스택을 소비하는 daemon/ 21개 Modern C17 파일(4,960줄 · 최대 393줄)을 따라치고, GNU C Library (glibc 2.34+) 빌드와 tests/native/ 5개 하네스를 검증합니다.

**이전 장**: [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 210개 파일) 따라치기](09_build_python_cli_and_verification_gates.md)

---

## 1. 사용자 공간 C17 데몬의 역할과 21개 소형 모듈 분해 원칙

커널 링버퍼 출구에서 초당 수만 건의 이벤트를 손실 없이 읽어 내리고, `cgroup v2` 저메모리 맵 축소·`autoload` 프루닝·`r2048:` `kretprobe` 등록·`ELF` `.eh_frame` 파싱·보안 `/tmp/perf-<pid>.map` 해석을 수행하는 일은 저오버헤드 C 바이너리가 맡습니다. [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c)(`323`줄)는 20개 헤더를 계층적으로 포함해 단일 번역 단위로 `glibc` 실행 파일 `tracer_daemon`을 생성하며, 모든 파일이 `<= 393`줄(`FF-10 <= 400`줄), 모든 함수가 확장 순환 복잡도 `<= 15`, `ISO/IEC 9899:2018 (-std=gnu17)` 전방 선언과 `main()` 최상단 탑다운 구조를 지킵니다.

| 순서 | 파일 | 줄 수 | 선행 의존 | 핵심 역할 |
| :-: | :--- | :-: | :--- | :--- |
| **Step 1** | [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | 200 | `progs/kray_common.h` | `32`버킷 `log2(us)` 히스토그램 ([`kray_hist_layer_label`](../../daemon/daemon_hist.h#L26), [`kray_hist_quantile_us`](../../daemon/daemon_hist.h#L88)) |
| **Step 2** | [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 169 | `progs/kray_common.h`, `.skel.h` | 전역 `config`, `volatile sig_atomic_t exiting`, 시그널·버전·`<sysexits.h>` 상수 |
| **Step 3** | [`daemon/daemon_cli.h`](../../daemon/daemon_cli.h) | 387 | `daemon_types.h` | `getopt_long` 파서([`parse_cli_args`](../../daemon/daemon_cli.h#L39)), `-P/--packets`·도움말·`EX_USAGE(64)` |
| **Step 4** | [`daemon/daemon_elf_symbols.h`](../../daemon/daemon_elf_symbols.h) | 225 | `daemon_types.h` | `libelf` `.symtab`/`.dynsym` 해석([`resolve_elf_symbol_offset`](../../daemon/daemon_elf_symbols.h#L72)) |
| **Step 5** | [`daemon/daemon_dwarf_decode.h`](../../daemon/daemon_dwarf_decode.h) | 192 | `daemon_types.h` | DWARF `ULEB128`/`SLEB128` 및 `DW_EH_PE_*` 포인터 디코더 |
| **Step 6** | [`daemon/daemon_dwarf_ehframe.h`](../../daemon/daemon_dwarf_ehframe.h) | 282 | `elf_symbols.h`, `dwarf_decode.h` | `.eh_frame` `CIE`/`FDE` 파서 및 함수 경계(`[lo, hi)`) 해석 |
| **Step 7** | [`daemon/daemon_aarch64_ret.h`](../../daemon/daemon_aarch64_ret.h) | 346 | `daemon_dwarf_ehframe.h` | ARM64 예외 안전 `RET` 스캔([`scan_aarch64_ret_offsets`](../../daemon/daemon_aarch64_ret.h#L44)) |
| **Step 8** | [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) | 19 | Step 4~7 헤더 | ELF·DWARF·ARM64 `RET` 스캐너 통합 우산 헤더 |
| **Step 9** | [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) | 274 | `daemon_types.h`, `elf_ehframe.h` | 권한([`has_ebpf_capabilities`](../../daemon/daemon_preflight.h#L22)), `cgroup v2`, 사전 진단([`check_system_prerequisites`](../../daemon/daemon_preflight.h#L34)) |
| **Step 10** | [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) | 326 | `daemon_types.h` | 30초 TTL 정리([`sweep_stale_flows`](../../daemon/daemon_sweeper.h#L53)), `r2048:` 부착·회수([`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L112), [`kray_cleanup_kretprobe_registry`](../../daemon/daemon_sweeper.h#L134)) |
| **Step 11** | [`daemon/daemon_uprobe.h`](../../daemon/daemon_uprobe.h) | 263 | `daemon_types.h`, `elf_ehframe.h` | 사용자 공간 Uprobe 및 AArch64 `RET` Uprobe 부착·링크 관리 |
| **Step 12** | [`daemon/daemon_attach.h`](../../daemon/daemon_attach.h) | 251 | `preflight.h`, `sweeper.h`, `uprobe.h` | [`apply_bpf_autoload_filters`](../../daemon/daemon_attach.h#L40), [`attach_kernel_programs`](../../daemon/daemon_attach.h#L114), [`cleanup_daemon_state`](../../daemon/daemon_attach.h#L202) |
| **Step 13** | [`daemon/daemon_fmt_labels.h`](../../daemon/daemon_fmt_labels.h) | 247 | `daemon_types.h` | 계층·색상(`NO_COLOR`)·주소·프로토콜·드롭 사유 룩업 테이블 |
| **Step 14** | [`daemon/daemon_fmt_packet.h`](../../daemon/daemon_fmt_packet.h) | 134 | `daemon_fmt_labels.h` | 200B 라이브 패킷 샘플(`KRAY_PKT_SAMPLE_MAGIC`) JSONL·16진수/ASCII 출력 |
| **Step 15** | [`daemon/daemon_perfmap_parse.h`](../../daemon/daemon_perfmap_parse.h) | 222 | 표준 C17 | 순수 `/tmp/perf-<pid>.map` 줄·16진수·오버플로·ANSI(CWE-117) 정제 파서 |
| **Step 16** | [`daemon/daemon_perfmap.h`](../../daemon/daemon_perfmap.h) | 237 | `daemon_perfmap_parse.h` | `O_NOFOLLOW`(CWE-59)·`S_ISREG`·UID·컨테이너 `NSpid`·핫리로드 로더 |
| **Step 17** | [`daemon/daemon_fmt_async.h`](../../daemon/daemon_fmt_async.h) | 192 | `daemon_fmt_labels.h`, `daemon_perfmap.h` | `req_async_meta_map`·`user_stack_map` 조회 및 가산 JSON/텍스트 출력 |
| **Step 18** | [`daemon/daemon_fmt_event.h`](../../daemon/daemon_fmt_event.h) | 361 | `daemon_fmt_packet.h`, `daemon_fmt_async.h` | 링버퍼 콜백([`handle_event`](../../daemon/daemon_fmt_event.h#L40)), ARM64 `__ATOMIC_ACQUIRE`, 64B 이벤트 출력 |
| **Step 19** | [`daemon/daemon_fmt_summary.h`](../../daemon/daemon_fmt_summary.h) | 256 | `daemon_fmt_labels.h`, `daemon_hist.h` | 히스토그램 요약([`print_always_on_kernel_histogram`](../../daemon/daemon_fmt_summary.h#L75)) 및 `[VERDICT]` |
| **Step 20** | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) | 21 | Step 13~19 헤더 | 포매터 통합 우산 헤더 |
| **Step 21** | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 323 | 위 헤더 전부 | [`main`](../../daemon/tracer_daemon.c#L44) 최상단 배치, [`apply_bpf_map_sizing`](../../daemon/tracer_daemon.c#L194), 링버퍼 폴링 루프 |

---

## 2. 히스토그램·공통 타입·CLI·ELF/DWARF 스캐너 (`Step 1` ~ `Step 8`)

데몬 따라치기는 리프 헤더인 [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h)(`200`줄)와 [`daemon/daemon_types.h`](../../daemon/daemon_types.h)(`169`줄)에서 출발합니다. `daemon_hist.h`는 `KRAY_USER_DAEMON` 가드로 커널 선언을 끄고 32버킷 분위수를 계산해 macOS 시뮬레이터에서도 그대로 재사용되며, 이어 [`daemon/daemon_cli.h`](../../daemon/daemon_cli.h)(`387`줄)에서 `-P` 패킷 캡처를 포함한 명령줄 옵션을 검증합니다. 다음으로 기존 909줄짜리 대형 ELF 스캐너를 심볼 해석(`daemon_elf_symbols.h`), DWARF 디코더(`daemon_dwarf_decode.h`), `.eh_frame` 파서(`daemon_dwarf_ehframe.h`), ARM64 `RET` 스캐너(`daemon_aarch64_ret.h`), 우산 헤더(`daemon_elf_ehframe.h`) 5개 소형 모듈로 나눠 차례대로 작성합니다.

---

## 3. 커널 사전 점검, 고아 플로우 정리, Uprobe 및 훅 부착 (`Step 9` ~ `Step 12`)

아홉 번째부터 열두 번째 헤더는 커널 적재 전의 안전성 검증, 실행 중 맵 위생, 그리고 전 계층 훅 부착과 회수를 담당합니다. [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h)(`274`줄)는 `CAP_BPF`·`CAP_PERFMON`·`CAP_NET_ADMIN` 권한과 `/sys/kernel/btf/vmlinux`를 확인하고 `cgroup v2` 가용 메모리 `< 64 MiB` 시 저메모리 축소 플래그를 켭니다. 이어 [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h)(`326`줄)가 30초 TTL 고아 정리와 `r2048:` 부착·회수를, [`daemon/daemon_uprobe.h`](../../daemon/daemon_uprobe.h)(`263`줄)와 [`daemon/daemon_attach.h`](../../daemon/daemon_attach.h)(`251`줄)가 `autoload` 프루닝·훅 부착·역순 정리를 깔끔히 분담합니다.

---

## 4. 링버퍼·비동기 포매터·perf-map 8종과 `main()` 최상단 수명 주기 (`Step 13` ~ `Step 21`)

포매터 계층은 라벨 테이블(`daemon_fmt_labels.h`), 200B 패킷 샘플(`daemon_fmt_packet.h`), 보안 `/tmp/perf-<pid>.map` 파서·로더(`daemon_perfmap_parse.h`, `daemon_perfmap.h`), `M:N`·꼬리 스택 포매터(`daemon_fmt_async.h`), 링버퍼 콜백 `handle_event`와 ARM64 `__ATOMIC_ACQUIRE` 배리어가 담긴 이벤트 출력(`daemon_fmt_event.h`), 종료 요약(`daemon_fmt_summary.h`), 우산 헤더(`daemon_formatter.h`) 8개 파일로 나눕니다. 마지막 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c)(`323`줄)는 상단에 전방 선언과 `main()`을 배치해 7단계 수명 주기를 한눈에 읽을 수 있습니다.

```text
1. parse_cli_args()           -- daemon_cli.h: -P/--packets · --capture-stack 포함 getopt_long, EX_USAGE(64)
2. check_system_prerequisites -- daemon_preflight.h: 권한(EX_NOPERM=77), BTF, cgroup v2 저메모리 판정
3. tracer_kernel_bpf__open()  -- tracer_daemon.c: 스켈레톤 열기 (커널 적재 전)
4. apply_bpf_map_sizing()     -- tracer_daemon.c: cgroup 저메모리 시 링버퍼(1 MiB)·LRU 10맵·user_stack_map 축소
   apply_bpf_autoload_filters -- daemon_attach.h: -L/-i/-b 미사용 프로브 적재 전 set_autoload(false) 프루닝
5. tracer_kernel_bpf__load()  -- tracer_daemon.c: 커널 검증기 통과 및 27개 맵 생성
6. attach_kernel_programs()   -- daemon_attach.h + daemon_uprobe.h: kretprobe r2048:, XDP, Uprobe(.eh_frame RET)
7. ring_buffer__poll() 루프   -- tracer_daemon.c: SIGPIPE 무시, 종료 시 perfmap 캐시 및 훅 역순 회수
```

---

## 5. `GNU C Library (glibc 2.34+)` 하드닝 빌드와 `tests/native/` 5개 하네스 검증

`daemon/` 21개 Modern C17 파일을 마쳤으면 루트 [`Makefile`](../../Makefile)(`211`줄)로 `-std=gnu17` `tracer_daemon`을 컴파일하고 `verify_release_gate.py elf`로 `libc.so.6` 링크·`musl` 0건·비실행 스택(`GNU_STACK`)·전체 재배치 보호(`RELRO`)를 확인합니다. 이어 Phase 3 순서대로 `tests/native/` 5개 파일([`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) -> [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) -> [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) -> [`mock_server.cpp`](../../tests/native/mock_server.cpp) -> [`test_progs.c`](../../tests/native/test_progs.c))을 작성해 `make sim-lib mock-binaries test_progs`와 `sudo ./test_progs all`(`7/7`, 27맵 검증) 통과를 확인합니다.

```bash
make tracer_daemon
python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs
make sim-lib mock-binaries test_progs
sudo ./test_progs all
```

다음 [[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 210개 파일) 따라치기](09_build_python_cli_and_verification_gates.md)에서는 데몬 출력을 해석·시각화·검증하는 Python 제어 평면과 스크립트·테스트 전체를 따라칩니다.
