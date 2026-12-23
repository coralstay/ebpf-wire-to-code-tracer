# [제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc C 데몬과 네이티브 하네스 따라치기

> 학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장) — 7장에서 생성한 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 64바이트 이벤트와 200바이트 패킷 샘플을 소비하는 daemon/ 7개 파일(3,882줄)을 따라치고, GNU C Library (glibc 2.34+) 하드닝 빌드와 tests/native/ 5개 하네스(3,032줄)를 검증합니다.

**이전 장**: [[제작하기 07] 패킷의 커널 경로대로 progs/ 12개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면 85개 파일과 전체 게이트(총 164개 파일) 따라치기](09_build_python_cli_and_verification_gates.md)

---

## 1. 사용자 공간 C 데몬의 역할과 순환 복잡도 `<= 15` 모듈 분해 원칙

커널 링버퍼 출구에서 초당 수만 건의 이벤트를 손실 없이 읽어 내리고, 적재 전에 불필요한 훅을 프루닝하며, `cgroup v2` 저메모리 맵 축소와 `tracefs` `r2048:` `kretprobe` 등록과 `ELF` `.eh_frame` 파싱을 수행하는 일은 저오버헤드 C 바이너리가 맡아야 합니다. [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c)는 6개 헤더를 계층적으로 포함해 단일 번역 단위로 `glibc` 실행 파일 `tracer_daemon`(`kray-daemon`)을 생성합니다. 모든 C 데몬 함수는 확장 순환 복잡도 `<= 15` 상한(`FF-10`)에 맞춰 역할별 `static` 헬퍼로 분해되어 있어 한 파일씩 차례대로 따라치며 검증하기 수월합니다.

| 순서 | 파일 | 줄 수 | 선행 의존 | 핵심 역할 |
| :-: | :--- | :-: | :--- | :--- |
| **Step 1** | [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | 166 | `progs/kray_common.h` | `32`버킷 `log2(us)` 히스토그램 분위수 보간 ([`kray_hist_layer_label`](../../daemon/daemon_hist.h#L26), [`kray_hist_quantile_us`](../../daemon/daemon_hist.h#L62)) |
| **Step 2** | [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 169 | `progs/kray_common.h`, `tracer_kernel.skel.h` | 전역 `config`, `volatile sig_atomic_t exiting`, 시그널·버전·`<sysexits.h>` 상수 |
| **Step 3** | [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) | 909 | `daemon_types.h` | `libelf` 심볼 해석([`resolve_elf_symbol_offset`](../../daemon/daemon_elf_ehframe.h#L154)), DWARF `.eh_frame` 및 ARM64 `RET` 스캔([`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L755)) |
| **Step 4** | [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) | 282 | `daemon_types.h`, `daemon_elf_ehframe.h` | 권한([`has_ebpf_capabilities`](../../daemon/daemon_preflight.h#L22)), `cgroup v2`([`inspect_cgroup_v2_memory_limit`](../../daemon/daemon_preflight.h#L154)), 사전 진단([`check_system_prerequisites`](../../daemon/daemon_preflight.h#L230)) |
| **Step 5** | [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) | 323 | `daemon_types.h` | 30초 TTL 고아 정리([`sweep_stale_flows`](../../daemon/daemon_sweeper.h#L53)), `r2048:` 부착·회수([`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L266), [`kray_cleanup_kretprobe_registry`](../../daemon/daemon_sweeper.h#L288)) |
| **Step 6** | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) | 926 | `daemon_types.h`, `daemon_hist.h` | 링버퍼 콜백([`handle_event`](../../daemon/daemon_formatter.h#L590)), 200B 패킷 샘플 출력, 히스토그램 요약([`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L810)) |
| **Step 7** | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 1107 | 위 6개 헤더 전부 | [`parse_cli_args`](../../daemon/tracer_daemon.c#L367), [`apply_bpf_map_sizing`](../../daemon/tracer_daemon.c#L527), [`apply_bpf_autoload_filters`](../../daemon/tracer_daemon.c#L602), [`attach_kernel_programs`](../../daemon/tracer_daemon.c#L691), [`cleanup_daemon_state`](../../daemon/tracer_daemon.c#L921) |

---

## 2. 히스토그램·공통 타입·실행 파일 해석 (`Step 1` ~ `Step 3`)

데몬 따라치기는 리프 헤더인 [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h)(`166`줄)에서 시작합니다. 이 헤더는 `KRAY_USER_DAEMON` 매크로로 커널 전용 선언을 끄고 32개 `log2(us)` 버킷의 선형 보간 분위수를 계산하므로 macOS 시뮬레이터에서도 그대로 재사용됩니다. 이어 [`daemon/daemon_types.h`](../../daemon/daemon_types.h)(`169`줄)에서 `-P` 패킷 캡처 플래그를 포함한 전역 설정 구조체와 `<sysexits.h>` 종료 코드를 선언한 뒤, [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h)(`909`줄)에서 `.symtab`/`.dynsym` 파일 오프셋 해석기와 `AArch64` 예외 안전 `RET` 명령 스캐너를 작성합니다.

---

## 3. 커널 사전 점검과 고아 플로우·`r2048` 훅 관리 (`Step 4` ~ `Step 5`)

네 번째와 다섯 번째 파일은 커널 적재 전의 안전성 판정과 실행 중·종료 시 커널 자원 위생을 책임집니다. [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h)(`282`줄)는 프로세스의 `CAP_BPF`·`CAP_PERFMON`·`CAP_NET_ADMIN` 권한과 `/sys/kernel/btf/vmlinux` 존재 여부를 점검하고, 컨테이너 `cgroup v2` 메모리 여유량이 `64 MiB` 미만인지 판정해 저메모리 축소 플래그를 켭니다. [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h)(`323`줄)는 30초 넘게 닫히지 않은 고아 플로우를 정리하고, `tracefs` `kprobe_events`에 `r2048:`을 등록·부착했다가 종료 시 흔적 없이 회수합니다.

---

## 4. 링버퍼 소비, 200바이트 패킷 출력, 메인 수명 주기 (`Step 6` ~ `Step 7`)

여섯 번째 파일 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h)(`926`줄)는 링버퍼 콜백 [`handle_event`](../../daemon/daemon_formatter.h#L590)에서 `64`바이트 이벤트와 매직 값 `0x4B525054`로 시작하는 `200`바이트 패킷 샘플(`kray_pkt_sample_t`)을 분기 처리해 표 또는 순수 JSON Lines(`-j`)로 출력하고, `fflush(stdout)` 실패로 파이프 조기 종료를 감지합니다. 마지막 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c)(`1,107`줄)는 아래 7단계 수명 주기를 통해 인자 파싱, 저메모리 맵 축소, `-L`/`-i`/`-b` 미사용 프로브 `autoload` 프루닝, 커널 부착, `ring_buffer__poll` 루프, 그리고 시그널 종료 시 역순 자원 회수를 완결합니다.

```text
1. parse_cli_args()           -- -P/--packets 포함 getopt_long 파싱, 오류 시 EX_USAGE(64)
2. check_system_prerequisites -- 권한(EX_NOPERM=77), BTF, cgroup v2 저메모리 판정
3. tracer_kernel_bpf__open()  -- 스켈레톤 열기 (커널 적재 전)
4. apply_bpf_map_sizing()     -- cgroup 저메모리 시 링버퍼(1 MiB) 및 LRU 맵 축소
   apply_bpf_autoload_filters -- -L/-i/-b 미사용 프로브 적재 전 set_autoload(false) 프루닝
5. tracer_kernel_bpf__load()  -- 커널 검증기 통과 및 24개 맵 생성
6. attach_kernel_programs()   -- kretprobe r2048:, XDP(-i 지정 시), Uprobe(.eh_frame RET)
7. ring_buffer__poll() 루프   -- SIGPIPE 무시, SIGINT/SIGTERM 시 cleanup_daemon_state() 회수
```

---

## 5. `GNU C Library (glibc 2.34+)` 하드닝 빌드와 `tests/native/` 5개 하네스 검증

`daemon/` 7개 파일을 마쳤으면 루트 [`Makefile`](../../Makefile)(`210`줄)로 `tracer_daemon`을 컴파일하고 `verify_release_gate.py elf`로 `libc.so.6` 링크·`musl` 0건·비실행 스택(`GNU_STACK`)·전체 재배치 보호(`RELRO`)를 확인합니다. 이어 Phase 3 순서대로 `tests/native/` 5개 파일([`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) `572`줄 -> [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) `1,317`줄 -> [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) `34`줄 -> [`mock_server.cpp`](../../tests/native/mock_server.cpp) `496`줄 -> [`test_progs.c`](../../tests/native/test_progs.c) `613`줄, 모든 함수 확장 순환 복잡도 `<= 15`)을 작성해 `make sim-lib mock-binaries test_progs`와 `sudo ./test_progs all`(`7/7`) 통과를 검증합니다.

```bash
make tracer_daemon
python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs
make sim-lib mock-binaries test_progs
sudo ./test_progs all
```

다음 [[제작하기 09] 무의존 Python 제어 평면 85개 파일과 전체 게이트(총 164개 파일) 따라치기](09_build_python_cli_and_verification_gates.md)에서는 데몬 출력을 해석·시각화·검증하는 Python 제어 평면과 스크립트·테스트 전체를 따라칩니다.
