# [제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기

> 학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장) — 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 링버퍼 이벤트를 소비하는 daemon/ 아래 7개 C 파일(3,243줄)을 의존성 순서대로 따라치고, GNU C Library (glibc 2.34+) 빌드·ELF 하드닝 게이트·tests/native/ 5개 파일까지 직접 검증합니다.

**이전 장**: [[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기](09_build_python_cli_and_verification_gates.md)

---

## 1. 따라치기 설계도 (`Why · How · Verify · Limit`)

- **왜 사용자 공간 C 데몬이 별도로 필요한가 (Why)**: `libbpf` 스켈레톤 적재, `bpf_program__set_autoload` 프루닝, `cgroup v2` 저메모리 맵 크기 조정, `tracefs` `r2048:` `kretprobe` 등록, `ELF` `.symtab`/`.dynsym`/`.eh_frame` 파싱, 고속 링버퍼 소비는 파이썬 인터프리터가 아닌 저오버헤드 C 바이너리가 맡아야 합니다.
- **어떻게 구성되는가 (How)**: [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L19-L22)는 4개 헤더(`daemon_types.h`, `daemon_preflight.h`, `daemon_sweeper.h`, `daemon_formatter.h`)를 직접 포함하며, `daemon_preflight.h`([`#L246`](../../daemon/daemon_preflight.h#L246))가 `daemon_elf_ehframe.h`를, `daemon_formatter.h`([`#L17`](../../daemon/daemon_formatter.h#L17))가 `daemon_hist.h`를 전이 포함해 단일 번역 단위로 `glibc` 바이너리 `tracer_daemon`(`kray-daemon`)을 컴파일합니다.
- **무엇으로 확인하는가 (Verify)**: `make tracer_daemon` (`-O2 -g -Wall -Werror -Wl,-z,noexecstack -Wl,-z,relro,-z,now`), `scripts/verify_release_gate.py elf`, `sudo ./test_progs all`.
- **적용 경계 (Limit)**: 데몬 자체는 리눅스 전용입니다(`macOS`에서는 컴파일 대상에서 제외되며, `daemon_hist.h`만 `libtracer_kernel_sim.dylib`에서 재사용됩니다). 릴리스 아티팩트는 `Rocky Linux 9` `glibc 2.34+` 기준이며 순정 `Alpine (musl)`에서는 직접 실행되지 않습니다.

---

## 2. `daemon/` 7개 파일 전체 따라치기 순서

| 순서 | 파일 | 줄 수 | 선행 의존 파일 | 따라치며 익힐 핵심 메커니즘 |
| :-: | :--- | :-: | :--- | :--- |
| **Step 1** | [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | 157 | `progs/kray_common.h` (`KRAY_USER_DAEMON`) | [`kray_hist_layer_label`](../../daemon/daemon_hist.h#L26)과 [`kray_hist_quantile_us`](../../daemon/daemon_hist.h#L40)로 32개 `log2(us)` 버킷 경계 선형 보간을 수행하는 순수 C 헤더. 시뮬레이터에서도 단독 테스트 가능 |
| **Step 2** | [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 164 | `progs/kray_common.h`, `tracer_kernel.skel.h` | 전역 `config` 구조체, `volatile sig_atomic_t exiting`, 시그널 핸들러, 버전·아키텍처 매크로(`KRAY_DAEMON_VERSION`, `KRAY_BUILD_ARCH`), `<sysexits.h>` 종료 코드 |
| **Step 3** | [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) | 763 | `daemon_types.h` | `libelf` 기반 [`resolve_elf_symbol_offset`](../../daemon/daemon_elf_ehframe.h#L154)(`.symtab`/`.dynsym` 해석 · `STT_FUNC`·`SHN_LORESERVE` 검증), `DWARF` `.eh_frame` CIE/FDE 파서, [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L755) ARM64 `RET` 스캐너 |
| **Step 4** | [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) | 248 | `daemon_types.h`, `daemon_elf_ehframe.h` | [`has_ebpf_capabilities`](../../daemon/daemon_preflight.h#L22), [`inspect_cgroup_v2_memory_limit`](../../daemon/daemon_preflight.h#L154), [`check_system_prerequisites`](../../daemon/daemon_preflight.h#L230)로 권한(`CAP_SYS_ADMIN` 또는 `CAP_BPF+CAP_PERFMON+CAP_NET_ADMIN`)·BTF·`cgroup v2` 저메모리 판정 |
| **Step 5** | [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) | 261 | `daemon_types.h` | 30초 TTL 고아 플로우 정리([`sweep_stale_flows`](../../daemon/daemon_sweeper.h#L53)), `tracefs` `kprobe_events` `r2048:` 등록·부착·해제([`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L266), [`kray_cleanup_kretprobe_registry`](../../daemon/daemon_sweeper.h#L288)) |
| **Step 6** | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) | 695 | `daemon_types.h`, `daemon_hist.h` | 링버퍼 콜백 [`handle_event`](../../daemon/daemon_formatter.h#L590), `fflush(stdout)` 파이프 종료 감지, 드롭 카운터 추적, `0x02` 플래그 계층 분리, Uprobe 진입 전용 속도 제한기, JSON Lines(`-j`) 및 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L810) |
| **Step 7** | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 955 | 위 6개 헤더 전부 | [`parse_cli_args`](../../daemon/tracer_daemon.c#L367), [`apply_bpf_map_sizing`](../../daemon/tracer_daemon.c#L527), [`apply_bpf_autoload_filters`](../../daemon/tracer_daemon.c#L602), [`attach_kernel_programs`](../../daemon/tracer_daemon.c#L691), [`cleanup_daemon_state`](../../daemon/tracer_daemon.c#L921) 전체 수명 주기 |

---

## 3. 데몬 수명 주기 7단계 코드 흐름 (`daemon/tracer_daemon.c`)

`tracer_daemon.c`를 따라칠 때는 아래 7단계가 어떤 순서로 실행되고 종료 시 역순으로 정리되는지 확인해야 합니다.

```text
1. parse_cli_args()           -- getopt_long(":p:t:L:..."), 잘못된 인자는 EX_USAGE(64)
2. check_system_prerequisites -- 권한(EX_NOPERM=77), BTF, cgroup v2 저메모리 점검
3. tracer_kernel_bpf__open()  -- 스켈레톤 열기 (아직 커널 적재 전)
4. apply_bpf_map_sizing()     -- cgroup 저메모리 시 링버퍼(1 MiB) 및 LRU 맵 축소
   apply_bpf_autoload_filters -- -L/-i/-b 미사용 프로브를 적재 전 set_autoload(false) 프루닝
5. tracer_kernel_bpf__load()  -- 커널 검증기 통과 및 맵 생성
6. attach_kernel_programs()   -- kretprobe는 tracefs r2048:, XDP는 -i 지정 시만, Uprobe는 .eh_frame RET
7. ring_buffer__poll() 루프   -- SIGPIPE 무시, SIGINT/SIGTERM/duration/max-events 시 cleanup_daemon_state()
```

---

## 4. `GNU C Library (glibc 2.34+)` 빌드 및 ELF 하드닝 검증

### 로컬 리눅스 빌드 (`Makefile`)

```bash
make tracer_daemon
./tracer_daemon --version
readelf -d ./tracer_daemon | grep NEEDED
readelf -lW ./tracer_daemon | grep -E 'GNU_STACK|GNU_RELRO'
python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs
```

### 릴리스 컨테이너 빌드 (`.github/workflows/release.yml` — `Rocky Linux 9` `glibc 2.34`)

릴리스 파이프라인은 `rockylinux:9` 컨테이너에서 `libbpf.a`, `libelf.a`, `libz.a`, `libzstd.a`를 필수 정적 내장(어느 하나라도 없으면 실패 닫힘)하고, C 런타임(`libc.so.6`)만 `glibc`에 동적 링크한 뒤 아래 게이트를 통과시킵니다.

```bash
# 릴리스 게이트 기준: libc.so.6 필수, musl 0건, GLIBC <= 2.34, GNU_STACK RW(NX), .debug_info 0건
python3 -B scripts/verify_release_gate.py elf ./tracer_daemon \
  --expected-version v2.0.4 \
  --expected-arch arm64 \
  --max-glibc 2.34 \
  --require-stripped
```

### 네이티브 C 하네스·목업·검증기 따라치기 (Phase 3 — `tests/native/` 5개 파일 + 루트 `Makefile`)

`progs/`(7장)와 `daemon/`(8장)이 모두 완성되었으므로, 이제 루트 [`Makefile`](../../Makefile)과 `tests/native/` 5개 파일([`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) → [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) → [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) → [`mock_server.cpp`](../../tests/native/mock_server.cpp) → [`test_progs.c`](../../tests/native/test_progs.c))을 작성하고 빌드·검증합니다.

```bash
make sim-lib mock-binaries
make test_progs && sudo ./test_progs all
```

`test_progs.c`는 6개 마이크로 모듈 스켈레톤과 합본 스켈레톤을 커널에 직접 올려 검증기·맵 공유를 점검합니다.

다음 [[제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기](09_build_python_cli_and_verification_gates.md)에서는 파이썬 제어 평면(`kray/` 83 `.py` + `bin/kray`), 스크립트(`scripts/` 8개), 테스트(`tests/` 14개) 전체를 순환 의존성 없이 바닥부터 쌓아 올립니다.
