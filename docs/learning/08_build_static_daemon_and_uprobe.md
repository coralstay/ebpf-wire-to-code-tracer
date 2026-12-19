# [제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기

> **학습 단계**: **Stage 3 · 제작하기 (2/3장 · 전체 8/9장)** — 커널 스켈레톤(`tracer_kernel.skel.h`)을 적재해 이벤트를 소비하는 사용자 공간 C 데몬(`daemon/`)의 핵심 5대 메커니즘(적재 전 autoload 프루닝 · `cgroup v2` 저메모리 축소 · AArch64 `dmb ishld` 링버퍼 소비 · `.eh_frame` 예외 안전 Uprobe · `musl -static` 무의존 정적 빌드)과 네이티브 C 검증기 테스트(`test_progs.c`) 제작 방법을 다룹니다.
>
> **이전 장**: [[제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축하기](09_build_python_cli_and_verification_gates.md)

---

## 1. 데몬 모듈 분해 구조 (`daemon/` — 7개 파일)

| 파일 | 단일 책임 (Single Responsibility) | 핵심 심볼 |
| :--- | :--- | :--- |
| [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 옵션 파싱(`getopt_long`), 맵 크기 조정, `autoload` 프루닝, 스켈레톤 적재·폴링·탈착 루프 | `apply_bpf_map_sizing`, `apply_bpf_autoload_filters`, `attach_optional_uprobes`, `main` |
| [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 설정 상태, 저메모리 플래그, 원자적 종료·통계 카운터, 9슬롯 계층 요약(`L5` vs `L7 App Gap`) | `s_cgroup_low_headroom`, `KRAY_STAT_SLOT_APP_GAP`, `KRAY_RINGBUF_DEFAULT_MB` |
| [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) | 권한(`CAP_BPF`/`CAP_PERFMON`/`CAP_NET_ADMIN`), BTF, `/sys/fs/bpf`, `cgroup v2` 메모리 여유분 사전 점검 | `check_system_prerequisites`, `check_cgroup_v2_memory_headroom` |
| [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) | ELF `.symtab`/`.dynsym` 심볼 오프셋 해석, AArch64 `.eh_frame` FDE 경계 분석 및 하드웨어 `RET`/`RETAA`/`RETAB` 오프셋 스캔 | `resolve_elf_symbol_offset`, `collect_elf_func_ret_offsets`, `scan_aarch64_ret_offsets` |
| [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) | tracefs `r2048` `kretprobe` 풀 등록(`nmissed == 0`), 30초 TTL 고아 플로우 청소, XDP 해제 | `kray_attach_kernel_program`, `sweep_stale_flows`, `flush_orphan_xdp` |
| [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | Always-On `7×32` `log2(µs)` Per-CPU 히스토그램 합산, `p50/p95/p99/p999` 보간 및 JSON 포맷 | `kray_hist_aggregate_percpu`, `kray_hist_format_json_line` |
| [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) | AArch64 `__ATOMIC_ACQUIRE` 링버퍼 소비, ANSI/JSON Lines 포맷, 9슬롯 판정 & 히스토그램 표 출력 | `__atomic_thread_fence`, `kray_print_always_on_hist_table`, `print_always_on_kernel_histogram` |

---

## Step 1. 적재 전 `autoload` 프루닝과 `cgroup v2` 저메모리 축소 순서

`libbpf` 스켈레톤은 반드시 **`open()` → 크기·autoload 조정 → `load()` → `attach()`** 순서를 지켜야 합니다(`load()` 이후에는 맵 크기와 검증기 비용을 되돌릴 수 없습니다).

```c
/* daemon/tracer_daemon.c 실제 생명주기 패턴 (configure_bpf_maps_and_autoload 래퍼 경유) */
struct tracer_kernel_bpf *skel = tracer_kernel_bpf__open();
/* 1) cgroup v2 가용 메모리 < 64 MiB면 링버퍼 <= 2 MiB(기본 1 MiB) + 8개 LRU 2048 축소 */
apply_bpf_map_sizing(skel);
/* 2) -i/-b/-L 옵션에 따라 불필요한 프로브는 검증기 로드 자체를 생략(RCU 탈착 시간 단축) */
apply_bpf_autoload_filters(skel, uprobe_offset_cnt, &skipped_sched);
/* 3) 커널 CO-RE 재배치 + Verifier 검증 적재 */
tracer_kernel_bpf__load(skel);
```

---

## Step 2. AArch64 약한 메모리 순서(`dmb ishld`)와 `.eh_frame` 안전 Uprobe

1. **AArch64 링버퍼 소비 배리어**: [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L417)에서 링버퍼 이벤트 콜백 진입 시 `__atomic_thread_fence(__ATOMIC_ACQUIRE)`를 배치해 `aarch64` 기계어에 `dmb ishld`가 생성되도록 보장합니다.
2. **AArch64 예외 안전 복귀 Uprobe**: ARM64에서는 일반 `uretprobe`가 Link Register(`X30`)를 트램펄린으로 바꿔 C++ 예외 언와인딩 시 `SIGABRT`를 일으킬 수 있습니다. 이를 막기 위해 [`collect_elf_func_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L684)가 `.symtab`/`.dynsym` 또는 `.eh_frame` FDE에서 대상 함수 경계를 구하고, [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)로 `RET`/`RETAA`/`RETAB` 기계어 오프셋을 스캔해 [`attach_optional_uprobes`](../../daemon/tracer_daemon.c#L672)가 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260)을 직접 부착합니다 *(적용 경계: 네이티브 ELF 실행 파일·`.so` 전용이며, 초당 `10,000`건 초과 시 커널 적응형 속도 제한기가 1초 동안 억제합니다)*.

---

## Step 3. 네이티브 빌드 · ARM64 `dmb` 디스어셈블리 · `test_progs` 검증기 테스트 실습

```bash
# 1) ebpf-wire-to-code-tracer 가상 머신에서 tracer_daemon 및 test_progs 빌드
ssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && make tracer_daemon test_progs'

# 2) 빌드된 ARM64 바이너리에 실제 dmb ishld 메모리 배리어가 포함되었는지 디스어셈블리 검증
ssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && objdump -d tracer_daemon | grep -m 3 dmb'

# 3) 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트(tests/native/test_progs.c) 전량 실행
ssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'
```

---

## Step 4. 릴리스용 무의존 `musl -static` 정적 바이너리 빌드 및 ELF 하드닝 검증

사용자 공간 공유 라이브러리(`glibc`) 버전 충돌을 없애기 위해 릴리스 파이프라인([`.github/workflows/release.yml`](../../.github/workflows/release.yml#L54-L93))은 Alpine 3.21 컨테이너에서 다음 플래그로 정적 링크합니다 *(단, 사용자 공간 `musl` 정적 링크는 커널 eBPF 적재 호환성과 별개이며, 커널 측 `rx_sk`/BTF 요건을 충족해야 합니다. 로컬 실커널 검증은 Rocky Linux 9.8 가상 머신 `ebpf-wire-to-code-tracer` 1대 기준이며 Ubuntu는 미검증)*:

```bash
# 릴리스 파이프라인 표준 정적 빌드 플래그 (공유 라이브러리 0개 · 비실행 스택 · 디버그 심볼 스트립)
make tracer_daemon \
  KRAY_DAEMON_CFLAGS="-static -Wl,-z,noexecstack -I/tmp/libbpf-stage/usr/include" \
  LIBBPF_LDFLAGS="/tmp/libbpf-stage/usr/lib/libbpf.a /usr/lib/libelf.a /usr/lib/libz.a /usr/lib/libzstd.a $EXTRA_LIBS"
strip --strip-debug ./tracer_daemon
```
- **하드닝 자동 게이트 ([`scripts/verify_release_gate.py`](../../scripts/verify_release_gate.py))**: `.dynamic` 섹션(`PT_DYNAMIC` 프로그램 헤더) `0`개(완전 정적), `GNU_STACK` `RW`(실행 불가 스택, `RWE` 금지), 디버그 섹션 스트립 완료를 ELF 헤더 파싱으로 검증합니다.

이제 마지막 [[제작하기 09] 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축하기](09_build_python_cli_and_verification_gates.md)에서 이 정적 데몬을 로컬·원격에서 제어하고 회귀를 차단하는 제어 평면과 자동 검증 체계를 완성합니다.
