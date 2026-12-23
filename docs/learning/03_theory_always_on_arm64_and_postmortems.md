# [이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈

> 학습 단계: Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장) — 모든 패킷을 사용자 공간으로 올릴 때 생기는 관측자 효과를 줄이는 Always-On 2단 엔진, musl 대신 GNU C Library (glibc)를 택한 공학적 근거, ARM64 예외 안전 Uprobe, 그리고 실제 커널과 무맥락 감사에서 드러난 핵심 결함 교훈을 정리합니다.

**이전 장**: [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md)

---

## 1. 왜 상시 관측(Always-On) 2단 엔진이 필요한가 (Why & How)

모든 패킷마다 `64`바이트 이벤트를 링버퍼로 올리고 사용자 공간에서 문자열을 포매팅하면, 트래픽이 늘어날수록 추적기 자체가 중앙 처리 장치를 소모하고 서비스 지연 시간을 늘립니다. 실제로 `4 vCPU` 가상 머신 루프백에서 54개 전 훅을 켜고 `1,000` 초당 요청 수로 교차 측정한 결과([`bpf_sla_benchmark_report.json`](../../docs/audit_and_verification/bpf_sla_benchmark_report.json)), 커널 프로브 중앙 처리 장치 점유율은 `2.209%`였지만 **순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms`(`+104.78%`)**로 증가했습니다.

[`progs/kray_always_on.h`](../../progs/kray_always_on.h#L152-L294)는 이를 완화하기 위해 커널 안에서 2단 구조를 수행합니다.

1. **1단 — 무잠금 `7계층 × 32버킷` `log2(µs)` 히스토그램**: 모든 이벤트의 `duration_ns`를 비트 시프트 기반 `kray_log2_u64()`로 버킷 인덱스로 변환해 `BPF_PERCPU_ARRAY`(`layer_hist_map`)에 원자적 잠금 없이 더합니다.
2. **2단 — 조건부 7슬롯 꼬리 지연 역추적(Tail Exemplar Backfill)**: 임계치(`-m`, 기본 `10,000 us`) 미만이며 `DROP`/`RETRANS`/`RST`가 없는 정상 고속 요청은 **링버퍼에 `0`바이트도 쓰지 않고 즉시 반환**합니다. 임계치를 넘거나 이상 플래그가 발생한 순간에만 `req_exemplar_map[req_id]`에 임시 보관해 둔 앞선 `L2~L7` 홉을 역추적해 링버퍼로 방출합니다.

> **정직한 수치 해석**: `95.49%` 억제율은 `250` 고속 + `5` 저속(`50 ms`) 혼합 요청에 `-m 25000` 임계치를 둔 단일 통제 실험의 커널 억제율이며, 백필 방출을 포함한 실제 링버퍼 순감소율은 `95.18%`(`310 / 6,433`)입니다. 저속 요청 비율이 높아지면 억제율은 그에 비례해 낮아집니다.

---

## 2. 왜 `musl` 대신 `GNU C Library (glibc)`를 사용하는가

기존 릴리스 파이프라인은 `Alpine Linux 3.21`의 `musl -static`으로 빌드했지만, 로컬 [`Makefile`](../../Makefile), [`Dockerfile`](../../Dockerfile)(`rockylinux:9`), 그리고 모든 실커널 벤치마크·테스트는 이미 `glibc` 기반이었습니다. 본 저장소는 다음 근거로 **`GNU C Library (glibc 2.34+)` 단일 기준**으로 통일했습니다([`references/03_glibc_migration_decision.md`](../../references/03_glibc_migration_decision.md)).

- **이중 C 런타임 괴리 제거**: 개발·테스트 환경(`Rocky Linux 9` `glibc 2.34`)과 릴리스 산출물의 C 런타임을 일치시켜 동작 차이와 디버깅 혼선을 없앱니다.
- **비표준 호환 아카이브 제거**: `musl` 정적 빌드에서 `elfutils`의 `libelf.a`를 링크하려면 `libargp.a`, `libfts.a`, `libobstack.a` 같은 별도 GNU 확장 호환 패키지를 끼워 넣어야 했습니다. `glibc`에서는 표준 도구 체인으로 바로 빌드됩니다.
- **이식성과 하드닝 균형**: 릴리스 빌드([`.github/workflows/release.yml`](../../.github/workflows/release.yml))는 `Rocky Linux 9` (`glibc 2.34`)에서 **`libbpf.a`를 정적 내장**하고 C 런타임(`libc.so.6`)만 `glibc`에 동적 링크하며, `-Wl,-z,noexecstack -Wl,-z,relro,-z,now`를 적용합니다. 대상 서버에 `libbpf-devel`을 따로 깔지 않고도 `Rocky/RHEL 9+`, `Debian 12+`, `Ubuntu 22.04+`에서 바로 실행됩니다.
- **감수하는 한계**: `glibc 2.33` 이하 구형 리눅스 배포판과 순정 `Alpine Linux (musl)` 컨테이너에서는 릴리스 바이너리를 직접 실행할 수 없으므로 로컬 소스 빌드(`make tracer_daemon`)나 원격 SSH 제어 모드를 사용해야 합니다.

---

## 3. 커널·ARM64 안전성 하드닝 4대 핵심

1. **`kretprobe` 인스턴스 풀 고갈(`nmissed`) 방지**: 리눅스 `5.14` 기본 perf-event 부착은 `maxactive = max(10, 2 * NR_CPUS)`(= 4코어에서 10)만 할당해 동시 블로킹 소켓 64개에서 54건의 반환 훅이 무음 누락됩니다. [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h#L161-L224)는 `tracefs` `kprobe_events`에 `r2048:`을 명시 등록해 누락을 `0`건으로 낮춥니다.
2. **ARM64 예외 안전 Uprobe (`.eh_frame` + `RET` 스캔)**: `AArch64`에서 C++ 예외가 발생해 스택을 풀 때(Unwind) 일반 `uretprobe` 트램펄린은 복귀 주소를 변조해 프로세스를 크래시시킬 수 있습니다. [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h)는 `DWARF` `.eh_frame`으로 함수 범위를 찾고 `RET`/`RETAA`/`RETAB`/꼬리 분기 명령 오프셋에 일반 `uprobe`를 부착합니다.
3. **`cgroup v2` 저메모리 보호**: [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h#L164-L194)가 컨테이너의 `memory.max - memory.current` 여유량이 `64 MiB` 미만이거나 `memory.max`가 `128 MiB` 이하인지 판정해 `s_cgroup_low_headroom`을 설정하고, [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L445-L499)의 `apply_bpf_map_sizing()`이 링버퍼와 주요 LRU 맵 크기를 자동 축소해 `ENOMEM` 적재 실패를 예방합니다.
4. **시그널·종료 위생**: `SIGINT`, `SIGTERM`, 그리고 파이프 조기 종료 시 발생하는 `SIGPIPE`를 안전하게 처리해야 종료 시 `tracefs` `r2048` 이벤트, 핀 고정 맵(`/sys/fs/bpf/kray_runtime_config_map`), XDP 부착이 잔류하지 않습니다.

---

## 4. 코드를 따라치며 반드시 기억할 실전 결함 교훈 (Postmortems)

실제 커널 실행과 무맥락 코드 감사([`references/02_code_implementation_audit.md`](../../references/02_code_implementation_audit.md))에서 드러난 대표적 함정들입니다. Stage 3에서 직접 코드를 작성할 때 아래 5가지를 매번 확인해야 합니다.

1. **`SKB_DROP_REASON_QUEUE_PURGE` 정상 종료 오탐**: TCP 소켓을 정상 종료할 때 수신 큐 정리가 `kfree_skb`를 호출합니다. [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L666)처럼 CO-RE 열거형 검사로 `QUEUE_PURGE`를 걸러야 정상 종료가 드롭으로 잡히지 않습니다.
2. **플래그 비트 충돌 (`0x02`)**: `progs/kray_abi.h`에서 `FLAG_TCP_RST`와 `FLAG_STRIPPED_SYMBOL`이 같은 `0x02` 비트를 쓰므로, 네트워크 계층(`L2~L4`)이 아닌 이벤트에서 `0x02`를 `RST` 이상 플래그로 해석하지 않도록 반드시 계층 마스크를 적용해야 합니다.
3. **비부호 64비트 타임스탬프 언더플로**: 멀티 코어 환경에서 공유 맵의 이전 시각보다 현재 `bpf_ktime_get_ns()`가 미세하게 작거나 덮어쓰일 수 있으므로, 모든 `now - old_ts` 뺄셈 앞에 반드시 `now > old_ts` 가드를 둬야 합니다.
4. **`SIGPIPE` 미처리로 인한 커널 리소스 누수**: `kray-daemon -j | head -n 5`처럼 파이프가 먼저 닫히면 기본 `SIGPIPE` 동작이 데몬을 즉시 종료해 `cleanup_daemon_state()`를 건너뜁니다. 반드시 `SIGPIPE`를 무시하고 쓰기 오류 시 정상 정리 루프를 타야 합니다.
5. **로컬 시뮬레이터와 실커널의 경계 혼동**: macOS용 `libtracer_kernel_sim.dylib`는 검증기나 커널 스케줄러를 대체하지 못합니다. 로직 단위 테스트는 시뮬레이터로 빠르게 돌리되, 실제 검증기 통과와 레이턴시는 반드시 BTF 지원 리눅스 커널에서 확인해야 합니다.

이것으로 Stage 1 이론 3장을 마칩니다. 다음 [[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md)부터 실제로 명령을 쳐보며 도구의 동작을 확인합니다.
