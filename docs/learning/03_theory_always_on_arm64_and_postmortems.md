# [이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈

> 학습 단계: Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장) — 패킷 이벤트가 커널 링버퍼를 통과해 사용자 공간으로 넘어갈 때 발생하는 관측자 효과를 줄이는 상시 관측 2단 엔진, Linux 5.14 검증기 대응 구조, GNU C Library (glibc) 채택 근거, ARM64 안전성 하드닝, 실전 결함 교훈을 정리합니다.

**이전 장**: [[이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부](04_use_setup_doctor_and_offline.md)

---

## 1. 전수 스트리밍의 관측자 효과와 `K-Opt` 핫패스 최적화 원리

패킷마다 `64`바이트 이벤트를 링버퍼로 올리고 `flags=0`으로 매번 `irq_work` 자가 인터럽트를 유발하거나 사용자 공간 데몬이 건별 `fflush(stdout)`을 호출하면, 추적기 자체가 중앙 처리 장치를 소모하고 대상 서버의 꼬리 지연을 끌어올립니다. 이를 줄이기 위해 `K-Opt`에서는 `13`개 LRU 맵의 `BPF_F_NO_COMMON_LRU` 코어별 프리리스트 분할, 중간 홉 `BPF_RB_NO_WAKEUP` + 요청 완료/이상 홉 `BPF_RB_FORCE_WAKEUP` + 데몬 `10 ms` `ring_buffer__consume()` 배치 깨우기, 배치 `fflush(stdout)`, 그리고 호스트 전역 `L6`/시스콜 훅을 적재 전 제거하는 `--profile low-overhead`를 도입했습니다. `29`맵 전후 실측 수치와 4모드 비교 정본은 [`03_bpf_profiling_and_zero_drop_sla_benchmark.md`](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)와 [`04_p95_hook_overhead_analysis_and_reproduction.md`](../audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)에서 확인합니다.

---

## 2. 상시 관측 2단 엔진 — 무잠금 `log2` 히스토그램과 꼬리 역추적

[`progs/kray_always_on.h`](../../progs/kray_always_on.h#L68-L160)는 전수 스트리밍의 링버퍼 병목을 줄이기 위해 커널 안에서 2단 여과를 수행합니다. 1단에서는 모든 이벤트의 지연을 `kray_log2_u64`로 변환해 코어별 배열(`layer_hist_map`, `7계층 x 32버킷`)에 잠금 없이 누적합니다. 2단에서는 임계치(`-m`, 기본 `10,000 us`) 미만이면서 드롭·재전송·`RST`가 없는 정상 요청을 링버퍼에 `0`바이트도 쓰지 않고 억제하며, 임계치 초과나 이상 플래그가 발생한 순간에만 `req_exemplar_map`에 보관한 앞선 `L2~L7` 홉을 역추적 방출합니다. 통제된 `250` 고속 + `5` 저속(`50 ms`) 실험(`-m 25000`)에서 커널 억제율은 `95.49%`, 백필 포함 링버퍼 순감소율은 `95.18%`(`310 / 6,433`)였습니다.

---

## 3. Linux 5.14 커널 검증기 돌파 — 전역 서브프로그램과 정렬 쓰기

함수를 읽기 쉽게 나누고 상시 관측 역추적 7단계를 커널에 넣을 때 부딪히는 가장 큰 벽은 Linux 5.14 커널 검증기의 `1,000,000` 명령어 예산과 `320 B` 스택 프레임 제한입니다. 정적(`static`) 서브프로그램은 호출자 경로마다 매번 처음부터 재검증되고, `__attribute__((packed))` 구조체 포인터에 필드를 쓰면 64비트 1개당 16개 바이트 시프트 명령이 생성되어 `xdp_ingress_filter`가 검증기 한도를 넘기게 됩니다. 이를 해결하기 위해 [`progs/kray_always_on.h`](../../progs/kray_always_on.h#L105-L215)는 `kray_always_on_handle`을 전역 약결합(`__attribute__((weak))`) 비인라인 서브프로그램으로 격리해 검증기가 1회만 검증하도록 만들고, 64바이트 자연 정렬 뷰(`kray_event_aligned_t`) 쓰기를 적용해 `.text` 크기를 `64%`(`0x4088 -> 0x1750`) 줄였습니다.

---

## 4. `musl` 대신 `GNU C Library (glibc 2.34+)`를 선택한 근거와 경계

과거 릴리스 파이프라인은 `Alpine Linux`의 `musl -static`을 사용했지만 로컬 [`Makefile`](../../Makefile), [`Dockerfile`](../../Dockerfile), 그리고 모든 실커널 테스트는 이미 `glibc` 기반이어서 이중 C 런타임 괴리가 존재했습니다([`references/03_glibc_migration_decision.md`](../../references/03_glibc_migration_decision.md)). `musl` 정적 빌드에서는 `libelf.a` 링크를 위해 `libargp.a`·`libfts.a`·`libobstack.a` 같은 비표준 호환 아카이브를 끼워 넣어야 했습니다. 현재는 `Rocky Linux 9` (`glibc 2.34`) 단일 기준으로 통일해 `libbpf.a`·`libelf.a`·`libz.a`·`libzstd.a`를 정적 내장하고 `libc.so.6`만 동적 링크하며, 대신 `glibc 2.33` 이하와 순정 `Alpine (musl)`에서는 로컬 소스 빌드나 원격 SSH 제어를 사용하도록 경계를 명확히 했습니다.

---

## 5. `kretprobe` `r2048`, ARM64 `.eh_frame`, `cgroup v2` 저메모리 보호

실전 리눅스 커널에서 누락과 크래시를 막기 위해 사용자 공간 데몬은 세 가지 안전 장치를 적재 단계에 강제합니다. 첫째, 리눅스 `5.14` 기본 `kretprobe` 인스턴스 풀(`4`코어 기준 `10`개)은 동시 블로킹 소켓에서 반환 훅을 무음 누락시키므로 [`daemon/daemon_sweeper.c`](../../daemon/daemon_sweeper.c#L264-L285)가 `tracefs`에 `r2048:`을 명시 등록합니다. 둘째, `AArch64` C++ 예외 스택 풀기 중 `uretprobe` 트램펄린 크래시를 막기 위해 [`daemon/daemon_aarch64_ret.c`](../../daemon/daemon_aarch64_ret.c#L244-L278)가 `.eh_frame`으로 함수 범위를 찾고 `RET` 명령 오프셋에 일반 `uprobe`를 부착합니다. 셋째, [`daemon/daemon_preflight.c`](../../daemon/daemon_preflight.c#L121-L201)와 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L179-L240)는 컨테이너 여유 메모리가 `64 MiB` 미만이거나 상한이 `128 MiB` 이하일 때 링버퍼와 LRU 맵을 자동 축소해 `ENOMEM` 실패를 예방합니다.

---

## 6. 실전 커널과 무맥락 감사에서 확인된 5대 결함 교훈

Stage 3에서 직접 코드를 작성할 때 반복적으로 확인해야 할 5가지 실전 함정은 실제 커널 실행과 무맥락 코드 감사([`references/02_code_implementation_audit.md`](../../references/02_code_implementation_audit.md))에서 모두 실증된 항목입니다. 정상 TCP 종료 시 발생하는 `SKB_DROP_REASON_QUEUE_PURGE`를 [`progs/l4_drop_helpers.h`](../../progs/l4_drop_helpers.h#L16-L48)의 CO-RE 열거형 가드로 제외해야 하고, `0x02` 비트를 공유하는 `FLAG_TCP_RST`와 `FLAG_STRIPPED_SYMBOL`을 계층 마스크로 분리해야 하며, 모든 `now - old_ts` 뺄셈 앞에는 멀티 코어 시계 역전 방지 가드를 둬야 합니다. 또한 데몬이 파이프 조기 종료(`SIGPIPE`)를 무시하고 정상 정리 루프를 타야 커널 핀 고정 맵과 `r2048` 이벤트 누수가 없으며, macOS 로컬 시뮬레이터는 검증기를 대체하지 못하므로 최종 판정은 반드시 실커널에서 확인해야 합니다.

- **3장 자가 점검 질문**: (1) `kray_always_on_handle`을 `static` 대신 `__attribute__((weak))` 전역 서브프로그램으로 분리하면 리눅스 `5.14` 검증기 비용이 왜 줄어드는가? (2) 기본 `kretprobe` 풀이 동시 소켓에서 누락을 일으킬 때 `r2048:` 등록이 문제를 어떻게 막는가? (3) `0x02` 플래그 비트를 공유하는 두 플래그를 계층 마스크로 나누지 않으면 어떤 오탐이 생기는가?

다음 [[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부](04_use_setup_doctor_and_offline.md)부터 실제로 빌드하고 명령을 실행하며 패킷과 커널 출력을 직접 확인합니다.
