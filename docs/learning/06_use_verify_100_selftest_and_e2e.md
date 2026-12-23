# [사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기

> 학습 단계: Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장) — 저장소에 들어 있는 4대 검증 체계(100개 시나리오, test_progs 셀프테스트, FAIL-01~08 로컬 실패 조건, SLA 벤치마크)의 실제 구성과 한계를 과대포장 없이 해부하고, tests/native/ 5개 파일 따라치기 순서를 정리합니다.

**이전 장**: [[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)](05_use_live_runtimes_node_jvm_py_c.md) · **다음 장**: [[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md)

---

## 1. 4대 검증 체계의 실체 비교표 (과대포장 걷어낸 분류)

| 검증 체계 | 실행 명령 | 실제 실행 대상 | 정직한 범위와 한계 |
| :--- | :--- | :--- | :--- |
| **1. 네이티브 C BPF 셀프테스트 (`7/7`)** | `sudo ./test_progs all` (리눅스) | [`tests/native/test_progs.c`](../../tests/native/test_progs.c)가 6개 `.bpf.o`와 합본을 실제 커널 검증기에 적재 | 실제 커널 검증기·맵 공유 검증. 단 `test_l7_uprobe`는 `/proc/self/exe` 오프셋 0에 기본 uprobe/uretprobe만 시험 |
| **2. 비모의 6단계 종단 간 게이트 (`6/6`)** | `python3 -B scripts/verify_real_usage_e2e.py --host <vm>` | Node.js · OpenJDK · Python · 즉석 C 미니 서버 | 실제 런타임 프로세스 대상 실커널 추적. 단 고정 `sleep`이 들어간 루프백 미니 서버 기준 |
| **3. 100개 시나리오 (`verify all-100`)** | `kray --host <vm> verify all-100 --live` | [`kray/catalog_100.py`](../../kray/catalog_100.py) + [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp) | **실제 구성**: `mock_server` 실커널 `59`건(실제 분기 10종) + **오프라인 프로토콜 파서 `23`건** + `test_progs` `7`건 + 호스트 `6`건 + 에이전트 `5`건 |
| **4. 로컬 실패 조건 (`FAIL-01~08`)** | `python3 -B tests/test_failure_conditions.py` | [`tests/test_failure_conditions.py`](../../tests/test_failure_conditions.py) + `libtracer_kernel_sim` | **실커널 장애 주입 아님**: macOS/Linux 오프라인 단위 테스트 + 사용자 공간 C 시뮬레이터 8종 검사(`--iterations 20`은 동일 8종 20회 반복) |

---

## 2. `tests/native/mock_server.cpp`가 실제로 재현하는 10종 워크로드

`kray/catalog_100.py`에는 100개의 시나리오가 정의되어 있지만, 실커널 추적 `59`건이 호출하는 [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp)가 URL 쿼리 문자열로 실제 커널 동작을 바꾸는 분기는 다음 **10종**입니다.

1. `rcvbuf_stall` / `gc_pause`: `read()` 전 `usleep(20000)` → 소켓 수신 버퍼 체류(`dwell_ns ≈ 20 ms`) 재현.
2. `page_fault` / `fsync_disk_mm` / `mm_fault`: 미할당 익명 `mmap(65536)` 버퍼로 `read()` → `handle_mm_fault` 재현.
3. `fsync` / `disk` / `storage_io_sync`: `O_DIRECT | O_SYNC` `pwrite` + `fsync` → 블록 입출력 재현.
4. `mid_fn_preempt`: `execute_storage_query` 내부 `sleep_for(12ms)` + `sched_yield()` → 함수 중 `Off-CPU` 재현.
5. `core_migrat`: `pthread_setaffinity_np`로 코어 `0 -> 2 -> 1` 이동 → 코어 이주 재현.
6. `nagle` / `cork`: `TCP_CORK` 활성화 후 `usleep(12000)` → 송신 지연 재현(주의: 실제 40 ms Nagle+Delayed ACK 아님).
7. `slow_consumer` / `sndbuf`: `SO_SNDBUF=4096` + `512 KB` 응답 `send()` → 송신 버퍼 역압 재현.
8. `futex` / `convoy` / `thundering_herd`: `pthread_mutex_lock` 8 ms 점유 → `futex` 경합 재현.
9. `large_mtu` / `skb_copy`: 32 KB JSON 페이로드 전송 → `skb_copy_datagram_iter` 복사량 증가 재현(단 루프백 MTU 65536B이므로 IP 단편화는 미발생).
10. `normal` / `pure_alu` / 기본 경로: 결정론적 On-CPU ALU 루프(`5,000` / `400,000` / `5,500,000`회).

이 10종을 제외한 쿼리 이름(`syn_backlog`, `ephemeral_port`, `cfs_runqlat` 등)은 `mock_server.cpp`의 기본 경로로 실행됩니다.

---

## 3. 커널 SLA 벤치마크 실행과 부작용 해석 (`kray bench --remote`)

```bash
# 원격 리눅스 가상 머신에서 Pillar 1(BPF CPU/메모리) + Pillar 2(kretprobe nmissed) + Pillar 3(Open-Loop ABABAB) 재실행
kray bench --remote
```

결과 파일 [`docs/audit_and_verification/bpf_sla_benchmark_report.json`](../../docs/audit_and_verification/bpf_sla_benchmark_report.json)을 읽을 때 반드시 함께 봐야 하는 4가지 사실입니다.
1. `total_bpf_memlock_mib = 21.21 MiB`는 상시 관측 맵 6개 추가 전 **`18`개 맵 기준선** 측정치입니다.
2. `1,000` 초당 요청 수에서 커널 프로브 중앙 처리 장치 점유율은 `2.209%`이지만, **54개 전 훅을 켠 순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms`(`+104.78%`)**로 증가했습니다.
3. 교차 측정 라운드가 `N=3 vs 3`뿐이라 통계적 유의수준(`alpha=0.05`)에 미달하며, 가상 머신 절전 상태(C-state) 깨어남 왜곡이 포함되어 있습니다.
4. IP 패킷 지연 변동(`IPDV`) 공식 `|lat_i - lat_{i-1}|`의 표준 근거는 `IETF RFC 3393` / `RFC 5481`입니다(JSON 필드명 `rfc8239_ipdv_*`는 하위 호환 키로만 유지).

---

## 4. `tests/native/` 5개 C/C++ 테스트 하네스 파일 이해하기 (실제 따라치기 시점: 7~8장 완료 직후)

> **의존성 순서 주의**: 이 절은 검증 도구 5개 파일의 역할을 먼저 이해하기 위한 안내입니다. **`tests/native/kernel_sim_harness.c`는 `progs/tracer_kernel.c`와 `daemon/daemon_hist.h`를 포함하고, `tests/native/test_progs.c`는 `tracer_kernel.skel.h`와 `progs/*.skel.h`를 포함하므로**, 백지에서 모든 파일을 직접 따라칠 때는 반드시 **7장(`progs/` 12파일)과 8장(`daemon/` 7파일)을 끝낸 직후(전체 청사진 Phase 3)**에 이 5개 파일을 작성하고 `make sim-lib mock-binaries test_progs`로 빌드해야 합니다.

1. [`tests/native/mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) (`539`줄): `KRAY_USER_SIM` 모드에서 `BPF_LRU_HASH`, `BPF_RINGBUF_OUTPUT`, `bpf_ktime_get_ns` 등을 사용자 공간 C 메모리 배열로 흉내 내는 런타임 스텁.
2. [`tests/native/kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) (`1,219`줄): `progs/tracer_kernel.c`와 `daemon/daemon_hist.h`를 사용자 공간 공유 라이브러리(`libtracer_kernel_sim.dylib`/`.so`)로 컴파일해 파이썬 `ctypes`에서 호출할 수 있게 감싸는 하네스.
3. [`tests/native/libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) (`34`줄): `strip -x`로 `.symtab`을 제거하고 `.dynsym`만 남긴 공유 라이브러리(`verify_request_token`).
4. [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp) (`420`줄): I/O 스레드 → 조건변수 워커 스레드 핸드오프와 위 10종 워크로드를 구현한 C++ 서버.
5. [`tests/native/test_progs.c`](../../tests/native/test_progs.c) (`444`줄): 실제 리눅스 커널에서 6개 `.skel.h`와 통합 스켈레톤을 적재·검증하는 네이티브 셀프테스트.

```bash
# macOS / Linux 공통 무캐시 오프라인 검증
make clean && make sim-lib mock-binaries
make test-offline
make test-standalone
```

이제 Stage 2 사용·검증을 마쳤습니다. 다음 [[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md)부터 저장소의 모든 소스 코드를 파일 단위로 직접 따라칩니다.
