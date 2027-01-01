# [사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부

> 학습 단계: Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장) — 저장소에 포함된 7대 자동 검증 체계(네이티브 BPF 셀프테스트, 실커널 9종 입출력 패킷, ADR-02 Phase 1 M:N, DRAFT-4 스냅샷, 비모의 6단계 E2E, 100시나리오, 로컬 실패 조건과 SLA 벤치마크)의 실제 실행 대상과 미검증 경계를 분해합니다.

**이전 장**: [[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기](05_use_live_runtimes_node_jvm_py_c.md) · **다음 장**: [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부](07_build_kernel_bpf_probe_and_maps.md)

---

## 1. 7대 검증 체계의 실제 실행 대상과 범위 구분

테스트 통과 숫자만 보고 범위를 과대 해석하지 않으려면 저장소의 7대 검증 체계가 각각 실커널을 타는지, 사용자 공간 시뮬레이터를 타는지 먼저 분리해야 합니다. 실제 리눅스 커널 검증기와 훅을 검증하는 축은 네이티브 `test_progs`(`7/7`, `28`맵), 실커널 입출력 패킷(`9/9`), `Phase 1 M:N`(`8/8`), `DRAFT-4` 스냅샷(`tc netem`), 비모의 6단계 종단 간 게이트(`6/6`), 릴리스 게이트(`kernel-live 5/5`)입니다. 반면 `verify all-100`은 모의 서버 실커널 `59`건과 오프라인·호스트 `41`건의 혼합이며, `FAIL-01~08`과 `T0/T1`은 로컬 단위·C 시뮬레이터 검사입니다.

| 검증 체계 | 실행 명령 | 실제 실행 대상 | 범위와 경계 |
| :--- | :--- | :--- | :--- |
| **1. 네이티브 BPF 셀프테스트 (`7/7`)** | `sudo ./test_progs all` | 6개 `.bpf.o` + 합본을 실커널 검증기에 적재 | 실제 커널 검증기·`28`맵 공유·이중 링버퍼·`STACK_TRACE` 검증 |
| **2. 실커널 9종 패킷 검증 (`9/9`)** | `sudo python3 -B scripts/verify_live_kernel_packets.py` | 실제 루프백·`veth`·`tc netem` 커널 트래픽 | 전용 `pkt_events` 링버퍼 기반 IPv4/v6 TCP·UDP, `AF_UNIX`, `ICMP`, `VLAN/ARP`, 재전송 실측 |
| **3. `ADR-02 Phase 1` 실커널 (`8/8`)** | `sudo python3 -B scripts/verify_phase1_live_e2e.py` | Python `asyncio`, Node.js `libuv`, OpenJDK 25 NIO, 컨테이너 `NSpid=1` | `L2–L5` 0교차오염·꼬리 스택·RST 누수 `0`건 (`T3-04` Python 3.12+·`T3-06` `perf-map-agent` 심볼은 미검증) |
| **4. `DRAFT-4` 스냅샷 (`PASS`)** | `sudo python3 -B scripts/verify_draft4_snapshot.py` | 루프백·`tc netem` 장애 주입 + `kray snapshot` | `R_net`·`R_tail`·`R_verdict` 실커널 집계 (외부 `k3s` 실서비스 부착은 미검증) |
| **5. 비모의 6단계 E2E (`6/6`)** | `python3 -B scripts/verify_real_usage_e2e.py --host <vm>` | Node.js · OpenJDK · Python · 즉석 C 서버 | 실제 런타임 프로세스 실커널 추적 + 누수 `0건` (루프백 미니 서버 기준) |
| **6. 100개 시나리오 (`all-100`)** | `kray --host <vm> verify all-100 --live` | [`kray/catalog_100.py`](../../kray/catalog_100.py) + `mock_server` | 모의서버 실커널 `59`건(실제 분기 10종) + 오프라인 파서 `23` + `test_progs` `7` + 호스트 `6` + 에이전트 `5` |
| **7. 로컬 실패 조건·Tier 0/1** | `make test-offline` | [`test_failure_conditions.py`](../../tests/test_failure_conditions.py), [`test_phase1_mn_and_stack.py`](../../tests/test_phase1_mn_and_stack.py) | 실커널 장애 주입 아님. 오프라인 단위·사용자 공간 C 시뮬레이터 `210`건 결정론 검증 |

---

## 2. 실커널 9종 입출력 패킷 검증과 프로토콜별 확인 항목

[`scripts/verify_live_kernel_packets.py`](../../scripts/verify_live_kernel_packets.py)는 패킷이 커널 입구(`IN`)에서 들어와 응답 출구(`OUT`)로 빠져나갈 때 모든 프로토콜과 캡슐화가 실제 바이트 수준에서 상관되는지 `9`개 시나리오로 실측합니다. 루프백 구간에서는 `IPv4 TCP HTTP`(민감 헤더 마스킹 검증 포함), `IPv6 TCP HTTP`(128비트 주소 복원), `IPv4/IPv6 UDP 에코`, `AF_UNIX` 로컬 소켓, `ICMPv4/v6` 에코 요청·응답을 확인합니다. 격리된 `veth` 가상 네트워크 네임스페이스에서는 실제 IEEE 802.1Q `VLAN 100` 태그와 `ARP` 프레임을 주입하고, `tc netem` 패킷 손실 주입 하에서 TCP 재전송 이벤트 포착까지 검증합니다.

```bash
# Rocky Linux 9.8 가상 머신에서 실커널 패킷(9/9), Phase 1 M:N(8/8), DRAFT-4 스냅샷 순차 실행
sudo python3 -B scripts/verify_live_kernel_packets.py
sudo python3 -B scripts/verify_phase1_live_e2e.py
sudo python3 -B scripts/verify_draft4_snapshot.py
python3 -B bin/kray snapshot --list-profiles
```

---

## 3. `mock_server.cpp`의 실제 10종 커널 워크로드 분기와 100시나리오 구성

`kray/catalog_100.py`에는 100개의 시나리오가 등록되어 있지만, 그중 실커널 추적 `59`건이 호출하는 [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp)가 URL 쿼리 문자열에 따라 실제 커널 시스템 콜과 동작 경로를 바꾸는 분기는 10종입니다. 구체적으로 `rcvbuf_stall`(`read` 전 `20 ms` 수면), `page_fault`(미할당 `mmap` 읽기), `fsync`(`O_DIRECT|O_SYNC` 쓰기), `mid_fn_preempt`(함수 중 `12 ms` 수면·양보), `core_migrat`(코어 친화도 이동), `cork`(`TCP_CORK` `12 ms`), `slow_consumer`(`SO_SNDBUF=4096` 역압), `futex`(`pthread_mutex` `8 ms` 경합), `large_mtu`(`32 KB` 복사), `normal/pure_alu`(결정론적 연산 루프)이며, 나머지 쿼리 이름은 기본 연산 경로로 실행됩니다.

---

## 4. 커널 서비스 수준 협약(`SLA`) 벤치마크 실행과 `p95`/`p99` 오버헤드 해석

`kray bench --remote`로 실행하는 벤치마크([`03_bpf_profiling_and_zero_drop_sla_benchmark.md`](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [`bpf_sla_benchmark_report.json`](../audit_and_verification/bpf_sla_benchmark_report.json))는 `28`+1=`29`맵 기준 커널 프로브 CPU·잠금 메모리(`25.99 MiB`), `kretprobe` `nmissed == 0`, 개방 루프 무손실 상한(`8,000 RPS`), 그리고 `Service Latency p50/p95/p99/p99.9` 교차 지연을 계측합니다. 지터 근거는 `IETF RFC 3393`과 `RFC 5481`이며, 53훅 전후 7대 병목 분석·`--profile low-overhead` 4모드 비교·반증 시험(`F-01..F-04`)·재현 명령 정본은 [`04_p95_hook_overhead_analysis_and_reproduction.md`](../audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)에서 확인합니다.

```bash
kray bench --remote
sudo kray trace --profile low-overhead --always-on -i lo -p 8080 -m 10000 -d 10
```

---

## 5. 로컬 실패 조건(`FAIL-01~08`)과 `tests/native/` 5개 하네스의 역할과 작성 시점

커널 훅을 수정할 때마다 리눅스 가상 머신에 올리기 전에 로컬에서 즉시 회귀를 잡으려면 `tests/native/`의 5개 C/C++ 하네스와 오프라인 스위트(`make test-offline`)를 활용합니다. [`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h)와 [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c)는 커널 코드를 사용자 공간 공유 라이브러리(`libtracer_kernel_sim`)로 감싸 `FAIL-01~08`과 패킷 시뮬레이션 불변식을 빠르게 점검하고, [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp)·[`mock_server.cpp`](../../tests/native/mock_server.cpp)·[`test_progs.c`](../../tests/native/test_progs.c)는 스트립 심볼·워커 핸드오프·커널 검증기 시험을 맡습니다. 단 이 5개 파일은 `progs/`와 `daemon/` 헤더를 포함하므로 백지에서 역추적·복원할 때는 반드시 7~8장 완료 직후에 작성해야 합니다.

```bash
make clean && make sim-lib mock-binaries
make test-offline
make test-standalone
```

- **6장 자가 점검 질문**: (1) `verify all-100 --live`의 `100`건 중 실제 커널 추적을 타는 건수와 오프라인·호스트 건수는 각각 몇 건인가? (2) `BPF_RB_NO_WAKEUP` 뒤에 최종 홉에서 적응형 `flags=0` 대신 `BPF_RB_FORCE_WAKEUP`을 써야 하는 이유는 무엇인가? (3) `verify_phase1_live_e2e.py`가 `8/8` 통과해도 `T3-04`와 `T3-06` 심볼이 미검증으로 남는 이유는 무엇인가?

다음 [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부](07_build_kernel_bpf_probe_and_maps.md)부터는 패킷이 커널에 들어오는 순서와 의존성 위상 순서에 맞춰 저장소의 모든 소스 코드를 직접 복원·검증합니다.
