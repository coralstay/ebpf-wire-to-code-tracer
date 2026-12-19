# [이론 01] 왜 유령 지연이 생기는가: Extended Berkeley Packet Filter (eBPF) 핵심 원리와 kray 설계 경계

> **학습 단계**: **Stage 1 · 이론 (1/3장 · 전체 1/9장)** — 왜 커널 내부 계측이 필요한지, Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)가 어떻게 커널 안에서 안전하게 동작하는지, `kray v2.0.4`이 어디까지 구현했고 어디서 선을 그었는지(**`M:N` 사용자 공간 다중화 아직 미지원 · 보류** 포함)를 정리합니다.
>
> **정본 코드 기준**: `v2.0.4` (`GPL-2.0-only`) · 커널 `6`개 모듈 `54`개 프로그램 · `24`개 커널 맵 · `22`종 핵심(`30`종 카탈로그) 오프라인 프로토콜 해부기 · `100`대 검증 랩 · `6`단계 비모의(Non-Mock) 실사용 종단 간 (End-to-End) 게이트.
> **다음 장**: [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md)

---

## 1. 문제의 출발점 (Why): 애플리케이션 시계는 왜 패킷보다 늦게 켜지는가?

Java Netty, Go `netpoll`, Node.js `libuv`, Python `asyncio`, Rust Tokio와 상용 애플리케이션 성능 모니터링 (Application Performance Monitoring, APM) 도구는 사용자 코드 내부 함수의 실행 시간은 잘 측정합니다. 하지만 **애플리케이션의 시계는 패킷이 네트워크 인터페이스 카드 (Network Interface Card, NIC)에 도착한 순간 켜지지 않고, 스레드가 `read()`·`recvmsg()` 시스템 호출로 커널 소켓 수신 버퍼에서 바이트를 꺼낸 뒤에야 켜집니다.** *(참고: 위 런타임 목록은 커널 사각지대의 보편적 원리를 설명하는 예시이며, 현행 `kray v2.0.4`의 정격 지원은 1:1 운영체제 스레드 및 순차 HTTP/1.1 요청까지입니다. `M:N` 다중화 런타임의 동시 인터리빙 추적은 아직 미지원·보류 상태입니다.)*

그 결과 실무에서 자주 겪는 **대표 예시 상황(*“클라이언트는 100ms가 걸렸는데 서버 로그는 2ms만 찍히는”*)** 처럼, 서버 코드 바깥 커널 구간에서 숨어 버리는 **유령 지연(Phantom Latency)** 이 4가지 물리 사각지대에서 발생합니다 *(여기서 `100ms` 대 `2ms`는 특정 1회 측정값이 아니라 클라이언트 체감 시간과 서버 로그 시간의 괴리를 설명하는 대표 예시입니다)*.

| 사각지대 | 애플리케이션 로그·성능 모니터링의 시야 | 리눅스 커널 내부에서 `kray`가 실측하는 물리 사건 |
| :--- | :--- | :--- |
| **1. 수신 사각지대 (Ingress)** | `epoll_pwait()`가 깨어나 `read()`를 부른 시점부터 기록 | 패킷은 이미 수십 ms 전 네트워크 인터페이스 카드([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136))와 전송 제어 프로토콜 (Transmission Control Protocol, TCP) 스택([`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L20))에 도착했으나, 가비지 컬렉션 멈춤·이벤트 루프 포화로 소켓 수신 버퍼(`sk_rcvbuf`)에 방치됨 |
| **2. 스레드 전달·스케줄러 대기** | 워커 풀에 작업을 넘기면 곧장 실행되는 것처럼 보임 | Fast Userspace Mutex (`futex`) 락 대기([`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L16)), 64슬롯 스레드 핸드오프, 중앙처리장치 실행 대기열(`sched_waking` ➔ `sched_switch`) 대기와 코어 이주가 누적됨 |
| **3. 실행 중 비실행 착시 (Off-CPU)** | 함수 벽시계 시간이 30ms여서 연산 로직이 느리다고 오판 | 실제 연산(`On-CPU`)은 1ms이고 나머지 29ms는 페이지 폴트([`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L298)), 블록 입출력([`block_rq_complete`](../../progs/tracer_l5_syscall.bpf.c#L852)), 또는 스케줄러 선점(`acc_off_cpu_ns`)으로 소모됨 |
| **4. 송신 완료 착각 (Egress)** | `send()`/`write()`가 0.1ms에 반환되면 전송 완료로 오인 | 커널 송신 버퍼([`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390))로 복사만 끝났을 뿐, 실제 패킷은 커널 내부에서 드롭([`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L666))되거나 재전송([`tcp_retransmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L394))되고 있음 |

---

## 2. Extended Berkeley Packet Filter (eBPF) 핵심 원리 7선

| # | 핵심 원리 | 왜 필요한가 / 어떻게 동작하는가 | `kray` 실제 코드 근거 |
| :-: | :--- | :--- | :--- |
| **1** | **커널 공간 안전 실행** | 커널 모듈(`.ko`)과 달리 커널 패닉 위험 없이 검증된 바이트코드를 커널 이벤트 지점에 실시간 부착·탈착합니다. | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) |
| **2** | **정적 검증기 (Verifier) & 실시간 기계어 컴파일러 (Just-In-Time Compiler, JIT)** | 적재 전 모든 분기 경로·패킷 경계·`512`바이트(빌드 강제 `320`바이트) 스택 상한을 정적 검증한 뒤 `x86_64`/`aarch64` 네이티브 기계어로 번역합니다. | [`zero_ctx_map`](../../progs/kray_maps.h#L23), [`kray/cli/doctor.py`](../../kray/cli/doctor.py) |
| **3** | **BPF Type Format (BTF) & Compile Once - Run Everywhere (CO-RE)** | 커널 `/sys/kernel/btf/vmlinux` 구조체 메타데이터를 읽어 커널 버전(`5.14` 백포트 vs 업스트림 `6.11+`)마다 다른 필드 오프셋을 로드 시점에 자동 재배치합니다. | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) |
| **4** | **4종 커널 맵 (`24`개)** | 최근 최소 사용 자동 퇴거 해시 (`Least Recently Used Hash, LRU_HASH`, 12개), 코어별 배열 (`PERCPU_ARRAY`, 7개 · 무잠금 집계 및 스택 회피), 고정 배열 (`ARRAY`, 4개 · 설정·통계), 순서 보존 링버퍼 (`RINGBUF`, 1개 · 기본 `4 MiB`)로 역할을 나눕니다. | [`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L47) |
| **5** | **4대 커널·유저 훅 계열 (`6`종 `SEC` 유형)** | 드라이버 고속 수신 (`eXpress Data Path, XDP`, `-i` 지정 시), 정적 안정 지점 (`Tracepoint`), 임의 커널 함수 (`Kprobe`/`Kretprobe`), 사용자 공간 네이티브 함수 (`Uprobe`/`Uretprobe`)를 계층별로 선택합니다. | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) ~ [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) |
| **6** | **단일 `req_id` 상관 & 상시 관측 (Always-On) 집계** | 수신 시 채번한 64비트 `req_id`를 전 계층으로 전파하되, 임계치 미만의 정상 고속 요청은 커널 내 `7×32` `log2` 히스토그램에만 누적(**정상 요청 100% · 링버퍼 `0 B`**; 혼합 트래픽 통제 `250+5` 실험 `95.49%`, 소규모 5건 실증 `84.4%–91.5%`)하고 꼬리 이상치만 역추적 방출합니다. | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) |
| **7** | **이원화 경량 배포 (Dual-Plane)** | 대상 리눅스 서버에 컴파일러 없이 실행되는 `musl -static` 정적 C 데몬(`kray-daemon`, `~1.9 MiB`, 공유 라이브러리 `0`개)과 외부 의존성 `0`개 `Python 3.9+` 제어 평면(`kray`)을 분리합니다. | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c), [`bin/kray`](../../bin/kray) |

---

## 3. 정직한 구현 경계 (`v2.0.4`): 지금 되는 것 vs 아직 미지원 · 보류 경계

| 구분 | 항목 | 상태 (`v2.0.4`) | 근거 문서 |
| :--- | :--- | :---: | :--- |
| **실제 구현 (실커널 검증 완료)** | L2~L7 단일 `req_id` 추적 (`54`개 프로그램 · `24`개 맵), Always-On `7×32` 히스토그램, Tail Exemplar 역추적, HTTP/1.1 Keep-Alive 분할 쓰기, `SKB_DROP_REASON_QUEUE_PURGE` 필터, `L7 App Processing Gap` 분리, `AArch64` `.eh_frame` 안전 Uprobe | **구현 · 검증 완료** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) |
| **실커널 검증 대상 런타임 (비모의 6단계 · 1:1/순차)** | **Node.js `v24`** 순차 HTTP/1.1 Keep-Alive 분할 쓰기, **자바 가상 머신 (Java Virtual Machine, `OpenJDK 25.0.5 LTS`)** 1:1 `HttpServer` 스레드 풀, **Python 3** 순차 `http.server` + `kray agent --mode live`, **즉석 컴파일 네이티브 C** L7 Uprobe `On-CPU`/`Off-CPU` 분리 | **비모의 6/6 통과** | [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py) |
| **오프라인 기능** | `kray proto`: `22`종 핵심(`30`종 카탈로그) 통신 프로토콜(HTTP/1.1, HTTP/2+gRPC, TLS 1.3, DNS, Redis 등) 와이어 바이트 해부 (macOS/Linux 공통) | **구현 · 22/22 통과** | [`kray/proto/catalog.py`](../../kray/proto/catalog.py) |
| **아직 미지원 · 명시적 보류 (Deferred)** | **`M:N` 사용자 공간 다중화 및 코루틴 문맥 추적** — Go `goroutine (runtime.g)`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙 요청, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴의 동일 운영체제 스레드(`TID`) 내 전환 귀속 및 **HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리** | **아직 미지원 · 보류 (`ADR-02 Proposed`)** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [ADR-02 제안서](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |
| **환경·커널·측정 경계 (`Limit` · 미검증)** | **Ubuntu (로컬 가상 머신 미보유 · 본 실험에서 미검증)**, `skb:kfree_skb rx_sk` 백포트 없는 바닐라 Linux `5.8~6.10` 커널, 비특권 컨테이너 내부 단독 적재, `macOS` 로컬 커널 적재 불가, L7 Uprobe 네이티브 ELF 전용(`10,000`/s 속도 제한), `sock_req_map` `5초` TTL, 라이브 `80`/`8080` 포트 휴리스틱 `HTTP` 표기 | **미검증 / 의도적 경계** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) |

---

## 4. 앞으로 할 일 (향후 과제)

현행 `v2.0.4` 마감 이후 후속 단계로 남겨 둔 4가지 과제입니다.

1. **실운영 타겟 연동 (`DRAFT-4`, 미착수)**: 외부 멀티티어 서비스(`react-next-spring-postgresql-terraform-aws`: Spring Boot · PostgreSQL 18 · Rocky Linux 가상 머신/`k3s`)에 타겟 소스 수정 없이 비침습 부착하고, 커널 드롭·재전송률(`R_net`) · 커널 지연 꼬리 초과율(`R_tail`) · 병목·장애 판정 빈도(`R_verdict`) 3대 지표와 `L2~L7` 분위수를 단일 `JSON` 스냅샷으로 집계합니다([`backlog/drafts/`](../../backlog/drafts/)).
2. **`M:N` 사용자 공간 다중화 (`ADR-02 Proposed` 및 범위 외 장기 보류)**: 1차 대상(`ADR-02 Proposed`)인 Java 21+ `Virtual Thread (가상 스레드)`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴에서 1단계 `L2–L5` 소켓 경로 교차 오염을 차단하고(`MULTIPLEXED_TID` 분리) 2단계 `OTEP 4947` 코루틴 귀속을 검토합니다([`05_adr_phase1_mn_multiplex_and_tail_stack.md`](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md)). `Go goroutine (runtime.g)`와 `Rust Tokio`는 `ADR-02` 1차 대상에서 제외된 별도 장기 보류 항목입니다.
3. **단일 소켓 다중 스트림 및 라이브 `TLS` (보류)**: `HTTP/2` · `gRPC` 단일 TCP 소켓 다중 스트림 분리(`1 소켓 = 1 req_id` 제약 해제, [`04_adr_track_c_always_on_roadmap_and_boundaries.md`](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md))와 라이브 커널 `Transport Layer Security (TLS)` 평문 경계 연계([`01_protocol_rfcs_and_framing.md`](../specifications/01_protocol_rfcs_and_framing.md))를 검토합니다.
4. **추가 커널·배포판 교차 검증 및 장기 요청 정책 (미착수 · `ADR-02 Step 0`)**: `Ubuntu` (`Linux 6.11+` 업스트림 `skb:kfree_skb rx_sk` 포함 커널 및 멀티 커널 `CO-RE` 이식성 `Step 0`) 실가상 머신에서 `verify_real_usage_e2e.py`와 `verify all-100 --live`를 교차 실측하고, `sock_req_map` `5초 -> 60초` TTL 확장 정책을 검토합니다([`05_adr_phase1_mn_multiplex_and_tail_stack.md`](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md)).

---

## 5. 이 학습 커리큘럼의 3단계 구성 (이론 → 사용하기 → 제작하기)

1. **Stage 1 · 이론 (`01`~`03`장)**: 유령 지연과 eBPF 원리 → L2~L7 문맥 인계와 64바이트 규격 → Always-On 히스토그램·ARM64 하드닝·8대 포스트모템.
2. **Stage 2 · 사용하기 (`04`~`06`장)**: 환경 구성·`doctor`·오프라인 해부 → **4대 실제 런타임(Node.js · 자바 가상 머신 `OpenJDK 25` · 네이티브 C · Python)** 비모의 추적 실습 → `100`대 랩·`7`계층 C 셀프테스트·`6`단계 종단 간 자동 검증·서비스 수준 협약 벤치마크.
3. **Stage 3 · 제작하기 (`07`~`09`장)**: 커널 `.bpf.c` 프로브와 맵 직접 작성·검증 → 정적 C 데몬(`musl -static`)과 ARM64 안전 Uprobe 제작 → 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축.

이제 [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md)으로 넘어가 패킷이 들어와 나갈 때까지 단일 `req_id`가 커널 내부를 어떻게 통과하는지 코드와 1:1로 확인합니다.
