# [이론 01] 왜 유령 지연이 생기는가: eBPF 핵심 원리와 `kray` 설계 경계

> **파트 구분**: **Part 1 · 이론적 토대 (1/4장)** — 먼저 "왜 커널 계측이 필요한지, eBPF가 어떻게 안전하게 동작하는지, `kray v2.0.3`이 어디까지 구현했고 어디서 선을 그었는지"를 정리합니다. 직접 명령을 따라 치고 싶다면 [Part 2 따라치기 05장](05_handson_setup_doctor_and_offline.md)으로 바로 이동할 수 있습니다.
>
> **정본 코드 기준**: `v2.0.3` (`GPL-2.0-only`) · 커널 `6`개 모듈 `54`개 프로그램 · `24`개 커널 맵 · `22`종 핵심(`30`종 카탈로그) 오프라인 프로토콜 해부기 · `100`대 검증 랩.
> **다음 장**: [[이론 02] L2~L7 커널 물리 경로와 64바이트 이벤트 규격](02_theory_l2_to_l7_and_64b_abi.md)

---

## 1. 문제의 출발점 (Why): 애플리케이션 시계는 왜 패킷보다 늦게 켜지는가?

Java Netty, Go `netpoll`, Node.js `libuv`, Python `asyncio`, Rust Tokio와 상용 애플리케이션 성능 모니터링(Application Performance Monitoring) 도구는 코드 내부 함수의 실행 시간은 잘 측정합니다. 하지만 **애플리케이션의 시계는 패킷이 네트워크 인터페이스 카드(Network Interface Card)에 도착한 순간 켜지지 않고, 스레드가 `read()`·`recvmsg()` 시스템 호출로 커널 소켓 수신 버퍼에서 바이트를 꺼낸 뒤에야 켜집니다.**

그 결과 실무에서 *"클라이언트는 100ms가 걸렸는데 서버 로그는 2ms만 찍히는"* **유령 지연(Phantom Latency)** 이 4가지 물리 사각지대에서 발생합니다.

| 사각지대 | 애플리케이션 로그·성능 모니터링의 시야 | 리눅스 커널 내부에서 `kray`가 실측하는 물리 사건 |
| :--- | :--- | :--- |
| **1. 수신 사각지대 (Ingress)** | `epoll_pwait()`가 깨어나 `read()`를 부른 시점부터 기록 | 패킷은 이미 수십 ms 전 NIC([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136))와 TCP 스택([`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L20))에 도착했으나, 가비지 컬렉션 멈춤·이벤트 루프 포화로 소켓 수신 버퍼(`sk_rcvbuf`)에 방치됨 |
| **2. 스레드 전달·스케줄러 대기** | 워커 풀에 작업을 넘기면 곧장 실행되는 것처럼 보임 | Fast Userspace Mutex (`futex`) 락 대기([`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L16)), 64슬롯 스레드 핸드오프, 중앙처리장치 실행 대기열(`sched_waking` ➔ `sched_switch`) 대기와 코어 이주가 누적됨 |
| **3. 실행 중 비실행 착시 (Off-CPU)** | 함수 벽시계 시간이 30ms여서 연산 로직이 느리다고 오판 | 실제 연산(`On-CPU`)은 1ms이고 나머지 29ms는 페이지 폴트([`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L298)), 블록 I/O([`block_rq_complete`](../../progs/tracer_l5_syscall.bpf.c#L852)), 또는 스케줄러 선점(`acc_off_cpu_ns`)으로 소모됨 |
| **4. 송신 완료 착각 (Egress)** | `send()`/`write()`가 0.1ms에 반환되면 전송 완료로 오인 | 커널 송신 버퍼([`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390))로 복사만 끝났을 뿐, 실제 패킷은 커널 내부에서 드롭([`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L479))되거나 재전송([`tcp_retransmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L394))되고 있음 |

---

## 2. Extended Berkeley Packet Filter (eBPF) 핵심 원리 7선

| # | 핵심 원리 | 왜 필요한가 / 어떻게 동작하는가 | `kray` 실제 코드 근거 |
| :-: | :--- | :--- | :--- |
| **1** | **커널 공간 안전 실행** | 커널 모듈(`.ko`)과 달리 커널 패닉 위험 없이 검증된 바이트코드를 커널 이벤트 지점에 실시간 부착·탈착합니다. | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) |
| **2** | **정적 검증기(Verifier) & 실시간 기계어 컴파일러(JIT)** | 적재 전 모든 분기 경로·패킷 경계·`512`바이트 스택 상한을 정적 검증한 뒤 `x86_64`/`aarch64` 네이티브 기계어로 번역합니다. | [`zero_ctx_map`](../../progs/kray_maps.h#L23), [`kray/cli/doctor.py`](../../kray/cli/doctor.py) |
| **3** | **BPF Type Format (BTF) & CO-RE** | 커널 `/sys/kernel/btf/vmlinux` 구조체 메타데이터를 읽어 커널 버전(`5.14` 백포트 vs `7.0`)마다 다른 필드 오프셋을 로드 시점에 자동 재배치합니다. | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) |
| **4** | **4종 커널 맵 (`24`개)** | `LRU_HASH`(12개 · 용량 도달 시 자동 퇴거), `PERCPU_ARRAY`(7개 · 코어별 무잠금 집계 및 스택 회피), `ARRAY`(4개 · 설정·통계), `RINGBUF`(1개 · 기본 `4 MiB` 순서 보존 전송)으로 역할을 나눕니다. | [`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L47) |
| **5** | **5대 커널·유저 훅 유형** | 드라이버 고속 수신(`XDP`, `-i` 지정 시), 정적 안정 지점(`Tracepoint`), 임의 커널 함수(`Kprobe`/`Kretprobe`), 사용자 공간 네이티브 함수(`Uprobe`/`Uretprobe`)를 계층별로 선택합니다. | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) ~ [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) |
| **6** | **단일 `req_id` 상관 & Always-On 집계** | 수신 시 채번한 64비트 `req_id`를 전 계층으로 전파하되, 정상 요청은 커널 내 `7×32` `log2` 히스토그램에만 누적(`94~98%` 억제)하고 꼬리 이상치만 역추적 방출합니다. | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) |
| **7** | **이원화 경량 배포 (Dual-Plane)** | 대상 리눅스 서버에 컴파일러 없이 실행되는 `musl -static` 정적 C 데몬(`kray-daemon`, `~1.9 MiB`, 공유 라이브러리 `0`개)과 외부 의존성 `0`개 `Python 3.9+` 제어 평면(`kray`)을 분리합니다. | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c), [`bin/kray`](../../bin/kray) |

---

## 3. 정직한 구현 경계: 지금 되는 것(`v2.0.3`) vs 의도적 비목표

이론 문서와 실제 코드를 혼동하지 않도록 현재 `v2.0.3`의 구현 경계를 명확히 구분합니다.

| 구분 | 항목 | 상태 (`v2.0.3`) | 근거 문서 |
| :--- | :--- | :---: | :--- |
| **실제 구현 (검증 완료)** | L2~L7 단일 `req_id` 추적 (`54`개 프로그램 · `24`개 맵), Always-On `7×32` 히스토그램, Tail Exemplar 역추적, Keep-Alive 분할 쓰기, `SKB_DROP_REASON_QUEUE_PURGE` 필터, `L7 App Processing Gap` 분리, `AArch64` `.eh_frame` 안전 Uprobe | **구현 · 실커널 통과** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) |
| **실커널 검증 범위** | `Rocky Linux 9.8 aarch64` (`5.14` 백포트), `Ubuntu 24.04` (`Linux 7.0`). (`Alpine 3.21`/`Debian 12`/`Rocky 9` 컨테이너는 호스트 커널 공유 환경의 설치·변조 차단 검증) | **검증 완료** | [SLA 벤치마크](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) |
| **오프라인 기능** | `kray proto`: `22`종 핵심(`30`종 카탈로그) 통신 프로토콜(HTTP/1.1, HTTP/2+gRPC, TLS 1.3, DNS, Redis 등) 와이어 바이트 해부 (macOS/Linux 공통) | **구현 · 22/22 통과** | [`kray/proto/catalog.py`](../../kray/proto/catalog.py) |
| **의도적 비목표 (`Limit`)** | `rx_sk` 백포트 없는 바닐라 Linux `5.8~6.10` 커널, 비특권 컨테이너 내부 단독 적재, 커널 eBPF 내 HTTP/2 단일 소켓 `Stream ID` 다중화 분리, `M:N` 사용자 코루틴(Go `runtime.g`, Tokio, JVM Virtual Thread) 내부 코루틴 ID 추적, TLS 평문 복호화 자동 Uprobe | **미구현 (명시적 경계)** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [ADR-02 제안서](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |
