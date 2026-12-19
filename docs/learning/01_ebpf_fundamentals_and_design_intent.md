# 01. Extended Berkeley Packet Filter (eBPF) 핵심 원리와 `kray` 제작 의도

> **대상 독자**: 애플리케이션 로그는 빠른데 실제 응답이 느린 "유령 지연(Phantom Latency)"의 원인을 리눅스 커널 수준에서 파악하고, `kray` (`ebpf-wire-to-code-tracer` `v2.0.3`)를 사용하며 Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF) 핵심 원리를 체계적으로 익히려는 개발자·운영자.
>
> **정본 코드 기준**: `v2.0.3` (`GPL-2.0-only`) · 커널 6개 모듈 `54`개 프로그램 · `24`개 커널 맵 · `22`종 핵심(`30`종 전체 카탈로그) 프로토콜 해부기 · `100`대 실무 검증 랩.
> **관련 문서**: [학습 목차 (`docs/README.md`)](../README.md) · [다음 장: L2~L7 전 구간 커널 해부](02_wire_to_code_l2_to_l7_anatomy.md)

---

## 1. 왜 필요한가 (Why · 문제와 제작 의도)

현대 언어 런타임(Java Netty, Go `netpoll`, Node.js `libuv`, Python `asyncio`, Rust Tokio)과 상용 애플리케이션 성능 모니터링(Application Performance Monitoring) 도구는 코드 내부 함수의 실행 시간은 잘 기록합니다. 그러나 **애플리케이션의 시계는 패킷이 네트워크 인터페이스 카드(Network Interface Card)에 도착한 순간 켜지지 않고, 애플리케이션 스레드가 `read()`·`recvmsg()` 시스템 호출로 커널 소켓 수신 버퍼에서 바이트를 꺼낸 뒤에야 켜집니다.**

그 결과 실무에서 *"클라이언트는 100ms가 걸렸는데 서버 로그는 2ms만 찍히는"* 유령 지연이 네 가지 구조적 사각지대에서 발생합니다.

| 사각지대 | 애플리케이션 로그·성능 모니터링의 시야 | `kray`가 커널 내부에서 나노초로 실측하는 물리 사건 |
| :--- | :--- | :--- |
| **1. 수신 사각지대 (Ingress Blindness)** | `epoll_pwait()`가 깨어나 `read()`를 호출한 시각부터 측정 | 패킷은 이미 네트워크 인터페이스 카드([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136))와 Transmission Control Protocol 스택([`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L20))에 도착했으나, 가비지 컬렉션 멈춤이나 이벤트 루프 포화로 커널 소켓 수신 버퍼(`sk_rcvbuf`)에 방치됨 |
| **2. 스레드 전달·스케줄러 대기** | 스레드 풀에 작업을 넘기면 곧장 실행되는 것처럼 보임 | Fast Userspace Mutex (`futex`) 락 경합([`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L16)), 64슬롯 핸드오프, 중앙처리장치 실행 대기열(`sched_waking` ➔ `sched_switch`) 대기와 코어 이주 비용이 누적됨 |
| **3. 실행 중 비실행 착시 (Off-CPU)** | 특정 함수 벽시계 시간이 30ms여서 알고리즘이 느리다고 오판 | 실제 연산(`On-CPU`)은 1ms이고 나머지 29ms는 페이지 폴트([`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L298)), 블록 입출력([`block_rq_complete`](../../progs/tracer_l5_syscall.bpf.c#L852)), 또는 스케줄러 선점(`acc_off_cpu_ns`)으로 소모됨 |
| **4. 송신 완료 착각 (Egress Blindness)** | `send()`/`write()`가 0.1ms 만에 반환되면 전송 완료로 오인 | 사용자 버퍼에서 커널 송신 버퍼([`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390))로 복사만 끝났을 뿐, 패킷은 커널 내부에서 드롭([`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L479))되거나 재전송([`tcp_retransmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L394))되고 있음 |

`kray`의 제작 의도는 이 네 사각지대를 **단일 64비트 요청 식별자(`req_id`)** 로 관통해, 패킷 도착부터 커널 스택·스케줄러·사용자 공간 코드 실행·응답 송신 완료까지 어느 계층이 진짜 병목인지 나노초 실측 근거로 판정하는 것입니다.

---

## 2. 어떻게 동작하는가 (How · 이원화 경량 아키텍처와 eBPF 핵심 개념 7선)

### 2.1 이원화 경량 아키텍처 (Dual-Plane Architecture)

`kray`는 커널 적재 엔진과 운영 명령줄 인터페이스를 엄격히 분리합니다.

1. **커널 데이터 평면 (`kray-daemon`, C + `libbpf` 정적 링크)**:
   - 커널 모듈 소스 [`progs/`](../../progs/) (`6`개 마이크로 모듈 · `54`개 프로그램 · `24`개 맵)를 Compile Once – Run Everywhere (한 번 컴파일해 여러 커널에서 실행, CO-RE) 바이트코드 스켈레톤으로 내장합니다.
   - Alpine Linux 3.21 `musl -static` 환경에서 완전 정적 링크(`~1.9 MiB`, 공유 라이브러리 의존성 `0`개)하므로 대상 리눅스 서버에 `clang`, `gcc`, `libbpf-devel`이 전혀 없어도 바로 실행됩니다.
2. **운영 제어 평면 (`kray` / `krayctl`, 외부 의존성 `0`개 `Python 3.9+` 표준 라이브러리)**:
   - 진입점 [`bin/kray`](../../bin/kray)와 패키지 [`kray/`](../../kray/)가 리눅스 로컬 실행, macOS에서 원격 Secure Shell (`SSH`) 스트리밍, 사전 진단(`doctor`), `22`종 핵심(`30`종 전체 카탈로그) 프로토콜 비트 해부(`proto`), 인공지능 진단·HyperText Markup Language 대시보드(`agent`), 오픈루프 서비스 수준 협약 벤치마크(`bench`), `100`대 검증 랩(`verify`)을 통합 제공합니다.

### 2.2 `kray`를 쓰며 자연스럽게 익히는 eBPF 핵심 개념 7선

| # | 핵심 개념 | 원리와 역할 | `kray` 실제 코드 위치 |
| :-: | :--- | :--- | :--- |
| **1** | **커널 공간 vs 사용자 공간** | 커널 소스를 고치거나 커널 모듈(`.ko`)을 올리지 않고, 안전성이 검증된 바이트코드를 커널 이벤트 지점에 실시간 부착·탈착합니다. | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) |
| **2** | **커널 검증기 (Verifier) & 실시간 컴파일러 (JIT)** | 적재 전 모든 분기 경로·메모리 경계·`512`바이트 스택 상한을 정적 검증한 뒤 `x86_64`/`aarch64` 기계어로 번역합니다. 큰 구조체는 `BPF_PERCPU_ARRAY` 0-초기화 템플릿을 꺼내 씁니다. | [`zero_ctx_map`](../../progs/kray_maps.h#L23), [`kray/cli/doctor.py`](../../kray/cli/doctor.py) |
| **3** | **BPF Type Format (BTF) & CO-RE** | 커널 `/sys/kernel/btf/vmlinux` 구조체 메타데이터를 읽어 커널 버전(`5.14` 백포트 vs `7.0`)마다 다른 필드 오프셋을 로드 시점에 자동 재배치합니다. | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) |
| **4** | **4종 커널 맵 (`24`개 맵)** | `LRU_HASH`(12개 · 용량 도달 시 자동 퇴거), `PERCPU_ARRAY`(7개 · 코어별 무잠금 카운터 및 스택 회피), `ARRAY`(4개 · 전역 설정·통계), `RINGBUF`(1개 · 기본 `4 MiB` 다중 생산자-단일 소비자 순서 보존 전송)으로 역할을 나눕니다. | [`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L47) |
| **5** | **5대 커널·유저 훅 유형** | 고속 패킷 진입(`XDP`, `-i <장치>` 지정 시), 안정적 정적 이벤트(`Tracepoint`), 임의 커널 함수(`Kprobe`/`Kretprobe`), 사용자 공간 네이티브 함수(`Uprobe`/`Uretprobe`)를 계층별로 선택합니다. | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) ~ [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) |
| **6** | **단일 `req_id` 상관 & Always-On 집계** | 수신 시 채번한 64비트 `req_id`를 `flow_key` ➔ `sock *` ➔ `tid` ➔ 64슬롯 링 ➔ `skb *`로 전파합니다. `--always-on` 모드는 정상 패킷을 커널 내 7계층×32버킷 `log2` 히스토그램에만 누적해 링버퍼 전송량을 `94~98%` 줄이고 꼬리 지연·이상치만 방출합니다. | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) |
| **7** | **정확한 병목 귀속 분리** | `-b`/`-s` 사용자 공간 함수 프로브 없이 실행하더라도, 소켓 수신 대기(`sk_rcvbuf dwell_ns`, L5)와 수신 이후 송신까지의 애플리케이션 처리 구간(`recv→send`, L7)을 분리해 거짓 L5 판정을 차단합니다. | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97), [`daemon_formatter.h`](../../daemon/daemon_formatter.h#L492) |

---

## 3. 무엇으로 확인하는가 (Verify · 실측 및 회귀 판정 기준)

`kray`는 모의 시뮬레이션만으로 통과를 선언하지 않고 실제 리눅스 커널에서 아래 검증 게이트로 동작을 확인합니다.

1. **사전 커널 환경 진단**: `kray doctor` (또는 macOS에서 `kray doctor --host ebpf-vm`)로 `/sys/kernel/btf/vmlinux`, `bpf_jit_enable=1`, `tracefs`, `kray-daemon` 준비 상태를 확인합니다.
2. **네이티브 커널 검증기 셀프테스트**: 대상 리눅스 호스트에서 `sudo ./test_progs all`로 7개 계층 BPF 프로그램 검증기 적재·맵 공유·`cgroup v2` 축소를 `7/7 PASS`로 확인합니다.
3. **비모의(Non-Mock) 실사용 종단간 검증**: [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py)가 실제 Node.js `HTTP/1.1` Keep-Alive 분할 쓰기 서버, 실제 Python HyperText Transfer Protocol 서버, 새로 컴파일한 C 네이티브 바이너리 대상 Uprobe를 Rocky Linux 9.8 실커널에 올려 5단계 게이트와 0건 커널 누수를 확인합니다.

---

## 4. 어디까지이고 대가·한계는 무엇인가 (Limit & Trade-off)

정직한 운영 경계를 코드와 문서에 동일하게 못 박아 둡니다.

- **커널 요구 조건**: 현재 `progs/tracer_l4_tcp.bpf.c`는 `bpf_get_attach_cookie()`(Linux 5.15+), `skb:kfree_skb` `reason`(Linux 5.17+), `rx_sk`(Linux 6.11+)를 참조합니다. 따라서 **업스트림 `Linux 6.11+`** 또는 **해당 필드가 백포트된 RHEL/Rocky/Alma 9 (`5.14`)** 커널에서 동작하며, `rx_sk` 백포트가 없는 바닐라 `Linux 5.8~6.10` 커널은 적재가 불가합니다.
- **검증된 환경의 구분**:
  - **실커널 검증 완료**: `Rocky Linux 9.8 aarch64` (`5.14` 백포트), `Ubuntu 24.04` (`Linux 7.0`).
  - **배포판 컨테이너 설치·무결성 검증**: `Alpine 3.21`, `Debian 12`, `Rocky 9` (호스트 커널 공유 컨테이너에서 바이너리 정적 실행·변조 차단 검증).
  - **macOS (`arm64` · `x86_64`)**: 원격 `--host` Secure Shell 제어, 오프라인 `22`종 핵심(`30`종 카탈로그) 프로토콜 해부, 대시보드 생성을 수행하며 커널 적재는 리눅스 전용입니다.
- **의도적 비지원 경계**:
  - `-i <iface>`를 생략하면 기본은 **트레이스포인트 전용 모드(`Interface: none (tracepoint-only; pass -i <dev> for XDP)`)** 로 동작하며, `L2 XDP` 드라이버 직후 타임스탬프가 필요할 때만 `-i <iface>`를 명시합니다.
  - 단일 Transmission Control Protocol 연결 위 다중 스트림 인터리빙(HTTP/2 · gRPC Multiplexing)과 동일 운영체제 스레드(`tid`) 위에서 사용자 공간 코루틴을 교체하는 M:N 런타임(Go `runtime.g`, Tokio, JVM Virtual Thread)의 내부 코루틴 식별자는 현 단계에서 의도적으로 제외했습니다([ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) 참조).
