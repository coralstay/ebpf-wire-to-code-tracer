<div align="center">

# ebpf-wire-to-code-tracer (`kray`)

**네트워크 카드 수신(`L2 XDP`)부터 커널 스택(`L3~L6`) · 사용자 함수(`L7 Uprobe`) · 송신(`Egress`)까지 단일 `req_id`로 나노초 지연을 실측하는 커널 관측 도구**

`L2~L7 Wire-to-Code` · `CO-RE eBPF` · `Always-On Histogram` · `Static musl Binary`

[![릴리즈](./badges/release.svg)](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4)
[![실행 환경](./badges/runtime.svg)](#지원-환경과-명확한-한계)
[![커널 계측](./badges/kernel.svg)](#패킷이-들어와-나갈-때까지-어디를-어떻게-측정하는가)
[![라이선스](./badges/license.svg)](#라이선스)

**Live Showcase & 3단계 학습 허브 (GitHub Pages)**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/)

</div>

- **소개**: 네트워크 카드 수신(`L2 XDP`)부터 커널 스택(`L3~L6`)·사용자 함수(`L7 Uprobe`)·송신(`Egress`)까지 단일 64비트 요청 식별자(`req_id`)로 나노초 지연을 추적하는 리눅스 커널 관측 도구(`kray` `v2.0.4`)입니다.
- **실측 · 특징**: `54개 BPF 프로그램(6모듈)`·`24개 맵`, 상시 관측 히스토그램(고속 정상 요청 `100%` 억제 · 통제 혼합 `95.49%`), `musl -static` C 데몬(`~1.9 MiB`, 외부 공유 라이브러리 `0`개) + 외부 패키지 `0`개 `Python 3.9+` 제어 평면, `Rocky Linux 9.8 aarch64` 단일 가상 머신 실커널 검증(`100/100` 랩, `FAIL-01~08` `160/160 PASS`). *(한계: `M:N` 사용자 공간 코루틴·비특권 컨테이너·Ubuntu 미검증)*
- **설치 · 쇼케이스**: [라이브 쇼케이스 · 3단계 학습 허브(`GitHub Pages`)](https://coralstay.github.io/ebpf-wire-to-code-tracer/) · [서명 릴리스(`v2.0.4`)](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4) · [빠른 설치 및 실행](#빠른-설치-및-실행)
- **설계 · 운영 문서**: [커널 아키텍처(`docs/kernel_architecture/`)](docs/kernel_architecture/) · [릴리스 워크플로(`release.yml`)](.github/workflows/release.yml) · [실커널·하네스 감사(`01_live_ebpf_vs_harness_audit.md`)](docs/audit_and_verification/01_live_ebpf_vs_harness_audit.md) · [BPF Verifier 보안 규칙(`01_verifier_rules_and_limits.md`)](docs/ebpf_internals/01_verifier_rules_and_limits.md) · [지원 환경 및 한계](#지원-환경과-명확한-한계) · [전체 문서(`docs/README.md`)](docs/README.md)
- **실측 · 근거**: [표준 검증 리포트(`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [BPF 프로파일링 · SLA 벤치마크](docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [외부 원전·오픈소스 정본(`ref/README.md`)](ref/README.md)

---

> **⚠️ 먼저 확인할 핵심 한계 (`v2.0.4`) — `M:N` 사용자 공간 다중화는 아직 미지원입니다 (보류 · `ADR-02 Proposed`)**
> - **미지원 런타임 모드**: Go `goroutine (runtime.g)`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙 요청, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴처럼 **하나의 운영체제 스레드(`TID`) 위에서 여러 요청이 번갈아 실행되는 환경**은 아직 지원하지 않습니다.
> - **현행 `v2.0.4` 정격 지원**: **1:1 운영체제 스레드 모델** 및 **순차 단일 HTTP/1.1 요청**과 **64슬롯 워커 스레드 풀 핸드오프**까지 실커널 검증되었습니다.
> - **단일 실측 실행 환경**: 모든 실커널 실험·녹화·검증은 로컬 UTM 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8 aarch64`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`) 1대에서만 수행했습니다. **Ubuntu는 로컬 가상 머신이 없어 미검증(결과 제외)** 입니다. 상세 경계는 [지원 환경과 명확한 한계](#지원-환경과-명확한-한계)를 확인하세요.

> **인터랙티브 쇼케이스 및 3단계 학습 허브**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) 에서 **최상단 실행 환경 및 `M:N` 미지원 한계**, 실제 Rocky Linux 9.8 가상 머신(`ebpf-wire-to-code-tracer`)과 실제 **Node.js · 자바 가상 머신 (Java Virtual Machine, `OpenJDK 25.0.5 LTS`) · Python · 네이티브 C** 서버로 녹화한 터미널 화면(`VHS GIF` 8종), `100/100` 전수 검증 증빙, `L2~L7` 아키텍처 도식, `이론 → 사용하기 → 제작하기` 9장 커리큘럼을 바로 탐색할 수 있습니다.
>
> **최신 서명 릴리스 (`v2.0.4`)**: Linux(`amd64` · `arm64`)와 `macOS`에서 컴파일러 없이 즉시 설치할 수 있으며, `Secure Hash Algorithm 256-bit (SHA-256)` 체크섬 검증과 [`Supply-chain Levels for Software Artifacts (SLSA)`](https://slsa.dev/) 기반 [GitHub Artifact Attestations](https://docs.github.com/en/actions) 빌드 증명을 제공합니다. ([Releases `v2.0.4`](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4))

### 왜 이 도구가 필요한가? — 대표 예시 (“클라이언트는 100ms, 서버 로그는 2ms”)

실무에서 자주 겪는 대표 예시 상황은 **“클라이언트(브라우저·호출 서버)는 응답까지 `100ms` 걸렸다고 하는데, 서버 애플리케이션 로그에는 `2ms`만 찍히는”** 현상입니다 *(이 숫자는 특정 1건의 고정 실측치가 아니라, 서버 코드 바깥 커널 구간에서 발생하는 ‘유령 지연(Phantom Latency)’을 설명하는 대표 예시입니다)*.

애플리케이션 로그와 상용 애플리케이션 성능 모니터링 (Application Performance Monitoring, APM) 도구는 **서버 코드가 `read()`로 패킷을 꺼낸 뒤 `write()`/`send()`를 반환할 때까지(예시 `2ms`)** 만 잽니다. 나머지 `98ms`는 아래 4곳의 리눅스 커널 사각지대에 숨습니다.

- **전 계층 단일 `req_id` 추적**: `Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)` 기반 `54개 커널 프로그램(6개 마이크로 모듈)`과 `24개 커널 맵`으로 네트워크 인터페이스 카드 (Network Interface Card, NIC) 수신(`XDP`, `-i <iface>` 지정 시), IP/TCP(`kfree_skb` 드롭 사유·재전송), 소켓 수신 버퍼 체류(`sk_rcvbuf dwell_ns`), `Fast Userspace Mutex (futex)`·스케줄러 실행 대기열(`sched_switch`), 사용자 처리 구간(`recv→send` 애플리케이션 처리 간격 및 `-b -s` 지정 시 네이티브 `Uprobe` `On-CPU`/`Off-CPU` 분리)을 하나의 64비트 요청 식별자(`req_id`)로 묶어 나노초 단위로 실측합니다.
- **상시 관측 (Always-On) 커널 내 히스토그램**: 임계치(`-m`, 기본 `10ms`) 미만이며 드롭·재전송·`RST`가 없는 **정상 고속 요청은 100% (`0 B` 링버퍼 전송)** 억제해 커널 내부 7계층 × 32버킷 `log2(µs)` 히스토그램에만 집계합니다. 혼합 트래픽 전체 억제율은 고속·저속 비율에 따라 결정됩니다(통제 `250 고속 + 5 스파이크` 실험 **`95.49%`**, 소규모 `5건` 실증 Node.js **`91.5%`** · 자바 가상 머신 `OpenJDK 25` **`84.4%`**). 임계치 초과·이상 패킷만 인그레스 원인 구간 역추적(Tail Exemplar Backfill)과 함께 사용자 공간으로 올립니다.
- **이원화 경량 아키텍처**: `Alpine Linux 3.21` 기반 `musl -static` 정적 C 데몬(`kray-daemon`, `~1.9 MiB`, 공유 라이브러리 의존성 `0`개)과 외부 패키지 `0`개 `Python 3.9+` 제어 평면(`kray`)으로 분리되어, 대상 리눅스 서버에 `clang`/`gcc`/`libbpf-devel` 없이 바로 실행됩니다.
- **ARM64 · 프로덕션 안전성 하드닝**: 단일 실측 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8 aarch64`, `5.14.0-687.10.1.el9_8.0.1.aarch64`)에서 비모의(Non-Mock) 6단계 실사용 종단 간 (End-to-End) 게이트(Node.js `v24.22.1` · 자바 가상 머신 `OpenJDK 25.0.5 LTS` · Python `3.9.25` · 네이티브 C) 및 `100/100` 랩 전수 검증을 통과했습니다. `AArch64` `__ATOMIC_ACQUIRE`(`dmb ishld`), `.eh_frame` 예외 안전 `Uprobe`, `Control Group v2 (cgroup v2)` 저메모리 자동 축소, [`8대 실패 조건(FAIL-01~08)`](tests/test_failure_conditions.py) 8조건 × 20회 `160/160 PASS`를 통과했습니다.

---

## 패킷이 들어와 나갈 때까지: 어디를 어떻게 측정하는가?

> **단일 `req_id`는 어떻게 따라가는가?**
> 패킷이 리눅스 커널에 **처음 들어온 순간** `kray`가 64비트 번호표(`req_id`, 예: `0x7a4f...`) 1장을 발급합니다. 패킷이 커널 안을 이동하며 형태가 바뀔 때마다(네트워크 패킷 → 소켓 → 운영체제 스레드 → 송신 버퍼), 아래 6단계에서 같은 번호표를 다음 계층의 커널 맵으로 넘겨 **1개 요청의 입구→출구 전체 지연**을 하나로 연결합니다.

1. **① 입구 도착 (`L2` · 네트워크 인터페이스 카드 수신)**: 패킷이 들어오면 `xdp_ingress_filter`(`-i <iface>` 지정 시) 또는 `netif_receive_skb`(기본 트레이스포인트 전용)가 출발지·목적지 `IP:Port` 4-튜플을 키로 **`req_id` 1장을 채번**하고 도착 시각(`xdp_ts`)을 `ingress_flow_map`에 적습니다 *(클라이언트 시계 시작 직후)*.
2. **② 커널 네트워크 통과 (`L3` IP → `L4` TCP/UDP)**: `ip_rcv`와 `tcp_v4_rcv`가 4-튜플로 같은 `req_id`를 찾아 방화벽·라우팅·TCP 처리 지연(`L2→L3`, `L3→L4`)과 TCP 도착 시각(`tcp_rcv_ts`)을 기록합니다. 여기서 버려지거나(`kfree_skb`, 정상 종료 `QUEUE_PURGE` 제외) 재전송(`tcp_retransmit_skb`)되면 바로 이 `req_id`에 드롭 사유와 함께 찍힙니다.
3. **③ 소켓 수신 버퍼 대기 (`L4.5` · `sk_rcvbuf dwell_ns`)**: 서버 스레드가 아직 `read()`를 부르지 못해 패킷이 커널 소켓 버퍼에 쌓여 기다린 시간입니다. 스레드가 `tcp_recvmsg`를 호출해 바이트를 꺼내는 순간 `현재 시각 - tcp_rcv_ts`로 **버퍼 방치 시간**을 계산하고, 번호표(`req_id`)를 현재 커널 스레드(`active_ctx_map[tid]`)와 소켓 포인터(`sock_req_map[sk]`)에 넘깁니다 *(여기서야 서버 앱 로그 시계가 켜집니다)*.
4. **④ 락·스레드 전달·실행 대기 (`L5` 메모리/디스크 · `L6` 스케줄러)**: 복사 중 페이지 폴트(`handle_mm_fault`), 디스크 블록 입출력(`block_rq_complete`), 워커 스레드 풀 핸드오프(`futex`·`sched_waking` 64슬롯 링), 운영체제 중앙처리장치 실행 대기열(`sched_switch`, `runqlat`), 선점 수면 시간(`Off-CPU`)을 모두 같은 `req_id`에 누적합니다.
5. **⑤ 서버 앱 처리 (`L7` · 사용자 공간)**:
   - `-b <바이너리> -s <함수명>` 네이티브 `Uprobe` 지정 시: C/C++/Rust 네이티브 함수 진입~복귀에서 `Off-CPU`를 빼 **순수 `On-CPU` 연산 시간**을 분리합니다.
   - `Uprobe` 미지정 시(Node.js · 자바 가상 머신 · Python 등): `tcp_recvmsg`로 읽은 뒤 `tcp_sendmsg`로 응답을 쓰기 시작할 때까지의 간격을 **`L7 (App Processing Gap: recv->send)`** 로 분리 측정합니다 *(예시에서 서버 로그 `2ms`에 해당)*.
6. **⑥ 출구 송신 완료 (`Egress` · `L5 → L4 → L3 → L2`)**: 서버가 `send()`를 호출하면 `tcp_sendmsg`가 `sock_req_map[sk]`에서 같은 `req_id`를 꺼내 송신 4-튜플 맵(`egress_flow_map`)에 기록합니다. 이후 `__tcp_transmit_skb`를 거쳐 `ip_output`/`ip6_output`이 복제 완료된 송신 버퍼 포인터(`skb_egress_map[skb]`)에 4-튜플 키를 연결하면, `net_dev_queue` → **`net_dev_xmit`(물리 송신 완료)** 가 `egress_flow_map`과 조인해 같은 `req_id`로 송신을 완결합니다.

```mermaid
flowchart LR
    L2["① L2 NIC 수신<br/>4-튜플로 req_id 채번"] --> L34["② L3–L4 IP / TCP<br/>드롭 사유 · 재전송 귀속"]
    L34 --> L5["③ L4.5–L5 소켓·시스콜<br/>sk_rcvbuf 대기 · 페이지 폴트 · I/O"]
    L5 --> L6["④ L6 스케줄러·락<br/>64슬롯 핸드오프 · futex · runqlat"]
    L6 --> L7["⑤ L7 사용자 공간<br/>App Gap 또는 네이티브 Uprobe"]
    L7 --> EG["⑥ Egress 송신<br/>tcp_sendmsg → net_dev_xmit"]
    EG -.->|"Always-On log2 히스토그램 (정상 100% 억제)<br/>+ 이상치만 Tail Exemplar (Ring Buffer)"| CLI["kray-daemon (musl static)<br/>→ kray CLI · JSONL · HTML 대시보드"]
```

> **단일 `req_id` 추적의 3가지 정직한 예외**:
> 1. **TCP 연결 제어 패킷 (`SYN`/`FIN`/`ACK`, 페이로드 `0 B`)**: 응용 요청이 아니라 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다.
> 2. **5초 초과 장시간 대기 (`sock_req_map` TTL)**: 현행 `v2.0.4`의 `sock_req_map` 보존 시간은 `5초`이므로, 수신 후 응답 시작까지 `5초`를 넘기는 초장기 대기 요청은 송신 시 `req_id` 매핑이 만료될 수 있습니다.
> 3. **`M:N` 사용자 공간 다중화 (아직 미지원)**: 단일 운영체제 스레드(`TID`) 위에서 여러 비동기 요청이 동시에 겹치면 `active_ctx_map[tid]`가 마지막 요청의 `req_id`로 덮어쓰여 교차 오염(Context Bleed)이 발생합니다.

---

## 빠른 설치 및 실행

```bash
# 1) 불변 서명 태그 고정 원격 설치 (SHA-256 검증 + musl 정적 바이너리)
#    macOS 제어 단말: --user (~/.local/bin) | Linux에서 sudo kray 사용 시: sudo ... --system (/usr/local/bin)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4

# 2) 사전 환경 진단 (BPF Type Format · BPF JIT · tracefs · 권한 · kray-daemon)
kray doctor                                     # Linux 호스트 직접 점검
kray doctor --host ebpf-wire-to-code-tracer     # macOS에서 원격 가상 머신 점검

# 3) 오프라인 22종 핵심(30종 카탈로그) 프로토콜 해부 (macOS · Linux 권한 불필요)
kray proto inspect http2
kray proto test

# 4) 프로덕션 상시 관측 (기본 tracepoint-only; L2 XDP는 -i <iface>, 네이티브 L7 Uprobe는 -b -s 추가)
#    ※ 서버 기동→추적→요청→정리까지 완결 실습은 docs/learning/04~06 참조
sudo kray trace --always-on -p 18201 -m 10000 -d 4
kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4

# 5) 비모의(Non-Mock) 실사용 6단계 종단 간 검증 게이트 (Node.js · OpenJDK 25 자바 가상 머신 · Python · Native C)
python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer

# 6) 100대 단일 가상 머신 랩 전수 실커널 검증 (100/100 PASS)
kray --host ebpf-wire-to-code-tracer verify all-100 --live
```

---

## 지원 환경과 명확한 한계

### ⚠️ `M:N` 사용자 공간 다중화는 아직 미지원입니다 (`v2.0.4` 보류 · `ADR-02 Proposed`)

현행 `kray v2.0.4`의 커널 상관 맵(`active_ctx_map[tid]`, `sock_req_map[sk]`)은 **운영체제 커널 스레드(`TID`)와 소켓(`struct sock *`) 1:1 매핑**을 전제로 동작합니다. 커널 스케줄러 개입 없이 사용자 공간 런타임이 하나의 운영체제 스레드 위에서 수십~수천 개 요청을 번갈아 실행하는 **`M:N` 다중화 환경은 아직 지원하지 않으며([`ADR-01`](docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) · [`ADR-02 Proposed`](docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) 보류)**, 다음 런타임·모드에서는 동시 부하 시 요청 간 `req_id` 교차 오염이 발생할 수 있습니다.

| 구분 | 대상 런타임 · 프로토콜 · 환경 | `v2.0.4` 지원 상태 | 설명 및 경계 |
| :--- | :--- | :---: | :--- |
| **완전 지원 (1:1 OS 스레드 · 순차 HTTP/1.1)** | C/C++/Rust 1:1 스레드 서버, Java Spring `Tomcat` / `OpenJDK 25` `HttpServer` 플랫폼 스레드 풀, `WSGI`/단일 순차 Python, 순차 HTTP/1.1 Node.js (`Keep-Alive` 분할 쓰기 포함), 64슬롯 워커 풀 핸드오프 | **지원 · 실커널 검증** | 단일 가상 머신 `ebpf-wire-to-code-tracer` (`Rocky Linux 9.8`)에서 비모의 6단계 종단 간 게이트 + `100/100` 랩 통과 |
| **아직 미지원 · 보류 (`M:N` 사용자 공간 다중화)** | **Go `goroutine (runtime.g)`**, **Rust `Tokio`**, **Java 21+ `Virtual Thread`**, **Java `WebFlux / Netty`** 이벤트 루프, **Node.js `libuv`** 동시 인터리빙 요청, **Python `asyncio / FastAPI / Uvicorn`** 동시 코루틴 | **미지원 (보류 · `ADR-02 Proposed`)** | 동일 `TID` 위 다중 동시 요청 시 `active_ctx_map[tid]` 덮어쓰기 발생; `OpenJDK 25`·`Node.js`·`Python` 실증은 1:1 스레드 또는 순차 요청 기준 |
| **아직 미지원 · 보류 (단일 소켓 다중 스트림 · TLS 복호화)** | **HTTP/2 · gRPC 단일 소켓 다중 스트림 인터리빙**, 라이브 커널 **TLS 평문 복호화** | **미지원 (보류)** | `sock_req_map`은 `1 소켓 = 1 req_id`; 오프라인 바이트 해부(`kray proto inspect http2`/`tls`)만 지원 |
| **미검증 환경 및 커널 경계** | **Ubuntu (로컬 가상 머신 미보유)**, 바닐라 `Linux 5.8~6.10` (`rx_sk` 백포트 부재), 비특권 컨테이너, `macOS` 로컬 커널 적재 | **미검증 / 불가** | 로컬에 Ubuntu 가상 머신이 없어 결과에서 제외; `skb:kfree_skb` `rx_sk` 지원 커널(`Linux 6.11+` 또는 RHEL/Rocky 9 백포트) 및 호스트/특권 권한 필요 |

### 실행 환경표 및 측정·구현 한계 (`Limit`)

| 대상 환경 | 실측 커널 · 배포판 | 검증 상태 및 경계 |
| :--- | :--- | :--- |
| **단일 실측 리눅스 가상 머신 (`aarch64`)** | **`ebpf-wire-to-code-tracer`** (UTM `Rocky Linux 9.8`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`, `CONFIG_DEBUG_INFO_BTF=y`, `4 vCPU`, `4.5 GiB RAM`)<br>설치·실측 런타임: Node.js `v24.22.1`, 자바 가상 머신 `OpenJDK 25.0.5 LTS`, Python `3.9.25`, `gcc 11.5.0` | **모든 실험·녹화·검증의 유일한 기준 환경**: 비모의 6단계 실사용 종단 간 게이트 + `100/100` 랩 + `7/7` 셀프테스트 + `8`종 `VHS GIF` 녹화 전량 이 가상 머신 내부에서 직접 실행. `-i <iface>` 지정 시 가상 NIC/`lo`는 `XDP_SKB`(Generic) 자동 폴백 |
| **macOS 제어·녹화 단말 (`arm64` · `x86_64`)** | `Python 3.9+` (`darwin-universal`) | 원격 `--host ebpf-wire-to-code-tracer` SSH 제어, `doctor --host`, `22`종 핵심(`30`종 카탈로그) 오프라인 프로토콜 해부, `vhs` 녹화, HTML 대시보드 생성 (`macOS` 로컬 커널 적재 불가) |

- **L7 Uprobe 대상 및 속도 제한**: `-b <bin> -s <sym>`은 C/C++/Rust 네이티브 `Executable and Linkable Format (ELF)` 실행 파일·공유 라이브러리(`.so`) 전용이며(Java JIT 메서드 · V8 JS · Python 함수 직접 부착 불가), 초당 `10,000`건 초과 폭주 시 1초 동안 샘플링을 자동 억제합니다. `-b -s` 미지정 시 `L7 (App Processing Gap: recv->send)`로 집계합니다.
- **라이브 스트림 프로토콜 표기 경계**: 라이브 `kray-daemon`은 커널에서 L7 페이로드를 복호화하지 않으므로 포트 `80`/`8080`만 휴리스틱 `HTTP`로 표기합니다(바이트 단위 RFC 프레이밍 판별은 오프라인 `kray proto` 전용).
- **Always-On 히스토그램·LRU 및 메모리 기준선**: `layer_hist_map`의 `p50/p95/p99/p999`는 32구간 `log2(µs)` 선형 보간 근사값이며 `req_exemplar_map`은 `8,192` 엔트리(저메모리 `cgroup v2`에서는 `2,048` 엔트리) 상한을 가집니다. 커널 잠금 메모리(`21.21 MiB`)는 18맵 기준선(`DRAFT-2`) 실측치이며, 현행 `v2.0.4` 24맵(Always-On 6맵 포함)은 `MemoryMax=96M` cgroup v2 `0 ENOMEM`까지 검증했습니다.
- **전수 54훅 벤치마크 꼬리 지연 주의 (`ABABAB`)**: 4 vCPU 가상 머신 루프백에서 54개 전 훅을 켜고 `1,000 RPS` 교차 측정 시 BPF CPU 점유율은 `2.209%`(`< 3%`)였으나, 마이크로벤치마크 순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms` (`+104.78%`, `N=3 vs 3` 표본력 한계 및 VM CPU C-state 지터 포함)로 측정되었습니다([SLA 보고서](docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)). 운영에서는 `-L` 선택 계층 격리와 `--always-on` 모드를 권장합니다.

---

## 앞으로 할 일 (향후 과제)

현행 `v2.0.4`에서 의도적으로 경계를 긋거나 미착수로 남겨 둔 항목입니다.

| 구분 | 앞으로 할 일 | 현재 상태 | 근거 및 완료 판정 기준 |
| :--- | :--- | :---: | :--- |
| **1. 실운영 타겟 연동 (`DRAFT-4`)** | 외부 실운영 멀티티어 서비스(`react-next-spring-postgresql-terraform-aws`: Spring Boot · PostgreSQL 18 · Rocky Linux 가상 머신/`k3s`)에 타겟 애플리케이션 소스 수정 없이 비침습 부착하고, 커널 드롭·재전송률(`R_net`), 커널 지연 꼬리 초과율(`R_tail`), 병목·장애 판정 빈도(`R_verdict`)와 `L2~L7` 분위수(`p50/p95/p99`)를 단일 `JSON` 스냅샷으로 집계 | **미착수 (`DRAFT-4`)** | [`backlog/drafts/`](backlog/drafts/) — 타겟 무수정 부착, 지연·드롭 주입 시 3대 지표 `> 0%` 실측, 부하 시 `p99` 오버헤드·`Zero-Drop` 회귀 0건 |
| **2. `M:N` 사용자 공간 다중화 (`ADR-02` 및 범위 외 장기 보류)** | **1차 대상 (`ADR-02 Proposed`)**: Java 21+ `Virtual Thread (가상 스레드)` · Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴에서 1단계 `L2–L5` 소켓 경로 교차 오염 차단(`MULTIPLEXED_TID` 분리) 및 2단계 `OTEP 4947` 코루틴 귀속 구현. **별도 장기 보류 (`ADR-02` 범위 외)**: Go `goroutine (runtime.g)` · Rust `Tokio` | **보류 (`ADR-02 Proposed` / 범위 외)** | [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) — 1단계 `L2–L5` 소켓 경로 교차 오염 0건 실커널 검증(`Go`/`Tokio`는 1차 대상 제외) |
| **3. 단일 소켓 다중 스트림 · 라이브 `TLS`** | `HTTP/2` · `gRPC` 단일 Transmission Control Protocol (TCP) 소켓 다중 스트림 분리(`1 소켓 = 1 req_id` 제약 해제) 및 라이브 커널 `Transport Layer Security (TLS)` 평문 경계 연계 검토 | **보류** | [`04_adr_track_c_always_on_roadmap_and_boundaries.md`](docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md)(다중 스트림), [`01_protocol_rfcs_and_framing.md`](docs/specifications/01_protocol_rfcs_and_framing.md)(오프라인 전용 `TLS`) — 현재는 `kray proto inspect http2`/`tls` 바이트 해부만 지원 |
| **4. 추가 커널·배포판 교차 검증 및 장기 요청 정책** | `Ubuntu` (`Linux 6.11+` 업스트림 `skb:kfree_skb rx_sk` 포함 커널 및 멀티 커널 `CO-RE` 이식성 `Step 0`) 실가상 머신에서 `verify_real_usage_e2e.py` · `verify all-100 --live` 교차 검증 추가, 및 `sock_req_map` `5초 -> 60초` Time-To-Live (TTL) 확장 정책 검토 | **미착수 (`ADR-02 Step 0`)** | [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) — 현재 전수 실측은 Rocky Linux 9.8 단일 가상 머신(`ebpf-wire-to-code-tracer`) 1대 기준 |

---

## 문서 및 저장소 구조

상세 eBPF 3단계 학습 커리큘럼(`이론 → 사용하기 → 제작하기`), 실커널 터미널 녹화 쇼케이스, 커널 아키텍처 명세, ARM64 포스트모템 및 10권 마스터 아카이브는 [GitHub Pages 쇼케이스](https://coralstay.github.io/ebpf-wire-to-code-tracer/), [`docs/`](docs/README.md), [`ref/`](ref/README.md)에 체계적으로 정리되어 있습니다.

| 문서 · 디렉터리 | 바로가기 | 포함된 내용 |
| :--- | :--- | :--- |
| **GitHub Pages 인터랙티브 쇼케이스** | [`coralstay.github.io/ebpf-wire-to-code-tracer`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) | 최상단 실행 환경 및 `M:N` 미지원 한계 명시, 실커널 `VHS GIF` 8종(`tapes/*.tape`), `100/100` 전수 검증 증빙, `L2~L7` 도식, 3단계 웹 학습 뷰어 (`scripts/build_site.py`) |
| **Stage 1 · 이론 (`01`~`03`장)** | [`docs/learning/01..03`](docs/learning/01_theory_ebpf_and_phantom_latency.md) | 유령 지연·eBPF 7대 원리·`M:N` 보류 경계·L2~L7 64B ABI·Always-On 서비스 수준 협약·Verifier/ARM64·실커널 8대 포스트모템 |
| **Stage 2 · 사용하기 (`04`~`06`장)** | [`docs/learning/04..06`](docs/learning/04_use_setup_doctor_and_offline.md) | 실행 환경 구성·`doctor`·오프라인 해부·**4대 실제 런타임(Node.js · `OpenJDK 25` · 네이티브 C · Python)** 추적·`100/100` 랩·6단계 종단 간 검증 |
| **Stage 3 · 제작하기 (`07`~`09`장)** | [`docs/learning/07..09`](docs/learning/07_build_kernel_bpf_probe_and_maps.md) | 커널 `.bpf.c` 프로브/맵 설계·`musl -static` C 데몬 및 ARM64 안전 Uprobe 제작·무의존 Python 제어 평면과 4중 검증 게이트 |
| **전체 문서 카탈로그** | [`docs/README.md`](docs/README.md) | 리뉴얼 커리큘럼 + 5대 엔지니어링 명세 기둥(프로토콜·커널·Verifier·ABI·서비스 수준 협약 벤치마크) + 실험 아카이브 |
| **통합 10권 학습·명세 아카이브** | [`docs/COMPLETE_LEARNING_REFERENCE.md`](docs/COMPLETE_LEARNING_REFERENCE.md) | 최신 동기화 Book I + Book II~X 전문(UTM/커널 소스, POSIX CLI, ARM64 포스트모템, `FAIL-01~08`, 감사 기록) |
| **외부 원전 · 오픈소스 정본 허브** | [`ref/README.md`](ref/README.md) | `116`건 공식 문서·커널 헤더·포스트모템·업스트림 오픈소스(`libbpf`, `bpftool`, `bcc` 등) 매니페스트 |
| **커널 · 데몬 · 제어 평면 코드** | [`progs/`](progs/) · [`daemon/`](daemon/) · [`kray/`](kray/) | `54`개 BPF 프로그램(`6`모듈)·`24`개 맵 · `musl` 정적 C 데몬 · 무의존 Python 제어 평면 · `tests/` · `tapes/` · `scripts/` |

---

## 라이선스

저장소 전체(커널 `eBPF` 프로그램 · C 정적 데몬 · Python 제어 평면 · 테스트 · 문서)는 [`GNU General Public License v2.0 (GPL-2.0-only)`](LICENSE) 단일 라이선스입니다.
