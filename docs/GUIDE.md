---
title: ebpf-wire-to-code-tracer-guide
description: 'kray v2.0.4 패킷 입구-출구 6단계 계측 원리, 지원 환경·한계 상세 매트릭스, 실행 환경표, 측정 한계 및 향후 과제 정본 가이드'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-19'
updated_date: '2026-12-25'
---

# ebpf-wire-to-code-tracer (`kray`) 상세 가이드

<!-- [왜] 루트 README.md를 5단 요약과 통일 5절 중심의 220줄 이하로 간결하게 유지하면서, 패킷 6단계 계측 원리·지원 환경 상세 매트릭스·측정 한계·향후 과제를 단 한 줄의 사실 손실 없이 보존해야 한다. -->
<!-- [동작] 유령 지연 배경과 4대 기능, L2~L7~Egress 6단계 단일 req_id 인계 원리와 3가지 예외, M:N 미지원 포함 호환성 매트릭스, 단일 가상 머신 실행 환경표, 측정 한계, 향후 과제 4건을 정리한다. -->
<!-- [확인] docsync check --strict . 및 ~/githubs/bin/source-header lint --strict docs/GUIDE.md, tests/test_showcase_site.py, tests/test_all_command_scenarios.py로 링크·표·헤더 정합성을 검증한다. -->
<!-- [한계] 현행 main(PR #3/#4 포함) 및 단일 Rocky Linux 9.8 aarch64 가상 머신 실측 기준이며, 28+1맵 잠금 메모리 재실측·타 배포판 실부팅·Phase 2/3 비소켓 귀속 및 외부 k3s 부착은 미검증·보류 경계다. -->

> **인터랙티브 쇼케이스 및 반증 기반 코드베이스 해부 9장**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) 에서 **최상단 실행 환경 및 `Phase 1` 완료 / `Phase 2·3` 보류 한계**, 실제 Rocky Linux 9.8 가상 머신(`ebpf-wire-to-code-tracer`)과 실제 **Node.js · 자바 가상 머신 (Java Virtual Machine, `OpenJDK 25.0.5 LTS`) · Python · 네이티브 C** 서버로 녹화한 터미널 화면(`VHS GIF` 8종), 100개 시나리오(모의 서버 59 · 오프라인 프로토콜 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5) 증빙, `L2~L7` 아키텍처 도식, `이론 → 사용하기 → 역추적·복원` 9장 코드베이스 해부 문서를 바로 탐색할 수 있습니다.
>
> **최신 서명 릴리스 (`v2.0.4`)**: Linux(`amd64` · `arm64`)와 `macOS`에서 컴파일러 없이 즉시 설치할 수 있으며, `Secure Hash Algorithm 256-bit (SHA-256)` 체크섬 검증과 [`Supply-chain Levels for Software Artifacts (SLSA)`](https://slsa.dev/) 기반 [GitHub Artifact Attestations](https://docs.github.com/en/actions) 빌드 증명을 제공합니다. ([Releases `v2.0.4`](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4))

---

## 1. 왜 이 도구가 필요한가: 대표 예시 (“클라이언트는 100ms, 서버 로그는 2ms”)

실무에서 자주 겪는 대표 예시 상황은 **“클라이언트(브라우저·호출 서버)는 응답까지 `100ms` 걸렸다고 하는데, 서버 애플리케이션 로그에는 `2ms`만 찍히는”** 현상입니다 *(이 숫자는 특정 1건의 고정 실측치가 아니라, 서버 코드 바깥 커널 구간에서 발생하는 ‘유령 지연(Phantom Latency)’을 설명하는 대표 예시입니다)*.

애플리케이션 로그와 상용 애플리케이션 성능 모니터링 (Application Performance Monitoring, APM) 도구는 **서버 코드가 `read()`로 패킷을 꺼낸 뒤 `write()`/`send()`를 반환할 때까지(예시 `2ms`)** 만 잽니다. 나머지 `98ms`는 아래 4곳의 리눅스 커널 사각지대에 숨습니다.

- **전 계층 단일 `req_id` 추적**: `Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)` 기반 `54개 커널 프로그램(6개 마이크로 모듈)`과 `28개 커널 맵`(이중 링버퍼 `events` `4 MiB` + `pkt_events` `1 MiB` · `ADR-02 Phase 1` 맵 3종 포함)으로 네트워크 인터페이스 카드 (Network Interface Card, NIC) 수신(`XDP`, `-i <iface>` 지정 시), IP/TCP(`kfree_skb` 드롭 사유·재전송), 소켓 수신 버퍼 체류(`sk_rcvbuf dwell_ns`), `Fast Userspace Mutex (futex)`·스케줄러 실행 대기열(`sched_switch`), 사용자 처리 구간(`recv→send` 애플리케이션 처리 간격 및 `-b -s` 지정 시 네이티브 `Uprobe` `On-CPU`/`Off-CPU` 분리)을 하나의 64비트 요청 식별자(`req_id`)로 묶어 나노초 단위로 실측합니다.
- **상시 관측 (Always-On) 커널 내 히스토그램**: 임계치(`-m`, 기본 `10ms`) 미만이며 드롭·재전송·`RST`가 없는 **정상 고속 요청은 링버퍼 `0 B` 전송**으로 억제해 커널 내부 7계층 × 32버킷 `log2(µs)` 히스토그램에만 집계합니다. 혼합 트래픽 전체 억제율은 고속·저속 비율과 임계치에 따라 달라집니다(통제 `250 고속 + 5 스파이크(50ms)`·`-m 25000` 실험 커널 억제 **`95.49%`** / 백필 포함 링버퍼 순감소 **`95.18%`**, 소규모 `5건` 실증 Node.js 커널 억제 `91.5%`·순감소 `84.6%`, 자바 가상 머신 `OpenJDK 25` 커널 억제 `84.4%`·순감소 `69.8%`). 임계치 초과·이상 패킷만 인그레스 원인 구간 역추적(Tail Exemplar Backfill)과 함께 사용자 공간으로 올립니다.
- **이원화 경량 아키텍처 (`GNU C Library, glibc 2.34+`)**: `Rocky Linux 9` 기반 `glibc 2.34+` C 데몬(`kray-daemon`, 릴리스 시 `libbpf.a` 정적 내장 + `-Wl,-z,noexecstack -Wl,-z,relro,-z,now`, 로컬 `Makefile`·`Dockerfile`과 동일 C 런타임)과 외부 패키지 `0`개 `Python 3.9+` 제어 평면(`kray`)으로 분리되어, 대상 `glibc 2.34+` 리눅스 서버에 컴파일러 없이 바로 실행됩니다(`Alpine musl` 및 `glibc 2.33` 이하 환경은 소스 로컬 빌드 필요).
- **ARM64 · 프로덕션 안전성 검증 경계**: 단일 실측 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8 aarch64`, `5.14.0-687.10.1.el9_8.0.1.aarch64`)에서 비모의(Non-Mock) 6단계 미니 서버 종단 간 게이트(Node.js `v24.22.1` · 자바 가상 머신 `OpenJDK 25.0.5 LTS` · Python `3.9.25` · 네이티브 C) 및 100개 시나리오(모의 서버 실커널 59 · 오프라인 프로토콜 23 · C 셀프테스트 7 · 호스트 6 · 에이전트 5)를 실행했습니다. `AArch64` `.eh_frame` 예외 안전 `Uprobe`, `Control Group v2 (cgroup v2)` 저메모리 자동 축소, [`8대 실패 조건(FAIL-01~08)`](../tests/test_failure_conditions.py)(로컬 단위·사용자 공간 C 시뮬레이터 8종 검사, 20회 반복 결정론 확인)을 별도 검증합니다. 상세 감사 내역은 [`references/01_claim_and_metric_audit.md`](../references/01_claim_and_metric_audit.md)에 기록되어 있습니다.

---

## 2. 패킷이 들어와 나갈 때까지: 어디를 어떻게 측정하는가

> **단일 `req_id`는 어떻게 따라가는가**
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
    EG -.->|"Always-On log2 히스토그램 (정상 0 B)<br/>+ 이상치만 Tail Exemplar (Ring Buffer)"| CLI["kray-daemon (glibc 2.34+)<br/>→ kray CLI · JSONL · HTML 대시보드"]
```

> **단일 `req_id` 추적의 3가지 예외**:
> 1. **TCP 연결 제어 패킷 (`SYN`/`FIN`/`ACK`, 페이로드 `0 B`)**: 응용 요청이 아니라 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다.
> 2. **`60초` 초과 장시간 대기 (`sock_req_map` TTL)**: `ADR-02 Phase 1`에서 `sock_req_map` 보존 시간을 `5초 → 60초`(`KRAY_SOCK_REQ_TTL_NS`)로 확장했으나, 수신 후 응답 시작까지 `60초`를 넘기는 초장기 대기 요청은 송신 시 `req_id` 매핑이 만료될 수 있습니다.
> 3. **`M:N` 비소켓 훅 정밀 코루틴 귀속 (`Phase 2` 보류)**: `L2–L5` 소켓 경로는 `sock_req_map[(u64)sk]`로 교차 오염 `0`건 귀속이 가능하지만, 동일 운영체제 스레드(`TID`) 위에서 여러 비동기 요청이 동시에 겹칠 때 실행되는 비소켓 훅(`futex`·`block_rq`·`sched_switch`)은 커널이 코루틴을 구별할 수 없어 `attribution_mode = MULTIPLEXED_TID`로 강등 표기합니다.

---

## 3. 지원 환경, 트레이드오프 및 미검증 경계

### 3.1 `M:N` 사용자 공간 다중화 (`ADR-02 Phase 1` 완료 · `Phase 2/3` 보류)

현행 `main`은 **`ADR-02 Step 0` CO-RE 가드(`C-01..C-05`)와 `Phase 1`**을 구현·실측해, `L2–L5` 소켓 경로에서는 단일 스레드 위 동시 소켓(`Python asyncio`, `Node.js libuv`, `OpenJDK 25 NIO`)을 `sock_req_map[(u64)sk]`(`60초` TTL)로 교차 오염 `0`건으로 분리하고, 동시 다중화가 감지되면 `req_async_meta_map`에 `MULTIPLEXED_TID`와 동시 소켓 수를 명시하며 꼬리 지연 시점에만 사용자 스택(`BPF_F_USER_STACK` + `16`슬롯 멀티 PID `/tmp/perf-<pid>.map` LRU)을 수집합니다([`ADR-02`](specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md)). 다만 비소켓 훅의 정밀 코루틴 귀속(`Phase 2` `OTEP 4947`), `-fomit-frame-pointer` 언와인딩(`Phase 3`), Go/Tokio는 의도적 보류 경계입니다.

| 구분 | 대상 런타임 · 프로토콜 · 환경 | 현재 지원 상태 | 설명 및 경계 |
| :--- | :--- | :---: | :--- |
| **완전 지원 (1:1 OS 스레드 · 순차 HTTP/1.1)** | C/C++/Rust 1:1 스레드 서버, Java Spring `Tomcat` / `OpenJDK 25` `HttpServer` 플랫폼 스레드 풀, `WSGI`/단일 순차 Python, 순차 HTTP/1.1 Node.js (`Keep-Alive` 분할 쓰기 포함), 64슬롯 워커 풀 핸드오프 | **지원 · 실커널 검증** | 단일 가상 머신 `ebpf-wire-to-code-tracer` (`Rocky Linux 9.8`)에서 비모의 `6/6` E2E + `9/9` 입출력 패킷 + 100개 시나리오(모의 서버 59·오프라인 23·셀프테스트 7·호스트 6·에이전트 5) 통과 |
| **`M:N` 다중화 (`Phase 1` vs `Phase 2/3`)** | **1단계 검증**: Python `asyncio` · Node.js `libuv` · OpenJDK 25 NIO (`L2–L5` 소켓 0교차오염 · `MULTIPLEXED_TID`) / **보류·범위 외**: `Phase 2` 비소켓 정밀 귀속, `Phase 3` DWARF/SFrame, **Go `goroutine`**, **Rust `Tokio`** | **Phase 1 검증 · Phase 2/3 보류** | Rocky 9.8 실커널 `verify_phase1_live_e2e.py 8/8 PASS`. 비소켓 훅은 `MULTIPLEXED_TID`로 강등 표기하며 `Python 3.12+ -X perf`(`T3-04`)·Java `perf-map-agent`(`T3-06` 심볼)는 호스트 미보유로 미검증 |
| **아직 미지원 · 보류 (단일 소켓 다중 스트림 · TLS 복호화)** | **HTTP/2 · gRPC 단일 소켓 다중 스트림 인터리빙**, 라이브 커널 **TLS 평문 복호화** | **미지원 (보류)** | `sock_req_map`은 `1 소켓 = 1 req_id`; 오프라인 바이트 해부(`kray proto inspect http2`/`tls`)와 `-P` TLS 레코드 헤더/SNI 미리보기만 지원 |
| **미검증 환경 및 커널 경계** | **Ubuntu/Debian/AL2023 (로컬 VM 미보유)**, `T2-00` 멀티 BTF 오프라인 매트릭스, `28`+1=`29`맵 잠금 메모리 재실측, 외부 `k3s` `DRAFT-4` 직접 부착, 비특권 컨테이너, `macOS` 로컬 커널 적재 | **미검증 / 불가** | `Step 0` CO-RE 가드(`C-01..C-05`)는 구현·컴파일 완료이나 실부팅 검증은 Rocky 9.8(`5.14` 백포트) 단일 VM 1대 기준. 전체 미검증 목록은 [`references/01_claim_and_metric_audit.md`](../references/01_claim_and_metric_audit.md) 제4절에 관리 |

### 3.2 실행 환경표 및 측정·구현 한계 (`Limit`)

| 대상 환경 | 실측 커널 · 배포판 | 검증 상태 및 경계 |
| :--- | :--- | :--- |
| **단일 실측 리눅스 가상 머신 (`aarch64`)** | **`ebpf-wire-to-code-tracer`** (UTM `Rocky Linux 9.8`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`, `CONFIG_DEBUG_INFO_BTF=y`, `4 vCPU`, `4.5 GiB RAM`)<br>설치·실측 런타임: Node.js `v24.22.1`, 자바 가상 머신 `OpenJDK 25.0.5 LTS`, Python `3.9.25`, `gcc 11.5.0` | **모든 실험·녹화·검증의 유일한 기준 환경**: 비모의 6단계 실사용 종단 간 게이트 + 100개 시나리오(모의 서버 59·오프라인 23·셀프테스트 7·호스트 6·에이전트 5) + `7/7` 셀프테스트 + `8`종 `VHS GIF` 녹화 전량 이 가상 머신 내부에서 직접 실행. `-i <iface>` 지정 시 가상 NIC/`lo`는 `XDP_SKB`(Generic) 자동 폴백 |
| **macOS 제어·녹화 단말 (`arm64` · `x86_64`)** | `Python 3.9+` (`darwin-universal`) | 원격 `--host ebpf-wire-to-code-tracer` SSH 제어, `doctor --host`, `22`종 핵심(`30`종 카탈로그) 오프라인 프로토콜 해부, `vhs` 녹화, HTML 대시보드 생성 (`macOS` 로컬 커널 적재 불가) |

- **L7 Uprobe 대상 및 속도 제한**: `-b <bin> -s <sym>`은 C/C++/Rust 네이티브 `Executable and Linkable Format (ELF)` 실행 파일·공유 라이브러리(`.so`) 전용이며(Java JIT 메서드 · V8 JS · Python 함수 직접 부착 불가), 초당 `10,000`건 초과 폭주 시 1초 동안 샘플링을 자동 억제합니다. `-b -s` 미지정 시 `L7 (App Processing Gap: recv->send)`로 집계합니다.
- **라이브 스트림 프로토콜 표기 및 전용 링버퍼 선택형 패킷 표시 (`-P` / `--packets`)**: 기본 `64 B` `kray_event_t` 메타데이터 모드에서는 커널이 L7 페이로드를 복사하지 않으므로 포트 `80`/`8080`만 휴리스틱 `HTTP`로 표기합니다. 사용자가 `-P` / `--packets`를 명시하면 **전용 `pkt_events` 링버퍼(`1 MiB`, 저메모리 `256 KiB`)** 로 `200 B` `kray_pkt_sample_t`(입출력 와이어·L7 페이로드 최대 `160 B` 미리보기)를 분리 방출해 기존 RFC 디섹터로 계층별 해부하고, 민감 자격증명(`Authorization`, `Cookie`, `Set-Cookie`, `X-CSRF-Token`, Redis `AUTH`, PostgreSQL/MQTT 비밀번호 등)을 마스킹한 뒤 터미널과 HTML 대시보드 `Tab 4`에 표시합니다(대가: `-P` 미사용 시에도 스켈레톤이 `pkt_events` 맵 잠금 메모리를 예약함. 암호화된 라이브 `TLS` 본문은 복호화하지 않고 레코드 헤더/SNI까지만 해부). `Rocky Linux 9.8` 실커널에서 `scripts/verify_live_kernel_packets.py` `9`종 입출력 경로(`9/9 PASS`)를 확인했습니다.
- **Always-On 히스토그램·LRU 및 메모리 실측치 (미검증 경계 포함)**: `layer_hist_map`의 `p50/p95/p99/p999`는 32구간 `log2(µs)` 선형 보간 근사값이며 `req_exemplar_map`은 `8,192` 엔트리(저메모리 `cgroup v2`에서는 `2,048` 엔트리) 상한을 가집니다. 사용자 공간 `perf-map` 캐시는 `16`슬롯 고정 LRU이므로 동시 활성 `17`개 이상 프로세스에서는 슬롯 축출·재파싱이 발생합니다. `2026-12-23` `25`맵(`24` kray 맵+`.kconfig`) 기준 `Rocky Linux 9.8` 실커널 잠금 메모리는 **`23.08 MiB`**(`25`맵 `22.15 MiB` + `53`프로브 `0.93 MiB`, `4 MiB` 링버퍼 `4.03 MiB`, 데몬 `VmRSS 12.83 MiB`)이며, 이후 `PR #3/#4`로 추가된 `4`개 맵 포함 **`28`+1=`29`맵 기준 `bpf_sla_benchmark_report.json` 재실측은 미검증**입니다.
- **전수 53훅 벤치마크 꼬리 지연 주의 (`ABABAB`)**: 4 vCPU 가상 머신 루프백에서 53개 전 훅을 켜고 `1,000 RPS` 교차 측정(2026-12-23 재실측) 시 BPF CPU 점유율은 `2.485%`(`< 3%`, 전체 7계층 `mock_server` `0.511%`)였고, 마이크로벤치마크 순수 서비스 지연 `p99.9`는 `4.311 -> 4.768 ms` (`+10.61%`, `p99 +58.67%`, `p50 +90.57%`, `N=3 vs 3` 표본력 한계 및 VM CPU C-state 지터 포함)로 측정되었습니다([SLA 보고서](audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)). 운영에서는 `-L` 선택 계층 격리와 `--always-on` 모드를 권장합니다.

---

## 4. 앞으로 할 일 (향후 과제 및 잔여 미검증)

현행 `main`에서 의도적으로 경계를 긋거나 환경 미보유로 남겨 둔 항목입니다.

| 구분 | 앞으로 할 일 | 현재 상태 | 근거 및 완료 판정 기준 |
| :--- | :--- | :---: | :--- |
| **1. `28`+1=`29`맵 SLA 재실측** | `PR #3/#4` 추가 맵 4종(`tid_inflight_map`, `req_async_meta_map`, `user_stack_map`, `pkt_events`) 반영 상태에서 Rocky 9.8 `kray bench --remote` 1회 재실행해 `bpf_sla_benchmark_report.json`과 `docsync` 갱신 | **미검증 (`25`맵 `23.08 MiB` 기준선)** | [`references/01_claim_and_metric_audit.md`](../references/01_claim_and_metric_audit.md) `U-01` — `29`맵 `bytes_memlock`, `1,000 RPS` BPF CPU% `< 3.0%`, `nmissed == 0` 실측 갱신 |
| **2. 실운영 타겟 연동 (`DRAFT-4`)** | `kray snapshot --profile spring-postgres`(`R_net`·`R_tail`·`R_verdict`) 엔진 및 Rocky 9.8 `tc netem` 검증(`verify_draft4_snapshot.py`) 완료. 외부 멀티티어 서비스(`react-next-spring-postgresql-terraform-aws`, 담당 `claude`) `k3s` 직접 부착은 대상 클러스터 기동 시 후속 실행 | **엔진 완료 · 외부 `k3s` 미검증** | [`backlog/drafts/`](../backlog/drafts/) — 대상 무수정 부착, 지연·드롭 주입 시 3대 지표 `> 0%` 실측, `Zero-Drop` 회귀 0건 |
| **3. `M:N` 후속 단계 (`ADR-02 Phase 2/3` · 범위 외)** | **Step 0 + Phase 1 구현·실측 완료**(`verify_phase1_live_e2e.py 8/8`). **보류 과제**: `Phase 2`(`OTEP 4947` 비소켓 훅 정밀 코루틴 귀속), `Phase 3`(`-fomit-frame-pointer` `.eh_frame`/`.sframe` 언와인딩), Go `goroutine` · Rust `Tokio`(범위 외) | **Phase 1 완료 · Phase 2/3 보류** | [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) — `T3-04`(Python 3.12+ `-X perf`) · `T3-06`(Java `perf-map-agent` 심볼) 실커널 보강 포함 |
| **4. 단일 소켓 다중 스트림 · 라이브 `TLS` · 타 배포판 실부팅** | `HTTP/2` · `gRPC` 단일 TCP 소켓 다중 스트림 분리(`1 소켓 = 1 req_id` 제약 해제), 라이브 `TLS` 평문 경계 연계, 그리고 Ubuntu/Debian/AL2023 실커널 부팅 교차 검증(`T2-03`) 및 `T2-00` 멀티 BTF 매트릭스 | **보류 · 타 배포판 VM 미검증** | [`04_adr_track_c_always_on_roadmap_and_boundaries.md`](specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |

---

## 5. 상세 설치·실행 및 검증 명령 참고

```bash
# 1) 불변 서명 태그 고정 원격 설치 (SHA-256 검증 + Rocky Linux 9 glibc 2.34+ 바이너리)
#    macOS 제어 단말: --user (~/.local/bin) | Linux에서 sudo kray 사용 시: sudo ... --system (/usr/local/bin)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4

# 2) 사전 환경 진단 (BPF Type Format · BPF JIT · tracefs · 권한 · kray-daemon)
kray doctor                                     # Linux 호스트 직접 점검
kray doctor --host ebpf-wire-to-code-tracer     # macOS에서 원격 가상 머신 점검

# 3) 오프라인 22종 핵심(30종 카탈로그) 프로토콜 해부 (macOS · Linux 권한 불필요)
kray proto inspect http2
kray proto test

# 4) 프로덕션 상시 관측 (기본 tracepoint-only; L2 XDP는 -i <iface>, 네이티브 L7 Uprobe는 -b -s 추가)
#    서버 기동→추적→요청→정리까지 완결 실습은 docs/learning/04~06 참조
sudo kray trace --always-on -p 18201 -m 10000 -d 4
kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4

# 5) 비모의(Non-Mock) 실사용 6단계 종단 간 검증 및 9종 실커널 입출력 패킷 검증
python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer
sudo python3 scripts/verify_live_kernel_packets.py --show-previews

# 6) 100개 단일 가상 머신 시나리오 실행 (모의 서버 59 · 오프라인 프로토콜 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5)
kray --host ebpf-wire-to-code-tracer verify all-100 --live
```

- 루트 개요로 돌아가기: [`README.md`](../README.md) · 전체 문서 색인: [`docs/README.md`](README.md) · 반증 기반 코드베이스 해부 9장: [`Stage 2 (04~06장)`](learning/04_use_setup_doctor_and_offline.md) · 라이선스 원문: [`LICENSE`](../LICENSE)
