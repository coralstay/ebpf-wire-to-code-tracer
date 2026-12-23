# 프로젝트 학습 커리큘럼 및 기술 명세 허브 (`docs/`)

> **인터랙티브 쇼케이스 (GitHub Pages)**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) — 최상단 실행 환경 및 `M:N` 미지원 한계 명시, 실커널 터미널 녹화(`VHS GIF` 8종 · Node.js · 자바 가상 머신 (Java Virtual Machine, `OpenJDK 25.0.5 LTS`) · 네이티브 C · Python · `100`개 시나리오 · `7`계층 셀프테스트), `L2~L7` 아키텍처 도식, `22`종 핵심(`30`종 카탈로그) 프로토콜 · `100`개 시나리오(모의 서버 59 · 오프라인 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5) 탐색기, 3단계(`이론 → 사용하기 → 제작하기`) 학습 문서 뷰어를 제공합니다.
>
> **정본 코드 기준 (`v2.0.4` · `GPL-2.0-only`)**: `Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)` `6`개 커널 마이크로 모듈(`54`개 프로그램) · `24`개 커널 맵 · `GNU C Library (glibc 2.34+)` C 데몬 · `22`종 핵심(`30`종 카탈로그) 프로토콜 해부기 · `100`개 검증 시나리오(모의 서버 실커널 59 · 오프라인 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5) · `6`단계 비모의 미니 서버 종단 간 게이트 · 전수 검증 근거 허브([`references/README.md`](../references/README.md)) · `116`건 외부 공식 원전([`ref/README.md`](../ref/README.md)).

---

## 1. 리뉴얼 eBPF 학습 커리큘럼 (`docs/learning/` — 3단계 `이론 → 사용하기 → 제작하기` 9장)

이론 설명, 실전 사용, 내부 제작이 뒤섞이지 않도록 **Stage 1 · 이론 (`01`~`03`) → Stage 2 · 사용하기 (`04`~`06`) → Stage 3 · 제작하기 (`07`~`09`)** 의 일관된 3단계 선형 구조로 편성했습니다.

### Stage 1 · 이론 (`01` ➔ `03`)

| 장 | 문서 | 핵심 내용 |
| :-: | :--- | :--- |
| **01** | [[이론 01] 왜 이 프로그램을 만들고, 어떤 순서로 모든 코드를 따라칠 것인가](learning/01_theory_ebpf_and_phantom_latency.md) | 유령 지연 4대 사각지대, 10만 줄 저장소의 실제 뼈대(`progs/` 12 · `daemon/` 7 · `kray/` 83 + `bin/kray`), `v2.0.4` 구현 범위 vs **`M:N` 사용자 공간 다중화 미지원 (`ADR-02 Proposed`)** 경계 |
| **02** | [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](learning/02_theory_l2_to_l7_and_64b_abi.md) | 6모듈 `54`훅 · `24`맵, 패킷 입구→출구 단일 `req_id` 인계 및 3가지 정직한 예외, `progs/kray_abi.h` 64바이트 정본 규격, `L5` vs `L7 App Processing Gap` 분리 |
| **03** | [[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈](learning/03_theory_always_on_arm64_and_postmortems.md) | `7×32` 무잠금 `log2` 히스토그램, 7슬롯 스냅샷 역추적, `musl` 대신 `GNU C Library (glibc 2.34+)` 채택 근거, `cgroup v2`, ARM64 `.eh_frame`, 실전 결함 5대 교훈 |

### Stage 2 · 사용하기 (`04` ➔ `06`)

| 장 | 문서 | 핵심 실습 |
| :-: | :--- | :--- |
| **04** | [[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부](learning/04_use_setup_doctor_and_offline.md) | Track A(리눅스 직접) vs Track B(macOS 제어 + UTM 가상 머신 `ebpf-wire-to-code-tracer`), `glibc` 빌드·설치, `kray doctor`, 오프라인 `kray proto`, `EX_USAGE(64)` |
| **05** | [[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)](learning/05_use_live_runtimes_node_jvm_py_c.md) | **모의 서버 없이** 실제 Node.js `v24`, **자바 가상 머신 (`OpenJDK 25.0.5 LTS`)**, 즉석 컴파일 네이티브 C Uprobe, Python `agent --mode live` 완결 추적 + 해석표 + `M:N` 미지원 경계 |
| **06** | [[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기](learning/06_use_verify_100_selftest_and_e2e.md) | `kray verify all-100 --live` 100개 시나리오 실체(모의서버 59[10분기]·오프라인 23·셀프테스트 7·호스트 6·에이전트 5), `FAIL-01~08` 로컬 단위·시뮬레이터 경계, `SLA` `p99.9 +104.78%` 해석 |

### Stage 3 · 제작하기 (`07` ➔ `09`)

| 장 | 문서 | 핵심 제작 실습 |
| :-: | :--- | :--- |
| **07** | [[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기](learning/07_build_kernel_bpf_probe_and_maps.md) | 0단계 최소 `libbpf` 1훅 + `progs/` 12개 C/H 파일(`5,033`줄) 위상 순서 따라치기, `progs/Makefile` 아키텍처 가드, `clang -target bpf` 및 `bpftool gen skeleton` |
| **08** | [[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기](learning/08_build_static_daemon_and_uprobe.md) | `daemon/` 7개 파일(`3,243`줄) 전체 따라치기, `autoload` 프루닝, `cgroup v2` 축소, AArch64 `.eh_frame` `RET` Uprobe, `glibc 2.34+` 하드닝 빌드, Phase 3 `tests/native/` 5파일 및 `test_progs` |
| **09** | [[제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기](learning/09_build_python_cli_and_verification_gates.md) | `kray/` 83 `.py` + `bin/kray` (`84`파일 · `24,820`줄) 9단계 위상 따라치기, `scripts/` 8개 + `tests/` 14개 전체 순서, 4중 검증 게이트(`E2E` · `vhs` · `build_site` · `test_scen_105`) |

---

## 2. 정적 웹 쇼케이스 및 엔지니어링 상세 명세 디렉터리 구조

```text
docs/
├── index.html · styles.css · app.js · data.json · data.js   # 인터랙티브 GitHub Pages 정적 웹 쇼케이스 (scripts/build_site.py 생성)
├── assets/gifs/                                             # 실커널·실CLI 선언형 VHS 터미널 녹화 GIF (tapes/*.tape 원본)
├── README.md                                                # 현재 문서: 학습 커리큘럼 및 기술 명세 허브
├── learning/                                                # [리뉴얼 3단계 커리큘럼] Stage 1 이론(01~03) -> Stage 2 사용하기(04~06) -> Stage 3 제작하기(07~09)
├── samples/                                                 # 기준선 데모 산출물 (JSON/DOT/SVG/HTML)
│
├── specifications/                                          # [Pillar 1] 프로토콜 · 텔레메트리 규격 · 아키텍처 결정 기록(ADR)
│   ├── 01_protocol_rfcs_and_framing.md                      # RFC 9293/9112/9113/8446 원리 및 커널 vs 오프라인 해부 구현 경계
│   ├── 02_telemetry_contracts_and_w3c.md                    # 3계층 생명주기, 64B kray_event_t 정본 ABI, QUEUE_PURGE·L7 App Gap
│   ├── 03_iana_assigned_numbers_matrix.md                   # IANA 상수 매트릭스 및 사용자 공간 ProtocolRegistry(kray/proto/catalog.py)
│   ├── 04_adr_track_c_always_on_roadmap_and_boundaries.md   # ADR-01: Always-On 히스토그램·서비스 수준 협약 로드맵 및 명시적 비목표 (구현 완료)
│   └── 05_adr_phase1_mn_multiplex_and_tail_stack.md         # ADR-02: M:N 다중화 안전성 · 꼬리 스택 제안서 (미착수 설계)
│
├── kernel_architecture/                                     # [Pillar 2] 리눅스 커널 물리 실행 모델
│   ├── 01_skb_lifecycle_and_memory.md                       # sk_buff 선형/비선형 메모리, GSO/GRO, kfree_skb QUEUE_PURGE 필터
│   ├── 02_tcp_call_graph_and_execution.md                   # 송신 동기 인과(net_dev_xmit < kretprobe) 및 수신 SoftIRQ 호출 그래프
│   ├── 03_execution_context_boundaries.md                   # Process vs SoftIRQ 경계 및 kray 4-튜플 맵 -> 소켓 바인딩 해법
│   ├── 04_scheduler_and_lock_contention.md                  # runqlat, futex 64슬롯 핸드오프, sched_waking kray-daemon 제외
│   └── 05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md # RHEL 9.8 드롭 사유, 서버/클라이언트 소켓 역할, 분할 송신 회계
│
├── ebpf_internals/                                          # [Pillar 3] eBPF 검증기 및 메모리 계약
│   ├── 01_verifier_rules_and_limits.md                      # 320B 스택·경계 증명·유계 루프·BTF/CO-RE
│   ├── 02_ringbuf_and_concurrency.md                        # BPF Ring Buffer 무복사, AArch64 dmb ishld, Always-On 2단 구조
│   └── 03_rhel9_multi_attach_rcu_and_lockless_handoff.md    # synchronize_rcu 탈착 지연, autoload 프루닝, 64슬롯 핸드오프, IPv6 해시
│
├── runtime_abi/                                             # [Pillar 4] 사용자 공간 응용 이진 인터페이스(ABI) 심볼 매핑 및 비동기 경계
│   ├── 01_elf_dwarf_symbol_mapping.md                       # ELF .symtab/.dynsym/.eh_frame, /proc/<pid>/maps PIE/ASLR 역매핑
│   ├── 02_async_coroutine_tracing.md                        # M:N 비동기 코루틴 추적의 이론적 한계 (명시적 비목표 배경 문서)
│   └── 03_aarch64_unwind_safe_uprobes_and_eh_frame.md       # ARM64 .eh_frame 예외 안전 RET Uprobe 명세
│
├── audit_and_verification/                                  # [Pillar 5] 실증 감사 및 서비스 수준 협약 벤치마크
│   ├── 01_live_ebpf_vs_harness_audit.md                     # 실커널 25건 이벤트 vs 시뮬레이션 하네스 대조 (초기 Phase 3–4 감사)
│   ├── 02_verification_history_and_postmortem.md            # 초기 4라운드 감사 및 포매터 카운터 포스트모템
│   ├── 03_bpf_profiling_and_zero_drop_sla_benchmark.md      # 실커널 BPF CPU%, 잠금 메모리, kretprobe nmissed=0, Open-Loop SLA 성적표
│   └── bpf_sla_benchmark_report.json                        # 기계 판독용 실커널 SLA 벤치마크 JSON (`kray bench --remote`)
│
├── COMPLETE_LEARNING_REFERENCE.md                           # 통합 10권 마스터 아카이브 (Book I 최신 동기화 + Book II~X 전체 원전/감사 기록)
└── experiment_archives/                                     # [Pillar 6] 전체 대화·디버깅·세션 연대기 및 프롬프트 아카이브
```

> **외부 공식 원전 허브 (`ref/`)**: 리눅스 커널 공식 문서·커밋·헤더, Rocky Linux 9.8 BTF, 업스트림 오픈소스(`libbpf`, `bcc`, `bpftool`, `grafana-beyla`, `opentelemetry-ebpf-*`, `parca-agent`, `cilium/tetragon`)는 [`ref/README.md`](../ref/README.md) (`116`건 매니페스트)에 정리되어 있습니다.

---

## 3. 반드시 유지해야 하는 5대 커널 공학 불변식과 적용 경계

1. **오프라인 디섹터 프레이밍 우선 · 커널 경계 정직 표기**: 오프라인 프로토콜 해부기(`kray proto` / [`kray/proto/detector.py`](../kray/proto/detector.py))는 포트 번호가 아니라 페이로드 매직 바이트와 RFC 프레이밍 규칙으로 판별합니다(반면 커널 전용 라이브 `kray-daemon`은 L7 페이로드를 복호화하지 않으므로 `80`/`8080` 포트만 휴리스틱 `HTTP`로 표기합니다).
2. **엄격한 3계층 생명주기 분리**: 연결 상태(SYN/FIN), 요청 생명주기(단일 `req_id`), 커널 미세 사건(`64`B `kray_event_t`)을 분리합니다.
3. **물리 커널 인과 순서 준수**: 송신 경로에서 `net_dev_xmit`은 `tcp_sendmsg` 내부에서 실행되어 항상 `kretprobe__tcp_sendmsg`보다 먼저 발생합니다.
4. **실행 문맥 안전성**: `SoftIRQ` 수신 경로에서는 `bpf_get_current_pid_tgid()`를 신뢰하지 않고 4-튜플 맵(`ingress_flow_map`)으로 인계한 뒤 `tcp_recvmsg`에서 프로세스 문맥에 바인딩합니다.
5. **단일 실측 환경 및 명시적 한계 정직 표기 (`v2.0.4`)**: 모든 실커널 증빙은 Rocky Linux 9.8 단일 가상 머신 `ebpf-wire-to-code-tracer` 기준이며(Ubuntu는 로컬 가상 머신 미보유로 미검증), **`M:N` 사용자 공간 다중화**(Go `goroutine`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux/Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio/FastAPI/Uvicorn` 동시 코루틴)와 **HTTP/2 단일 소켓 다중 스트림 인터리빙**은 아직 미지원·보류(`ADR-02 Proposed`)입니다. 또한 L7 Uprobe는 네이티브 ELF 전용이며, `skb:kfree_skb.rx_sk`(업스트림 Linux 6.11+ 커밋 `c53795d48ee8` · RHEL 9.5+ 백포트)와 `tcp_recvmsg` `PARM5`(<5.19)를 함께 참조해 비수정 원형은 RHEL/Rocky 9.5–9.8(`5.14` 백포트) 기준입니다(바닐라 `Linux 5.8~6.10` 및 `6.11+`에는 CO-RE 가드 추가 필요).

---

## 4. 앞으로 할 일 (향후 과제)

현행 `v2.0.4` 마감 범위 밖에 남겨 둔 후속 작업 목록입니다.

| 구분 | 앞으로 할 일 | 현재 상태 | 근거 문서 |
| :--- | :--- | :---: | :--- |
| **1. 실운영 타겟 연동 (`DRAFT-4`)** | 외부 실운영 멀티티어 서비스(`react-next-spring-postgresql-terraform-aws`: Spring Boot · PostgreSQL 18 · Rocky Linux 가상 머신/`k3s`)에 타겟 코드 수정 없이 비침습 부착하고 `R_net` · `R_tail` · `R_verdict` 3대 지표와 `L2~L7` 분위수를 단일 `JSON` 스냅샷으로 집계 | **미착수 (`DRAFT-4`)** | [`backlog/drafts/`](../backlog/drafts/) |
| **2. `M:N` 사용자 공간 다중화 (`ADR-02` 및 범위 외 장기 보류)** | **1차 대상 (`ADR-02 Proposed`)**: Java 21+ `Virtual Thread (가상 스레드)` · Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴(1단계 `L2–L5` 소켓 교차 오염 차단 + 2단계 `OTEP 4947`). **별도 장기 보류 (`ADR-02` 범위 외)**: Go `goroutine (runtime.g)` · Rust `Tokio` | **보류 (`ADR-02 Proposed` / 범위 외)** | [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |
| **3. 단일 소켓 다중 스트림 · 라이브 `TLS`** | `HTTP/2` · `gRPC` 단일 TCP 소켓 다중 스트림 분리(`sock_req_map` 1:1 제약 해제) 및 라이브 커널 `Transport Layer Security (TLS)` 평문 경계 연계 검토 | **보류** | [`04_adr_track_c_always_on_roadmap_and_boundaries.md`](specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [`01_protocol_rfcs_and_framing.md`](specifications/01_protocol_rfcs_and_framing.md) |
| **4. 추가 커널·배포판 검증 및 장기 요청 정책** | `Ubuntu` (업스트림 `Linux 6.11+`에서 `tcp_recvmsg` `PARM5`·`rx_sk` `CO-RE` 이식성 가드 적용 `Step 0`) 실가상 머신 교차 실측(`verify_real_usage_e2e.py` · `verify all-100 --live`) 확대 및 `sock_req_map` `5초 -> 60초` TTL 확장 정책 검토 | **미착수 (`ADR-02 Step 0`)** | [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |
