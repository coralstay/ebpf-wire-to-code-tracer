# 프로젝트 코드베이스 해부 및 기술 명세 허브 (`docs/`)

> **인터랙티브 쇼케이스 (GitHub Pages)**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) — 최상단 실행 환경 및 `Phase 1` 완료 / `Phase 2·3` 보류 한계·트레이드오프·미검증 경계 명시, 실커널 터미널 녹화(`VHS GIF` 8종 · Node.js · 자바 가상 머신 (Java Virtual Machine, `OpenJDK 25.0.5 LTS`) · 네이티브 C · Python · `100`개 시나리오 · `7`계층 셀프테스트), `L2~L7` 아키텍처 도식, `22`종 핵심(`30`종 카탈로그) 프로토콜 · `100`개 시나리오(모의 서버 59 · 오프라인 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5) 탐색기, 반증 기반 코드베이스 해부 9장(`이론 → 사용하기 → 역추적·복원`) 문서 뷰어를 제공합니다.
>
> **정본 코드 기준 (`v2.0.4` · `GPL-2.0-only`)**: `Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)` `6`개 커널 마이크로 모듈(`54`개 프로그램) · `28`개 커널 맵(이중 링버퍼 `events` 4MiB + `pkt_events` 1MiB · `ADR-02 Phase 1` `tid_inflight_map`·`req_async_meta_map`·`user_stack_map` 포함) · `GNU C Library (glibc 2.34+)` 멀티 번역 단위 C 데몬(`19` `.c` + `11` `.h`, 가변 정적 전역 `0`개) · `22`종 핵심(`30`종 카탈로그) 프로토콜 해부기 · `DRAFT-4` `kray snapshot`(`R_net`·`R_tail`·`R_verdict`) · `100`개 검증 시나리오 · `6`단계 비모의 미니 서버 종단 간 게이트 · 전수 검증 근거 허브([`references/README.md`](../references/README.md)) · `116`건 외부 공식 원전([`ref/README.md`](../ref/README.md)).

---

## 1. 반증 기반 코드베이스 해부 9장 (`docs/learning/` — 패킷 흐름 기반 3단계 9장 · 1문단 1주제)

패킷 한 장의 물리 흐름(`L2 수신 -> L3 IP -> L4 TCP/UDP -> L4.5 소켓 체류 -> L5 시스콜 -> L6 스케줄러 -> L7 Uprobe -> Egress 송신 -> 링버퍼 -> 데몬 -> 제어 평면 -> 검증`)에 맞춰 **Stage 1 · 이론 (`01`~`03`) -> Stage 2 · 사용하기 (`04`~`06`) -> Stage 3 · 제작하기 (`07`~`09`)** 9장을 1문단 1주제(300~500자) 형식으로 편성했습니다.

### Stage 1 · 이론 (`01` ➔ `03`)

| 장 | 문서 | 핵심 내용 |
| :-: | :--- | :--- |
| **01** | [[이론 01] 패킷 한 장의 일생으로 보는 유령 지연과 219개 파일 전체 지도](learning/01_theory_ebpf_and_phantom_latency.md) | 유령 지연 출발점, 패킷 8구간 계측 여정, `219`개 실행·테스트 파일(`progs/` 29 · `daemon/` 30 · `kray/` 96 + `bin/kray`), 적용 경계 |
| **02** | [[이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격](learning/02_theory_l2_to_l7_and_64b_abi.md) | 6모듈 `54`훅 · `28`맵(이중 링버퍼 `events` + `pkt_events`), `L2 -> Egress` 문맥 인계(`60초` TTL · `M:N` 소켓 귀속 · 꼬리 스택), `64 B`·`200 B` 정본 규격 |
| **03** | [[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈](learning/03_theory_always_on_arm64_and_postmortems.md) | `7×32` `log2` 히스토그램, 전역 약결합(`weak`) 서브프로그램과 정렬 쓰기, `GNU C Library (glibc 2.34+)`, `r2048`·ARM64 `.eh_frame`·`cgroup v2`, 5대 결함 교훈 |

### Stage 2 · 사용하기 (`04` ➔ `06`)

| 장 | 문서 | 핵심 실습 |
| :-: | :--- | :--- |
| **04** | [[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부](learning/04_use_setup_doctor_and_offline.md) | Track A(리눅스 직접) vs Track B(macOS 원격 제어), `glibc` 로컬 빌드·하드닝 검증, `kray doctor`, 오프라인 `kray proto`, `EX_USAGE(64)` |
| **05** | [[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기](learning/05_use_live_runtimes_node_jvm_py_c.md) | 비모의 Node.js `v24`, OpenJDK `25.0.5 LTS`, 즉석 네이티브 C `Uprobe`, `-P`/`--packets` 실시간 패킷 마스킹 디스플레이, Python `agent --mode live` |
| **06** | [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](learning/06_use_verify_100_selftest_and_e2e.md) | 7대 검증 체계(`Phase 1 M:N`·`DRAFT-4` 포함), 실커널 9종 입출력 패킷(`verify_live_kernel_packets.py`), `mock_server` 10종 분기, `29`맵 `SLA`·`p95` 오버헤드·재현 가이드, `FAIL-01~08` |

### Stage 3 · 제작하기 (`07` ➔ `09`)

| 장 | 문서 | 핵심 제작 실습 |
| :-: | :--- | :--- |
| **07** | [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부](learning/07_build_kernel_bpf_probe_and_maps.md) | 0단계 최소 `libbpf` 1훅 + `progs/Makefile` 선행 + 공통 헤더 10개 + 패킷 경로(`L2 -> L7`) `progs/` 29개 C17 파일(`6,714`줄, `<= 379`줄 · 28맵 · `BPF_F_NO_COMMON_LRU` · `BPF_RB_NO_WAKEUP`/`FORCE_WAKEUP`) |
| **08** | [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부](learning/08_build_static_daemon_and_uprobe.md) | `daemon/` 30개 C17 파일(`11` 헤더 + `19` `.c`, `5,712`줄, 파일당 `<= 392`줄 · `kray_daemon_ctx` · `--profile low-overhead` · 배치 `fflush` · `ring_buffer__consume`), `glibc 2.34+` 빌드, `tests/native/` 5파일 |
| **09** | [[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부](learning/09_build_python_cli_and_verification_gates.md) | `kray/` 96 `.py` + `bin/kray`(`97`파일 · `27,323`줄, `C901 <= 10`) 9단계 위상 순서, `scripts/` 11개 + `playground/` 5개 + `tests/` 16개(`FF-10 <= 400`줄 포함) |

---

## 2. 정적 웹 쇼케이스 및 엔지니어링 상세 명세 디렉터리 구조

```text
docs/
├── index.html · styles.css · app.js · data.json · data.js   # 인터랙티브 GitHub Pages 정적 웹 쇼케이스 (scripts/build_site.py 생성)
├── assets/gifs/                                             # 실커널·실CLI 선언형 VHS 터미널 녹화 GIF (tapes/*.tape 원본)
├── README.md                                                # 현재 문서: 반증 기반 코드베이스 해부 9장 및 기술 명세 허브
├── learning/                                                # [반증 기반 코드베이스 해부 9장] Stage 1 이론(01~03) -> Stage 2 사용하기(04~06) -> Stage 3 제작하기·역추적 복원(07~09)
├── samples/                                                 # 기준선 데모 산출물 (JSON/DOT/SVG/HTML)
│
├── specifications/                                          # [Pillar 1] 프로토콜 · 텔레메트리 규격 · 아키텍처 결정 기록(ADR)
│   ├── 01_protocol_rfcs_and_framing.md                      # RFC 9293/9112/9113/8446 원리 및 커널 vs 오프라인 해부 구현 경계
│   ├── 02_telemetry_contracts_and_w3c.md                    # 3계층 생명주기, 64B kray_event_t 정본 ABI, QUEUE_PURGE·L7 App Gap
│   ├── 03_iana_assigned_numbers_matrix.md                   # IANA 상수 매트릭스 및 사용자 공간 ProtocolRegistry(kray/proto/catalog.py)
│   ├── 04_adr_track_c_always_on_roadmap_and_boundaries.md   # ADR-01: Always-On 히스토그램·서비스 수준 협약 로드맵 및 명시적 비목표 (구현 완료)
│   └── 05_adr_phase1_mn_multiplex_and_tail_stack.md         # ADR-02: Step 0 CO-RE · Phase 1 M:N 소켓 귀속 · 꼬리 스택 구현 명세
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
│   ├── 03_bpf_profiling_and_zero_drop_sla_benchmark.md      # 실커널 29맵 BPF CPU%, 잠금 메모리, kretprobe nmissed=0, Open-Loop SLA 성적표
│   ├── 04_p95_hook_overhead_analysis_and_reproduction.md    # 53훅 p95/p99 오버헤드 7대 원인 분석, K-Opt 전후 4모드 비교 및 재현 가이드
│   └── bpf_sla_benchmark_report.json                        # 기계 판독용 실커널 SLA 벤치마크 JSON (`kray bench --remote`)
│
├── COMPLETE_LEARNING_REFERENCE.md                           # 통합 10권 마스터 아카이브 (Book I 최신 동기화 + Book II~X 전체 원전/감사 기록)
└── experiment_archives/                                     # [Pillar 6] 전체 대화·디버깅·세션 연대기 및 프롬프트 아카이브
```

> **외부 공식 원전 허브 (`ref/`)**: 리눅스 커널 공식 문서·커밋·헤더, Rocky Linux 9.8 BTF, 업스트림 오픈소스(`libbpf`, `bcc`, `bpftool`, `grafana-beyla`, `opentelemetry-ebpf-*`, `parca-agent`, `cilium/tetragon`)는 [`ref/README.md`](../ref/README.md) (`116`건 매니페스트)에 정리되어 있습니다.

---

## 3. 반드시 유지해야 하는 5대 커널 공학 불변식과 적용 경계

1. **오프라인 디섹터 프레이밍 우선 · 커널 경계 구분 표기**: 오프라인 프로토콜 해부기(`kray proto` / [`kray/proto/detector.py`](../kray/proto/detector.py))는 포트 번호가 아니라 페이로드 매직 바이트와 RFC 프레이밍 규칙으로 판별합니다(반면 커널 전용 라이브 `kray-daemon`은 L7 페이로드를 복호화하지 않으므로 `80`/`8080` 포트만 휴리스틱 `HTTP`로 표기합니다).
2. **엄격한 3계층 생명주기 분리**: 연결 상태(SYN/FIN), 요청 생명주기(단일 `req_id`), 커널 미세 사건(`64`B `kray_event_t`)을 분리합니다.
3. **물리 커널 인과 순서 준수**: 송신 경로에서 `net_dev_xmit`은 `tcp_sendmsg` 내부에서 실행되어 항상 `kretprobe__tcp_sendmsg`보다 먼저 발생합니다.
4. **실행 문맥 안전성**: `SoftIRQ` 수신 경로에서는 `bpf_get_current_pid_tgid()`를 신뢰하지 않고 4-튜플 맵(`ingress_flow_map`)으로 인계한 뒤 `tcp_recvmsg`에서 프로세스 문맥에 바인딩합니다.
5. **단일 실측 환경, 트레이드오프 및 미검증 경계 명시 (`Step 0 + Phase 1 + Option 2 + K-Opt` 반영)**: 모든 로컬 실커널 증빙은 Rocky Linux 9.8 단일 가상 머신 `ebpf-wire-to-code-tracer` 기준이며(`29`맵 SLA 재실측 `U-01` 종결: [`03_bpf_profiling...md`](audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [`04_p95_hook_overhead...md`](audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)), `Phase 2`(`OTEP 4947`), `Phase 3`(DWARF/SFrame), HTTP/2 다중 스트림, Go/Tokio, `T3-04`/`T3-06` 심볼, `T2-00` 멀티 BTF, 타 배포판 실부팅, 물리 NIC `XDP_DRV`, 외부 미기동 `k3s` 직접 부착은 트레이드오프(`T-01~T-09`)와 함께 [`references/01_claim_and_metric_audit.md`](../references/01_claim_and_metric_audit.md)에 관리한다.

---

## 4. 앞으로 할 일 (향후 과제 및 잔여 미검증)

현행 `main` 마감 범위 밖에 남겨 둔 후속 작업 및 미검증 목록입니다.

| 구분 | 앞으로 할 일 | 현재 상태 | 근거 문서 |
| :--- | :--- | :---: | :--- |
| **1. `28`+1=`29`맵 SLA 재실측 및 훅 최적화 (`K-Opt`)** | `29`맵 `kray bench --remote` 8단계 실측(`25.99 MiB`, `8,000 RPS` 무손실) 및 `BPF_F_NO_COMMON_LRU`·`BPF_RB_NO_WAKEUP`/`FORCE_WAKEUP`·`--profile low-overhead`·`service_p95_ms` 반영 완료 | **완료 (`U-01` 종결)** | [`04_p95_hook_overhead_analysis_and_reproduction.md`](audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md) |
| **2. 실운영 타겟 연동 (`DRAFT-4`)** | 비침습 프로파일(`spring-postgres`)·`kray snapshot`(`R_net`·`R_tail`·`R_verdict`)·Rocky 9.8 장애 주입 검증(`verify_draft4_snapshot.py`) 구현 완료. 외부 실운영 `react-next-spring-postgresql-terraform-aws` `k3s` 직접 부착은 대상 서비스 기동 시 후속 실행 | **엔진 구현·실측 완료 (외부 `k3s` 미기동으로 미검증)** | [`backlog/drafts/`](../backlog/drafts/) |
| **3. `M:N` 사용자 공간 다중화 (`ADR-02`)** | **Step 0 + Phase 1 구현·실측 완료** (`L2–L5` 소켓 교차 오염 `0`건 · `MULTIPLEXED_TID` · 꼬리 사용자 스택 · `16`슬롯 LRU `perf-map` · `verify_phase1_live_e2e.py 8/8`). **남은 과제**: `Phase 2` (`OTEP 4947` 비소켓 정밀 귀속), `Phase 3` (DWARF/SFrame), `T3-04`/`T3-06` 심볼 실측, Go/Tokio(범위 외) | **Phase 1 완료 · Phase 2/3 보류** | [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |
| **4. 단일 소켓 다중 스트림 · 라이브 `TLS`** | `HTTP/2` · `gRPC` 단일 TCP 소켓 다중 스트림 분리(`sock_req_map` 1:1 제약 해제) 및 라이브 커널 `Transport Layer Security (TLS)` 평문 경계 연계 검토 | **보류** | [`04_adr_track_c_always_on_roadmap_and_boundaries.md`](specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [`01_protocol_rfcs_and_framing.md`](specifications/01_protocol_rfcs_and_framing.md) |
| **5. 추가 커널·배포판 실부팅 교차 검증** | `Step 0` CO-RE 가드(`C-01..C-05`)와 `sock_req_map` `60초` TTL 구현 완료. 로컬 Ubuntu/Debian/AL2023 가상 머신 실부팅(`T2-03`) 및 `T2-00` 멀티 BTF 매트릭스 검증은 환경 확보 시 수행 | **Step 0 완료 · 타배포판 VM 미검증** | [`05_adr_phase1_mn_multiplex_and_tail_stack.md`](specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |
