# 프로젝트 학습 커리큘럼 및 기술 명세 허브 (`docs/`)

> **인터랙티브 쇼케이스 (GitHub Pages)**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) — 실커널 터미널 녹화(`VHS GIF`), `L2~L7` 아키텍처 도식, `22`종 핵심(`30`종 카탈로그) 프로토콜 탐색기, 리뉴얼 학습 문서 뷰어를 한 화면에서 제공합니다.
>
> **정본 코드 기준 (`v2.0.3` · `GPL-2.0-only`)**: `6`개 커널 마이크로 모듈(`54`개 BPF 프로그램) · `24`개 BPF 맵 · `22`종 핵심(`30`종 카탈로그) 프로토콜 해부기 · `100`대 실무 검증 랩 · `116`건 외부 공식 원전([`ref/README.md`](../ref/README.md)).

---

## 1. 리뉴얼 eBPF 학습 커리큘럼 (`docs/learning/` — 코드 100% 동기화)

코드-문서 불일치를 제거하고 실제 `v2.0.3` 커널/데몬/CLI 구현 기준으로 새롭게 집필한 6단계 학습 경로입니다.

| 장 | 문서 | 핵심 학습 주제 |
| :-: | :--- | :--- |
| **01** | [01. eBPF 핵심 원리와 `kray` 제작 의도](learning/01_ebpf_fundamentals_and_design_intent.md) | 유령 지연 4대 사각지대, 이원화 경량 아키텍처(`kray` + 정적 `kray-daemon`), eBPF 핵심 개념 7선, `Why · How · Verify · Limit` |
| **02** | [02. Wire-to-Code L2~L7 커널 물리 경로 해부](learning/02_wire_to_code_l2_to_l7_anatomy.md) | 6개 `.bpf.c` 모듈(`54`개 프로그램)·`24`개 맵, 단일 64비트 `req_id` 전파 사슬, 64바이트 `kray_event_t`, `QUEUE_PURGE` 필터·`L7 App Gap` 분리 |
| **03** | [03. Always-On 히스토그램과 Tail Exemplar 역추적](learning/03_always_on_histogram_and_backfill.md) | 7계층×32버킷 `log2(µs)` 무잠금 히스토그램(`94~98%` 억제), 인과 백필, Keep-Alive 분할 쓰기 보호, `cgroup v2` 메모리 가드 |
| **04** | [04. 실무 프로덕션 CLI 매뉴얼과 비모의 검증](learning/04_production_cli_and_live_workflow.md) | `doctor`/`trace`/`agent`/`proto`/`bench`/`verify`, 프로덕션 vs `--demo` 실패 닫힘(`EX_USAGE 64`), 5단계 비모의 실사용 E2E + VHS 게이트 |
| **05** | [05. ARM64 · Verifier · 실커널 장애 포스트모템](learning/05_arm64_verifier_and_production_postmortems.md) | 512바이트 스택·경계 증명, `AArch64` `dmb ishld`·`.eh_frame` 언와인드 안전 Uprobe, 실커널 테스트에서 수정한 8대 핵심 버그 |
| **06** | [06. UTM Rocky Linux 9.8 실습 환경과 100대 랩](learning/06_linux_lab_setup_and_100_scenarios.md) | macOS + UTM 가상머신 환경, 커널 소스 대조, 5대 핵심 가설 검증, 100대 핸즈온 랩 및 프레임워크별(Spring·FastAPI·Node.js) 해석표 |

---

## 2. 정적 웹 쇼케이스 및 엔지니어링 상세 명세 디렉터리 구조

```text
docs/
├── index.html · styles.css · app.js · data.json · data.js   # cli-showcase 스타일 GitHub Pages 정적 사이트 (scripts/build_site.py 생성)
├── assets/gifs/                                             # 실커널·실CLI 선언형 VHS 터미널 녹화 GIF (tapes/*.tape 원본)
├── README.md                                                # 현재 문서: 학습 커리큘럼 및 기술 명세 허브
├── learning/                                                # [리뉴얼 학습 커리큘럼] 01~06 단계별 학습 가이드 (v2.0.3 코드 100% 일치)
├── samples/                                                 # 기준선 데모 산출물 (JSON/DOT/SVG/HTML)
│
├── specifications/                                          # [Pillar 1] 프로토콜 · 텔레메트리 규격 · 아키텍처 결정 기록 (ADR)
│   ├── 01_protocol_rfcs_and_framing.md                      # L4/L7 RFC (RFC 9293 TCP, RFC 9112 HTTP/1.1, RFC 9113 HTTP/2, RFC 8446 TLS)
│   ├── 02_telemetry_contracts_and_w3c.md                    # W3C Trace Context, 3계층 생명주기 분리, 64B 바이너리 이벤트 규격
│   ├── 03_iana_assigned_numbers_matrix.md                   # IANA 포트 및 프로토콜 번호 레지스트리 매트릭스
│   ├── 04_adr_track_c_always_on_roadmap_and_boundaries.md   # ADR-01: Track C Always-On 히스토그램·SLA 로드맵 및 비목표 경계
│   └── 05_adr_phase1_mn_multiplex_and_tail_stack.md         # ADR-02: Phase 1 M:N 다중화 안전성 · 꼬리 스택 설계 초안 (미착수 설계)
│
├── kernel_architecture/                                     # [Pillar 2] 리눅스 커널 물리 실행 모델
│   ├── 01_skb_lifecycle_and_memory.md                       # sk_buff 선형 헤드 vs 비선형 프래그먼트, GSO/GRO 오프로드
│   ├── 02_tcp_call_graph_and_execution.md                   # 동기 송신 경로 (tcp_sendmsg -> net_dev_xmit) 및 인과 순서
│   ├── 03_execution_context_boundaries.md                   # 프로세스 문맥 vs SoftIRQ 문맥 및 소켓 역조회 규칙
│   ├── 04_scheduler_and_lock_contention.md                  # 런큐 지연(sched_switch), Futex 대기/깨움 및 코어 이주
│   └── 05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md # RHEL 9.8 kfree_skb 드롭 사유, 소켓 역할 및 분할 송신 회계
│
├── ebpf_internals/                                          # [Pillar 3] eBPF 검증기 및 메모리 계약
│   ├── 01_verifier_rules_and_limits.md                      # 패킷 경계 증명, 유계 루프, 512B 스택 상한, BTF/CO-RE
│   ├── 02_ringbuf_and_concurrency.md                        # BPF Ring Buffer 무복사 메모리 배리어, LRU 퇴거 회피
│   └── 03_rhel9_multi_attach_rcu_and_lockless_handoff.md    # synchronize_rcu 탈착 지연, autoload 프루닝, 64슬롯 핸드오프 및 IPv6 해시
│
├── runtime_abi/                                             # [Pillar 4] 사용자 공간 코드 및 심볼 매핑
│   ├── 01_elf_dwarf_symbol_mapping.md                       # ELF .symtab/.dynsym, .debug_line 소스 역매핑, System V vs Go ABI
│   ├── 02_async_coroutine_tracing.md                        # Go Goroutine, Node.js libuv, Python asyncio 비동기 추적 경계
│   └── 03_aarch64_unwind_safe_uprobes_and_eh_frame.md       # ARM64 .eh_frame 언와인드 안전 Uprobe 및 RET 명령어 오프셋 해석
│
├── audit_and_verification/                                  # [Pillar 5] 실증 감사 및 SLA 벤치마크
│   ├── 01_live_ebpf_vs_harness_audit.md                     # 실커널 추적(25건 이벤트) vs 시뮬레이션 하네스 정밀 대조
│   ├── 02_verification_history_and_postmortem.md            # 초기 4라운드 검증 이력 및 포매터 버그 분석
│   ├── 03_bpf_profiling_and_zero_drop_sla_benchmark.md      # 실커널 BPF CPU%, 잠금 메모리, kretprobe nmissed=0, Open-Loop SLA 성적표
│   └── bpf_sla_benchmark_report.json                        # 기계 판독용 실커널 SLA 벤치마크 JSON (`kray bench --remote` / `kray/sla/runner.py`)
│
├── COMPLETE_LEARNING_REFERENCE.md                           # 통합 10권 마스터 아카이브 (Book I 최신 동기화 + Book II~X 전체 원전/감사 기록)
└── experiment_archives/                                     # [Pillar 6] 전체 대화·디버깅·세션 연대기 및 프롬프트 아카이브
    ├── 00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md      # Genesis, 구현, 감사 세션을 잇는 마스터 연대기
    ├── 01_genesis_book_reading_and_spec_design_log.md       # 초기 학습 및 설계 로그 (역사적 스냅샷)
    ├── 02_ebpf_implementation_and_debugging_history.md      # 구현·디버깅 연대기 (역사적 스냅샷)
    ├── 03_audit_session_full_dialogue_transcript.md         # 감사 세션 대화 기록 (역사적 스냅샷)
    ├── 04_zero_trust_redteam_and_test_pyramid_report.md     # 제로트러스트 레드팀 및 테스트 피라미드 보고서
    └── prompts/                                             # 세션별 프롬프트 아카이브 (민감 경로 제거본)
```

> **외부 공식 원전 허브 (`ref/`)**: 리눅스 커널 공식 문서·커밋·헤더, Rocky Linux 9.8 BTF, 업스트림 오픈소스(`libbpf`, `bcc`, `bpftool`, `grafana-beyla`, `opentelemetry-ebpf-*`, `parca-agent`, `cilium/tetragon`)는 [`ref/README.md`](../ref/README.md) (`116`건 매니페스트)에 정리되어 있습니다.

---

## 3. 반드시 유지해야 하는 4대 커널 공학 불변식

1. **고정 포트 가정 금지 · 프로토콜 프레이밍 우선**: 포트 `80`/`8080`을 무조건 HTTP/1.1로 단정하지 않고 RFC 9112 / RFC 9113 프레임 경계로 검증합니다.
2. **엄격한 3계층 생명주기 분리**: 연결 상태(SYN/FIN), 트랜잭션 상태(요청/응답), 미세 커널 훅(Kprobe/Sched)을 분리된 텔레메트리 계층으로 유지합니다.
3. **물리 커널 인과 순서 준수**: 송신 경로에서 `net_dev_xmit`은 `tcp_sendmsg` *내부*에서 실행되며 항상 `kretprobe__tcp_sendmsg` 복귀보다 먼저 발생합니다.
4. **실행 문맥 안전성**: `SoftIRQ`/NAPI 수신 경로에서 `bpf_get_current_pid_tgid()`를 신뢰하지 않고 항상 소켓/4-튜플 역조회로 요청을 식별합니다.
