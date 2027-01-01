---
title: ebpf-wire-to-code-tracer
description: '네트워크 카드 수신(L2 XDP)부터 커널 스택(L3~L6)·사용자 함수(L7 Uprobe)·송신(Egress)까지 단일 req_id로 나노초 지연을 추적하는 리눅스 커널 관측 도구(kray v2.0.4)'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-11-04'
updated_date: '2026-12-29'
---

# ebpf-wire-to-code-tracer

- **소개**: 네트워크 인터페이스 카드 수신(`L2 XDP`)부터 리눅스 커널 네트워크·소켓·스케줄러(`L3~L6`), 사용자 함수(`L7 Uprobe`·`App Processing Gap`), 송신(`Egress`)까지 단일 64비트 요청 식별자(`req_id`)로 나노초 지연을 추적하는 커널 관측 도구(`kray` `v2.0.4`)입니다.
- **실측 · 특징**: `54`개 확장 버클리 패킷 필터(`eBPF`) 프로그램(`6`모듈, 데몬 `53`개 적재)·`28`개 맵(`+ .kconfig` = `29`맵 실측 잠금 메모리 `25.99 MiB`, `BPF_F_NO_COMMON_LRU`, 이중 링버퍼 `events` `4 MiB` + `-P` 전용 `pkt_events` `1 MiB`), 상시 관측 히스토그램(임계치 미만 고속 요청 링버퍼 `0 B` 억제 · `250+5`·`-m 25000` 통제 실험 커널 억제 `95.49%` / 순감소 `95.18%`), 루프백 오픈 루프 최대 무손실 **`8,000` 초당 요청 수**(`kretprobe` 누락 `0` · 상세 BPF CPU·지연·`--profile low-overhead` 4모드 실측은 [SLA 정본](docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [오버헤드 분석](docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md) 참조), **`GNU C Library (glibc 2.34+)`** 멀티 번역 단위(`19` `.c` + `11` `.h`) PIE/Full RELRO C 데몬(`16`슬롯 멀티 PID `perf-map` LRU · 가변 정적 전역 `0`개) + 외부 패키지 `0`개 `Python 3.9+` 제어 평면. *(한계: 비소켓 훅 `M:N` 정밀 귀속 `Phase 2`·`-fomit-frame-pointer` 언와인딩 `Phase 3`·HTTP/2 다중 스트림 미지원 · 로컬 전수 실커널 검증은 `Rocky Linux 9.8 aarch64` 단일 가상 머신 1대 기준 · 비특권 컨테이너 불가)*
- **설치 · 쇼케이스**: [라이브 쇼케이스 · 반증 기반 코드베이스 해부 9장 (`GitHub Pages`)](https://coralstay.github.io/ebpf-wire-to-code-tracer/) · [서명 릴리스 (`v2.0.4`)](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4) · [빠른 시작](#3-빠른-시작)
- **코드베이스 해부 방법론**: **반증 기반 코드베이스 해부 (Falsification-Driven Program Comprehension)** — 이미 안다고 가정한 동작도 가설로 두고 원본 코드·커널 검증기·1줄 의도적 파괴 실험으로 직접 반증하며 패킷 물리 흐름과 전방 의존성 순서대로 `219`개 파일을 역추적·복원 검증합니다([반증 기반 코드베이스 해부 9장](docs/learning/01_theory_ebpf_and_phantom_latency.md) · [219파일 의존성 역추적 해부도](references/05_full_follow_along_blueprint.md)).
- **설계 · 운영 문서**: [전수 검증 근거 허브 (`references/`)](references/README.md) · [커널 아키텍처 (`docs/kernel_architecture/`)](docs/kernel_architecture/) · [릴리스 워크플로 (`release.yml`)](.github/workflows/release.yml) · [검증기 보안 규칙 (`01_verifier_rules_and_limits.md`)](docs/ebpf_internals/01_verifier_rules_and_limits.md) · [상세 가이드 · 호환성 · 한계 (`docs/GUIDE.md`)](docs/GUIDE.md) · [기술 스택 21종 추적 허브](docs/tech-stack/README.md) · [전체 문서 (`docs/README.md`)](docs/README.md)
- **실측 · 근거**: [과대포장 제거 · 수치 감사 원장 (`references/01_claim_and_metric_audit.md`)](references/01_claim_and_metric_audit.md) · [BPF 프로파일링 · SLA 벤치마크](docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [표준 기계 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [외부 원전 · 오픈소스 정본 (`ref/README.md`)](ref/README.md)

[![릴리즈](badges/release.svg)](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4)
[![실행 환경](badges/runtime.svg)](#5-적용-경계-및-라이선스)
[![커널 계측](badges/kernel.svg)](#1-핵심-구조)
[![라이선스](badges/license.svg)](#5-적용-경계-및-라이선스)

> **먼저 확인할 사실, 트레이드오프 및 미검증 경계 (`main` 기준)**:
> 1. **지원 및 보류 범위**: 1:1 운영체제 스레드 · 순차 HTTP/1.1 · 64슬롯 워커 풀 핸드오프에 더해 **`ADR-02 Step 0` CO-RE 가드(`C-01..C-05`)와 `Phase 1`**(`L2–L5` `M:N` 소켓 우선 0교차오염 · `60초` TTL · `MULTIPLEXED_TID` 표기 · 꼬리 전용 사용자 스택 · `16`슬롯 멀티 PID `/tmp/perf-<pid>.map` LRU)을 Rocky Linux 9.8 실커널(`verify_phase1_live_e2e.py 8/8`)에서 검증했습니다. 반면 **비소켓 훅 정밀 코루틴 귀속(`Phase 2`), `-fomit-frame-pointer` 언와인딩(`Phase 3`), Go `goroutine` · Rust `Tokio`, HTTP/2 단일 소켓 다중 스트림, 라이브 `TLS` 평문 복호화**는 의도적 보류·미지원입니다.
> 2. **검증 범위 분류**: 100개 검증 시나리오(`kray verify all-100 --live`)는 단일 가상 머신 `Rocky Linux 9.8 aarch64`에서 실행되며 `mock_server` 실커널 추적 `59`건(실제 분기 워크로드 약 10종) + 오프라인 프로토콜 파서 `23`건 + C 셀프테스트 `7`건 + 호스트 점검 `6`건 + 에이전트 `5`건으로 구성됩니다. `FAIL-01~08`([`tests/test_failure_conditions.py`](tests/test_failure_conditions.py))은 실커널 장애 주입이 아니라 로컬 단위·사용자 공간 C 시뮬레이터 8종 검사(20회 반복 결정론 확인)입니다.
> 3. **트레이드오프 및 미검증 경계**: (a) 전 훅(`53`개) 동시 부착 시 관측자 지연 대가가 생기므로 운영에서는 `--profile low-overhead`(`31`훅, `L6`/시스콜 제외)·`-L` 격리·`--always-on`을 권장하며, `BPF_F_NO_COMMON_LRU`는 코어별 슬롯 분할(`max_entries / ncpus`)을 감수([오버헤드 분석](docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)), (b) 전용 `pkt_events` 링버퍼는 `-P` 미사용 시에도 기본 `+1 MiB`(저메모리 `256 KiB`) 커널 메모리를 예약하며 `perf-map` LRU는 `17`개 이상 동시 활성 프로세스에서 슬롯 축출이 발생, (c) **Ubuntu/Debian/AL2023 타 배포판 실부팅, `Python 3.12+ -X perf`, Java `perf-map-agent` 실커널 심볼, 물리 NIC `XDP_DRV`, 외부 `k3s` `DRAFT-4` 직접 부착은 미검증**입니다([트레이드오프·미검증 원장](references/01_claim_and_metric_audit.md)).

---

## 1. 핵심 구조

애플리케이션 로그와 상용 애플리케이션 성능 모니터링 도구는 서버 코드가 `read()`로 패킷을 꺼낸 뒤 `write()`/`send()`를 반환할 때까지(설명용 예시 `2 ms`)만 측정합니다. 클라이언트 체감 지연(설명용 예시 `100 ms`)과의 차이는 네트워크 카드 수신, IP/TCP 드롭·재전송, 소켓 수신 버퍼 대기(`sk_rcvbuf dwell_ns`), 스케줄러·락 대기열(`futex`·`runqlat`)에 숨습니다. `kray`는 패킷 수신 시 발급한 단일 64비트 `req_id`를 `6`단계 커널 맵 사슬로 인계해 입구부터 출구까지 나노초 단위로 귀속합니다.

```mermaid
flowchart LR
    L2["① L2 NIC 수신<br/>4-튜플로 req_id 채번"] --> L34["② L3–L4 IP / TCP<br/>드롭 사유 · 재전송 귀속"]
    L34 --> L5["③ L4.5–L5 소켓·시스콜<br/>sk_rcvbuf 대기 · 페이지 폴트 · I/O"]
    L5 --> L6["④ L6 스케줄러·락<br/>64슬롯 핸드오프 · futex · runqlat"]
    L6 --> L7["⑤ L7 사용자 공간<br/>App Gap 또는 네이티브 Uprobe"]
    L7 --> EG["⑥ Egress 송신<br/>tcp_sendmsg → net_dev_xmit"]
    EG -.->|"Always-On log2 히스토그램 (정상 0 B)<br/>+ 이상치만 Tail Exemplar (Ring Buffer)"| CLI["kray-daemon (glibc 2.34+)<br/>→ kray CLI · JSONL · HTML 대시보드"]
```

| 구성 계층 | 구현 요소 | 핵심 역할 및 확인된 사실 |
| :--- | :--- | :--- |
| **커널 계측 평면 (`progs/`)** | `6`개 마이크로 모듈 · `54`개 `CO-RE eBPF` 프로그램 · `28`개 맵 | `L2`~`L7`~`Egress` 단일 `req_id` 연결, `64 B` 정본 바이너리 인터페이스([`progs/kray_abi.h`](progs/kray_abi.h)), 이중 링버퍼(`events` 4 MiB + `pkt_events` 1 MiB), `60초` TTL `M:N` 소켓 우선 귀속, 꼬리 전용 사용자 스택 |
| **상시 관측 엔진 (`Always-On`)** | `7계층 × 32버킷` 무잠금 `log2(µs)` 히스토그램 · `Tail Exemplar` | 임계치 미만 정상 고속 요청 링버퍼 `0 B` 억제(`250+5`·`-m 25000` 통제 실험 `95.49%` / 순감소 `95.18%`), `BPF_RB_NO_WAKEUP`/`FORCE_WAKEUP` 배치 깨우기 및 `--profile low-overhead` 지원([오버헤드·재현 정본](docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)) |
| **사용자 공간 C 데몬 (`daemon/`)** | **`GNU C Library (glibc 2.34+)`** 멀티 번역 단위(`19` `.c` + `11` `.h`) C 바이너리 (`libbpf.a` 내장 릴리스 · PIE/Full RELRO) | 명시적 `struct kray_daemon_ctx *`(가변 정적 전역 `0`개), `16`슬롯 멀티 PID `/tmp/perf-<pid>.map` LRU 캐시, `ring_buffer__add()` 이중 링버퍼, `AArch64` `.eh_frame` 예외 안전 `Uprobe`, `cgroup v2` 저메모리 자동 축소, `r2048` `kretprobe` 풀 확장 |
| **제어 평면 · 근거 (`kray/` · `references/`)** | 외부 패키지 `0`개 `Python 3.9+` CLI · 전수 검증 근거 허브 | Linux 직접 실행 및 `macOS` 원격 `--host` 제어, 오프라인 `22`종 핵심(`30`종 카탈로그) 프로토콜 해부, 선택형 `-P`/`--packets` 전용 링버퍼 입출력 패킷(최대 `160 B`, 자격증명 마스킹) 표시, `kray snapshot`(`R_net`·`R_tail`·`R_verdict`), `9`종 실커널 입출력 패킷(`9/9`) · `Phase 1 M:N`(`8/8`) · 비모의 `6`단계 종단 간 검증(`6/6`) |

패킷 6단계 상세 인계 원리와 3가지 예외(`SYN`/`FIN`/`ACK` `req_id=0x0`, `sock_req_map` `60초` TTL, 비소켓 `M:N` `MULTIPLEXED_TID` 강등)는 [`docs/GUIDE.md`](docs/GUIDE.md)에 수록되어 있습니다.

---

## 2. 저장소 구조

```text
ebpf-wire-to-code-tracer/
├── progs/                 # 6개 커널 eBPF 마이크로 모듈(54개 프로그램 · 29 C17 파일), 28개 맵(이중 링버퍼), 64B 정본 ABI
├── daemon/                # GNU C Library (glibc 2.34+) 멀티 번역 단위 C 데몬(11 .h + 19 .c), 16슬롯 LRU perf-map, ARM64 안전 Uprobe
├── kray/                  # 외부 의존성 0개 Python 3.9+ 제어 평면(CLI, 오프라인 프로토콜 해부, kray snapshot, 100개 시나리오)
├── bin/                   # kray 실행 진입점 래퍼
├── references/            # 전수 검증 근거 허브(과대포장·트레이드오프·미검증 경계 원장, 결함 추적, glibc 결정, 219파일 의존성 역추적 해부도, 40회 원장)
├── docs/                  # GUIDE.md, 반증 기반 코드베이스 해부 9장(docs/learning/01~09), 5대 명세 기둥, GitHub Pages 쇼케이스
├── ref/                   # 116건 외부 공식 문서·커널 헤더·업스트림 오픈소스 동기화 도구(sync_ref.py)
├── scripts/               # 정적 쇼케이스 빌더(build_site.py), 비모의 6단계 E2E 검증, glibc ELF 릴리스 게이트
├── tests/                 # 단위·속성·보안·CLI 계약·로컬 8종 실패 조건(FAIL-01~08)·쇼케이스·C 네이티브 셀프테스트
├── tapes/                 # 실커널 터미널 녹화 선언형 VHS 스크립트 8종
├── badges/                # 릴리스(glibc)·실행 환경·커널 계측·라이선스 오프라인 SVG 배지
├── install.sh             # SHA-256 검증 + 불변 태그 고정 원격 설치 스크립트
└── Makefile · Dockerfile  # BPF/glibc 데몬 빌드 및 검증 자동화
```

---

## 3. 빠른 시작

```bash
# 1) 불변 서명 태그 고정 설치 (SHA-256 검증 + SLSA 빌드 증명 + Rocky Linux 9 glibc 2.34+ 바이너리)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4

# 2) 커널 환경 진단 (BTF · BPF JIT · tracefs · 권한 · kray-daemon)
kray doctor                                     # Linux 호스트 직접 점검
kray doctor --host ebpf-wire-to-code-tracer     # macOS에서 원격 가상 머신 점검

# 3) 오프라인 프로토콜 해부 (macOS · Linux 권한 불필요, 22종 핵심 / 30종 카탈로그)
kray proto inspect http2 && kray proto test

# 4) 상시 관측 추적 및 선택형 실시간 입출력 패킷 표시 (-P/--packets, 기본 tracepoint-only; XDP는 -i <iface>, 네이티브 Uprobe는 -b -s 추가)
sudo kray trace --always-on -p 18201 -m 10000 -d 4
kray --host ebpf-wire-to-code-tracer trace -P -p 18201 -i lo -d 4

# 5) 로컬 무캐시 오프라인 테스트 (macOS / Linux 공통)
make test-offline && make test-standalone
```

---

## 4. 문서 지도

| 영역 | 문서 · 경로 | 포함된 내용 |
| :--- | :--- | :--- |
| **전수 검증 근거 허브** | [`references/README.md`](references/README.md) | 과대포장 제거 대조표, 코드 구현 결함 추적, `glibc` 전환 결정, 외부 원전 매핑, 40회 무맥락·무캐시 감사 원장 |
| **219파일 의존성 역추적 해부도** | [`references/05_full_follow_along_blueprint.md`](references/05_full_follow_along_blueprint.md) | 저장소의 모든 소스 파일을 전방 의존성 위상 순서대로 역추적·복원 검증하기 위한 파일별 역할·선행 의존·확인 명령 |
| **반증 기반 코드베이스 해부 (`01`~`09`)** | [`Stage 1 이론`](docs/learning/01_theory_ebpf_and_phantom_latency.md) · [`Stage 2 사용하기`](docs/learning/04_use_setup_doctor_and_offline.md) · [`Stage 3 제작하기`](docs/learning/07_build_kernel_bpf_probe_and_maps.md) | 개념·맥락 → 4대 런타임·검증 실측 → `progs/`·`daemon/`(`glibc`)·`kray/` 의존성 역추적·복원 해부 |
| **상세 가이드 · 호환성 · 한계** | [`docs/GUIDE.md`](docs/GUIDE.md) | 6단계 패킷 추적 원리·3가지 예외, `M:N` 포함 호환성 매트릭스, 실행 환경표, 측정 한계, 향후 과제 4건 |
| **기술 스택 추적 허브** | [`docs/tech-stack/README.md`](docs/tech-stack/README.md) | 커널 eBPF·glibc C17·Python·CI/CD 21종 기술 스택 추적 지도 |
| **전체 문서 색인** | [`docs/README.md`](docs/README.md) | 반증 기반 코드베이스 해부 9장 + 5대 엔지니어링 명세 기둥 + 5대 커널 공학 불변식 |
| **통합 10권 아카이브** | [`docs/COMPLETE_LEARNING_REFERENCE.md`](docs/COMPLETE_LEARNING_REFERENCE.md) | Book I~X 과거 실험·설계·감사 아카이브 (현재 정본 근거는 [`references/`](references/README.md) 우선) |
| **BPF 프로파일링 · SLA · 오버헤드 정본** | [`03_bpf_profiling_and_zero_drop_sla_benchmark.md`](docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [`04_p95_hook_overhead_analysis_and_reproduction.md`](docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md) | `29`맵(`25.99 MiB`) 공식 8단계 SLA 성적표(`8,000 RPS` 무손실 · `kretprobe nmissed=0` · `Service p95`)와 7대 병목·`K-Opt` 전후 4모드·재현 가이드 정본 |
| **표준 기계 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `bpf_sla_benchmark_report.json` 원시 재파싱 기반 사실 원장 (`facts.v1.json`) 요약 · [실커널 vs 하네스 감사](docs/audit_and_verification/01_live_ebpf_vs_harness_audit.md) |
| **릴리스 · 배포 워크플로** | [`.github/workflows/release.yml`](.github/workflows/release.yml) | Rocky Linux 9 `glibc 2.34+` 멀티 아키텍처 빌드, `glibc` 배포판 매트릭스, `SHA-256`, `SLSA` 증명 |

---

## 5. 적용 경계 및 라이선스

| 구분 | 대상 런타임 · 프로토콜 · 환경 | 현재 상태 | 핵심 경계 · 대가 · 미검증 범위 |
| :--- | :--- | :---: | :--- |
| **정격 지원** | 1:1 OS 스레드 서버(C/C++/Rust, Java `Tomcat`/`OpenJDK 25` 플랫폼 스레드 풀), 순차 HTTP/1.1(Node.js `Keep-Alive`·Python `WSGI`), 64슬롯 워커 풀 핸드오프 | **지원 · 단일 VM 검증** | Rocky Linux 9.8 단일 가상 머신에서 비모의 `6/6` E2E, `9/9` 입출력 패킷, `7/7` 셀프테스트, `100`개 시나리오(모의 서버 59·오프라인 23·셀프테스트 7·호스트 6·에이전트 5) 통과 |
| **`M:N` 사용자 공간 다중화** | Python `asyncio`, Node.js `libuv`, OpenJDK NIO(`Phase 1`) vs 비소켓 훅 정밀 귀속(`Phase 2`), Go `goroutine`, Rust `Tokio` | **Phase 1 검증 · Phase 2/3 보류** | `L2–L5` 소켓 우선 0교차오염(`60초` TTL) · `MULTIPLEXED_TID` 강등 표기 · 꼬리 스택(`verify_phase1_live_e2e.py 8/8`). 비소켓 훅 정밀 귀속(`Phase 2`), `-fomit-frame-pointer` 언와인딩(`Phase 3`), Go/Tokio는 보류 |
| **단일 소켓 다중 스트림 · `TLS`** | `HTTP/2` · `gRPC` 단일 TCP 소켓 다중 스트림 인터리빙, 라이브 커널 `TLS` 평문 복호화 | **미지원 (보류)** | `sock_req_map`은 `1 소켓 = 1 req_id`; 오프라인 `kray proto inspect http2`/`tls` 및 `-P` TLS 레코드 헤더/SNI 미리보기만 지원 |
| **C 런타임 · 커널 · 미검증 경계** | `glibc 2.34+`(`Alpine musl` 미지원), Ubuntu/Debian/AL2023 실부팅, `Python 3.12+ -X perf`, Java `perf-map-agent`, 물리 NIC `XDP_DRV`, 외부 `k3s` `DRAFT-4` | **미검증 경계 명시** | `Step 0` CO-RE 가드(`C-01..C-05`) 적용 완료 및 `29`맵 SLA(`U-01`) 종결. 타 배포판 실부팅(`T2-03`), `T2-00` 멀티 BTF, `T3-04`, `T3-06` 심볼, 물리 NIC, 외부 `k3s` 부착은 **미검증**([상세 원장](references/01_claim_and_metric_audit.md)) |

- **라이선스**: 저장소 전체(커널 `eBPF` 프로그램 · `glibc` C 데몬 · Python 제어 평면 · 테스트 · 문서 · 근거 자료)는 [`GNU General Public License v2.0 (GPL-2.0-only)`](LICENSE) 단일 라이선스입니다.
