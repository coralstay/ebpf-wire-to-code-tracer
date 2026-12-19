---
title: ebpf-wire-to-code-tracer
description: '네트워크 카드 수신(L2 XDP)부터 커널 스택(L3~L6)·사용자 함수(L7 Uprobe)·송신(Egress)까지 단일 req_id로 나노초 지연을 추적하는 리눅스 커널 관측 도구(kray v2.0.4)'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: draft
created_date: '2026-11-04'
updated_date: '2026-12-19'
---

# ebpf-wire-to-code-tracer

- **소개**: 네트워크 인터페이스 카드 수신(`L2 XDP`)부터 리눅스 커널 네트워크·소켓·스케줄러(`L3~L6`), 사용자 함수(`L7 Uprobe`·`App Processing Gap`), 송신(`Egress`)까지 단일 64비트 요청 식별자(`req_id`)로 나노초 지연을 추적하는 커널 관측 도구(`kray` `v2.0.4`)입니다.
- **실측 · 특징**: `54`개 확장 버클리 패킷 필터 (`eBPF`) 프로그램(`6`모듈)·`24`개 맵, 상시 관측 히스토그램(정상 고속 요청 `100%` 억제 · 통제 혼합 `95.49%`), 오픈 루프 벤치마크 링버퍼 드롭 `0`건 · `kretprobe` 누락 `0` · 정격 `1,000 RPS`(최대 무손실 `8,000 RPS`) · BPF 잠금 메모리 `21.21 MiB`, `musl -static` C 데몬(`~1.9 MiB`) + 외부 패키지 `0`개 `Python 3.9+` 제어 평면, `Rocky Linux 9.8 aarch64` 단일 가상 머신 `100/100` 랩 · `FAIL-01~08` `160/160 PASS`. *(한계: `M:N` 사용자 공간 다중화 미지원 · `Ubuntu` 미검증 · 비특권 컨테이너 불가)*
- **설치 · 쇼케이스**: [라이브 쇼케이스 · 3단계 학습 허브 (`GitHub Pages`)](https://coralstay.github.io/ebpf-wire-to-code-tracer/) · [서명 릴리스 (`v2.0.4`)](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4) · [빠른 시작](#3-빠른-시작)
- **설계 · 운영 문서**: [커널 아키텍처 (`docs/kernel_architecture/`)](docs/kernel_architecture/) · [릴리스 워크플로 (`release.yml`)](.github/workflows/release.yml) · [실커널·하네스 감사 (`01_live_ebpf_vs_harness_audit.md`)](docs/audit_and_verification/01_live_ebpf_vs_harness_audit.md) · [검증기 보안 규칙 (`01_verifier_rules_and_limits.md`)](docs/ebpf_internals/01_verifier_rules_and_limits.md) · [상세 가이드 · 호환성 · 한계 (`docs/GUIDE.md`)](docs/GUIDE.md) · [전체 문서 (`docs/README.md`)](docs/README.md)
- **실측 · 근거**: [표준 기계 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [BPF 프로파일링 · SLA 벤치마크](docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [외부 원전 · 오픈소스 정본 (`ref/README.md`)](ref/README.md)

[![릴리즈](badges/release.svg)](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.4)
[![실행 환경](badges/runtime.svg)](#5-적용-경계-및-라이선스)
[![커널 계측](badges/kernel.svg)](#1-핵심-구조)
[![라이선스](badges/license.svg)](#5-적용-경계-및-라이선스)

> **라이브 쇼케이스 및 3단계 학습 허브**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) 에서 실커널 터미널 녹화(`VHS GIF` 8종: Node.js · `OpenJDK 25.0.5 LTS` · Python · 네이티브 C), `100/100` 전수 검증 증빙, `L2~L7` 아키텍처 도식, `이론 → 사용하기 → 제작하기` 9장 커리큘럼을 확인할 수 있습니다.
>
> **먼저 확인할 핵심 한계 (`v2.0.4`)**: 현행 버전은 **1:1 운영체제 스레드 · 순차 HTTP/1.1 · 64슬롯 워커 풀 핸드오프**까지 정격 지원하며, **`M:N` 사용자 공간 다중화**(Go `goroutine`, Rust `Tokio`, Java `Virtual Thread`/`WebFlux`, Node.js `libuv` 동시 인터리빙, Python `asyncio` 동시 코루틴)는 아직 미지원(`ADR-02 Proposed` 보류)입니다. 모든 실커널 검증은 단일 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8 aarch64`) 1대 기준이며 **Ubuntu는 미검증**입니다.

---

## 1. 핵심 구조

애플리케이션 로그와 상용 애플리케이션 성능 모니터링 도구는 서버 코드가 `read()`로 패킷을 꺼낸 뒤 `write()`/`send()`를 반환할 때까지(대표 예시 `2ms`)만 측정합니다. 클라이언트 체감 지연(예시 `100ms`)과의 차이(`98ms` 유령 지연)는 네트워크 카드 수신, IP/TCP 드롭·재전송, 소켓 수신 버퍼 대기(`sk_rcvbuf dwell_ns`), 스케줄러·락 대기열(`futex`·`runqlat`)에 숨습니다. `kray`는 패킷 수신 순간 발급한 단일 64비트 `req_id`를 `6`단계 커널 맵으로 인계해 입구부터 출구까지 나노초 단위로 귀속합니다.

```mermaid
flowchart LR
    L2["① L2 NIC 수신<br/>4-튜플로 req_id 채번"] --> L34["② L3–L4 IP / TCP<br/>드롭 사유 · 재전송 귀속"]
    L34 --> L5["③ L4.5–L5 소켓·시스콜<br/>sk_rcvbuf 대기 · 페이지 폴트 · I/O"]
    L5 --> L6["④ L6 스케줄러·락<br/>64슬롯 핸드오프 · futex · runqlat"]
    L6 --> L7["⑤ L7 사용자 공간<br/>App Gap 또는 네이티브 Uprobe"]
    L7 --> EG["⑥ Egress 송신<br/>tcp_sendmsg → net_dev_xmit"]
    EG -.->|"Always-On log2 히스토그램 (정상 100% 억제)<br/>+ 이상치만 Tail Exemplar (Ring Buffer)"| CLI["kray-daemon (musl static)<br/>→ kray CLI · JSONL · HTML 대시보드"]
```

- **입구~네트워크 (`L2 → L4`)**: `xdp_ingress_filter`(`-i` 지정 시) 또는 `netif_receive_skb`가 4-튜플로 `req_id`를 채번해 `ingress_flow_map`에 기록하고, `ip_rcv`·`tcp_v4_rcv`·`kfree_skb`(`QUEUE_PURGE` 제외)·`tcp_retransmit_skb`가 같은 `req_id`로 드롭·재전송을 귀속합니다.
- **소켓~스케줄러 (`L4.5 → L6`)**: `tcp_recvmsg`가 소켓 수신 버퍼 체류 시간(`sk_rcvbuf dwell_ns`)을 계산해 스레드(`active_ctx_map[tid]`)와 소켓(`sock_req_map[sk]`)에 넘기고, 페이지 폴트·블록 입출력·`futex`·`sched_waking` 64슬롯 핸드오프·`runqlat`·`Off-CPU`를 누적합니다.
- **사용자 처리~송신 (`L7 → Egress`)**: `-b -s` 지정 시 네이티브 ELF `Uprobe`로 `On-CPU`/`Off-CPU`를 분리하고, 미지정 시 `recv->send` 간격(`L7 App Processing Gap`)으로 집계한 뒤 `tcp_sendmsg` → `ip_output` → `net_dev_xmit`까지 송신을 완결합니다.

| 구성 계층 | 구현 요소 | 핵심 역할 및 실측 근거 |
| :--- | :--- | :--- |
| **커널 계측 평면 (`progs/`)** | `6`개 마이크로 모듈 · `54`개 `CO-RE eBPF` 프로그램 · `24`개 맵 | `L2`~`L7`~`Egress` 전 계층 단일 `req_id` 연결, `64 B` 정본 바이너리 인터페이스(`kray_abi.h`) |
| **상시 관측 엔진 (`Always-On`)** | `7계층 × 32버킷` 무잠금 `log2(µs)` 히스토그램 · `Tail Exemplar` | 정상 고속 요청 `100%`(`0 B` 링버퍼) 억제 · 통제 혼합 `95.49%` 억제, 오픈 루프 드롭 `0`건 · `kretprobe` 누락 `0` · 정격 `1,000 RPS` / 최대 무손실 `8,000 RPS` |
| **정적 사용자 데몬 (`daemon/`)** | `Alpine 3.21` `musl -static` C 바이너리 (`~1.9 MiB`, 외부 `.so` `0`개) | `AArch64 __ATOMIC_ACQUIRE (dmb ishld)`, `.eh_frame` 예외 안전 `Uprobe`, `cgroup v2` 저메모리 자동 축소, [`FAIL-01~08`](tests/test_failure_conditions.py) `160/160 PASS` |
| **제어 평면 · 쇼케이스 (`kray/` · `docs/`)** | 외부 패키지 `0`개 `Python 3.9+` CLI · `GitHub Pages` 정적 쇼케이스 | Linux 직접 실행 및 `macOS` 원격 `--host` 제어, 오프라인 `22`종 핵심(`30`종 카탈로그) 프로토콜 해부, 비모의 6단계 종단 간 검증(Node.js `v24.22.1` · `OpenJDK 25.0.5 LTS` · Python `3.9.25` · Native C) |

패킷 6단계 상세 인계 원리와 3가지 예외(`SYN`/`FIN`/`ACK` `req_id=0x0`, `sock_req_map` `5초` TTL, `M:N` 교차 오염)는 [`docs/GUIDE.md`](docs/GUIDE.md)에 수록되어 있습니다.

---

## 2. 저장소 구조

```text
ebpf-wire-to-code-tracer/
├── progs/                 # 6개 커널 eBPF 마이크로 모듈(54개 프로그램), 24개 맵, 64B 정본 ABI (kray_abi.h)
├── daemon/                # musl -static 정적 C 데몬(kray-daemon), ARM64 안전 Uprobe, cgroup v2 가드
├── kray/                  # 외부 의존성 0개 Python 3.9+ 제어 평면(CLI, 오프라인 프로토콜 해부, 100대 랩)
├── bin/                   # kray 실행 진입점 래퍼
├── scripts/               # 정적 쇼케이스 빌더(build_site.py), 비모의 6단계 E2E 검증, SLA 벤치마크
├── tests/                 # 단위·속성·보안·CLI 계약·실패 조건(FAIL-01~08)·쇼케이스·C 네이티브 셀프테스트
├── tapes/                 # 실커널 터미널 녹화 선언형 VHS 스크립트 8종
├── badges/                # 릴리스·실행 환경·커널 계측·라이선스 오프라인 SVG 배지
├── docs/                  # GUIDE.md, 3단계 9장 학습 커리큘럼, 5대 명세 기둥, GitHub Pages 쇼케이스, docsync/
├── ref/                   # 116건 외부 공식 문서·커널 헤더·업스트림 오픈소스 정본 매니페스트
├── backlog/               # 작업 카드·향후 과제 초안(DRAFT-4)
├── install.sh             # SHA-256 검증 + 불변 태그 고정 원격 설치 스크립트
└── Makefile · Dockerfile  # BPF/정적 데몬 빌드 및 검증 자동화
```

---

## 3. 빠른 시작

```bash
# 1) 불변 서명 태그 고정 설치 (SHA-256 검증 + SLSA 빌드 증명 + musl 정적 바이너리)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4

# 2) 커널 환경 진단 (BTF · BPF JIT · tracefs · 권한 · kray-daemon)
kray doctor                                     # Linux 호스트 직접 점검
kray doctor --host ebpf-wire-to-code-tracer     # macOS에서 원격 가상 머신 점검

# 3) 오프라인 프로토콜 해부 (macOS · Linux 권한 불필요, 22종 핵심 / 30종 카탈로그)
kray proto inspect http2 && kray proto test

# 4) 상시 관측 추적 (기본 tracepoint-only; XDP는 -i <iface>, 네이티브 Uprobe는 -b -s 추가)
sudo kray trace --always-on -p 18201 -m 10000 -d 4
kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4

# 5) 비모의 6단계 실사용 종단 간 검증 게이트 및 100대 랩 전수 실커널 검증
python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer
kray --host ebpf-wire-to-code-tracer verify all-100 --live
```

---

## 4. 문서 지도

| 영역 | 문서 · 경로 | 포함된 내용 |
| :--- | :--- | :--- |
| **라이브 쇼케이스** | [`coralstay.github.io/ebpf-wire-to-code-tracer`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) | 실행 환경·`M:N` 한계 명시, 실커널 `VHS GIF` 8종, `100/100` 검증 증빙, 3단계 웹 학습 뷰어 |
| **상세 가이드 · 호환성 · 로드맵** | [`docs/GUIDE.md`](docs/GUIDE.md) | 6단계 패킷 추적 원리·3가지 예외, `M:N` 포함 호환성 매트릭스, 실행 환경표, 측정 한계, 향후 과제 4건 |
| **전체 문서 색인** | [`docs/README.md`](docs/README.md) | 3단계 9장 커리큘럼 + 5대 엔지니어링 명세 기둥 + 5대 커널 공학 불변식 |
| **표준 기계 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `bpf_sla_benchmark_report.json` 원시 재파싱 기반 사실 원장 (`facts.v1.json`) 요약 |
| **BPF 프로파일링 · SLA 보고서** | [`docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md`](docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) | BPF CPU 점유율, 잠금 메모리 `21.21 MiB`, `kretprobe nmissed=0`, `Open-Loop SLA` 성적표 |
| **실커널 · 하네스 감사** | [`docs/audit_and_verification/01_live_ebpf_vs_harness_audit.md`](docs/audit_and_verification/01_live_ebpf_vs_harness_audit.md) | 실커널 이벤트 vs 시뮬레이션 하네스 대조 및 검증 절차 |
| **커널 아키텍처 명세** | [`docs/kernel_architecture/`](docs/kernel_architecture/) | `sk_buff` 생명주기, 송수신 호출 그래프, `SoftIRQ` 문맥 경계, 스케줄러·락, RHEL 9 드롭 사유 |
| **검증기 · 보안 경계** | [`docs/ebpf_internals/01_verifier_rules_and_limits.md`](docs/ebpf_internals/01_verifier_rules_and_limits.md) | `320 B` 스택·경계 증명·유계 루프·`BTF`/`CO-RE` 검증기 규칙 및 안전 한계 |
| **릴리스 · 배포 워크플로** | [`.github/workflows/release.yml`](.github/workflows/release.yml) | 멀티 아키텍처 정적 바이너리 빌드, `SHA-256` 체크섬, `SLSA` Artifact Attestations |
| **3단계 학습 커리큘럼 (`01`~`09`)** | [`Stage 1 이론`](docs/learning/01_theory_ebpf_and_phantom_latency.md) · [`Stage 2 사용하기`](docs/learning/04_use_setup_doctor_and_offline.md) · [`Stage 3 제작하기`](docs/learning/07_build_kernel_bpf_probe_and_maps.md) | 유령 지연·64B ABI·포스트모템 → 4대 실제 런타임 추적·`100/100` 랩 → `.bpf.c`·`musl` 데몬·제어 평면 제작 |
| **통합 10권 마스터 아카이브** | [`docs/COMPLETE_LEARNING_REFERENCE.md`](docs/COMPLETE_LEARNING_REFERENCE.md) | Book I~X 전문 (UTM/커널 소스, POSIX CLI, ARM64 포스트모템, `FAIL-01~08`, 감사 기록) |
| **외부 원전 · 오픈소스 정본** | [`ref/README.md`](ref/README.md) | `116`건 공식 문서·커널 헤더·업스트림 오픈소스(`libbpf`, `bpftool`, `bcc` 등) 매니페스트 |

---

## 5. 적용 경계 및 라이선스

| 구분 | 대상 런타임 · 프로토콜 · 환경 | `v2.0.4` 상태 | 핵심 경계 |
| :--- | :--- | :---: | :--- |
| **정격 지원** | 1:1 OS 스레드 서버(C/C++/Rust, Java `Tomcat`/`OpenJDK 25` 플랫폼 스레드 풀), 순차 HTTP/1.1(Node.js `Keep-Alive` 포함·Python `WSGI`), 64슬롯 워커 풀 핸드오프 | **지원 · 실커널 검증** | Rocky Linux 9.8 단일 가상 머신에서 비모의 6단계 종단 간 게이트 + `100/100` 랩 통과 |
| **`M:N` 사용자 공간 다중화** | Go `goroutine (runtime.g)`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴 | **미지원 (`ADR-02 Proposed` 보류)** | 단일 `TID` 위 동시 요청 겹침 시 `active_ctx_map[tid]` 덮어쓰기(교차 오염) 발생 |
| **단일 소켓 다중 스트림 · `TLS`** | `HTTP/2` · `gRPC` 단일 TCP 소켓 다중 스트림 인터리빙, 라이브 커널 `TLS` 평문 복호화 | **미지원 (보류)** | `sock_req_map`은 `1 소켓 = 1 req_id`; 오프라인 `kray proto inspect http2`/`tls`만 지원 |
| **환경 · 커널 경계** | **Ubuntu (로컬 가상 머신 미보유)**, 바닐라 `Linux 5.8~6.10` (`rx_sk` 백포트 부재), 비특권 컨테이너, `macOS` 로컬 커널 적재 | **미검증 / 불가** | 실커널 전수 검증은 UTM **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8 aarch64`, `5.14.0-687.10.1.el9_8.0.1.aarch64`, `4 vCPU`, `4.5 GiB`) 1대 기준 |

- **단일 실측 가상 머신 기준**: 모든 실커널 실험·녹화·검증은 UTM 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8 aarch64`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`, `CONFIG_DEBUG_INFO_BTF=y`, `4 vCPU`, `4.5 GiB RAM`, Node.js `v24.22.1` · `OpenJDK 25.0.5 LTS` · Python `3.9.25` · `gcc 11.5.0`) 1대에서 수행했습니다. `-i <iface>` 지정 시 가상 NIC/`lo`는 `XDP_SKB`로 자동 폴백합니다.
- **macOS 제어 단말 경계**: `macOS` (`arm64` · `x86_64`, `Python 3.9+`)에서는 원격 `--host` 제어, `doctor --host`, 오프라인 `22`종 핵심(`30`종 카탈로그) 프로토콜 해부, `vhs` 녹화, HTML 대시보드 생성만 수행하며 로컬 커널 적재는 불가합니다.
- **프로토콜 · Uprobe · 메모리 한계**: 라이브 `kray-daemon`은 L7 페이로드를 복호화하지 않아 포트 `80`/`8080`만 휴리스틱 `HTTP`로 표기하며, `sock_req_map` 보존 시간은 `5초`입니다. L7 `Uprobe`는 네이티브 ELF 전용(`10,000/s` 초과 시 1초 자동 억제)이고, `layer_hist_map`은 32구간 `log2(µs)` 선형 보간 근사값, `req_exemplar_map`은 `8,192`엔트리(저메모리 `cgroup v2`에서는 `2,048`엔트리) 상한을 가집니다.
- **54훅 전수 벤치마크 꼬리 지연 주의 (`ABABAB`)**: 4 vCPU 가상 머신 루프백에서 54개 전 훅을 켜고 `1,000 RPS` 교차 측정 시 BPF CPU 점유율은 `2.209%`(`< 3%`)였으나 순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms`(`+104.78%`, `N=3 vs 3`)로 측정되었습니다. 운영에서는 `-L` 선택 계층 격리와 `--always-on` 모드를 권장합니다.
- **향후 과제 (미착수 · 보류)**: `DRAFT-4` 실운영 멀티티어 타겟 연동, [`ADR-02`](docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) `M:N` 사용자 공간 다중화, 단일 소켓 다중 스트림 · 라이브 `TLS`, `Ubuntu` (`Linux 6.11+` `Step 0`) 교차 검증 및 `sock_req_map` `5초 -> 60초` TTL 정책의 상세 기준은 [`docs/GUIDE.md`](docs/GUIDE.md)에 정리되어 있습니다.
- **라이선스**: 저장소 전체(커널 `eBPF` 프로그램 · C 정적 데몬 · Python 제어 평면 · 테스트 · 문서)는 [`GNU General Public License v2.0 (GPL-2.0-only)`](LICENSE) 단일 라이선스입니다.
