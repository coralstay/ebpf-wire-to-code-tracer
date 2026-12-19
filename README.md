<div align="center">

# ebpf-wire-to-code-tracer (`kray`)

**네트워크 카드 수신(`L2 XDP`)부터 커널 스택(`L3~L6`) · 유저 함수(`L7 Uprobe`) · 송신(`Egress`)까지 단일 `req_id`로 나노초 지연을 실측하는 커널 관측 도구**

`L2~L7 Wire-to-Code` · `CO-RE eBPF` · `Always-On Histogram` · `Static musl Binary`

[![릴리즈](./badges/release.svg)](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.3)
[![실행 환경](./badges/runtime.svg)](#지원-환경-및-한계)
[![커널 계측](./badges/kernel.svg)](#동작-흐름)
[![라이선스](./badges/license.svg)](#라이선스)

**Live Showcase & Renewed Learning Hub (GitHub Pages)**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/)

</div>

---

> **인터랙티브 쇼케이스 및 3단계 학습 허브**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) 에서 **실행 환경 명시**, 실제 Rocky Linux 9.8 가상 머신(`ebpf-wire-to-code-tracer`)과 실제 **Node.js · 자바 가상 머신(`OpenJDK 25`) · Python · 네이티브 C** 서버로 녹화한 터미널 화면(`VHS GIF` 8종), `100/100` 전수 검증 증빙, `L2~L7` 아키텍처 도식, `이론 → 사용하기 → 제작하기` 9장 커리큘럼을 바로 탐색할 수 있습니다.
>
> **최신 서명 릴리스 (`v2.0.3`)**: Linux(`amd64` · `arm64`)와 `macOS`에서 컴파일러 없이 즉시 설치할 수 있으며, `SHA-256` 체크섬 검증과 [`SLSA`](https://slsa.dev/) 기반 [GitHub Artifact Attestations](https://docs.github.com/en/actions) 빌드 증명을 제공합니다. ([Releases `v2.0.3`](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.3))
>
> **워크스페이스 역할 ([coralstay](https://github.com/coralstay))**: 애플리케이션 로그와 성능 모니터링(Application Performance Monitoring)이 놓치는 리눅스 커널 내부 지연(*“클라이언트 100ms vs 서버 로그 2ms”*)을 `L2`~`L7`·`Egress` 전 구간에서 나노초 단위로 실측해 원인을 규명합니다.

- **전 계층 단일 `req_id` 추적**: `54개 BPF 프로그램(6 마이크로 모듈)`과 `24개 BPF 맵`으로 NIC 수신(`XDP`, `-i <iface>` 지정 시), IP/TCP(`kfree_skb` 드롭 사유·재전송), 소켓 큐 체류(`sk_rcvbuf dwell_ns`), `futex`/스케줄러 런큐(`sched_switch`), 유저 처리 구간(`recv→send` 애플리케이션 지연 및 `-b -s` 지정 시 네이티브 `Uprobe` `On-CPU`/`Off-CPU` 분리)을 하나의 64비트 `req_id`로 연결합니다.
- **Always-On 커널 내 히스토그램**: 정상 빠른 요청은 커널 내부 7계층 × 32버킷 `log2(us)` 히스토그램으로 집계해 링버퍼 전송량을 **94~98% 억제**하고, 임계치 초과·드롭·재전송·`RST` 꼬리 이상(`Tail Exemplar`)만 인그레스 원인 구간 역추적(Backfill)과 함께 사용자 공간으로 올립니다.
- **이원화 경량 아키텍처**: `Alpine 3.21` 기반 `musl -static` 정적 C 데몬(`kray-daemon`, `~1.9 MiB`, 공유 라이브러리 의존성 `0`개)과 외부 패키지 `0`개 `Python 3.9+` 제어 평면(`kray`/`krayctl`)으로 분리되어, 대상 리눅스 서버에 `clang`/`gcc`/`libbpf-devel` 없이 바로 실행됩니다.
- **ARM64 · 프로덕션 안전성 하드닝**: 단일 실측 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8 aarch64`, `5.14.0-687.10.1.el9_8.0.1.aarch64`)에서 비모의 6단계 실사용(Node.js `v24.22.1` · 자바 가상 머신 `OpenJDK 25.0.5 LTS` · Python `3.9.25` · 네이티브 C) 및 100/100 랩 전수 검증을 수행했습니다. `AArch64` `__ATOMIC_ACQUIRE`(`dmb ishld`), `.eh_frame` 안전 `Uprobe`, `cgroup v2` 자동 축소, `8대 실패 조건(FAIL-01~08)` `160/160 PASS`를 통과했습니다. (Ubuntu 등 타 배포판 가상 머신은 로컬에 없으므로 본 실험 결과에서 제외·미검증)

---

## 동작 흐름

```mermaid
flowchart LR
    L2["L2 XDP / NIC<br/>VLAN 언래핑 · req_id 채번"] --> L34["L3–L4 IP / TCP<br/>kfree_skb 드롭 · 재전송"]
    L34 --> L5["L4.5–L5 소켓·시스콜<br/>sk_rcvbuf 체류 · 페이지 폴트 · 블록 I/O"]
    L5 --> L6["L6 스케줄러·락<br/>64-슬롯 핸드오프 · futex · runqlat"]
    L6 --> L7["L7 유저 함수<br/>16-슬롯 Shadow Stack · On/Off-CPU 분리"]
    L7 --> EG["Egress 송신<br/>tcp_sendmsg → net_dev_xmit"]
    EG -.->|"Always-On log2 히스토그램 (94~98% 억제)<br/>+ Tail Exemplar (BPF Ring Buffer)"| CLI["kray-daemon (musl static)<br/>→ kray CLI · JSONL · HTML 대시보드"]
```

---

## 빠른 설치 및 실행

```bash
# 1) 불변 서명 태그 고정 원격 설치 (SHA-256 검증 + musl 정적 바이너리)
#    macOS 제어 단말: --user (~/.local/bin) | Linux에서 sudo kray 사용 시: sudo ... --system (/usr/local/bin)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.3/install.sh | sh -s -- --version v2.0.3

# 2) 사전 환경 진단 (BTF · BPF JIT · tracefs · 권한 · kray-daemon)
kray doctor                                     # Linux 호스트 직접 점검
kray doctor --host ebpf-wire-to-code-tracer     # macOS에서 원격 가상 머신 점검

# 3) 오프라인 22종 핵심(30종 카탈로그) 프로토콜 해부 (macOS · Linux 권한 불필요)
kray proto inspect http2
kray proto test

# 4) 프로덕션 상시 관측 (기본 tracepoint-only; L2 XDP는 -i <iface>, 네이티브 L7 Uprobe는 -b -s 추가)
#    ※ 서버 기동→추적→요청→정리까지 완결 실습은 docs/learning/04~06 참조
sudo kray trace --always-on -p 18201 -m 10000 -d 4
kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4

# 5) 비모의(Non-Mock) 실사용 6단계 E2E 검증 게이트 (Node.js · OpenJDK 25 자바 가상 머신 · Python · Native C)
python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer

# 6) 100대 단일 가상 머신 랩 전수 실커널 검증 (100/100 PASS)
kray --host ebpf-wire-to-code-tracer verify all-100 --live
```

---

## 지원 환경 및 한계

| 대상 환경 | 실측 커널 · 배포판 | 검증 상태 및 경계 |
| :--- | :--- | :--- |
| **단일 실측 리눅스 가상 머신 (`aarch64`)** | **`ebpf-wire-to-code-tracer`** (UTM `Rocky Linux 9.8`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`, `CONFIG_DEBUG_INFO_BTF=y`, `4 vCPU`)<br>설치·실측 런타임: Node.js `v24.22.1`, OpenJDK `25.0.5 LTS`, Python `3.9.25`, `gcc 11.5.0` | **모든 실험·녹화·검증의 유일한 기준 환경**: 비모의 6단계 실사용 E2E + 100/100 랩 + 7/7 셀프테스트 + 8종 `VHS GIF` 녹화 전량 이 가상 머신 내부에서 직접 실행. `-i <iface>` 지정 시 가상 NIC/`lo`는 `XDP_SKB`(Generic) 자동 폴백 |
| **macOS 제어·녹화 단말 (`arm64` · `x86_64`)** | `Python 3.9+` (`darwin-universal`) | 원격 `--host ebpf-wire-to-code-tracer` SSH 제어, `doctor --host`, 22종 핵심(30종 카탈로그) 오프라인 프로토콜 해부, `vhs` 녹화, HTML 대시보드 생성 (macOS 로컬 커널 적재 불가) |
| **미검증 환경 및 명시적 보류 (`Limit`)** | **Ubuntu (로컬 VM 미보유 · 미검증)** / 바닐라 `Linux 5.8~6.10` / 비특권 컨테이너 / **`M:N` 사용자 공간 다중화(보류)** | 로컬에 Ubuntu 가상 머신이 없어 Ubuntu 실커널 동작은 본 실험에서 **미검증(결과 제외)** · `kfree_skb rx_sk` 백포트 없는 바닐라 `5.8~6.10` 커널 적재 불가 · 호스트 또는 특권 사이드카 필요 · `-b -s` 미지정 시 `L7 App Processing Gap` 집계 · **`M:N` 사용자 공간 코루틴(Go `runtime.g`, Tokio, 자바 Virtual Thread) 내부 전환 및 HTTP/2 단일 소켓 다중 스트림 인터리빙 추적은 미구현·보류 상태(`ADR-02 Proposed`, 현행 1:1 OS 스레드 모델만 지원)** |

---

## 문서 및 저장소 구조

상세 eBPF 3단계 학습 커리큘럼(`이론 → 사용하기 → 제작하기`), 실커널 터미널 녹화 쇼케이스, 커널 아키텍처 명세, ARM64 포스트모템 및 10권 마스터 아카이브는 [GitHub Pages 쇼케이스](https://coralstay.github.io/ebpf-wire-to-code-tracer/), [`docs/`](docs/README.md), [`ref/`](ref/README.md)에 체계적으로 정리되어 있습니다.

| 문서 · 디렉터리 | 바로가기 | 포함된 내용 |
| :--- | :--- | :--- |
| **GitHub Pages 인터랙티브 쇼케이스** | [`coralstay.github.io/ebpf-wire-to-code-tracer`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) | 최상단 실행 환경 명시, 실커널 `VHS GIF` 8종(`tapes/*.tape`), `100/100` 전수 검증 증빙, `L2~L7` 도식, 3단계 웹 학습 뷰어 (`scripts/build_site.py`) |
| **Stage 1 · 이론 (`01`~`03`장)** | [`docs/learning/01..03`](docs/learning/01_theory_ebpf_and_phantom_latency.md) | 유령 지연·eBPF 7대 원리·`M:N` 보류 경계·L2~L7 64B ABI·Always-On SLA·Verifier/ARM64·실커널 8대 포스트모템 |
| **Stage 2 · 사용하기 (`04`~`06`장)** | [`docs/learning/04..06`](docs/learning/04_use_setup_doctor_and_offline.md) | 실행 환경 구성·`doctor`·오프라인 해부·**4대 실제 런타임(Node.js · `OpenJDK 25` · C · Python)** 추적·100/100 랩·6단계 E2E |
| **Stage 3 · 제작하기 (`07`~`09`장)** | [`docs/learning/07..09`](docs/learning/07_build_kernel_bpf_probe_and_maps.md) | 커널 `.bpf.c` 프로브/맵 설계·`musl -static` C 데몬 및 ARM64 안전 Uprobe 제작·무의존 Python 제어 평면과 4중 검증 게이트 |
| **전체 문서 카탈로그** | [`docs/README.md`](docs/README.md) | 리뉴얼 커리큘럼 + 5대 엔지니어링 명세 기둥(프로토콜·커널·Verifier·ABI·SLA 벤치마크) + 실험 아카이브 |
| **통합 10권 학습·명세 아카이브** | [`docs/COMPLETE_LEARNING_REFERENCE.md`](docs/COMPLETE_LEARNING_REFERENCE.md) | 최신 동기화 Book I + Book II~X 전문(UTM/커널 소스, TLPI/POSIX CLI, ARM64 포스트모템, `FAIL-01~08`, 감사 기록) |
| **외부 원전 · 오픈소스 정본 허브** | [`ref/README.md`](ref/README.md) | `116`건 공식 문서·커널 헤더·포스트모템·업스트림 OSS(`libbpf`, `bpftool`, `bcc` 등) 매니페스트 |
| **커널 · 데몬 · 제어 평면 코드** | [`progs/`](progs/) · [`daemon/`](daemon/) · [`kray/`](kray/) | `54`개 BPF 프로그램(`6`모듈)·`24`개 맵 · `musl` 정적 C 데몬 · 무의존 Python 제어 평면 · `tests/` · `tapes/` · `scripts/` |

---

## 라이선스

저장소 전체(커널 eBPF 프로그램 · C 정적 데몬 · Python 제어 평면 · 테스트 · 문서)는 [`GNU General Public License v2.0 (GPL-2.0-only)`](LICENSE) 단일 라이선스입니다.
