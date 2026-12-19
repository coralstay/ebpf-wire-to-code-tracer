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

> **인터랙티브 쇼케이스 및 리뉴얼 학습 허브**: [`https://coralstay.github.io/ebpf-wire-to-code-tracer/`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) 에서 모의 서버 없이 실제 Rocky Linux 9.8 커널과 Node.js · Python · 네이티브 C 서버로 녹화한 실행 화면(`VHS GIF` 6종), `L2~L7` 아키텍처 도식, `22`종 핵심(`30`종 카탈로그) 프로토콜 · `100`대 랩 탐색기, 코드와 100% 동기화된 리뉴얼 학습 커리큘럼 6장을 바로 탐색할 수 있습니다.
>
> **최신 서명 릴리스 (`v2.0.3`)**: Linux(`amd64` · `arm64`)와 `macOS`에서 컴파일러 없이 즉시 설치할 수 있으며, `SHA-256` 체크섬 검증과 [`SLSA`](https://slsa.dev/) 기반 [GitHub Artifact Attestations](https://docs.github.com/en/actions) 빌드 증명을 제공합니다. ([Releases `v2.0.3`](https://github.com/coralstay/ebpf-wire-to-code-tracer/releases/tag/v2.0.3))
>
> **워크스페이스 역할 ([coralstay](https://github.com/coralstay))**: 애플리케이션 로그와 APM이 놓치는 리눅스 커널 내부 지연(*“클라이언트 100ms vs 서버 로그 2ms”*)을 `L2`~`L7`·`Egress` 전 구간에서 나노초 단위로 실측해 원인을 규명합니다.

- **전 계층 단일 `req_id` 추적**: `54개 BPF 프로그램(6 마이크로 모듈)`과 `24개 BPF 맵`으로 NIC 수신(`XDP`, `-i <iface>` 지정 시), IP/TCP(`kfree_skb` 드롭 사유·재전송), 소켓 큐 체류(`sk_rcvbuf dwell_ns`), `futex`/스케줄러 런큐(`sched_switch`), 유저 처리 구간(`recv→send` 애플리케이션 지연 및 `-b -s` 지정 시 네이티브 `Uprobe` `On-CPU`/`Off-CPU` 분리)을 하나의 64비트 `req_id`로 연결합니다.
- **Always-On 커널 내 히스토그램**: 정상 빠른 요청은 커널 내부 7계층 × 32버킷 `log2(us)` 히스토그램으로 집계해 링버퍼 전송량을 **94~98% 억제**하고, 임계치 초과·드롭·재전송·`RST` 꼬리 이상(`Tail Exemplar`)만 인그레스 원인 구간 역추적(Backfill)과 함께 사용자 공간으로 올립니다.
- **이원화 경량 아키텍처**: `Alpine 3.21` 기반 `musl -static` 정적 C 데몬(`kray-daemon`, `~1.9 MiB`, 공유 라이브러리 의존성 `0`개)과 외부 패키지 `0`개 `Python 3.9+` 제어 평면(`kray`/`krayctl`)으로 분리되어, 대상 리눅스 서버에 `clang`/`gcc`/`libbpf-devel` 없이 바로 실행됩니다.
- **ARM64 · 프로덕션 안전성 하드닝**: `Rocky Linux 9.8 aarch64`(`5.14` 백포트)와 `Ubuntu 24.04`(`Linux 7.0`) 실커널 검증, `AArch64` 약한 메모리 순서(`__ATOMIC_ACQUIRE`/`dmb ishld`) 및 `.eh_frame` 언와인드 안전 `Uprobe`, `cgroup v2` 메모리 자동 축소, `8대 실패 조건(FAIL-01~08)` `160/160 PASS`를 통과했습니다.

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
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.3/install.sh | sh -s -- --version v2.0.3

# 2) 사전 환경 진단 (BTF · BPF JIT · tracefs · 권한 · kray-daemon)
kray doctor                         # Linux 호스트 직접 점검
kray doctor --host ebpf-vm          # macOS에서 원격 Linux 가상머신/서버 점검

# 3) 오프라인 22종 핵심(30종 카탈로그) 프로토콜 해부 (macOS · Linux 권한 불필요)
kray proto inspect http2
kray proto test

# 4) 프로덕션 상시 관측 (기본 tracepoint-only; L2 XDP는 -i <iface>, 네이티브 L7 Uprobe는 -b -s 추가)
#    ※ 서버 기동→추적→요청→정리까지 그대로 따라 치는 완결 실습은 docs/learning/05~06 참조
sudo kray trace --always-on -p 18201 -m 10000 -d 4
kray --host ebpf-vm trace --always-on -p 18201 -m 10000 -d 4

# 5) 비모의(Non-Mock) 실사용 5단계 E2E 검증 게이트 (Node.js · Python · Native C + VHS 녹화)
python3 scripts/verify_real_usage_e2e.py --host ebpf-vm
```

---

## 지원 환경 및 한계

| 대상 환경 | 실측 커널 · 배포판 | 검증 상태 및 경계 |
| :--- | :--- | :--- |
| **Linux `x86_64` · `aarch64`** | 업스트림 `Linux 6.11+` 또는 RHEL/Rocky/Alma 9 (`5.14` 백포트, `CONFIG_DEBUG_INFO_BTF=y`)<br>실커널 검증: `Rocky 9.8 (5.14 백포트)`, `Ubuntu 24.04 (Linux 7.0)`<br>배포판 컨테이너 설치 검증: `Alpine 3.21`, `Debian 12`, `Rocky 9` (호스트 커널 공유) | CI 실커널 5단계 게이트 + 3대 배포판 설치/변조 차단 통과. `-i <iface>` 지정 시 가상 NIC/`lo`는 `XDP_SKB`(Generic) 자동 폴백 |
| **macOS `arm64` · `x86_64`** | `Python 3.9+` (`darwin-universal`) | 원격 `--host` SSH 제어, `doctor --host`, 22종 핵심(30종 카탈로그) 프로토콜 해부, HTML 대시보드 생성 (커널 적재는 Linux 전용) |
| **명시적 한계 (`Limit`)** | `rx_sk` 백포트 없는 바닐라 `Linux 5.8~6.10` / 컨테이너 비특권 환경 / 유저스페이스 코루틴 | `kfree_skb` `rx_sk` 미지원 커널 적재 불가 · 호스트 또는 특권 사이드카 필요 · `-b -s` 미지정 시 앱 내부 함수 대신 `recv→send` 처리 구간으로 집계 · 단일 스레드 코루틴 내부 전환은 런타임 Uprobe 추가 필요 |

---

## 문서 및 저장소 구조

상세 eBPF 학습 커리큘럼, 실커널 터미널 녹화 쇼케이스, 커널 아키텍처 명세, ARM64 포스트모템 및 10권 마스터 아카이브는 [GitHub Pages 쇼케이스](https://coralstay.github.io/ebpf-wire-to-code-tracer/), [`docs/`](docs/README.md), [`ref/`](ref/README.md)에 체계적으로 정리되어 있습니다.

| 문서 · 디렉터리 | 바로가기 | 포함된 내용 |
| :--- | :--- | :--- |
| **GitHub Pages 인터랙티브 쇼케이스** | [`coralstay.github.io/ebpf-wire-to-code-tracer`](https://coralstay.github.io/ebpf-wire-to-code-tracer/) | 실커널 `VHS GIF` 6종(`tapes/*.tape`), `L2~L7` 도식, 프로토콜·100대 랩 탐색기, 웹 학습 문서 뷰어 (`scripts/build_site.py` 빌드·보안 검증) |
| **이론적 토대 커리큘럼 (01~04장)** | [`docs/learning/01..04`](docs/learning/01_theory_why_and_ebpf_primitives.md) | 유령 지연·eBPF 7대 원리·L2~L7 64B ABI·Always-On SLA·Verifier/ARM64·실커널 8대 결함 포스트모템 |
| **복사-실행 따라치기 실습 (05~06장)** | [`docs/learning/05..06`](docs/learning/05_handson_setup_doctor_and_offline.md) | Track A(리눅스)/Track B(macOS 원격) 설치·진단·오프라인 해부·비모의 3대 실커널 실습·100대 랩 |
| **전체 문서 카탈로그** | [`docs/README.md`](docs/README.md) | 리뉴얼 커리큘럼 + 5대 엔지니어링 명세 기둥(프로토콜·커널·Verifier·ABI·SLA 벤치마크) + 실험 아카이브 |
| **통합 10권 학습·명세 아카이브** | [`docs/COMPLETE_LEARNING_REFERENCE.md`](docs/COMPLETE_LEARNING_REFERENCE.md) | 최신 동기화 Book I + Book II~X 전문(UTM/커널 소스, TLPI/POSIX CLI, ARM64 포스트모템, `FAIL-01~08`, 감사 기록) |
| **외부 원전 · 오픈소스 정본 허브** | [`ref/README.md`](ref/README.md) | `116`건 공식 문서·커널 헤더·포스트모템·업스트림 OSS(`libbpf`, `bpftool`, `bcc` 등) 매니페스트 |
| **커널 · 데몬 · 제어 평면 코드** | [`progs/`](progs/) · [`daemon/`](daemon/) · [`kray/`](kray/) | `54`개 BPF 프로그램(`6`모듈)·`24`개 맵 · `musl` 정적 C 데몬 · 무의존 Python 제어 평면 · `tests/` · `tapes/` · `scripts/` |

---

## 라이선스

저장소 전체(커널 eBPF 프로그램 · C 정적 데몬 · Python 제어 평면 · 테스트 · 문서)는 [`GNU General Public License v2.0 (GPL-2.0-only)`](LICENSE) 단일 라이선스입니다.
