# [사용하기 04] 실행 환경 구성, 설치, 커널 진단 (kray doctor) 및 오프라인 프로토콜 해부

> **학습 단계**: **Stage 2 · 사용하기 (1/3장 · 전체 4/9장)** — 내 컴퓨터 실행 환경(Track A 리눅스 직접 vs Track B macOS 제어 + UTM 가상 머신 `ebpf-wire-to-code-tracer`)을 명확히 구분해 `kray`를 설치하고, 커널 준비 상태 진단(`doctor`), 오프라인 프로토콜 해부(`proto`), 프로덕션 실패 닫힘 가드레일(`EX_USAGE 64`)까지 위에서 아래로 그대로 따라 합니다.
>
> **이전 장**: [[이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템](03_theory_always_on_arm64_and_postmortems.md) · **다음 장**: [[사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)](05_use_live_runtimes_node_jvm_py_c.md)

---

## 0. 실행 환경 경계 먼저 확인하기

Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF) 바이트코드 적재와 커널 추적은 **리눅스 커널 전용**입니다. 맥북(macOS) 커널에는 리눅스 eBPF가 없으므로, 본 프로젝트는 아래 두 가지 실행 트랙으로 정확히 역할을 분리합니다.

| 트랙 | 계측 대상 런타임·커널 데몬 위치 | 제어 평면 위치 | 필수 커널·권한 요건 |
| :--- | :--- | :--- | :--- |
| **Track A (리눅스 직접)** | 로컬 리눅스 호스트 (`sudo kray ...` 직접 실행) | 로컬 리눅스 | 업스트림 `Linux 6.11+` 또는 RHEL/Rocky/Alma 9 (`5.14` 백포트, `CONFIG_DEBUG_INFO_BTF=y`), `root` 또는 `CAP_BPF + CAP_PERFMON + CAP_NET_ADMIN` *(주의: `rx_sk` 백포트 없는 바닐라 `5.8~6.10` 커널 및 비특권 컨테이너 내부 단독 적재 불가)* |
| **Track B (macOS 제어 + 원격 리눅스 가상 머신)** | 원격 UTM 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`, Node.js · 자바 가상 머신 `OpenJDK 25.0.5 LTS` · Python · `gcc` · `kray-daemon`) | macOS 호스트 (`kray --host ebpf-wire-to-code-tracer ...`, `vhs` 녹화, 오프라인 `kray proto`) | macOS → `ebpf-wire-to-code-tracer` 비밀번호 없는 `SSH` 접속 및 원격 `sudo` 권한 |

> **단일 실측 실행 환경 고정 원칙**: 본 학습 커리큘럼의 모든 실험, 명령줄 녹화(`VHS GIF`), 6단계 비모의 검증, 100대 랩 실행은 로컬 UTM 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`) 1대 안에서 직접 실행한 결과만 기준으로 삼습니다. 로컬에 Ubuntu 가상 머신이 없으므로 Ubuntu 및 기타 배포판 커널 동작은 본 실험 환경에서 **미검증(결과 제외)** 입니다.

---

## Step 1. `kray` 설치 및 버전·라이선스 확인

### [1-A] 원격 서명 릴리스 설치 (저장소 클론 없이 즉시 설치)
```bash
# Track B (macOS 제어 단말, 사용자 경로 ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4 --user
export PATH="$HOME/.local/bin:$PATH"

# Track A (리눅스 호스트에서 sudo kray 를 바로 쓰려면 --system 권장: /usr/local/bin)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sudo sh -s -- --version v2.0.4 --system
```
> **주의 (`sudo` 경로 함정)**: 리눅스에서 `--user`(`~/.local/bin`)로만 설치하면 `sudo`의 기본 `secure_path`에 `~/.local/bin`이 빠져 `sudo: kray: command not found`가 발생합니다. 리눅스에서 `sudo kray`를 쓰려면 `--system`(`/usr/local/bin`)으로 설치하거나 `sudo env "PATH=$PATH" kray ...`를 사용하세요.

### [1-B] 또는 클론한 저장소에서 로컬 설치
```bash
./install.sh --user           # macOS 제어 단말 (또는 리눅스: sudo ./install.sh --system)
export PATH="$HOME/.local/bin:$PATH"
```

### [확인] 버전 및 라이선스 출력 확인
```bash
kray --version
```
- **정상 기대 출력**:
  ```text
  kray 2.0.4 (eBPF Wire-to-Code Tracer)
  License: GPL-2.0-only (BPF kernel programs: GPL-2.0)
  Runtime: Python 3.9+ stdlib CLI + CO-RE eBPF Always-On Engine (24 BPF maps)
  ```

---

## Step 2. (Track B macOS 사용자) UTM Rocky Linux 9.8 가상 머신 `ebpf-wire-to-code-tracer` 연결 확인

이미 `ssh ebpf-wire-to-code-tracer 'uname -r'`가 비밀번호 없이 동작한다면 **Step 3**으로 건너뛰세요.

1. UTM(`Apple Virtualization.framework`)으로 `Rocky-9.8-aarch64-minimal.iso` 기반 가상 머신 **`ebpf-wire-to-code-tracer`** (`4 vCPU`, `4.5 GiB (4608 MB) RAM`, 공유 네트워크)를 생성합니다(전체 설치 절차는 [COMPLETE_LEARNING_REFERENCE.md Book II](../COMPLETE_LEARNING_REFERENCE.md) 참조).
2. macOS `~/.ssh/config`(또는 `~/.ssh/config.d/`)에 저장소 이름과 동일한 호스트명 **`ebpf-wire-to-code-tracer`** 를 등록한 뒤 원격 런타임 4종과 데몬을 점검합니다:
   ```bash
   ssh -o BatchMode=yes ebpf-wire-to-code-tracer \
     'uname -r && command -v kray kray-daemon node java javac python3 gcc curl'
   ```
   - **정상 기대 출력**: `5.14.0-687.10.1.el9_8.0.1.aarch64` 및 8개 바이너리 경로 출력.

---

## Step 3. 커널 사전 환경 진단 (`kray doctor`)

### Track A (리눅스 호스트 로컬 실행)
```bash
kray doctor
```

### Track B (macOS에서 원격 가상 머신 `ebpf-wire-to-code-tracer` 진단)
```bash
kray doctor --host ebpf-wire-to-code-tracer
```
- **정상 기대 출력**:
  ```text
  kray doctor v2.0.4 (remote-linux) -> ebpf-wire-to-code-tracer
    [OK] ssh_connect      ebpf-wire-to-code-tracer (5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64)
    [OK] kernel_btf       /sys/kernel/btf/vmlinux
    [OK] bpf_jit          bpf_jit_enable=1
    [OK] tracefs          /sys/kernel/tracing
    [OK] privileges       root or passwordless sudo
    [OK] kray_daemon      ~/.local/bin/kray-daemon
  Status: READY
  ```
- **기계 판독용 JSON 출력 확인** (`ready` 불리언 키와 `checks` 배열):
  ```bash
  kray doctor --host ebpf-wire-to-code-tracer --json | jq '{ready, checks: (.checks | length)}'
  ```
  - **정상 기대 출력**: `{"ready": true, "checks": 6}`.

---

## Step 4. 오프라인 `22`종 핵심(`30`종 카탈로그) 통신 프로토콜 와이어 해부 (`kray proto`)

리눅스 커널이나 `sudo` 권한 없이 macOS와 리눅스 어디서나 즉시 실행됩니다 *(주의: 아래 `http2`·`tls` 해부는 오프라인 와이어 바이트 분석 전용이며, 라이브 커널 `kray-daemon`의 HTTP/2 단일 소켓 다중 스트림 분리 및 TLS 평문 복호화는 `v2.0.4` 미지원 범위입니다)*.

```bash
# 1) 핵심 22종 프로토콜 목록을 표준 JSON 파이프로 조회
kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}'

# 2) RFC 9113 HTTP/2 9바이트 이진 프레임 헤더 + gRPC 페이로드 해부 (오프라인 전용)
kray proto inspect http2

# 3) RFC 8446 TLS 1.3 ClientHello 레코드 해부 (오프라인 전용)
kray proto inspect tls

# 4) 22종 전체 디섹터 자가 검증
kray proto test
```
- **정상 기대 출력**:
  - `kray proto list --json`에서 `"tool": "kray"`, `"verdict": "PASS"`, `"total": 22`.
  - `kray proto test` 마지막 줄에 `Summary: 22/22 PASSED (100% VERIFIED)`.

---

## Step 5. 프로덕션 실패 닫힘(Fail-Closed) 가드레일 확인 (`EX_USAGE 64`)

프로덕션 `kray trace` 모드에 랩/데모 전용 옵션(`--proto`, `-u/--url`, `--no-autostart`)을 전달하면 조용히 무시하지 않고 POSIX `EX_USAGE (64)`로 즉시 차단합니다([`_reject_demo_only_flags_in_production`](../../kray/cli/kray_trace.py#L195)).

```bash
kray trace -p 8080 --proto tcp; printf 'exit_code=%s\n' "$?"
```
- **정상 기대 출력**: `Error: Option '--proto tcp' is not supported by kray-daemon in direct trace mode...` 및 `exit_code=64`.

준비가 끝났습니다. 이제 [[사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)](05_use_live_runtimes_node_jvm_py_c.md)으로 넘어가 실제 서버 4종을 직접 띄우고 커널 지연을 실측합니다.
