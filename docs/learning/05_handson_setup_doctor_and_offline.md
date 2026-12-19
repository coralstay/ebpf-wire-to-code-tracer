# [따라치기 05] 환경 준비, 설치, 커널 진단(`doctor`) 및 오프라인 프로토콜 해부

> **파트 구분**: **Part 2 · 따라치기 실습 (1/2장)** — 내 컴퓨터 환경(Track A 리눅스 직접 vs Track B macOS + 원격 리눅스 가상머신)을 선택해 `kray`를 설치하고, 커널 준비 상태 진단(`doctor`), 오프라인 프로토콜 해부(`proto`), 프로덕션 실패 닫힘 가드레일(`EX_USAGE 64`)까지 **막힘 없이 위에서 아래로 순서대로** 따라 합니다.
>
> **이전 장**: [[이론 04] Verifier · ARM64 · 포스트모템](04_theory_verifier_arm64_and_postmortems.md) · **다음 장**: [[따라치기 06] 비모의 실커널 3대 추적 실습 및 100대 랩](06_handson_live_kernel_and_labs.md)

---

## 0. 먼저 내 실행 트랙을 고르세요

eBPF 바이트코드 적재는 리눅스 커널 전용입니다. 아래 두 트랙 중 본인 환경에 맞는 쪽을 선택해 끝까지 일관되게 따라 하세요.

| 트랙 | 본인 환경 | 커널 계측 실행 방식 | 사전 준비물 |
| :--- | :--- | :--- | :--- |
| **Track A (리눅스 직접)** | 업스트림 `Linux 6.11+` 또는 RHEL/Rocky/Alma 9 (`5.14` 백포트) 리눅스 머신 | 로컬에서 `sudo kray ...` 직접 실행 | `sudo` (또는 `CAP_BPF`+`CAP_PERFMON`+`CAP_NET_ADMIN`), `Python 3.9+`, `curl`, `jq` |
| **Track B (macOS 원격)** | macOS (Apple Silicon / Intel) + 원격 리눅스 서버 또는 로컬 UTM Rocky Linux 9.8 VM(`ebpf-vm`) | macOS에서 `kray --host ebpf-vm ...` 실행 | `Python 3.9+`, `jq`, SSH 접속 가능한 리눅스 호스트(`ebpf-vm`) |

---

## Step 1. `kray` 설치 및 버전·라이선스 확인 (Track A · B 공통)

### [1-A] 바이너리 원격 설치 (소스 저장소 없이 즉시 설치)
```bash
# 서명 태그 v2.0.3 고정 설치 (SHA-256 검증 + Linux musl 정적 kray-daemon 포함)
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.3/install.sh | sh -s -- --version v2.0.3
export PATH="$HOME/.local/bin:$PATH"
```

### [1-B] 또는 클론한 저장소에서 로컬 설치 (저장소 작업자)
```bash
./install.sh --user
export PATH="$HOME/.local/bin:$PATH"
```

### [확인] 버전 및 라이선스 출력 확인
```bash
kray --version
```
- **정상 기대 출력**:
  ```text
  kray 2.0.3 (eBPF Wire-to-Code Tracer)
  License: GPL-2.0-only (BPF kernel programs: GPL-2.0)
  Runtime: Python 3.9+ stdlib CLI + CO-RE eBPF Always-On Engine (24 BPF maps)
  ```
- **막혔을 때**: `command not found: kray`가 나오면 `export PATH="$HOME/.local/bin:$PATH"`를 현재 셸에 적용한 뒤 다시 실행하세요.

---

## Step 2. (Track B macOS 사용자만) UTM Rocky Linux 9.8 가상머신(`ebpf-vm`) 연결 준비

이미 `ssh ebpf-vm 'uname -r'`가 비밀번호 없이 동작한다면 **Step 3**으로 바로 건너뛰세요.

1. **UTM 및 Rocky Linux 9.8 설치 요약** (전체 세부 절차는 [COMPLETE_LEARNING_REFERENCE.md Book II](../COMPLETE_LEARNING_REFERENCE.md) 참조):
   - macOS에 UTM(`Apple Virtualization.framework`) 설치 후 `Rocky-9.8-aarch64-minimal.iso`로 가상머신(`4 vCPU`, `4 GiB RAM`, 공유 네트워크)을 생성합니다.
   - 가상머신 내부에서 `sudo` 비밀번호 생략(실습 전용) 및 `kray` + `kray-daemon` 설치를 완료합니다.
2. **macOS `~/.ssh/config`에 호스트 별칭 `ebpf-vm` 등록 후 연결 확인**:
   ```bash
   ssh -o BatchMode=yes ebpf-vm 'uname -r && command -v kray kray-daemon node python3 gcc curl'
   ```
   - **정상 기대 출력**: `5.14.0-687.10.1.el9_8.0.1.aarch64` 및 6개 바이너리 경로가 오류 없이 출력됩니다.

---

## Step 3. 커널 사전 환경 진단 (`kray doctor`)

### Track A (리눅스 호스트에서 실행)
```bash
kray doctor
```

### Track B (macOS에서 원격 리눅스 `ebpf-vm` 진단)
```bash
kray doctor --host ebpf-vm
```

- **정상 기대 출력 (Track B 기준)**:
  ```text
  kray doctor v2.0.3 (remote-linux) -> ebpf-vm
    [OK] ssh_connect      ebpf-vm (5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64)
    [OK] kernel_btf       /sys/kernel/btf/vmlinux
    [OK] bpf_jit          bpf_jit_enable=1
    [OK] tracefs          /sys/kernel/tracing
    [OK] privileges       root or passwordless sudo
    [OK] kray_daemon      ~/.local/bin/kray-daemon
  Status: READY
  ```
- **기계 판독용 JSON 출력 확인**:
  ```bash
  kray doctor --host ebpf-vm --json | jq '{status, checks: (.checks | length)}'
  ```
- **막혔을 때**:
  - `kernel_btf`가 `FAIL`이면 `CONFIG_DEBUG_INFO_BTF=y` 커널이 아닙니다(`Linux 6.11+` 또는 RHEL/Rocky 9 필요).
  - `kray_daemon`이 `FAIL`이면 대상 리눅스 서버에 Step 1의 `install.sh`를 실행하거나 `--daemon /경로/kray-daemon`을 지정하세요.

---

## Step 4. 오프라인 `22`종 핵심(`30`종 카탈로그) 통신 프로토콜 해부 (`kray proto`)

이 단계는 리눅스 커널이나 `sudo` 권한이 전혀 필요 없으므로 macOS와 리눅스 어디서나 즉시 실행됩니다.

```bash
# 1) 핵심 22종 프로토콜 목록을 표준 JSON 파이프로 조회
kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}'

# 2) RFC 9113 HTTP/2 9바이트 이진 프레임 헤더 + gRPC 페이로드 16진수 해부
kray proto inspect http2

# 3) RFC 8446 TLS 1.3 ClientHello 레코드 해부
kray proto inspect tls

# 4) 22종 전체 디섹터 자가 검증 실행
kray proto test
```

- **정상 기대 출력 판정**:
  - `kray proto list --json`에서 `"verdict": "PASS"`, `"total": 22`.
  - `kray proto inspect http2`에서 `Connection Preface : PRI * HTTP/2.0`, `Frame Type : HEADERS (0x01)`, `gRPC DATA Frame` 출력.
  - `kray proto test` 마지막 줄에 `Summary: 22/22 PASSED (100% VERIFIED)`.

---

## Step 5. 프로덕션 실패 닫힘(Fail-Closed) 계약 확인 (`EX_USAGE 64`)

프로덕션 `kray trace` 모드에 랩/데모 전용 옵션(`--proto`, `-u/--url`, `--no-autostart`)을 잘못 전달하면 조용히 무시하지 않고 POSIX `EX_USAGE (64)`로 즉시 차단하는지 확인합니다([`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195)).

```bash
kray trace -p 8080 --proto tcp; printf 'exit_code=%s\n' "$?"
```

- **정상 기대 출력**:
  ```text
  Error: Option '--proto tcp' is not supported by kray-daemon in direct trace mode. Pass '--demo' for the built-in lab workflow, or filter protocols via 'kray agent --proto ...'.
  exit_code=64
  ```

여기까지 모두 `READY` / `PASS` / `exit_code=64`를 확인했다면 준비가 끝났습니다. 이제 [[따라치기 06] 비모의 실커널 3대 추적 실습 및 100대 랩](06_handson_live_kernel_and_labs.md)으로 넘어가 실제 Node.js · 네이티브 C · Python 서버를 띄우고 커널 텔레메트리를 실측합니다.
