# [사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부

> 학습 단계: Stage 2 · 사용하기 (1/3장 · 전체 4/9장) — 내 컴퓨터 환경(Track A 리눅스 직접 실행 vs Track B macOS 원격 제어)을 명확히 나누고, GNU C Library (glibc) 기반 빌드·설치, 커널 진단(kray doctor), 오프라인 30종 프로토콜 해부기(kray proto) 구조와 실행 방법을 순서대로 실습합니다.

**이전 장**: [[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md) · **다음 장**: [[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)](05_use_live_runtimes_node_jvm_py_c.md)

---

## 1. 실행 환경 구분 (Track A vs Track B)

확장 버클리 패킷 필터 프로그램은 리눅스 커널 전용입니다. 작업 환경에 따라 경로가 갈립니다.

| 경로 | 실행 환경 | 할 수 있는 작업 |
| :--- | :--- | :--- |
| **Track A · 리눅스 직접 실행** | `Rocky Linux 9.5–9.8` (`5.14` 백포트, `glibc 2.34`, `CONFIG_DEBUG_INFO_BTF=y`) 또는 BTF 지원 리눅스 호스트 | 커널 `.bpf.c` 컴파일, `kray-daemon` `glibc` 빌드·실행, `test_progs`, 모든 실커널 추적 |
| **Track B · macOS 제어 단말** | `macOS` (`arm64` · `x86_64`, `Python 3.9+`) + 원격 리눅스 가상 머신(`--host ebpf-wire-to-code-tracer`) | 오프라인 30종 프로토콜 해부, 사용자 공간 C 시뮬레이터 단위 테스트, 원격 SSH 실시간 추적 |

---

## 2. Track A 리눅스 호스트 필수 패키지 설치 (맨바닥 기준)

`Rocky Linux 9.8` 기준 로컬 빌드와 4대 런타임 실습에 필요한 전체 패키지입니다.

```bash
sudo dnf install -y dnf-plugins-core
sudo dnf config-manager --set-enabled crb
sudo dnf install -y \
  clang llvm gcc gcc-c++ make binutils bpftool \
  elfutils-libelf-devel libbpf-devel zlib-devel \
  python3 iproute jq curl
# bpffs 마운트 확인
mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
test -r /sys/kernel/btf/vmlinux && echo "BTF READY"
```

---

## 3. 설치 및 `glibc` 데몬 빌드 확인

### 방법 1: 저장소 클론 후 로컬 `glibc` 빌드·설치 (따라치기 학습 권장)

```bash
# 리눅스 호스트 (Track A): 커널 BPF 오브젝트 + 스켈레톤 + glibc kray-daemon 빌드
make clean
make all
./tracer_daemon --version
readelf -d ./tracer_daemon | grep NEEDED
./install.sh --user
export PATH="$HOME/.local/bin:$PATH"

# macOS 호스트 (Track B): 제어 평면 CLI 및 로컬 C 시뮬레이터 빌드
make sim-lib mock-binaries
./install.sh --user --no-daemon
export PATH="$HOME/.local/bin:$PATH"
```

`readelf -d ./tracer_daemon` 출력에 `libc.so.6`가 보이고 `musl`이 없어야 정상입니다. 릴리스 산출물과 동일한 `glibc` 하드닝 게이트를 로컬에서 확인할 수도 있습니다.

```bash
python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs
```

### 방법 2: 서명된 릴리스 태그 고정 설치

```bash
curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4
kray --version
```

---

## 4. 커널 준비 상태 진단 (`kray doctor`)

```bash
# Track A (리눅스 직접)
kray doctor
kray doctor --json

# Track B (macOS -> 원격 리눅스 가상 머신)
kray doctor --host ebpf-wire-to-code-tracer
kray doctor --host ebpf-wire-to-code-tracer --json
```

> **코드 대조 주의사항**: [`kray/cli/doctor.py`](../../kray/cli/doctor.py)는 `kernel_btf`와 `kray_daemon`을 필수 통과 조건으로 보며, `privileges`·`tracefs`·`bpf_jit` 항목은 경고 항목으로 표시합니다. 따라서 `Status: READY`가 출력되더라도 실제 `kray trace` 실행 전에 `privileges`와 `tracefs` 줄이 모두 `[OK]`인지 직접 눈으로 확인해야 합니다.

---

## 5. 오프라인 30종 프로토콜 해부기 (`kray proto`) 체험과 구조

macOS든 리눅스든 커널 권한 없이 바로 실행해 볼 수 있는 영역이 [`kray/proto/`](../../kray/proto/)입니다. **중요한 경계**: 이 모듈은 라이브 커널 링버퍼와 연결되어 있지 않으며, RFC 바이트 프레이밍을 학습·진단하기 위한 순수 오프라인 파이썬 해부기(핵심 22종 + 확장 8종 = 30종)입니다.

```bash
# 1) 핵심 22종 프로토콜 목록 및 JSON 출력
kray proto list --json | python3 -m json.tool | head -n 30

# 2) HTTP/2, TLS 1.3, Redis, PostgreSQL, DNS 합성 프레임 비트 해부
kray proto inspect http2
kray proto inspect tls
kray proto inspect redis
kray proto inspect postgres

# 3) 22종 핵심 프로토콜 자가 검증
kray proto test
```

---

## 6. 프로덕션 실패 닫힘 가드레일 확인 (`EX_USAGE = 64`)

프로덕션 `kray trace`는 데모 전용 플래그(`--proto`, `-u`, `--no-autostart`)가 섞여 들어오면 조용히 무시하지 않고 BSD `<sysexits.h>`의 `EX_USAGE (64)`로 즉시 종료합니다([`kray/cli/kray_trace.py`](../../kray/cli/kray_trace.py)).

```bash
kray trace -p 8080 --proto tcp
echo "exit_code=$?"
# 기대 결과: stderr 오류 출력 후 exit_code=64
```

다음 [[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)](05_use_live_runtimes_node_jvm_py_c.md)에서는 `mock_server` 없이 실제 4개 언어 미니 서버를 직접 띄우고 커널 숫자를 한 줄씩 읽어 봅니다.
