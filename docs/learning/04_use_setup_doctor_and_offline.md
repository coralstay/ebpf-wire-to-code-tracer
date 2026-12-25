# [사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부

> 학습 단계: Stage 2 · 사용하기 (1/3장 · 전체 4/9장) — 패킷을 실제로 흘려보내기 전에 리눅스 직접 실행(Track A)과 macOS 원격 제어(Track B) 환경을 나누고, GNU C Library (glibc) 빌드·설치, 커널 진단(kray doctor), 오프라인 30종 프로토콜 해부기(kray proto), 실패 닫힘 가드레일을 순서대로 실습합니다.

**이전 장**: [[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md) · **다음 장**: [[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기](05_use_live_runtimes_node_jvm_py_c.md)

---

## 1. 실행 경로 선택 — 리눅스 직접 실행과 macOS 원격 제어

확장 버클리 패킷 필터 프로그램은 리눅스 커널 내부에서만 적재되므로 작업 컴퓨터의 운영체제에 따라 실습 경로를 먼저 나눠야 합니다. BTF(BPF Type Format)가 켜진 `Rocky Linux 9.5–9.8` 호스트를 쓰는 Track A에서는 커널 오브젝트 컴파일, `GNU C Library (glibc 2.34+)` 데몬 실행, 실커널 패킷 검증을 모두 로컬에서 수행합니다. 반면 macOS 노트북을 쓰는 Track B에서는 오프라인 프로토콜 해부와 사용자 공간 C 시뮬레이터 단위 테스트를 로컬에서 돌리고, 실커널 추적과 검증은 `--host ebpf-wire-to-code-tracer` 원격 SSH 경로로 위임합니다.

| 경로 | 실행 환경 | 수행 가능한 작업 |
| :--- | :--- | :--- |
| **Track A · 리눅스 직접 실행** | `Rocky Linux 9.5–9.8` (`5.14` 백포트, `glibc 2.34`, `CONFIG_DEBUG_INFO_BTF=y`) | `.bpf.c` 컴파일, `kray-daemon` `glibc` 빌드·실행, `test_progs`, 실커널 추적 |
| **Track B · macOS 제어 단말** | `macOS` (`arm64` · `x86_64`, `Python 3.9+`) + 원격 리눅스 가상 머신 | 오프라인 30종 프로토콜 해부, 로컬 C 시뮬레이터 테스트, 원격 SSH 실시간 추적 |

---

## 2. 리눅스 호스트 필수 도구 설치와 커널 타입 정보 준비

Track A 리눅스 호스트에서 커널 바이트코드 컴파일과 사용자 공간 데몬 빌드를 시작하려면 `clang`, `llvm`, `bpftool`, `libbpf-devel`, `elfutils-libelf-devel`, `zlib-devel` 패키지가 먼저 준비되어야 합니다. 또한 커널이 실행 중인 구조체 오프셋을 CO-RE(Compile Once - Run Everywhere)로 재배치할 수 있도록 `/sys/kernel/btf/vmlinux` 읽기 권한과 `/sys/fs/bpf` 파일시스템 마운트 여부를 확인해야 합니다. 아래 명령으로 패키지를 설치하고 BTF 준비 상태를 점검하면 7장의 커널 코드 빌드와 5장의 4대 런타임 추적을 막힘없이 진행할 수 있습니다.

```bash
sudo dnf install -y dnf-plugins-core
sudo dnf config-manager --set-enabled crb
sudo dnf install -y \
  clang llvm gcc gcc-c++ make binutils bpftool \
  elfutils-libelf-devel libbpf-devel zlib-devel \
  python3 iproute jq curl
mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
test -r /sys/kernel/btf/vmlinux && echo "BTF READY"
```

---

## 3. `GNU C Library (glibc 2.34+)` 로컬 빌드·설치와 하드닝 확인

반증 기반 코드베이스 해부 과정에서는 서명 릴리스 태그(`v2.0.4`)로 원격 설치할 수도 있지만, 저장소를 클론해 직접 빌드해야 수정한 커널 훅과 데몬을 즉시 시험할 수 있습니다. Track A 리눅스에서는 `make clean && make all`로 6개 커널 모듈·통합 스켈레톤·`tracer_daemon`을 한 번에 빌드한 뒤 `readelf -d ./tracer_daemon`으로 `libc.so.6` 링크와 `musl` 부재를 확인하고, `verify_release_gate.py elf`로 비실행 스택(`GNU_STACK`)과 전체 재배치 보호(`RELRO`)를 점검합니다. Track B macOS에서는 `make sim-lib mock-binaries`와 `./install.sh --user --no-daemon`으로 제어 평면과 시뮬레이터만 설치합니다.

```bash
# Track A (리눅스 호스트): 커널 BPF 오브젝트 + 스켈레톤 + glibc 데몬 빌드 및 검증
make clean && make all
./tracer_daemon --version
readelf -d ./tracer_daemon | grep NEEDED
python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs
./install.sh --user && export PATH="$HOME/.local/bin:$PATH"

# Track B (macOS 호스트): 제어 평면 CLI 및 로컬 C 시뮬레이터 설치
make sim-lib mock-binaries
./install.sh --user --no-daemon && export PATH="$HOME/.local/bin:$PATH"
```

---

## 4. `kray doctor` 커널 사전 진단과 경고 항목 해석 주의점

빌드와 설치가 끝나면 실제 패킷을 추적하기 전에 `kray doctor`(원격 환경에서는 `--host ebpf-wire-to-code-tracer` 추가)로 커널 준비 상태를 점검합니다. 여기서 반드시 알아야 할 구현 세부 사항은 [`kray/cli/doctor.py`](../../kray/cli/doctor.py)가 `kernel_btf`와 `kray_daemon` 두 항목만 필수 통과 기준으로 판정하고 `privileges`, `tracefs`, `bpf_jit`는 경고 항목으로 표시한다는 점입니다. 따라서 최종 줄에 `Status: READY`가 나오더라도 `kray trace`를 실행하기 전에 권한과 `tracefs` 항목이 모두 `[OK]`인지 출력 본문을 직접 확인해야 합니다.

```bash
kray doctor
kray doctor --host ebpf-wire-to-code-tracer --json
```

---

## 5. 커널 진입 전 오프라인 30종 프로토콜 해부기로 패킷 바이트 익히기

실제 커널 훅을 올리기 전에 패킷이 네트워크 선 위에서 어떤 바이트 구조로 흐르는지 감을 잡으려면 [`kray/proto/`](../../kray/proto/)의 오프라인 프로토콜 해부기(`kray proto`)를 먼저 실행해 보는 것이 효과적입니다. 이 모듈은 커널 권한 없이 macOS와 리눅스 어디서나 동작하며, 핵심 22종과 확장 8종을 합친 30종 프로토콜의 헤더 비트·매직 바이트·프레이밍 구조를 합성 프레임으로 즉시 해부합니다. 단 `kray proto inspect`는 순수 오프라인 학습·진단 도구이며, 실제 커널 링버퍼의 실시간 입출력 패킷 바이트 표시는 5장에서 다루는 `-P`/`--packets`([`kray/proto/packet_display.py`](../../kray/proto/packet_display.py))가 담당합니다.

```bash
kray proto list --json | python3 -m json.tool | head -n 30
kray proto inspect http2
kray proto inspect tls
kray proto inspect redis
kray proto test
```

---

## 6. 프로덕션 실패 닫힘 가드레일(`EX_USAGE = 64`) 확인

운영 서버에 커널 추적기를 붙일 때는 잘못된 옵션이나 데모 전용 플래그를 조용히 무시하고 엉뚱한 훅을 거는 동작이 가장 위험합니다. 이를 막기 위해 프로덕션 진입점 [`kray/cli/kray_trace.py`](../../kray/cli/kray_trace.py)는 데모 전용 옵션(`--proto`, `-u`, `--no-autostart`)이나 범위 밖 포트·계층 값이 들어오면 즉시 표준 오류에 원인을 출력하고 BSD `<sysexits.h>` 규격의 `EX_USAGE (64)`로 실패 닫힘 종료합니다. 아래 명령으로 종료 코드 `64`를 미리 확인해 두면 이후 원격 추적 명령을 조합할 때 옵션 오류를 안전하게 걸러낼 수 있습니다.

```bash
kray trace -p 8080 --proto tcp
echo "exit_code=$?"
```

- **4장 자가 점검 질문**: (1) `kray doctor`가 `Status: READY`를 출력해도 본문에서 별도로 확인해야 하는 경고 항목 3가지는 무엇인가? (2) `kray proto inspect`와 `kray trace -P`의 실행 대상 차이는 무엇인가? (3) `kray trace -p 8080 --proto tcp`가 종료 코드 `64`(`EX_USAGE`)로 즉시 종료되어야 하는 이유는 무엇인가?

다음 [[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기](05_use_live_runtimes_node_jvm_py_c.md)에서는 모의 서버 없이 직접 띄운 4개 언어 서버에 패킷을 흘려보내고 커널 지연과 입출력 와이어 바이트를 직접 읽습니다.
