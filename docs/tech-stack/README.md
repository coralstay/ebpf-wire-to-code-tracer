---
title: ebpf-wire-to-code-tracer (kray) 기술 스택 · 공식 문서 · 표준·오픈소스 추적 허브
description: 'kray의 커널 eBPF·libbpf·CO-RE·glibc C17 데몬·ELF/DWARF·무의존 Python 제어 평면·네트워크 프로토콜 표준·CI/CD 및 공급망 증명 전 기술 스택 추적 지도'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] ebpf-wire-to-code-tracer 기술 스택을 코드·공식 문서·표준/오픈소스로 1:1 추적한다.
[동작] catalog.json에서 영역별 문서와 전체 기술 표를 결정론적으로 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 및 python3 -m unittest scripts/test_tech_stack_docs.py -v 실행으로 검증한다.
[한계] 오프라인 정합성만 검증하며 외부 URL 응답 코드는 별도 점검 대상이다.
-->

# ebpf-wire-to-code-tracer (kray) 기술 스택 · 공식 문서 · 표준·오픈소스 추적 허브

이 디렉터리는 `ebpf-wire-to-code-tracer` 저장소에 적용된 전체 기술 스택을 **우리 코드 → 공식 문서 루트 → 공식 문서 세부 절 → 표준·오픈소스 고정 참조** 4단계로 추적하는 단일 정본 허브입니다.

- **단일 정본 데이터**: [`catalog.json`](catalog.json) (총 **21종 기술** · 공식 문서 세부 절 **37건** · 표준/오픈소스 고정 참조 **17건**)
- **자동 무결성 검증**: `python3 scripts/generate_tech_stack_docs.py --check` (로컬 경로 실존 · 움직이는 브랜치 금지 · 워크플로 커버리지 · 마크다운 일치)
- **연계 문서**: [전체 문서 및 3단계 학습 허브 (docs/README.md)](../README.md)
- **연계 문서**: [외부 공식 원전 116건 동기화 허브 (ref/README.md)](../../ref/README.md)
- **연계 문서**: [과대포장 제거 · 수치 감사 원장 (references/README.md)](../../references/README.md)
- **연계 문서**: [BPF 프로파일링 · SLA 벤치마크](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)

---

## 1. 영역별 상세 추적 문서

| 영역 문서 | 포함 기술 수 | 다루는 범위 |
| :--- | ---: | :--- |
| [01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층](01-kernel-ebpf-and-clang.md) | 6 | Linux eBPF 검증기(RFC 9669), libbpf CO-RE/BTF, BPF Ring Buffer·Per-CPU 히스토그램, XDP·네트워크 스택(L2~L4), Tracepoint/Kprobe/Uprobe/Stack Trace, LLVM Clang BPF 백엔드와 bpftool 계층 |
| [02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층](02-userspace-glibc-daemon-and-abi.md) | 5 | Modern C17·glibc 2.34+ 멀티 번역 단위 데몬, ELF·DWARF 5·AArch64 .eh_frame 언와인드 안전 Uprobe, /tmp/perf-<pid>.map JIT 심볼 해석, CFS/futex/cgroup v2, Clang ASan/UBSan 하네스 계층 |
| [03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스](03-python-control-plane-and-protocols.md) | 5 | 외부 패키지 0개 Python 3.9+ 제어 평면 및 PEP 517 패키징, RFC 791/8200/9293/9113/8446·IEEE 802.1Q 프로토콜 해부, Graphviz DOT·GitHub Pages 쇼케이스, Charm VHS 녹화, POSIX sh·BSD sysexits(3) |
| [04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성](04-ci-release-and-verification.md) | 5 | GitHub Actions CI·멀티아키텍처 릴리스, SLSA v1.0 빌드 출처 증명, Docker·Rocky Linux 9.8 타깃 런타임, Ruff(C901<=10)·ShellCheck, docsync v2·source-header·ref/sync_ref.py 정합성 계층 |

---

## 2. 전체 기술 스택 한눈에 보기

| 영역 | 기술 | 버전 / 고정 기준 | 역할 요약 | 공식 문서 | 상세 추적 카드 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층 | **Linux eBPF & Verifier (IETF RFC 9669)** | `Linux 5.14+ (Rocky Linux 9.8) · RFC 9669` | 6개 커널 마이크로 모듈 54개 프로그램을 정적 경계 증명(512B 스택·유계 루프) 통과 상태로 커널 공간에 안전 적재 | [공식 문서](https://docs.kernel.org/bpf/verifier.html) | [상세 추적](01-kernel-ebpf-and-clang.md#linux-ebpf--verifier-ietf-rfc-9669-linux-514-rocky-linux-98--rfc-9669) |
| 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층 | **libbpf & BPF CO-RE (BTF)** | `libbpf 1.x · CO-RE vmlinux.h` | BTF 타입 정보와 Clang 재배치 기록으로 컴파일 1회 바이너리를 타깃 커널 구조체 오프셋에 자동 재배치 | [공식 문서](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) | [상세 추적](01-kernel-ebpf-and-clang.md#libbpf--bpf-co-re-btf-libbpf-1x--co-re-vmlinuxh) |
| 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층 | **BPF Ring Buffer & Per-CPU Maps** | `28 Maps · events 4MiB + pkt_events 1MiB` | 이중 링버퍼(events·pkt_events)와 무잠금 Per-CPU 배열 맵으로 고속 요청 0B 억제 및 8,000 RPS 드롭 0 달성 | [공식 문서](https://docs.kernel.org/bpf/ringbuf.html) | [상세 추적](01-kernel-ebpf-and-clang.md#bpf-ring-buffer--per-cpu-maps-28-maps--events-4mib--pkt_events-1mib) |
| 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층 | **XDP & Linux Networking Stack (L2~L4)** | `L2 XDP · sk_buff · kfree_skb_reason` | L2 NIC 수신(XDP)에서 4-튜플 req_id를 채번하고 IP/TCP 드롭 사유·재전송·소켓 수신 버퍼 체류 지연을 추적 | [공식 문서](https://docs.kernel.org/networking/af_xdp.html) | [상세 추적](01-kernel-ebpf-and-clang.md#xdp--linux-networking-stack-l2l4-l2-xdp--sk_buff--kfree_skb_reason) |
| 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층 | **Tracepoints · Kprobes · Uprobes · BPF Stack Trace** | `Linux 5.14+ · bpf_get_attach_cookie · BPF_F_USER_STACK` | 정적 Tracepoint, 동적 Kprobe/Kretprobe(r2048 풀), 사용자 공간 Uprobe 및 꼬리 전용 사용자 스택 추적을 결합 | [공식 문서](https://docs.kernel.org/trace/tracepoints.html) | [상세 추적](01-kernel-ebpf-and-clang.md#tracepoints--kprobes--uprobes--bpf-stack-trace-linux-514--bpf_get_attach_cookie--bpf_f_user_stack) |
| 01. 리눅스 커널 eBPF · libbpf · BTF · CO-RE 계측 계층 | **LLVM Clang (BPF Backend) & bpftool** | `Clang BPF Target · bpftool v7.5.0` | C17 BPF 커널 소스를 -target bpf로 컴파일하고 vmlinux.h BTF 덤프 및 C 스켈레톤 헤더를 자동 생성 | [공식 문서](https://clang.llvm.org/docs/) | [상세 추적](01-kernel-ebpf-and-clang.md#llvm-clang-bpf-backend--bpftool-clang-bpf-target--bpftool-v750) |
| 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층 | **Modern C17 & GNU C Library (glibc 2.34+)** | `GNU17 · glibc 2.34+ · 19 .c + 11 .h` | 가변 정적 전역 0개(struct kray_daemon_ctx *) 멀티 번역 단위 데몬을 PIE/Full RELRO 하드닝으로 실행 | [공식 문서](https://www.gnu.org/software/libc/manual/) | [상세 추적](02-userspace-glibc-daemon-and-abi.md#modern-c17--gnu-c-library-glibc-234-gnu17--glibc-234--19-c--11-h) |
| 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층 | **ELF · DWARF 5 · AArch64 .eh_frame** | `ELF64 · DWARF 5 · PT_GNU_STACK` | /proc/<pid>/maps PIE/ASLR 역매핑과 .symtab/.dynsym/.eh_frame 파싱으로 AArch64 예외 안전 RET Uprobe 구현 | [공식 문서](https://man7.org/linux/man-pages/man5/elf.5.html) | [상세 추적](02-userspace-glibc-daemon-and-abi.md#elf--dwarf-5--aarch64-eh_frame-elf64--dwarf-5--pt_gnu_stack) |
| 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층 | **Linux perf JIT Map Interface (/tmp/perf-<pid>.map)** | `16-slot Multi-PID LRU Cache` | Node.js V8·OpenJDK·Python -X perf가 내보내는 /tmp/perf-<pid>.map을 16슬롯 멀티 PID LRU 캐시로 해석 | [공식 문서](https://docs.python.org/3/howto/perf_profiling.html) | [상세 추적](02-userspace-glibc-daemon-and-abi.md#linux-perf-jit-map-interface-tmpperf-pidmap-16-slot-multi-pid-lru-cache) |
| 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층 | **Linux Scheduler (CFS/EEVDF) · Futex · Control Group v2** | `L6 runqlat · futex(2) · cgroup v2` | L6 스케줄러 실행 대기(runqlat), 64슬롯 워커 풀 futex 경합 추적 및 cgroup v2 저메모리 자동 링버퍼 축소 구현 | [공식 문서](https://docs.kernel.org/scheduler/sched-design-CFS.html) | [상세 추적](02-userspace-glibc-daemon-and-abi.md#linux-scheduler-cfseevdf--futex--control-group-v2-l6-runqlat--futex2--cgroup-v2) |
| 02. 사용자 공간 glibc C17 데몬 · ELF/DWARF · perf-map 계층 | **Clang ASan · UBSan & Native C/C++ Harnesses** | `Clang -fsanitize=address,undefined -Werror` | CI 매 PR마다 C 데몬 파서·커널 시뮬레이터·모의 서버를 AddressSanitizer·UndefinedBehaviorSanitizer로 강제 검증 | [공식 문서](https://clang.llvm.org/docs/AddressSanitizer.html) | [상세 추적](02-userspace-glibc-daemon-and-abi.md#clang-asan--ubsan--native-cc-harnesses-clang--fsanitizeaddressundefined--werror) |
| 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스 | **Python 3.9+ Standard Library & PEP 517** | `Python >= 3.9 (외부 런타임 의존성 0개)` | 외부 패키지 0개 Python 표준 라이브러리만으로 CLI·원격 SSH 제어·kray snapshot·100개 검증 시나리오와 PEP 517 백엔드 구현 | [공식 문서](https://docs.python.org/3/library/index.html) | [상세 추적](03-python-control-plane-and-protocols.md#python-39-standard-library--pep-517-python--39-외부-런타임-의존성-0개) |
| 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스 | **Network Protocol Standards (RFC 791/8200/9293/9113/8446 · IEEE 802.1Q)** | `22종 핵심 · 30종 카탈로그 해부기` | IPv4/IPv6·VLAN·TCP·UDP·HTTP/1.1·HTTP/2·TLS 1.3 등 22종 핵심 프로토콜 바이트 프레이밍을 오프라인·실시간 해부 | [공식 문서](https://datatracker.ietf.org/doc/html/rfc9293) | [상세 추적](03-python-control-plane-and-protocols.md#network-protocol-standards-rfc-7918200929391138446--ieee-8021q-22종-핵심--30종-카탈로그-해부기) |
| 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스 | **Graphviz DOT & GitHub Pages Static Showcase** | `Graphviz DOT · 무빌드 HTML/CSS/JS` | 패킷 지연 추적 결과를 DOT/SVG 그래프로 출력하고, 무빌드 정적 웹 쇼케이스(GitHub Pages)를 결정론적으로 빌드 | [공식 문서](https://graphviz.org/doc/info/lang.html) | [상세 추적](03-python-control-plane-and-protocols.md#graphviz-dot--github-pages-static-showcase-graphviz-dot--무빌드-htmlcssjs) |
| 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스 | **Charm VHS (Declarative Terminal Recording)** | `VHS Tape Scripts (8종)` | 선언형 .tape 스크립트로 실커널 4대 런타임·100시나리오·셀프테스트 터미널 출력 GIF를 재현 가능하게 녹화 | [공식 문서](https://github.com/charmbracelet/vhs) | [상세 추적](03-python-control-plane-and-protocols.md#charm-vhs-declarative-terminal-recording-vhs-tape-scripts-8종) |
| 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스 | **POSIX Shell Installer & BSD sysexits(3)** | `POSIX.1-2024 · sysexits.h (0/64/65/69/77)` | 불변 태그 고정 + SHA-256 검증 POSIX sh 설치 스크립트와 BSD sysexits(3) 표준 CLI 종료 코드 규약 강제 | [공식 문서](https://man7.org/linux/man-pages/man3/sysexits.h.3head.html) | [상세 추적](03-python-control-plane-and-protocols.md#posix-shell-installer--bsd-sysexits3-posix1-2024--sysexitsh-064656977) |
| 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성 | **GitHub Actions (CI & Multi-Arch Release)** | `ubuntu-24.04 · actions/checkout · upload/download-artifact` | 매 PR마다 정적 린트·BPF 컴파일·오프라인 테스트·ASan/UBSan을 실행하고 태그 시 멀티아키텍처 릴리스 생성 | [공식 문서](https://docs.github.com/en/actions) | [상세 추적](04-ci-release-and-verification.md#github-actions-ci--multi-arch-release-ubuntu-2404--actionscheckout--uploaddownload-artifact) |
| 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성 | **SLSA v1.0 Build Provenance** | `SLSA v1.0 · actions/attest-build-provenance` | v2.0.3+ 릴리스 아카이브에 GitHub Actions OIDC 서명 기반 SLSA v1.0 빌드 출처 증명서를 부착 | [공식 문서](https://slsa.dev/spec/v1.0/) | [상세 추적](04-ci-release-and-verification.md#slsa-v10-build-provenance-slsa-v10--actionsattest-build-provenance) |
| 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성 | **Docker & Rocky Linux 9.8 Target Runtime** | `Rocky Linux 9.8 (5.14 백포트) · Dockerfile` | Rocky Linux 9 glibc 2.34+ 호환 바이너리 패키징 및 실커널 100시나리오·SLA 벤치마크 기준 환경 제공 | [공식 문서](https://docs.docker.com/) | [상세 추적](04-ci-release-and-verification.md#docker--rocky-linux-98-target-runtime-rocky-linux-98-514-백포트--dockerfile) |
| 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성 | **Ruff (C901 <= 10) & ShellCheck** | `Ruff (McCabe <= 10) · ShellCheck` | Python 제어 평면·스크립트·테스트의 정적 린트 및 순환 복잡도(C901 <= 10)와 install.sh 셸 결함을 CI에서 차단 | [공식 문서](https://docs.astral.sh/ruff/) | [상세 추적](04-ci-release-and-verification.md#ruff-c901--10--shellcheck-ruff-mccabe--10--shellcheck) |
| 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성 | **docsync v2 · source-header · ref/sync_ref.py** | `docsync v2 · source-header · 116 External Refs` | 원시 BPF SLA JSON 재파싱(docsync), 4절 헤더 린트(source-header), 116종 외부 공식 원전 동기화(ref/sync_ref.py)를 결합 | [공식 문서](https://github.com/coralstay/docsync) | [상세 추적](04-ci-release-and-verification.md#docsync-v2--source-header--refsync_refpy-docsync-v2--source-header--116-external-refs) |
