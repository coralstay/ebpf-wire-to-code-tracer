---
title: glibc-migration-decision
description: 'kray-daemon 릴리스 빌드 및 검증 게이트를 musl 정적 링크에서 GNU C Library (glibc) 기반으로 전환하는 기술 결정 기록'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-23'
updated_date: '2026-12-23'
---

# `musl`에서 `GNU C Library (glibc)`로의 전환 결정 (`Why · How · Verify · Limit`)

## 1. 왜 전환하는가 (Why)

1. **기존 이중 구조의 모순**: 로컬 [`Makefile`](../Makefile) (`-lbpf -lelf -lz`), [`Dockerfile`](../Dockerfile) (`FROM rockylinux:9`), 그리고 모든 Rocky Linux 9.8 실커널 벤치마크·100시나리오·셀프테스트는 이미 **`GNU C Library (glibc)`** 기반으로 빌드·실행되고 있었습니다. 반면 [`.github/workflows/release.yml`](../.github/workflows/release.yml)만 `alpine:3.21` 컨테이너에서 `musl -static`으로 빌드하면서 문서 전체가 `musl -static`인 것처럼 서술하는 괴리가 발생했습니다.
2. **비표준 호환 레이어 부담 제거**: `elfutils`의 `libelf.a`를 `musl`에서 정적 링크하려면 `libargp.a`, `libfts.a`, `libobstack.a` 같은 외부 GNU 확장 호환 패키지를 별도로 조합해야 했습니다. `glibc` 환경에서는 표준 시스템 라이브러리와 `elfutils`가 자연스럽게 일치합니다.
3. **사용자 명시 요구**: 대상 배포판(Rocky Linux 9 / Red Hat Enterprise Linux 9 / Debian 12 / Ubuntu 22.04+)과 로컬 개발·디버깅 환경에 맞춰 **`GNU C Library (glibc 2.34+)` 단일 기준**으로 통일했습니다.

## 2. 어떻게 동작하는가 (How)

- **로컬 빌드 ([`Makefile`](../Makefile) · [`Dockerfile`](../Dockerfile))**: 호스트 `glibc` 툴체인(`clang` 또는 `gcc`)으로 `daemon/tracer_daemon.c`를 컴파일하고 `-Wl,-z,noexecstack -Wl,-z,relro,-z,now` 하드닝 플래그를 적용합니다.
- **릴리스 아티팩트 빌드 ([`.github/workflows/release.yml`](../.github/workflows/release.yml))**:
  - 베이스 컨테이너: **`rockylinux:9`** (`glibc 2.34` 기준선, `amd64` / `arm64`, `crb` 저장소 활성화).
  - 링크 전략: **`libbpf.a`, `libelf.a`, `libz.a`, `libzstd.a` 존재를 실패 닫힘(Fail-Closed)으로 강제 확인해 정적 내장**하고, **C 런타임(`libc.so.6`, 동적 링커 `ld-linux-*.so.*`)만 `glibc`에 동적 링크**합니다(`-Wl,-z,noexecstack -Wl,-z,relro,-z,now`).
  - 결과: 대상 리눅스 서버에 `libbpf-devel`이나 `elfutils-libelf`를 따로 설치하지 않아도 실행되면서, 동시에 표준 `glibc 2.34+` 동적 C 런타임을 사용합니다.
- **배포판 검증 매트릭스**: `rockylinux:9` (`glibc 2.34`), `debian:12-slim` (`glibc 2.36`), `ubuntu:24.04` (`glibc 2.39`)의 3종 `glibc` 배포판 컨테이너에서 설치·`kray-daemon --version`·ELF 하드닝 게이트·변조 차단·제거를 검증합니다.

## 3. 무엇으로 확인하는가 (Verify)

[`scripts/verify_release_gate.py`](../scripts/verify_release_gate.py)의 `elf` 게이트와 [`tests/test_cli_installable.py`](../tests/test_cli_installable.py) (`test_15`, `test_16`)가 다음 조건을 자동 판정합니다.

1. **로캘 고정**: 모든 `readelf` 서브프로세스 호출에 `LC_ALL=C`를 강제해 비영어 로캘 출력 파싱 오류를 방지합니다.
2. `readelf -h`: `ELF64` 및 대상 아키텍처(`X86-64` 또는 `AARCH64`) 일치.
3. `readelf -d`:
   - 정적 무동적 섹션 바이너리(`There is no dynamic section`)와 `musl` / `ld-musl` 참조 **0건** 강제 차단.
   - `DT_NEEDED`에 `libc.so.6` 필수, 허용 목록(`libc.so.6`, `ld-linux-x86-64.so.2`, `ld-linux-aarch64.so.1`, `libpthread.so.0`, `libdl.so.2`, `libm.so.6`, `librt.so.1`, `libgcc_s.so.1`; 로컬 빌드 검사 시 `--allow-system-libs`로 `libbpf.so.*`/`libelf.so.*`/`libz.so.*`/`libzstd.so.*` 선택 허용) 외 공유 라이브러리 즉시 차단.
4. `readelf -V`: `--max-glibc 2.34` 지정 시 `GLIBC_*` 심볼 버전 엔트리가 0건이면 실패 닫힘으로 거부하며, 최댓값이 `2.34`를 넘으면 즉시 실패합니다.
5. `readelf -lW` + `readelf -d`: `PT_INTERP`에 `musl` 부재, `GNU_STACK` 권한 `RW`(실행 불가 스택 `NX`, `RWE`/`E` 금지), `GNU_RELRO` + `BIND_NOW`(또는 `FLAGS_1 NOW`)로 Full RELRO 강제.
6. `readelf -SW` + `--version` + Linux `readelf` 필수: `--require-stripped` 시 `.debug_info` 부재, `--version` 출력 일치, Linux 환경 `--with-daemon`에서 `readelf` 미설치 시 침묵 통과 금지(실패 닫힘), `--max-glibc ""` 빈 문자열 거부 및 `--expect-downloader curl|wget` 실제 검사.

## 4. 적용 경계 및 대가·한계 (Limit & Trade-off)

- **최소 `glibc` 버전 의존성**: `rockylinux:9` (`glibc 2.34`)에서 빌드한 릴리스 바이너리는 `glibc 2.34` 이상 배포판(Rocky/RHEL 9+, Debian 12+, Ubuntu 22.04+)에서 동작합니다. `glibc 2.33` 이하 구형 배포판(예: Ubuntu 20.04, CentOS 7)에서는 `GLIBC_2.34 not found`로 실행되지 않으므로 소스 로컬 빌드(`make tracer_daemon`)가 필요합니다.
- **Alpine Linux (`musl`) 미지원**: `kray-daemon` 릴리스 바이너리는 순정 `musl` Alpine 컨테이너에서 직접 실행되지 않습니다(Python 제어 평면 `kray` CLI만 `--no-daemon` 원격 제어용으로 사용 가능).
- **CI 컨테이너 실빌드 검증 상태**: 본 macOS 오프라인 세션에서는 `verify_release_gate.py elf` 모의 단위 테스트(`test_15`, `test_16`)와 워크플로 정적 검증까지 완료했으며, 실제 GitHub Actions `rockylinux:9` 도커 컨테이너 빌드 및 `debian:12-slim`/`ubuntu:24.04` 매트릭스 실행은 네트워크/도커 실행 시 확인 대상(`미검증`)입니다.
- **커널 호환성 독립성**: C 라이브러리를 `glibc`로 통일하더라도 커널 `eBPF` 적재는 대상 커널의 `/sys/kernel/btf/vmlinux` 및 `rx_sk`·`tcp_recvmsg` ABI 호환성에 별도로 의존합니다.
