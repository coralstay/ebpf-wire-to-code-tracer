---
title: ebpf-wire-to-code-tracer 기술 스택 — 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스
description: '외부 패키지 0개 Python 3.9+ 제어 평면 및 PEP 517 패키징, RFC 791/8200/9293/9113/8446·IEEE 802.1Q 프로토콜 해부, Graphviz DOT·GitHub Pages 쇼케이스, Charm VHS 녹화, POSIX sh·BSD sysexits(3)'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스 영역의 기술 근거·코드·공식 문서 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 실행으로 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 03. 무의존 Python 제어 평면 · 네트워크 프로토콜 표준 · 정적 쇼케이스

> 상위 허브: [ebpf-wire-to-code-tracer 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

외부 패키지 0개 Python 3.9+ 제어 평면 및 PEP 517 패키징, RFC 791/8200/9293/9113/8446·IEEE 802.1Q 프로토콜 해부, Graphviz DOT·GitHub Pages 쇼케이스, Charm VHS 녹화, POSIX sh·BSD sysexits(3)

---

## Python 3.9+ Standard Library & PEP 517 (`Python >= 3.9 (외부 런타임 의존성 0개)`)

- **분류**: 제어 평면 · 패키징
- **역할**: 외부 패키지 0개 Python 표준 라이브러리만으로 CLI·원격 SSH 제어·kray snapshot·100개 검증 시나리오와 PEP 517 백엔드 구현
- **공식 문서 루트**: [https://docs.python.org/3/library/index.html](https://docs.python.org/3/library/index.html)
- **오픈소스 · 표준 저장소**: [https://github.com/python/cpython](https://github.com/python/cpython) (`v3.12.8`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`pyproject.toml`](../../pyproject.toml) | dependencies=[] 및 자체 kray._pep517 빌드 백엔드 선언 |
| [`kray/_pep517.py`](../../kray/_pep517.py) | 외부 setuptools 없이 PEP 517 wheel/sdist 생성 구현 |
| [`bin/kray`](../../bin/kray) | 제어 평면 CLI 실행 진입점 래퍼 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Python Standard Library | [링크](https://docs.python.org/3/library/index.html) | macOS·Linux 이기종 환경에서 추가 패키지 설치 없이 즉시 실행되는 제어 평면 |
| PEP 517 Build System Interface | [링크](https://peps.python.org/pep-0517/) | pyproject.toml build-backend 규약으로 자체 무의존 빌드 훅 제공 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| python/cpython v3.12.8 태그 | [참조](https://github.com/python/cpython/releases/tag/v3.12.8) | CI 검증 기준 Python 런타임 태그 |

---

## Network Protocol Standards (RFC 791/8200/9293/9113/8446 · IEEE 802.1Q) (`22종 핵심 · 30종 카탈로그 해부기`)

- **분류**: 프로토콜 명세 · 오프라인 해부
- **역할**: IPv4/IPv6·VLAN·TCP·UDP·HTTP/1.1·HTTP/2·TLS 1.3 등 22종 핵심 프로토콜 바이트 프레이밍을 오프라인·실시간 해부
- **공식 문서 루트**: [https://datatracker.ietf.org/doc/html/rfc9293](https://datatracker.ietf.org/doc/html/rfc9293)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`docs/specifications/01_protocol_rfcs_and_framing.md`](../../docs/specifications/01_protocol_rfcs_and_framing.md) | 커널 경계 vs 오프라인 해부 구현 기준 및 RFC 조항 대조 |
| [`docs/specifications/03_iana_assigned_numbers_matrix.md`](../../docs/specifications/03_iana_assigned_numbers_matrix.md) | IANA 프로토콜 번호 매트릭스 및 ProtocolRegistry 매핑 |
| [`kray/abi/constants.py`](../../kray/abi/constants.py) | 커널-사용자 프로토콜·계층·종료 코드 상수 정본 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| IETF RFC 9293 (TCP) | [링크](https://datatracker.ietf.org/doc/html/rfc9293) | TCP 상태 전이·플래그·3-way 핸드셰이크 및 재전송 경계 정의 |
| IETF RFC 9113 (HTTP/2) & RFC 8446 (TLS 1.3) | [링크](https://datatracker.ietf.org/doc/html/rfc9113) | 9바이트 HTTP/2 바이너리 프레임 및 TLS ClientHello SNI 레코드 파싱 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| IETF RFC 8446 (TLS 1.3) | [참조](https://datatracker.ietf.org/doc/html/rfc8446) | TLS 레코드 헤더 및 SNI 미리보기 파서 표준 |

---

## Graphviz DOT & GitHub Pages Static Showcase (`Graphviz DOT · 무빌드 HTML/CSS/JS`)

- **분류**: 시각화 · 정적 쇼케이스
- **역할**: 패킷 지연 추적 결과를 DOT/SVG 그래프로 출력하고, 무빌드 정적 웹 쇼케이스(GitHub Pages)를 결정론적으로 빌드
- **공식 문서 루트**: [https://graphviz.org/doc/info/lang.html](https://graphviz.org/doc/info/lang.html)
- **오픈소스 · 표준 저장소**: [https://gitlab.com/graphviz/graphviz](https://gitlab.com/graphviz/graphviz) (`12.2.1`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`scripts/build_site.py`](../../scripts/build_site.py) | 정적 웹 쇼케이스 데이터(data.json/data.js) 생성 및 --check --strict 검증 |
| [`docs/index.html`](../../docs/index.html) | GitHub Pages 인터랙티브 쇼케이스 진입 문서 |
| [`docs/app.js`](../../docs/app.js) | 시나리오·프로토콜·3단계 학습서 클라이언트 뷰어 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Graphviz DOT Language | [링크](https://graphviz.org/doc/info/lang.html) | 선언적 유향 그래프 문법으로 L2~L7 지연 경로를 SVG로 시각화 |
| GitHub Pages Documentation | [링크](https://docs.github.com/en/pages) | docs/ 디렉터리 정적 자산만으로 서버 없이 쇼케이스 배포 |

---

## Charm VHS (Declarative Terminal Recording) (`VHS Tape Scripts (8종)`)

- **분류**: 실증 터미널 녹화
- **역할**: 선언형 .tape 스크립트로 실커널 4대 런타임·100시나리오·셀프테스트 터미널 출력 GIF를 재현 가능하게 녹화
- **공식 문서 루트**: [https://github.com/charmbracelet/vhs](https://github.com/charmbracelet/vhs)
- **오픈소스 · 표준 저장소**: [https://github.com/charmbracelet/vhs](https://github.com/charmbracelet/vhs) (`v0.9.0`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`tapes`](../../tapes) | 8종 실커널·실CLI 선언형 녹화 스크립트 디렉터리 |
| [`tests/e2e_tapes/real_usage_ebpf.tape`](../../tests/e2e_tapes/real_usage_ebpf.tape) | 실커널 종단 사용 시나리오 녹화 명세 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Charm VHS Usage & Tape Syntax | [링크](https://github.com/charmbracelet/vhs) | 명령어 시퀀스를 코드로 고정해 터미널 데모 GIF를 결정론적으로 재생성 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| charmbracelet/vhs v0.9.0 릴리스 태그 | [참조](https://github.com/charmbracelet/vhs/releases/tag/v0.9.0) | 선언형 터미널 GIF 녹화기 기준 태그 |

---

## POSIX Shell Installer & BSD sysexits(3) (`POSIX.1-2024 · sysexits.h (0/64/65/69/77)`)

- **분류**: 원격 설치 · 표준 종료 코드
- **역할**: 불변 태그 고정 + SHA-256 검증 POSIX sh 설치 스크립트와 BSD sysexits(3) 표준 CLI 종료 코드 규약 강제
- **공식 문서 루트**: [https://man7.org/linux/man-pages/man3/sysexits.h.3head.html](https://man7.org/linux/man-pages/man3/sysexits.h.3head.html)
- **소스 공개 경계**: `standard` (공식 표준·규격 또는 플랫폼 내장 — 공식 문서 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`install.sh`](../../install.sh) | SHA-256 체크섬 검증 및 불변 태그 고정 원격 설치 진입점 |
| [`kray/abi/constants.py`](../../kray/abi/constants.py) | EX_USAGE(64)·EX_DATAERR(65)·EX_UNAVAILABLE(69)·EX_NOPERM(77) 종료 코드 정의 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| man7.org sysexits.h(3head) | [링크](https://man7.org/linux/man-pages/man3/sysexits.h.3head.html) | CLI 오류 유형을 기계 판독 가능한 표준 종료 코드로 분리 |
