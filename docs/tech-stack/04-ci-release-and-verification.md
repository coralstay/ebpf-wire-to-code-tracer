---
title: ebpf-wire-to-code-tracer 기술 스택 — 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성
description: 'GitHub Actions CI·멀티아키텍처 릴리스, SLSA v1.0 빌드 출처 증명, Docker·Rocky Linux 9.8 타깃 런타임, Ruff(C901<=10)·ShellCheck, docsync v2·source-header·ref/sync_ref.py 정합성 계층'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: draft
created_date: '2026-12-24'
updated_date: '2026-12-24'
---
<!--
[왜] 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성 영역의 기술 근거·코드·공식 문서 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 실행으로 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 04. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 정합성

> 상위 허브: [ebpf-wire-to-code-tracer 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

GitHub Actions CI·멀티아키텍처 릴리스, SLSA v1.0 빌드 출처 증명, Docker·Rocky Linux 9.8 타깃 런타임, Ruff(C901<=10)·ShellCheck, docsync v2·source-header·ref/sync_ref.py 정합성 계층

---

## GitHub Actions (CI & Multi-Arch Release) (`ubuntu-24.04 · actions/checkout · upload/download-artifact`)

- **분류**: 지속적 통합 · 멀티아키텍처 릴리스
- **역할**: 매 PR마다 정적 린트·BPF 컴파일·오프라인 테스트·ASan/UBSan을 실행하고 태그 시 멀티아키텍처 릴리스 생성
- **공식 문서 루트**: [https://docs.github.com/en/actions](https://docs.github.com/en/actions)
- **오픈소스 · 표준 저장소**: [https://github.com/actions/checkout](https://github.com/actions/checkout) (`v7.0.1`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | Ruff/C901·ShellCheck·BPF 빌드·오프라인 unittest·ASan/UBSan CI |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | Rocky Linux 9 glibc 멀티아키텍처 빌드·SHA-256·릴리스 배포 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| GitHub Actions Workflow Syntax | [링크](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) | PR 및 릴리스 태그 트리거에 최소 권한(contents: read) 워크플로 강제 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| actions/checkout v7.0.1 태그 | [참조](https://github.com/actions/checkout/releases/tag/v7.0.1) | CI 체크아웃 액션 기준 버전 |

---

## SLSA v1.0 Build Provenance (`SLSA v1.0 · actions/attest-build-provenance`)

- **분류**: 공급망 무결성 증명
- **역할**: v2.0.3+ 릴리스 아카이브에 GitHub Actions OIDC 서명 기반 SLSA v1.0 빌드 출처 증명서를 부착
- **공식 문서 루트**: [https://slsa.dev/spec/v1.0/](https://slsa.dev/spec/v1.0/)
- **오픈소스 · 표준 저장소**: [https://github.com/actions/attest-build-provenance](https://github.com/actions/attest-build-provenance) (`v2.2.0`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | 릴리스 타르볼에 SLSA 빌드 출처 증명서 생성·첨부 |
| [`install.sh`](../../install.sh) | 설치 시 SHA-256 무결성 검증 및 gh attestation verify 안내 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| SLSA v1.0 Specification | [링크](https://slsa.dev/spec/v1.0/) | 빌드 아티팩트와 소스 커밋·워크플로 간 암호학적 출처 연결 |
| GitHub Artifact Attestations | [링크](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) | gh attestation verify로 배포 바이너리 위변조 차단 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| actions/attest-build-provenance v2.2.0 태그 | [참조](https://github.com/actions/attest-build-provenance/releases/tag/v2.2.0) | SLSA v1.0 증명 생성 공식 액션 |

---

## Docker & Rocky Linux 9.8 Target Runtime (`Rocky Linux 9.8 (5.14 백포트) · Dockerfile`)

- **분류**: 빌드 컨테이너 · 검증 타깃 환경
- **역할**: Rocky Linux 9 glibc 2.34+ 호환 바이너리 패키징 및 실커널 100시나리오·SLA 벤치마크 기준 환경 제공
- **공식 문서 루트**: [https://docs.docker.com/](https://docs.docker.com/)
- **오픈소스 · 표준 저장소**: [https://github.com/rocky-linux/rocky](https://github.com/rocky-linux/rocky) (`r9`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Dockerfile`](../../Dockerfile) | BPF·데몬 재현 빌드 컨테이너 정의 |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | Rocky Linux 9 컨테이너 기반 멀티아키텍처 릴리스 빌드 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Dockerfile Reference | [링크](https://docs.docker.com/reference/dockerfile/) | 동일한 커널 헤더·glibc 툴체인으로 릴리스 바이너리 재현성 보장 |

---

## Ruff (C901 <= 10) & ShellCheck (`Ruff (McCabe <= 10) · ShellCheck`)

- **분류**: 정적 분석 · 복잡도 게이트
- **역할**: Python 제어 평면·스크립트·테스트의 정적 린트 및 순환 복잡도(C901 <= 10)와 install.sh 셸 결함을 CI에서 차단
- **공식 문서 루트**: [https://docs.astral.sh/ruff/](https://docs.astral.sh/ruff/)
- **오픈소스 · 표준 저장소**: [https://github.com/astral-sh/ruff](https://github.com/astral-sh/ruff) (`0.14.10`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | ruff check, C901 max-complexity=10 및 shellcheck install.sh 게이트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Ruff McCabe Complexity (C901) | [링크](https://docs.astral.sh/ruff/rules/complex-structure/) | 함수당 분기 복잡도를 10 이하로 제한해 제어 평면 가독성과 테스트 가능성 유지 |
| ShellCheck Static Analysis | [링크](https://www.shellcheck.net/) | POSIX sh 설치 스크립트의 인용·확장·분기 결함을 정적 탐지 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| astral-sh/ruff 0.14.10 태그 | [참조](https://github.com/astral-sh/ruff/releases/tag/0.14.10) | Python 정적 분석기 기준 릴리스 |

---

## docsync v2 · source-header · ref/sync_ref.py (`docsync v2 · source-header · 116 External Refs`)

- **분류**: 문서 일관성 · 원전 동기화
- **역할**: 원시 BPF SLA JSON 재파싱(docsync), 4절 헤더 린트(source-header), 116종 외부 공식 원전 동기화(ref/sync_ref.py)를 결합
- **공식 문서 루트**: [https://github.com/coralstay/docsync](https://github.com/coralstay/docsync)
- **오픈소스 · 표준 저장소**: [https://github.com/coralstay/docsync](https://github.com/coralstay/docsync) (`72af3e40225236dafcda09ea668db8650ca8585f`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.docsync.json`](../../.docsync.json) | system_tool 매니페스트 및 bpf_sla_benchmark_report.json 원시 수집기 설정 |
| [`.source-header.json`](../../.source-header.json) | YAML 머리말 및 4절 주석([왜][동작][확인][한계]) 검사 설정 |
| [`ref/sync_ref.py`](../../ref/sync_ref.py) | 116종 공식 원전·오픈소스 오프라인 동기화·변경감지·검색 도구 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| docsync v2 Specification | [링크](https://github.com/coralstay/docsync) | 원시 JSON 재파싱과 README 5단 요약·5절 규격으로 문서-코드 드리프트 차단 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| coralstay/docsync 고정 커밋 72af3e402252 | [참조](https://github.com/coralstay/docsync/tree/72af3e40225236dafcda09ea668db8650ca8585f) | 오프라인 문서 일관성 엔진 고정 커밋 |
