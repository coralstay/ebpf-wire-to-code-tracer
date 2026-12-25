---
title: references-hub
description: 'ebpf-wire-to-code-tracer 전수 무맥락 검증 근거, 과대포장 제거 대조표, GNU C Library (glibc) 전환 결정, 외부 표준 원전 색인 및 219파일 의존성 역추적 해부도 단일 허브'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-23'
updated_date: '2026-12-25'
---

# `references/` — 전수 검증 근거 · 표준 원전 · 219파일 의존성 역추적 해부도 단일 허브

<!-- [왜] 기존 저장소의 근거 자료가 docs/, ref/, scripts/, tests/에 흩어져 있었고, 일부 수치·주장이 실측 조건이나 구현 범위보다 과장되어 있었다. 모든 검증 근거와 219파일 의존성 역추적 해부도를 단일 디렉터리로 재집결한다. -->
<!-- [동작] 무맥락(Cold) 감사 결과, 원시 실측 산출물, 외부 표준 원전 매핑, GNU C Library (glibc) 전환 결정, 219파일 의존성 역추적 해부도, 40회 반복 개선 원장을 구조화해 보관한다. -->
<!-- [확인] 40회 무맥락·무캐시 감사 라운드 원장(audit_rounds/rounds_ledger.json)과 전체 파일 링크·실행 검증으로 무결성을 확인한다. -->
<!-- [한계] 대용량 외부 오픈소스 클론(ref/oss/)과 커널 BTF 헤더 원본(ref/local/)은 Git 크기 제어를 위해 기존 ref/ 경로를 유지하고 본 허브에서 정본 색인으로 참조한다. -->

## 1. 디렉터리 구성

| 경로 | 역할 | 갱신 기준 |
| :--- | :--- | :--- |
| [`01_claim_and_metric_audit.md`](01_claim_and_metric_audit.md) | 기존 모든 수치·주장의 원천 코드·원시 JSON 대조 및 과대포장 제거 원장 | 매 감사 라운드 코드·문서 동기화 |
| [`02_code_implementation_audit.md`](02_code_implementation_audit.md) | `progs/`, `daemon/`, `kray/`, 빌드·테스트·스크립트 전수 구현 검증 및 결함 수정 추적표 | 코드 수정 및 무캐시 검증 시 갱신 |
| [`03_glibc_migration_decision.md`](03_glibc_migration_decision.md) | `musl -static`에서 `GNU C Library (glibc)` 전환의 `Why · How · Verify · Limit` 결정 기록 및 Executable and Linkable Format (실행 및 링크 가능 형식, ELF) 검증 계약 | 릴리스·빌드·게이트 전환 기준 |
| [`04_external_standards_and_sources.md`](04_external_standards_and_sources.md) | 리눅스 커널 문서·헤더·`IETF RFC`·`man7.org`·포스트모템·오픈소스 116건 원전과 실제 코드 파일 1:1 근거 매핑 | [`raw_evidence/external_sources.tsv`](raw_evidence/external_sources.tsv) 연동 |
| [`05_full_follow_along_blueprint.md`](05_full_follow_along_blueprint.md) | 저장소의 **모든 소스 파일**을 전방 의존성 위상 순서대로 역추적·복원 검증하기 위한 선행 의존, 핵심 원리, 확인 명령 219파일 의존성 역추적 해부도 | 전체 파일 100% 커버리지 자동 검증 |
| [`audit_rounds/40_rounds_audit_log.md`](audit_rounds/40_rounds_audit_log.md) | 40회 무맥락(Cold)·무캐시(No-Cache) 검증 및 개선 반복 기록 | Round 01 ~ Round 40 누적 기록 |
| [`audit_rounds/rounds_ledger.json`](audit_rounds/rounds_ledger.json) | 40회 라운드별 대상, 발견 결함 수, 수정 파일, 무캐시 검증 결과 기계 판독 원장 | 자동 검증 스크립트 확인 대상 |
| [`raw_evidence/`](raw_evidence/) | 원시 벤치마크 JSON, 100랩 실측 리포트, 캡처 샘플, 외부 원전 `TSV`, 무캐시 로컬 테스트·빌드 로그 스냅샷 | 원시 파일 보존 |

## 2. 기존 [`ref/`](../ref/README.md) 및 [`docs/`](../docs/README.md)와의 역할 경계

- **`references/` (본 디렉터리)**: 사람이 이 저장소를 신뢰하고 모든 코드를 역추적·복원 검증할 수 있도록 **검증된 사실, 제거된 과대포장, 결함 수정 내역, `glibc` 전환 근거, 외부 원전-코드 매핑, 40회 감사 기록**을 모아 둔 근거 정본입니다.
- **`ref/`**: 외부 116종 문서 스냅샷(`ref/snapshots/`)과 오픈소스 클론(`ref/oss/`), 로컬 커널 `BPF Type Format (BTF)` 헤더(`ref/local/.../vmlinux.h`)를 오프라인 동기화(`ref/sync_ref.py`)하는 도구·캐시 디렉터리입니다. 기존 `Makefile`과 `progs/Makefile` 호환성을 위해 경로를 유지합니다.
- **`docs/`**: 사람 중심의 반증 기반 코드베이스 해부 9장(`docs/learning/01~09`), 상세 가이드(`docs/GUIDE.md`), 계층별 기술 명세 및 정적 웹 쇼케이스(`docs/index.html`)를 보관합니다.
