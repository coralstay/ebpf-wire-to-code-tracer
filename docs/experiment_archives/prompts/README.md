# 프로젝트 전체 프롬프트 · 어시스턴트 출력 대화 아카이브 (`prompts/`)

> 본 디렉터리는 `ebpf-wire-to-code-tracer (kray)` 프로젝트 시작(`2026-10-29`)부터 현재까지의
> **모든 세션 사용자 입력 프롬프트와 어시스턴트 출력 응답을 생략(`<truncated>`) 없이 보존**한 정제 아카이브입니다.
> 공개 저장소 보호를 위해 로컬 홈 경로(`<HOME>`)와 `file://` 로컬 링크는 `<REPO>`/`~`로 정제되며,
> 무가공 원본 `JSONL` 백업은 `.gitignore` 대상인 `docs/experiment_archives/raw_transcripts/`에 로컬 보관됩니다.

- **마지막 추출 시각 (UTC)**: `2026-12-13T11:01:14Z`
- **누적 규모**: 총 **`5`개 세션** · 사용자 프롬프트 **`303`건** · 어시스턴트 출력 **`761`건** (`2118.5 KiB`)

## 세션별 대화록 색인

| # | 세션 문서 | 기간 (UTC) | 사용자 프롬프트 | 어시스턴트 출력 | 크기 | 핵심 내용 |
| :---: | :--- | :--- | ---: | ---: | ---: | :--- |
| **01** | [01_genesis_fe34d401.md](01_genesis_fe34d401.md) | `2026-10-29` | `26` | `31` | `165.8 KiB` | Brendan Gregg BPF book ingestion, Rocky Linux 9.8 kernel source analysis, and PROMPT_SPEC.md formulation |
| **02** | [02_spec_audit_45f25f88.md](02_spec_audit_45f25f88.md) | `2026-10-29 .. 2026-11-04` | `53` | `83` | `442.9 KiB` | 10-round pre-implementation design defect audit, initial eBPF implementation, documentation consolidation, and session handoff |
| **03** | [03_impl_ebpf_146f4985.md](03_impl_ebpf_146f4985.md) | `2026-11-04 .. 2026-12-10` | `66` | `266` | `528.8 KiB` | 7-layer eBPF modularization, 100 scenarios, Phase 5-9 real-kernel closure, DRAFT-1 RingBuf scaling, DRAFT-2 SLA benchmark, DRAFT-3 kickoff |
| **04** | [04_auditor_acb4a18e.md](04_auditor_acb4a18e.md) | `2026-11-05 .. 2026-12-10` | `110` | `164` | `671.2 KiB` | 40-agent codebase audit, live Rocky Linux 9.8 kernel ground-truth tracing, Round 1-4 red-team verification, and 4-tier test pyramid |
| **05** | [05_cli_release_ref_c98dc3dd.md](05_cli_release_ref_c98dc3dd.md) | `2026-12-12 .. 2026-12-13` | `48` | `217` | `310.0 KiB` | DRAFT-3 Always-On, installable kray CLI, musl static v2.0.1-v2.0.3 + SLSA, 1,000-scenario playground, Step 0/Phase 1 ADR-02 (30 test contracts), 113-source ref/ + postmortems, GPL-2.0-only unification, dir/CLI cleanup, R-1~R-4 refactoring |

## 재추출 · 검증 · 오프라인 검색 명령어

```bash
# 1. 새 대화가 쌓였을 때 모든 세션의 프롬프트·출력을 다시 추출 (마크다운 정제 + 원본 JSONL 로컬 백업)
python3 scripts/export_prompts_archive.py export

# 2. 공개 저장소 안전성 검수 (민감 토큰 0건 · 로컬 홈 경로 0건 · 구 심볼릭 링크 0건)
python3 scripts/export_prompts_archive.py verify

# 3. 전체 세션 프롬프트·출력 오프라인 정규식 검색
python3 scripts/export_prompts_archive.py search "musl"
python3 scripts/export_prompts_archive.py search -i "DRAFT-3"
```

- 세션 목록 단일 정본: [sessions.tsv](sessions.tsv)
- 추출·검증 스크립트: [export_prompts_archive.py](../../../scripts/export_prompts_archive.py)
- 마스터 실험 연대기: [00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md](../00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md)
