# `ref/` — 공식 원전 · 표준 명세 · 오픈소스 동기화 허브

> `README.md`와 `kray` 설계 전반의 근거가 되는 **공식 문서 · 리눅스 커널 원본 헤더/커밋 · `man7.org` 매뉴얼 · `IETF RFC` · `IEEE`/`DWARF`/`SFrame`/`OTEP`/`SLSA` 규격 · 실전 프로덕션 포스트모템 · 공식 오픈소스 저장소 116종**을 한곳에서 관리하고, 로컬 오프라인 스냅샷 다운로드 · 오픈소스 연결/복제 · 업스트림 갱신 감지 · 오프라인 검색을 수행하는 디렉터리입니다.

---

## 1. 디렉터리 구조와 Git 추적 경계

```text
ref/
├── README.md                    # [Git 추적] 본 허브 문서 (구조 · 동기화/갱신/검색 사용법)
├── sources.tsv                  # [Git 추적] 116종 공식 원전 · 포스트모템 · 오픈소스 단일 정본 매니페스트 (SSOT)
├── sync_ref.py                  # [Git 추적] Python 3.9+ 표준 라이브러리 동기화 · 변경감지 · 검색 CLI
├── EXCERPTS.md                  # [Git 추적] 42선 공식 원전 페이지·절·원문 발췌(Verbatim Excerpt) 아카이브
├── FASTER_AND_BETTER_EBPF.md    # [Git 추적] kray 9대 시행착오 복기 및 더 빠르고 나은 eBPF 개발 플레이북
├── ASYNC_STACK_AND_ELF_RESEARCH.md # [Git 추적] 비동기 스레드 컨텍스트·스택·OTEP 4719/4947·SFrame·실제 소스코드 조사 보고서
├── PRODUCTION_EBPF_POSTMORTEMS.md  # [Git 추적] Datadog·Polar Signals·Cilium·Grafana Beyla·Linux 커널 실전 eBPF 삽질 사례 및 테스트 보강 매핑
├── snapshots/                   # [.gitignore] 내려받은 96종 공식 문서/커널 헤더/포스트모템 오프라인 UTF-8 스냅샷 + state.json
└── oss/                         # [.gitignore] 20종 공식 오픈소스 저장소 (로컬 복제본 · 대용량 .url 포인터) + local/(커널 소스/PDF)
```

- **왜 `snapshots/`와 `oss/`는 `.gitignore`로 분리했는가 (`Why`)**: 수 MiB 텍스트 스냅샷과 수백 MiB 외부 오픈소스 저장소를 Git 이력에 직접 커밋하면 저장소가 비대해집니다. 대신 정본 목록(`sources.tsv`), 동기화 도구(`sync_ref.py`), 핵심 발췌(`EXCERPTS.md`), 시행착오 플레이북(`FASTER_AND_BETTER_EBPF.md`)만 Git에 추적하고, 로컬 머신에서는 `python3 ref/sync_ref.py fetch` 한 줄로 모든 오프라인 스냅샷과 오픈소스 코드를 재현합니다.
- **기존 [`docs/`](../docs/README.md)와의 역할 분담**:
  - `docs/`: 본 프로젝트 내부에서 작성한 설계 명세, 아키텍처 결정 기록, 커널 분석, 실험 로그, 실커널 벤치마크 보고서 및 프롬프트 아카이브(Git 100% 추적).
  - `ref/`: 외부 공식 원전·표준 명세·오픈소스·로컬 커널 BTF/PDF를 `sources.tsv` 단일 정본으로 **재현 가능하게 내려받고, 업스트림 변경을 감지해 최신 상태로 유지하는 외부 원전 단일 허브**.

---

## 2. 사용법 (`ref/sync_ref.py` — 외부 의존성 0 · Python 3.9+)

```bash
# 1. 전체 116종(공식 문서/커널 헤더/포스트모템 96종 + 오픈소스 20종) 일괄 다운로드 · 연결 · 최신화
python3 ref/sync_ref.py fetch

# 2. 공식 문서 스냅샷만 또는 오픈소스 저장소만 선택 동기화
python3 ref/sync_ref.py fetch --docs-only
python3 ref/sync_ref.py fetch --oss-only
python3 ref/sync_ref.py fetch --group faster-ebpf-docs
python3 ref/sync_ref.py fetch --id rfc9669_bpf_isa

# 3. 업스트림 문서(ETag / Last-Modified / SHA-256) 및 오픈소스(git ls-remote HEAD) 변경 여부 점검
python3 ref/sync_ref.py check
python3 ref/sync_ref.py check --oss-only

# 4. 현재 로컬 스냅샷 · 오픈소스 확보 현황 확인 (완전 오프라인)
python3 ref/sync_ref.py status

# 5. 내려받은 96종 공식 원전 스냅샷 + EXCERPTS.md + FASTER_AND_BETTER_EBPF.md 오프라인 정규식 검색
python3 ref/sync_ref.py search "MAX_BPF_STACK"
python3 ref/sync_ref.py search -i "BPF_MAP_TYPE_SK_STORAGE"
python3 ref/sync_ref.py search "uprobe\.multi"

# 6. 등록된 전체 원전 목록 조회 (그룹·종류 필터 지원)
python3 ref/sync_ref.py list --group oss-faster-ebpf
```

> **대용량 저장소(`torvalds/linux`, `aquasecurity/btfhub-archive`) 처리**: 기본 `fetch`에서는 디스크 과점유를 막기 위해 `ref/oss/<id>.url` 포인터 파일과 원격 `HEAD` 커밋 해시만 기록합니다. 얕은 클론이 꼭 필요할 때만 `--include-large` 플래그를 명시해 내려받을 수 있습니다(예: `python3 ref/sync_ref.py fetch --id oss_btfhub_archive --include-large`).

---

## 3. 수록 원전 그룹 요약 (116종 — 상세 목록은 [sources.tsv](sources.tsv))

| 그룹 (`group`) | 건수 | 유형 (`kind`) | 수록 내용 |
| :--- | :---: | :--- | :--- |
| `readme-kernel-bpf` | 8 | `doc` | 리눅스 커널 공식 `eBPF` 핵심 문서 (`verifier`, `btf`, `libbpf_overview`, `ringbuf`, `map_hash`, `map_array`, `maps`, `bpf_design_QA`) |
| `readme-kernel-subsys` | 10 | `doc` | 커널 서브시스템 공식 문서 (`tracepoints`, `kprobes`, `uprobetracer`, `af_xdp`, `scaling`, `CFS`, `EEVDF`, `cgroup-v2`, `blk-mq`, `memory-barriers`) |
| `readme-kernel-src` | 8 | `raw` / `doc` | 업스트림 리눅스 커널 원본 헤더 4종(`filter.h`, `sysfs_btf.c`, `dropreason-core.h`, `brk-imm.h`) + 핵심 도입 커밋 4종 |
| `readme-man` | 10 | `doc` | `man7.org` 리눅스 공식 매뉴얼 (`bpf(2)`, `bpf-helpers(7)`, `capabilities(7)`, `tcp(7)`, `unix(7)`, `socket(7)`, `epoll(7)`, `futex(2)`, `elf(5)`, `sysexits.h(3head)`) |
| `readme-standards` | 19 | `doc` | `IETF RFC` 6종(`791/768/8200/9293/9113/8446`), `IEEE 802.1Q`, `DWARF 5`, `GCC __atomic`, `GNU strip/ld`, `Alpine`, `PEP 517`, `SLSA`, `GitHub Attestations`, `GPL-2.0`/`AGPL-3.0`, `eBPF Foundation`, `Nakryiko CO-RE` |
| `faster-ebpf-docs` | 15 | `doc` | **더 빠르고 나은 eBPF 개발 핵심 원전** (`IETF RFC 9669 BPF ISA`, `BPF_PROG_RUN`, `BPF_MAP_TYPE_SK_STORAGE`, `BPF_MAP_TYPE_TASK_STORAGE`, `fentry`/`fexit`, `kprobe.multi`/`uprobe.multi`, `SOCK_OPS`, `bpf_loop()`, `kfuncs`, `Nakryiko CO-RE Reference Guide`) |
| `async-elf-specs` | 8 | `raw` / `doc` | **비동기 컨텍스트 · ELF 언와인딩 최신 원전** (`OTEP 4719` Process Context, `OTEP 4947` ELF TLS Thread Context, `GNU SFrame` `PT_GNU_SFRAME`, Linux `kernel/unwind/user.c`, `rseq.h`, `prctl.h`) |
| `compat-stack-specs` | 10 | `raw` / `doc` | **향후 `ADR-02 (Proposed)` 멀티 커널(`5.15`~`7.0`) 호환성 & Java·Python·Node.js 꼬리 스택 조사 원전** *(주의: `v2.0.4` 미구현 제안 자료이며 로컬 실커널 검증은 Rocky Linux 9.8 단일 가상 머신 한정)* (`jit-interface.txt`, `block_rq_completion` 커밋 `d5869fdc189f`, `BPF_MAP_TYPE_STACK_TRACE`, `bpf_get_stackid()`, Python 3.12+ `-X perf`, Node.js `--perf-basic-prof`, `libuv` 디자인, OpenJDK JEP 444 가상 스레드, `kernel.org` 장기 지원표, `bpftool-gen(8)`) |
| `postmortems-warstories` | 8 | `raw` / `doc` | **실전 프로덕션 eBPF 포스트모템 · 삽질 원전** (Datadog 6대 프로덕션 교훈, Polar Signals DWARF 스택 해제, Brendan Gregg `perf`/JIT 맵, Grafana Beyla 분산 추적, Cilium `BPF_PROG_RUN`·검증기 테스트, Linux `stackmap.c`·`veristat.c`, `proc_pid_status(5)` `NSpid`) |
| `oss-readme` | 7 | `oss-git` / `oss-link` | `torvalds/linux`, `libbpf`, `libbpf-bootstrap`, `bpftool`, `xdp-tutorial`, `iovisor/bcc`, `actions/attest-build-provenance` |
| `oss-faster-ebpf` | 13 | `oss-git` / `oss-link` | `virtme-ng`, `btfhub-archive`, `cilium/ebpf`, `aya-rs/aya`, `grafana/beyla`, `opentelemetry-ebpf-instrumentation`, `opentelemetry-ebpf-profiler`, `polarsignals/custom-labels`, `jvm-profiling-tools/perf-map-agent`, `coroot-node-agent`, `bpftrace`, `cilium/tetragon`, `parca-agent` |

---

## 4. 바로 읽기 추천 문서

1. **[PRODUCTION_EBPF_POSTMORTEMS.md](PRODUCTION_EBPF_POSTMORTEMS.md)** — Datadog·Polar Signals·Cilium·Grafana Beyla·Linux 커널 실전 삽질 사례와 향후 `ADR-02 (Proposed)` Step 0/Phase 1 테스트 보강 매핑 *(현재 `v2.0.4` 미구현 제안 자료)*.
2. **[ASYNC_STACK_AND_ELF_RESEARCH.md](ASYNC_STACK_AND_ELF_RESEARCH.md)** — 향후 `ADR-02 (Proposed)` 비동기 스레드 컨텍스트·스택 조사를 위한 `OTEP 4719/4947`, `SFrame`, Linux `unwind_user`, `OTel eBPF Profiler`/`OBI`/`Custom Labels` 실제 소스코드 조사 보고서 *(현재 `v2.0.4` 미구현)*.
3. **[FASTER_AND_BETTER_EBPF.md](FASTER_AND_BETTER_EBPF.md)** — `kray`를 만들며 겪은 9가지 시행착오와 더 빠르고 나은 eBPF 개발 플레이북.
4. **[EXCERPTS.md](EXCERPTS.md)** — `README.md` 30선 + 고도화 원전 12선, 총 42개 공식 원전 문구 발췌(Verbatim Excerpt) 및 로컬 스냅샷 대응표.
5. **[sources.tsv](sources.tsv)** — 116종 전체 원전 URL·설명 단일 정본.
