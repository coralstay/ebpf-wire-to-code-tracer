---
title: 40-rounds-audit-log
description: 'ebpf-wire-to-code-tracer 40회 무맥락(Cold)·무캐시(No-Cache) 검증 및 고도화 반복 원장'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-23'
updated_date: '2026-12-23'
---

# 40회 무맥락 · 무캐시 검증 및 고도화 반복 원장 (Round 01 ~ Round 40 완료)

기계 판독 원장: [`rounds_ledger.json`](rounds_ledger.json) (`40/40` 라운드 기록 완료) · 최종 무캐시 클린룸 로그: [`../raw_evidence/uncached_local_verification.log`](../raw_evidence/uncached_local_verification.log)

## 전체 40회 반복 기록

| 라운드 | 블록 | 대상 범위 | 무맥락 감사 | 무캐시 검증 | 주요 발견 및 조치 |
| :-: | :--- | :--- | :-: | :-: | :--- |
| **01** | Block 1 | `progs/*` (12 C/H파일 + `progs/Makefile`) | Cold R01 | 정적·ABI 검증 | 54훅·24맵 확인, RHEL9 ABI 결합·XDP·MSG_PEEK·UDP·kfree_skb·u64 언더플로·`progs/Makefile` 결함 식별 |
| **02** | Block 1 | `daemon/*` (7파일) | Cold R02 | 정적·ABI 검증 | 스텁 0건 확인, `SIGPIPE` 누수·`sig_atomic_t`·`errno`·`0x02` 충돌·드롭 언더플로·uprobe 2배 오차·ELF/cap 결함 식별 |
| **03** | Block 1 | `bin/kray`, `kray/*` (84파일) | Cold R03 | `python3 -B -W always` | 순환 임포트 0건 확인, Python 3.15 `_pack_` 경고·빈 경로 `cwd`·MCP mode 덮어쓰기·sudo 정리·`kray-daemon`명·드롭 공식·DNS 오분류·`scorecard_renderer` 결함 식별 |
| **04** | Block 1 | 빌드·릴리스·스크립트·플레이그라운드·테스트 | Cold R04 | `unittest`, `ruff` | `musl` 잔재 전수 매핑, `160/160` 8x20 반복·`mock_server` 10종 분기·`playground` `--proto` 50실패/IPv6 오기·인자 순서 버그·로컬 경로 유출 6파일 식별 |
| **05** | Block 1 | 문서·웹·배지·`references/` 초기 구축 | Cold R05 | 링크·JSON 대조 | 6대 과대포장 확정 및 [`references/`](../README.md) 근거 허브와 원시 증빙(`raw_evidence/`) 최초 구축 |
| **06** | Block 2 | `.github/workflows/release.yml` | R04→R10 | 워크플로 검증 | `alpine:3.21` `musl -static` 제거 → `rockylinux:9` `glibc 2.34+` 빌드 + `rockylinux:9`/`debian:12-slim`/`ubuntu:24.04` 매트릭스 + CI 오프라인 스위트 추가 |
| **07** | Block 2 | `verify_release_gate.py`, `Makefile`, `progs/Makefile`, `Dockerfile`, `badges/release.svg`, `kray_help.py` | R04→R10 | `ruff`, `make -n ARCH=x86` | `glibc` ELF 게이트(`libc.so.6` 필수, `musl` 차단, `GLIBC <= 2.34`, `NX`, `strip`), `ARCH=arm64` `vmlinux.h` 가드, fish 완성·테스트 타깃 정리 |
| **08** | Block 2 | `tests/test_cli_installable.py` | R10 | `python3 -B -W error` | `release.yml` `glibc` 계약 및 `musl` 부재 역검증, `verify_release_gate.py` `glibc` 허용/거부 테스트 전환 |
| **09** | Block 2 | `kray/abi/events.py`, `kray/transport/safe_regex.py`, `tests/test_verification_suite.py` | R10 | `python3 -B -W error` (148 tests) | `ctypes.LittleEndianStructure` 자연 정렬로 Python 3.15 경고 0건, `importlib`로 `sre_parse` stdlib 적합도 통과 |
| **10** | Block 2 | Block 2 `glibc` 전환 콜드 재감사 | Cold R10 | `python3 -B -W error` | R10이 적발한 `readelf -V` fail-open·`LC_ALL=C`·`PT_INTERP ld-musl`·`libc.so.6` 누락 테스트 갭 즉시 봉인 |
| **11** | Block 3 | `tests/test_failure_conditions.py` | R04/R05 | `python3 -B tests/test_failure_conditions.py` | 로컬 절대경로 제거, "160 Discrete Failure Injections" 제거, `FAIL-05` 시드 고정, `FAIL-07` 실제 64슬롯 랩어라운드(72→64) 검증 추가 |
| **12** | Block 3 | `scripts/site_data.py`, `scripts/showcase_scenarios.py`, `docs/app.js`, `kray/verify_scenarios.py` | R03/R05 | `build_site.py --check --strict` | `service_p999_overhead_pct`(+104.78%) 데이터셋 포함, 100시나리오 5분류·95.49% 조건·링버퍼 순감소율 정직 표기 |
| **13** | Block 3 | `README.md`, `docs/GUIDE.md`, `docs/README.md` | R05→R25 | `test_scen_105` | `musl -static` 제거 → `glibc 2.34+`, 과대포장 전면 제거, `references/` 허브 연결 |
| **14** | Block 3 | `docs/index.html`, `docs/data.json`, `docs/data.js` | R05→R25 | `build_site.py --check --strict`, `test_showcase_site` | 히어로 KPI·다이어그램·검증 카드의 `musl` 제거 및 `+104.78%`·100시나리오·로컬 실패 조건 정직화 |
| **15** | Block 3 | `kray/help_docs.py`, `kray/host_ops.py`, `kray/sla/scorecard_renderer.py` | R03/R05 | `test_unit_transport_and_sla.py`, `ruff` | RFC 3393 라벨 교정, `MEASURED (Overhead Warning)`, `hygiene_status`, `### 3.1`, "live packet payloads"/"304 checks" 과장 문구 제거 |
| **16** | Block 4 | `docs/learning/01_theory_ebpf_and_phantom_latency.md` | R05→R25 | `build_site.py --check --strict` | 10만 줄 저장소 5덩어리 해부, 19파일 핵심 C 엔진 구조, 유령 지연 4대 사각지대 및 정직한 한계 전면 재작성 |
| **17** | Block 4 | `docs/learning/02_theory_l2_to_l7_and_64b_abi.md` | R05→R25 | `build_site.py --check --strict` | 5맵 문맥 인계 사슬, 6모듈 54훅·24맵, 64B 자연 정렬 ABI, L5 vs L7 App Gap, 3가지 정직한 예외 전면 재작성 |
| **18** | Block 4 | `docs/learning/03_theory_always_on_arm64_and_postmortems.md` | R05→R25 | `build_site.py --check --strict` | Always-On 2단 엔진, `musl` 대신 `glibc 2.34+` 공학적 근거, ARM64 `.eh_frame`·`cgroup v2`, 5대 실전 결함 교훈 전면 재작성 |
| **19** | Block 4 | `docs/learning/04_use_setup_doctor_and_offline.md` | R05→R25 | `build_site.py --check --strict` | Track A 리눅스 `glibc` 빌드·설치 vs Track B macOS 원격 제어, `kray doctor`, 오프라인 30프로토콜 실습 재작성 |
| **20** | Block 4 | `docs/learning/05_use_live_runtimes_node_jvm_py_c.md` | R05→R25 | `build_site.py --check --strict` | Node.js·OpenJDK·Native C Uprobe·Python 독립 실행 미니 서버 코드 및 출력 해석 체크포인트 재작성 |
| **21** | Block 4 | `docs/learning/06_use_verify_100_selftest_and_e2e.md` | R05→R25 | `build_site.py --check --strict` | 4대 검증 체계 실체 비교, `mock_server` 10종 실제 분기, SLA `p99.9 +104.78%` 해석, `tests/native/` 역할 정리 |
| **22** | Block 4 | `docs/learning/07_build_kernel_bpf_probe_and_maps.md` | R05→R25 | `test_scen_105`, `build_site --strict` | 0단계 40줄 표준 `libbpf` 워밍업 + `progs/` 12 C/H파일·`progs/Makefile` 위상 순서 및 `#L` 심볼 앵커 재작성 |
| **23** | Block 4 | `docs/learning/08_build_static_daemon_and_uprobe.md` | R05→R25 | `test_scen_105`, `build_site --strict` | `daemon/` 7파일 위상 순서, 7단계 수명 주기, `glibc 2.34+` 빌드·ELF 게이트, Phase 3 `tests/native/` 연계 재작성 |
| **24** | Block 4 | `docs/learning/09_build_python_cli_and_verification_gates.md` | R05→R25 | `test_scen_105`, `build_site --strict` | `kray/` 83 `.py` + `bin/kray` 9단계 위상 순서 + `scripts/`·`playground/`·`tests/` 전체 따라치기 및 무캐시 검증 완성 |
| **25** | Block 4 | 9장 학습서·활성 문서 콜드 독자 검증 및 보정 | Cold R25 | `test_scen_105`, `build_site --strict` | 19개 `#L` 앵커 오차, 84 vs 81 파일 수, `rx_sk` 6.11 통일, `cgroup v2` 64/128 MiB 조건, `COMPLETE_LEARNING_REFERENCE` Book I·`index.html:194` 잔여 `musl` 전량 보정 |
| **26** | Block 5 | `progs/` 5개 커널 BPF 모듈 하드닝 | R01→R30 | `make clean && make sim-lib` (`-Wall -Werror`) | XDP ARP 직접 `__builtin_memcpy`, `kfree_skb` `skb_egress_map` 삭제, outbound UDP 보호, `MSG_PEEK` 필터·`call_depth==0`, `sched_waking` `last_stage_ts`, `u64` 언더플로 가드 적용 |
| **27** | Block 5 | `daemon/` 7개 C 데몬 파일 하드닝 | R02→R30 | `make clean && make sim-lib` (`-Wall -Werror`) | `sig_atomic_t exiting`, `CAP_BPF+CAP_PERFMON+CAP_NET_ADMIN`, `errno` 보존·`nanosleep`, entry-only uprobe 속도 제한, 드롭 언더플로, `0x02` 계층 마스크, ELF `STT_FUNC`/`SHN_LORESERVE`/unsigned `pc_range`, `SIGPIPE`+`sigaction`, `INT32_MAX` PID 상한·`EX_SOFTWARE` |
| **28** | Block 5 | `kray/` 제어 평면 핵심 모듈 버그 수정 | R03→R30 | `ruff`, `unittest` (`-W error`) | 빈 `binary_path` `cwd` 차단, MCP `default_mode` 보존, `kray-daemon` 프로세스명 인식, `compute_final_drop_count` 통합, DNS 포트 53 vs WebSocket 분리, `sudo` 자식 안전 종료, `scorecard_renderer` CC<=12 추출 |
| **29** | Block 5 | `tests/`, `playground/`, `release.yml`, `verify_release_gate.py` | R04→R30 | `ruff`, `unittest` (166 tests) | C 시뮬레이터 15인자 순서 교정, `catalog_1000` `--proto` 50건·IPv6 `jhash` 제거, 테스트 로컬 경로 유출 0건화, `release.yml` 정적 아카이브 실패 닫힘, Linux `readelf` 부재 실패 닫힘, `test_f20` 추가 |
| **30** | Block 5 | Block 5 코드 변경 전체 콜드 코드 감사 및 즉시 보정 | Cold R30 | `make sim-lib`, `ruff`, `unittest`, `FAIL-01~08` | R30이 적발한 10건(파이프 `fflush` 종료, `nanosleep` `errno`, `kfree_skb` 조기 반환 맵 삭제, UDP `target_port`, `MSG_PEEK` 역할·`req_id==0`, 부모 `call_depth==0`, 핸드오프 `last_stage_ts`, 스로틀 마스크 정리, `u64` 언더플로, portless iSCSI 우선) 전량 수정 |
| **31** | Block 6 | `references/01_claim_and_metric_audit.md` | R35 | 링크·수치 교차 대조 | `C-01..C-10` 전체 조치 결과·수정 파일·`rx_sk` Linux 6.11+(`c53795d48ee8`) + `PARM5`(<5.19) 정합성 반영 |
| **32** | Block 6 | `references/02_code_implementation_audit.md` | R35 | 파일·줄 수 실측 대조 | `D-01..D-06` 완료 상태, 정확한 최신 줄 수(`progs` 5,033L · `daemon` 3,243L · `kray+bin` 24,820L), 명시적 경계·미검증 범위 반영 |
| **33** | Block 6 | `references/03_glibc_migration_decision.md` · `raw_evidence/` | R35 | `tests/test_failure_conditions.py --iterations 20` | `_ALLOWED_GLIBC_RUNTIME_LIBS`·Full RELRO·실패 닫힘 정적 아카이브 명세 갱신 및 20회 반복 결정론 JSON 스냅샷 생성 |
| **34** | Block 6 | `ref/sources.tsv` · `references/04_external_standards_and_sources.md` | R35 | `test_17_ref_manifest_and_offline_sync_cli` | `alpine_about`·`license_agpl3` 과거 참고 표기, `external_sources.tsv` 동기화, 04번 문서 원전 ID 1:1 일치 검증 |
| **35** | Block 6 | `references/05_full_follow_along_blueprint.md` · `references/` 콜드 감사 | Cold R35 | `test_f20`, `build_site --strict`, `test_scen_105` | 전 파일 역할·의존·확인 명령 자동 생성 및 R35 지적 14건(`playground`/`tests` 전방 임포트, `openloop_stats` 헤더, `test_f20` 경로 리터럴 등) 즉시 해소 |
| **36** | Block 7 | 적대적 콜드 감사 — 문서·코드 정합성, 링크, `#L` 앵커 | Cold R36 | `build_site --strict`, `test_scen_105` | 5건 `#L` 1~2줄 오차(`tracer_daemon.c#L19-L22`, `events.py#L63-L83`, `kray_abi.h#L172-L189`, `daemon_preflight.h#L164-L194`, `tracer_l4_tcp.bpf.c#L643-L666`), 파일 수 합산, 8장 아카이브 문구 보정 |
| **37** | Block 7 | 적대적 콜드 감사 — `musl` 잔재, 과대포장, 개인 경로 | Cold R37 | `test_f20`, `test_unit_transport_and_sla`, `ruff` | `ref/FASTER_AND_BETTER_EBPF.md`·`COMPLETE_LEARNING_REFERENCE`·`ADR-02` `musl` 잔재 제거, 6개 파일 `tcp_recvmsg PARM5` 경계 통일, `scorecard_renderer` `service_p999`·RFC 3393 표 교정, `test_f20` 정규식 전환 |
| **38** | Block 7 | 적대적 콜드 감사 — 따라치기 순서·의존성 그래프·실행 스니펫 | Cold R38 | `gen_blueprint.py` (0 forward deps), `build_site --strict` | 루트 `Makefile`·`tapes/`·`test_live_packets` 선행 배치, `py_compile` → 무캐시 `ast.parse` 전환, `test_verification_suite` 단독 실행 표기, `playground/` 9장 반영, PEP 420·`PATH` 안내, 5장 `sudo kray` `0600`/`secure_path` 함정 제거 |
| **39** | Block 7 | 적대적 콜드 감사 — 쇼케이스, README 형식, `references/`, `glibc` 릴리스 게이트 | Cold R39 | `docsync --strict`, `source-header --strict`, `test_15`/`16` | `release.yml` `BPF_EXTRA_CFLAGS`/`C_INCLUDE_PATH`·`Dockerfile` `crb` 빌드 결함 수정, `verify_release_gate.py` Full RELRO(`GNU_RELRO`+`BIND_NOW`)·`--max-glibc ""`·`--expect-downloader curl` 강제, `site_data.py` `service_p999` 경로 수정, `docsync check --strict` PASS(0건) |
| **40** | Block 7 | 최종 클린룸 무캐시 전수 검증 및 40회 원장 봉인 | R36–R39 수렴 | 전체 무캐시 빌드·린트·단위·보안·적합도·쇼케이스·`docsync`·`source-header` | `__pycache__`/`.ruff_cache` 전량 삭제 후 전체 스위트 100% 통과, 바이트코드 생성 0건 확인, [`uncached_local_verification.log`](../raw_evidence/uncached_local_verification.log) 보존 및 40회 원장 완결 |
