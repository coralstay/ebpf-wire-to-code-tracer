# [제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부

> 학습 단계: Stage 3 · 제작하기 (3/3장 · 전체 9/9장 · 2차 목표 제어 평면·검증 -> 3차 목표 확장·웹·배포) — 데몬 출력을 해석·표시·진단·검증하는 무의존 Python 3.9+ 제어 평면(kray/ 96 + bin/kray = 97파일 · 27,323줄), 스크립트(11개), 플레이그라운드(5개), 테스트 스위트(16개)를 순환 임포트 0건 순서와 단계별 즉시 테스트 매핑으로 역추적·복원 검증합니다.

**이전 장**: [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부](08_build_static_daemon_and_uprobe.md) · **219파일 의존성 역추적 해부도**: [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)

---

## 1. 순환 임포트 0건의 9단계 위상 순서와 목표별 즉시 테스트 전략

`kray/` 아래 96개 `.py` 모듈과 `bin/kray`를 추상 구문 트리(`AST`)로 검증하면 전방·순환 임포트는 `0`건입니다. 다만 `kray/cli/` 안에 리프 헬퍼와 최상위 진입점이 섞여 있으므로 아래 9단계 위상 순서와 패키지 말미 `__init__.py` 규칙을 지켜야 매 파일 직후 `python3 -B -W error -c "import <모듈>"`이 통과합니다. 특히 테스트를 맨 끝까지 미루지 말고 `Stage 0~3C -> abi/proto/perf_map 단위 테스트`, `Stage 4~7 -> runtime/gateway/sla 단위 테스트`, `Stage 8 -> CLI 테스트`로 묶어 `2차 목표 제어 평면·검증`을 먼저 마친 뒤 `3차 목표 확장·웹·배포`로 확장합니다.

---

## 2. 바이트 계약과 전송 어댑터 — Stage 0 ~ Stage 2 (`abi`, `transport`, 초기 `cli`)

제어 평면 의존성 역추적·복원의 출발점은 커널 데몬의 출력을 받아들이는 순수 바이너리 계약(`Stage 0`), 안전 입출력 어댑터(`Stage 1`), 그리고 하위 계층이 공통으로 참조하는 초기 명령줄 리프 모듈(`Stage 2`)입니다. Python 3 PEP 420 암묵적 네임스페이스 패키지 규칙을 활용하므로 각 하위 패키지의 `__init__.py`는 해당 단계의 마지막에 작성해야 전방 임포트 충돌이 생기지 않습니다. 특히 `kray/abi/events.py`는 C의 `64`바이트 `kray_event_t`와 `16`바이트 `kray_runtime_cfg_t`를 자연 정렬된 `ctypes.LittleEndianStructure`로 1:1 매핑해 Python `3.9`~`3.15+`에서 경고 없이 동작합니다.

| 단계 | 디렉터리 · 파일 순서 (왼쪽 -> 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시) |
| :-: | :--- | :--- | :--- |
| **Stage 0** | `kray/__init__.py` -> `kray/abi/constants.py` -> `events.py` -> `metadata_decoder.py` -> `abi/__init__.py` -> `kray/catalog_100.py` -> `kray/_pep517.py` | 16B/64B 바이너리 ABI 구조체, 계층·플래그 상수, 100시나리오 정적 테이블, 무의존 PEP 517 백엔드 | `python3 -B -W error -c "import kray.abi, kray.catalog_100"` |
| **Stage 1** | `kray/transport/`: `cache_store.py`, `process_runner.py`, `safe_regex.py` -> `cli_policy.py` -> `ssh_transport.py` -> `__init__.py` | `O_NOFOLLOW` 캐시, `ManagedSubprocess`, ReDoS 방어 정규식, `NO_COLOR`/`SIGPIPE`, SSH ControlMaster | `python3 -B -W error -c "import kray.transport"` |
| **Stage 2** | `kray/cli/daemon_locator.py`, `trace_args.py` -> `completion.py`, `kray_help.py`, `kray/help_docs.py`, `kray/cli/doctor.py` | 데몬 탐색기, `-P/--packets`·`--packet-format` 인자 검증기, 셸 자동완성, 도움말, `doctor` 사전 진단 | `python3 -B -W error -c "import kray.cli.daemon_locator, kray.cli.trace_args, kray.cli.doctor"` |

---

## 3. 상관 분석, 프로토콜·패킷 디스플레이, 심볼·SLA·렌더링 — Stage 3 ~ Stage 4

기반 계층 위에는 데몬이 흘려보낸 이벤트와 패킷 샘플을 의미 있는 진단 정보로 바꾸는 5개 도메인 패키지를 올립니다. `correlator`가 `64`바이트 이벤트를 `req_id`별로 묶고, `proto`가 오프라인 30종 해부기와 실시간 200바이트 패킷 디스플레이([`kray/proto/packet_display.py`](../../kray/proto/packet_display.py), 민감 헤더 자동 마스킹 포함)를 제공합니다. 이어 `symbolicator`가 `/proc/<pid>/maps`와 `ELF` 오프셋을 역매핑하고, `sla`가 개방 루프 벤치마크 통계를 계산하며, `render`가 이스케이프 강제 HTML 대시보드와 Graphviz·Mermaid 출력을 생성합니다.

| 단계 | 디렉터리 · 파일 순서 (왼쪽 -> 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시) |
| :-: | :--- | :--- | :--- |
| **Stage 3A** | `kray/correlator/`: `request_correlator.py` -> `sim_correlator.py` -> `__init__.py` | `req_id`별 이벤트 상관, TTL 만료, 드롭 수·스레드 토폴로지 해석 | `python3 -B -W error -c "import kray.correlator"` |
| **Stage 3B** | `kray/proto/`: `models.py`, `sample_factories.py` -> `dissectors_l3_l4.py`, `dissectors_l2_l4.py`, `dissectors_l7_db_mq.py`, `dissectors_l7_data.py`, `l7_storage.py`, `l7_web.py` -> `catalog.py` -> `detector.py`, `packet_display.py`, `sample_builder.py` -> `formatter.py` -> `__init__.py` | 30종 오프라인 프로토콜 해부기(L3/L4·DB/MQ 분리) + 실시간 200B 패킷 16진수·ASCII·마스킹 디스플레이(`packet_display.py`) | `python3 -B -W error -c "import kray.proto, kray.proto.packet_display"` |
| **Stage 3C** | `kray/symbolicator/`: `proc_maps.py`, `toolchain.py`, `perf_map.py` -> `source_extractor.py`, `elf_parser.py` -> `disassembler.py` -> `symbolicator.py` -> `__init__.py` | PIE/ASLR 역매핑, `.symtab`/`.dynsym`, 보안 `/tmp/perf-<pid>.map`(`O_NOFOLLOW`·`NSpid`·핫리로드) | `python3 -B -W error -c "import kray.symbolicator"` |
| **Stage 3D** | `kray/sla/`: `c_templates.py`, `openloop_stats.py` -> `kernel_introspect.py`, `scorecard_sections.py`, `scorecard_renderer.py` -> `harness_runner.py` -> `bpf_introspect.py`, `pillars.py` -> `runner.py` -> `__init__.py` | 임베디드 C 부하 생성기, `bpftool -j` 조회, `RFC 3393/5481` 지터, `ABABAB` 성적표 섹션 렌더러 | `python3 -B -W error -c "import kray.sla"` |
| **Stage 4** | `kray/render/`: `dashboard_html.py`, `text_exporters.py` -> `graphviz_renderer.py` -> `__init__.py` | XSS 방어 HTML 대시보드, 7계층 텍스트 매트릭스, DOT/SVG 그래프 | `python3 -B -W error -c "import kray.render"` |

---

## 4. 실행 파이프라인, 원격 게스트, 게이트웨이, 진입점 — Stage 5 ~ Stage 8

도메인 모듈이 모두 완성되면 실제 캡처 실행과 외부 연동 인터페이스를 조립하는 `Stage 5`~`Stage 8`을 역추적·복원합니다. `runtime`은 로컬 데몬·원격 SSH·C 시뮬레이터에서 들어오는 JSON Lines 이벤트·패킷·비동기 메타를 파싱해 7계층 진단 번들과 `DRAFT-4` 정적 스냅샷(`slo_snapshot.py`)을 조립하고, `remote_target`은 원격 리눅스 게스트 안의 배치 검증을 담당합니다. 이어 `gateway`에서 루프백 전용 `REST`·`MCP`·`TUI` 서버를 올린 뒤, `Stage 8`에서 `snapshot_cli.py`, `kray trace`, `kray_main.py`, `bin/kray`까지 연결하면 제어 평면 `97`개 파일이 완성됩니다.

| 단계 | 디렉터리 · 파일 순서 (왼쪽 -> 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시) |
| :-: | :--- | :--- | :--- |
| **Stage 5** | `kray/runtime/`: `comparison.py`, `port_discovery.py`, `bpf_map_ops.py`, `c_harness_bridge.py` -> `capture_parser.py`, `slo_snapshot.py`, `sim_capture.py`, `layer_metrics.py` -> `diagnostics_layers.py` -> `diagnostics_timeline.py` -> `diagnostics_hops.py` -> `diagnostics_builder.py`, `linux_daemon_runner.py` -> `remote_vm_capture.py` -> `live_capture.py` -> `pipeline.py` -> `__init__.py` | 로컬/원격/시뮬레이터 캡처 오케스트레이션, `DRAFT-4` `R_net`/`R_tail`/`R_verdict` 스냅샷, 7계층 진단 빌더 | `python3 -B -W error -c "import kray.runtime, kray.runtime.slo_snapshot"` |
| **Stage 6** | `kray/cli/remote_trace_ops.py`, `remote_claims.py`, `remote_batch_handlers.py` -> `remote_verify_ops.py` -> `kray/cli/__init__.py` -> `kray/remote_target.py` | 원격 리눅스 게스트 5대 클레임·100시나리오 전략 핸들러 배치 실행기 | `python3 -B -W error -c "import kray.remote_target"` |
| **Stage 7** | `kray/gateway/`: `state_store.py` -> `mcp_server.py`, `tui.py` -> `rest_server.py` -> `__init__.py` | 루프백 CSRF/Bearer 가드 REST(`_RestRequestHandlerBase`), JSON-RPC 2.0 MCP, TUI | `python3 -B -W error -c "import kray.gateway"` |
| **Stage 8** | `kray/cli/agent_cli.py`, `snapshot_cli.py`, `kray/host_ops_install.py`, `kray/host_ops_suites.py` -> `kray/host_ops.py` -> `kray/cli/kray_trace.py`, `kray/verify_scenarios.py` -> `kray/cli/krayctl_main.py` -> `kray/cli/kray_main.py` -> `kray/__main__.py` -> `bin/kray` | 최상위 서브커맨드(`trace`·`snapshot` 포함) 통합 라우팅, `EX_USAGE(64)` 가드, `bin/kray` 래퍼 | `python3 -B bin/kray --version && python3 -B bin/kray snapshot --list-profiles` |

---

## 5. 릴리스·실커널 검증·쇼케이스 스크립트와 플레이그라운드 (`Stage 9A`)

제어 평면을 마친 뒤에는 패키징·릴리스·실커널 패킷·Phase 1·DRAFT-4 검증·쇼케이스 생성 스크립트 `11`개(`scripts/*.py`), 정적 웹 자산(`docs/index.html`, `styles.css`, `app.js`), `tapes/` 녹화 스크립트 `9`개, `ref/sync_ref.py`, `install.sh`, 지속적 통합·릴리스 워크플로(`.github/workflows/ci.yml`, `release.yml`), 그리고 `playground/` `5`개 파일을 작성합니다. 특히 실커널 검증기 [`scripts/verify_live_kernel_packets.py`](../../scripts/verify_live_kernel_packets.py)·[`scripts/verify_phase1_live_e2e.py`](../../scripts/verify_phase1_live_e2e.py)·[`scripts/verify_draft4_snapshot.py`](../../scripts/verify_draft4_snapshot.py)와 [`playground/`](../../playground/)를 테스트 스위트보다 먼저 작성해야 합니다.

---

## 6. 16개 테스트 스위트 연계 실행, `FF-10` 게이트 및 1줄 파괴 실험 (`Stage 9B`)

테스트 스위트 `16`개(`tests/*.py`)는 맨 마지막에 한꺼번에 돌리기보다 각 기능 단계를 끝낼 때마다 해당 테스트를 먼저 작성·실행해 피드백을 좁히는 편이 효과적입니다. 예를 들어 `Stage 3` 완료 시 `test_unit_abi_proto_symbolicator.py`와 `test_phase1_mn_and_stack.py`로 바이트 계약·디섹터·`perf_map`을 검증하고, `Stage 7~8` 완료 시 `test_unit_runtime_gateway_correlator.py`·`test_unit_transport_and_sla.py`·`test_cli_installable.py`를 통과시킨 뒤, `test_verification_suite.py` -> `test_audit_remediations.py` -> `test_advanced_quality.py`(`FF-01..10`) 순서로 전체 `219`개 파일 검증을 완결합니다.

| 실험 | 임시 파괴 위치 (1줄) | 기대되는 실패 신호 | 확인하는 제어 평면 불변식 |
| :-: | :--- | :--- | :--- |
| **B9-1** | `kray/abi/events.py` `KrayEvent`에 임의 `c_uint8` 필드 1개 추가 | `tests/test_phase1_mn_and_stack.py` `T0-01` (`64 B` ABI 불변식) 즉시 실패 | 커널 C `kray_event_t`와 Python `ctypes` 구조체의 `64 B` 정합성 |
| **B9-2** | `kray/cli/kray_trace.py`에서 데모 전용 `--proto` 차단 분기 제거 | `tests/test_cli_installable.py` `EX_USAGE (64)` 실패 닫힘 테스트 실패 | 운영 진입점에서 모호한 옵션 무시 금지 |
| **B9-3** | `kray/proto/packet_display.py`에서 `Authorization` 헤더 마스킹 정규식 비활성화 | `tests/test_audit_remediations.py` 자격증명 마스킹 회귀 테스트 실패 | 실시간 `-P` 패킷 출력 시 자격증명 유출 차단 |

```bash
find . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
ruff check --no-cache kray scripts playground tests
ruff check --no-cache --select C901 --config "lint.mccabe.max-complexity=10" kray scripts playground tests
make clean && make sim-lib mock-binaries
make test-offline
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/build_site.py --check --strict --json
```

- **9장 자가 점검 질문**: (1) `kray/runtime/diagnostics_timeline.py`를 `diagnostics_hops.py`보다 먼저 작성해야 하는 이유는 무엇인가? (2) 왜 `kray/cli/` 모듈들을 한 번에 작성하지 않고 `Stage 2`, `Stage 6`, `Stage 8`로 나누어 배치했는가? (3) `FF-10` 적합도 게이트가 강제하는 C 파일 줄 수와 언어별 순환 복잡도 상한은 얼마인가?

> 참고: 전체 `219`개 파일의 1:1 체크리스트와 `1차`·`2차`·`3차 목표` 판정 기준은 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)에서, 40회 무맥락·무캐시 감사 이력은 [`references/audit_rounds/40_rounds_audit_log.md`](../../references/audit_rounds/40_rounds_audit_log.md)에서 확인할 수 있습니다.
