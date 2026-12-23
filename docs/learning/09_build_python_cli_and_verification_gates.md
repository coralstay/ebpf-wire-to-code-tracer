# [제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기

> 학습 단계: Stage 3 · 제작하기 (3/3장 · 전체 커리큘럼 완결 · 전체 9/9장) — 외부 패키지 0개 Python 3.9+ 제어 평면(kray/ 83개 .py + bin/kray = 84개 파일 · 24,820줄), 패키징·빌드·검증 스크립트(scripts/ 8개), 테스트 스위트(tests/ 14개)를 순환 의존성 0건의 9단계 위상 순서로 모두 따라치고 무캐시로 검증하는 가이드입니다.

**이전 장**: [[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기](08_build_static_daemon_and_uprobe.md) · **전체 파일 청사진**: [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)

---

## 1. 따라치기 설계도 (`Why · How · Verify · Limit`)

- **왜 84개 파이썬 파일이 9단계로 나뉘는가 (Why)**: AST 전수 분석 결과 [`kray/`](../../kray/) 전체 83개 `.py` 모듈에는 순환 임포트가 `0`건입니다. 다만 `kray/cli/` 안에 하위 계층이 가져다 쓰는 리프 헬퍼(`daemon_locator.py`, `trace_args.py`)와 최상위 디스패처(`kray_main.py`)가 함께 들어 있어, 디렉터리 알파벳 순이 아니라 **아래 9단계 위상 정렬 순서**대로 따라쳐야 매 파일 작성 직후 `import`가 즉시 성공합니다.
- **어떻게 검증하는가 (Verify)**: 각 단계를 칠 때마다 `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c "import <모듈>"`로 경고·순환 임포트 0건을 확인하고, 해당 계층의 `tests/test_unit_*.py`를 무캐시 실행합니다.
- **적용 경계 (Limit)**: 파이썬 표준 라이브러리만 사용(`pip` 의존성 0개, Python 3.9–3.15+ 호환)합니다. `kray/proto/` 30종 해부기는 오프라인 전용이며, 라이브 커널 이벤트는 64바이트 `KrayEvent` 메타데이터만 전달받습니다.

---

## 2. `kray/` 83개 `.py` + `bin/kray` (총 84개 파일) 9단계 위상 따라치기 순서

> **Python 3 PEP 420 네임스페이스 패키지 주의**: 아래 각 단계(`Stage 0, 1, 2, 3A~3D, 4, 5, 7`)에서는 하위 모듈을 먼저 작성하고 패키지 `__init__.py`를 해당 단계 말미(또는 `kray/cli/__init__.py`의 경우 Stage 6)에 작성합니다. 따라치는 동안 빈 `__init__.py`나 상위 모듈을 미리 임포트하는 `__init__.py`를 앞당겨 만들지 말고 Python 3 PEP 420 암묵적 네임스페이스 패키지 해석에 맡기면 매 파일 작성 직후 `import`가 즉시 통과합니다.

| 단계 | 디렉터리 · 파일 순서 (왼쪽 → 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시, 선행 테스트 파일 불필요) |
| :-: | :--- | :--- | :--- |
| **Stage 0** | `kray/__init__.py` → `kray/abi/constants.py` → `events.py` → `metadata_decoder.py` → `abi/__init__.py` → `kray/catalog_100.py` → `kray/_pep517.py` | **순수 도메인 ABI**: 16B `KrayRuntimeCfg` · 64B `KrayEvent` (`ctypes.LittleEndianStructure`, 자연 정렬, Python 3.15 경고 0건), 프로토콜·계층 상수, 100개 시나리오 정적 데이터 | `python3 -B -W error -c "import kray.abi, kray.catalog_100"` |
| **Stage 1** | `kray/transport/`: `cache_store.py`, `process_runner.py`, `safe_regex.py` → `cli_policy.py` → `ssh_transport.py` → `__init__.py` | **안전 입출력 어댑터**: `O_NOFOLLOW` 원자 캐시, `ManagedSubprocess`, AST 예산 기반 ReDoS 방어 정규식(`importlib` 3.9–3.15 호환), `NO_COLOR`/`SIGPIPE`, SSH ControlMaster 인자 검증 | `python3 -B -W error -c "import kray.transport"` |
| **Stage 2** | `kray/cli/daemon_locator.py`, `kray/cli/trace_args.py` → `kray/cli/completion.py`, `kray/cli/kray_help.py`, `kray/help_docs.py`, `kray/cli/doctor.py` | **초기 CLI 리프**: `runtime`·`host_ops`보다 먼저 쳐야 하는 데몬 탐색기·플래그 검증기·자동완성·도움말·`doctor` 사전 진단 *(Stage 6에서 PEP 562 지연 `__getattr__`로 `kray/cli/__init__.py` 작성)* | `python3 -B -W error -c "import kray.cli.daemon_locator, kray.cli.trace_args, kray.cli.doctor"` |
| **Stage 3A** | `kray/correlator/`: `request_correlator.py` → `sim_correlator.py` → `__init__.py` | **요청 상관기**: 64바이트 이벤트 스트림을 `req_id`별로 묶고 TTL 만료·드롭 수를 집계 | `python3 -B -W error -c "import kray.correlator"` |
| **Stage 3B** | `kray/proto/`: `models.py`, `sample_factories.py` → `dissectors_l2_l4.py`, `dissectors_l7_data.py`, `dissectors_l7_storage.py`, `dissectors_l7_web.py` → `catalog.py` → `detector.py`, `sample_builder.py` → `formatter.py` → `__init__.py` | **오프라인 30종 프로토콜 해부기**: 매직 바이트 판별, 자격 증명 마스킹, RFC 22종 핵심 + 8종 확장 프레임 해부 | `python3 -B -W error -c "import kray.proto; assert len(kray.proto.REGISTRY.all_specs()) == 30"` |
| **Stage 3C** | `kray/symbolicator/`: `proc_maps.py`, `toolchain.py` → `source_extractor.py`, `elf_parser.py` → `disassembler.py` → `symbolicator.py` → `__init__.py` | **심볼 해석기**: `/proc/<pid>/maps` PIE/ASLR 역매핑, `.symtab`/`.dynsym` 오프셋 계산, 소스 스니펫 추출 | `python3 -B -W error -c "import kray.symbolicator"` |
| **Stage 3D** | `kray/sla/`: `c_templates.py`, `openloop_stats.py` → `kernel_introspect.py`, `scorecard_renderer.py` → `harness_runner.py` → `bpf_introspect.py`, `pillars.py` → `runner.py` → `__init__.py` | **SLA 벤치마크 하네스**: 임베디드 C 서버/오픈 루프 생성기, `bpftool -j` 조회, `RFC 5481` PDV · `RFC 3393` IPDV, `MEASURED (Overhead Warning)` 판정 | `python3 -B -W error -c "import kray.sla"` |
| **Stage 4** | `kray/render/`: `dashboard_html.py`, `text_exporters.py` → `graphviz_renderer.py` → `__init__.py` | **시각화·출력기**: 이스케이프 강제 HTML 대시보드, 7계층 텍스트 매트릭스, DOT/SVG 그래프 생성 | `python3 -B -W error -c "import kray.render"` |
| **Stage 5** | `kray/runtime/`: `comparison.py`, `port_discovery.py`, `bpf_map_ops.py`, `c_harness_bridge.py` → `capture_parser.py`, `sim_capture.py`, `layer_metrics.py` → `diagnostics_layers.py` → `diagnostics_builder.py`, `linux_daemon_runner.py` → `remote_vm_capture.py` → `live_capture.py` → `pipeline.py` → `__init__.py` | **실행 파이프라인**: 라이브 데몬 캡처, 원격 SSH 캡처, C 시뮬레이터 브리지, 계층별 지연 집계 및 진단 JSON 빌더 | `python3 -B -W error -c "import kray.runtime"` |
| **Stage 6** | `kray/cli/remote_trace_ops.py`, `remote_verify_ops.py` → `kray/cli/__init__.py` → `kray/remote_target.py` | **원격 게스트 실행기**: 원격 리눅스 호스트 내부에서 5대 클레임·100개 시나리오 배치·데모 트레이스 수행 | `python3 -B -W error -c "import kray.remote_target"` |
| **Stage 7** | `kray/gateway/`: `state_store.py` → `mcp_server.py`, `tui.py` → `rest_server.py` → `__init__.py` | **게이트웨이·대화형 화면**: 루프백 전용 CSRF/Bearer 가드 REST 서버, MCP 서버, 터미널 UI | `python3 -B -W error -c "import kray.gateway"` |
| **Stage 8** | `kray/cli/agent_cli.py` → `kray/host_ops.py` → `kray/cli/kray_trace.py`, `kray/verify_scenarios.py` → `kray/cli/krayctl_main.py` → `kray/cli/kray_main.py` → `kray/__main__.py` → `bin/kray` | **최상위 진입점**: 모든 서브커맨드 통합 라우팅, `EX_USAGE(64)` 프로덕션 가드레일, `bin/kray` 실행 래퍼 | `python3 -B bin/kray --version && python3 -B bin/kray --help` |

---

## 3. 패키징·스크립트(`scripts/` 8개) 및 테스트 스위트(`tests/` 14개) 따라치기 (Stage 9)

제어 평면을 다 치고 나면 패키징 설정([`pyproject.toml`](../../pyproject.toml), [`Makefile`](../../Makefile), [`Dockerfile`](../../Dockerfile)), 배포·검증 스크립트 **8개**(`scripts/*.py`) 및 원전 동기화 스크립트([`ref/sync_ref.py`](../../ref/sync_ref.py)), 테스트 파일 **14개**(`tests/*.py`)를 다음 순서로 따라칩니다(84개 `kray/` 모듈과 159개 전체 소스·빌드·테스트·웹·녹화 파일의 개별 역할·선행 의존·확인 명령은 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md) 참조).

1. **릴리스 패키징 & `glibc` ELF 게이트 (`scripts/` 2개 + 인프라)**: [`pyproject.toml`](../../pyproject.toml) → [`scripts/package_release.py`](../../scripts/package_release.py) → [`scripts/verify_release_gate.py`](../../scripts/verify_release_gate.py) → [`install.sh`](../../install.sh) → [`.github/workflows/release.yml`](../../.github/workflows/release.yml).
2. **정적 쇼케이스 웹 자산 · VHS 녹화 · 빌더 (`scripts/` 4개 + 웹 + `tapes/` + `ref/sync_ref.py`)**: [`docs/index.html`](../../docs/index.html) / [`docs/styles.css`](../../docs/styles.css) / [`docs/app.js`](../../docs/app.js) → `tapes/_common.tape` → `tapes/01..08*.tape` → [`scripts/showcase_scenarios.py`](../../scripts/showcase_scenarios.py) → [`scripts/site_data.py`](../../scripts/site_data.py) → [`scripts/build_site.py`](../../scripts/build_site.py) → [`scripts/export_prompts_archive.py`](../../scripts/export_prompts_archive.py) → [`ref/sync_ref.py`](../../ref/sync_ref.py).
3. **실사용 E2E 게이트 및 플레이그라운드 (`scripts/` 2개 + `playground/` 5개)**: [`scripts/showcase_workload.py`](../../scripts/showcase_workload.py) → [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py) → [`playground/catalog_1000.py`](../../playground/catalog_1000.py) → [`playground/runner.py`](../../playground/runner.py) → [`playground/web_ui.py`](../../playground/web_ui.py) → [`playground/play.py`](../../playground/play.py) → [`playground/__init__.py`](../../playground/__init__.py) *(반드시 아래 `tests/`보다 먼저 작성해야 `test_round5_security_regressions.py`와 `test_cli_installable.py` 임포트가 통과합니다)*.
4. **테스트 스위트 14개 (`tests/*.py` AST 위상 순서)**:
   - **호환 헬퍼**: [`tests/_agent_compat.py`](../../tests/_agent_compat.py)
   - **단위 테스트 (3개)**: [`tests/test_unit_abi_proto_symbolicator.py`](../../tests/test_unit_abi_proto_symbolicator.py) → [`tests/test_unit_runtime_gateway_correlator.py`](../../tests/test_unit_runtime_gateway_correlator.py) → [`tests/test_unit_transport_and_sla.py`](../../tests/test_unit_transport_and_sla.py)
   - **보안·설치·쇼케이스 (3개)**: [`tests/test_round5_security_regressions.py`](../../tests/test_round5_security_regressions.py) → [`tests/test_cli_installable.py`](../../tests/test_cli_installable.py) → [`tests/test_showcase_site.py`](../../tests/test_showcase_site.py)
   - **소켓·통합·로컬 실패 조건·속성·품질 적합도 (5개)**: [`tests/test_live_packets.py`](../../tests/test_live_packets.py) → [`tests/test_verification_suite.py`](../../tests/test_verification_suite.py) *(내부 `TEST-12`에서 `test_live_packets` 임포트; 단독 실행 `python3 -B tests/test_verification_suite.py`)* → [`tests/test_failure_conditions.py`](../../tests/test_failure_conditions.py) *(내부에서 `test_verification_suite` 임포트)* → [`tests/test_property_and_regression.py`](../../tests/test_property_and_regression.py) → [`tests/test_advanced_quality.py`](../../tests/test_advanced_quality.py)
   - **CLI·원격 VM 시나리오 (2개)**: [`tests/test_cli_standards.py`](../../tests/test_cli_standards.py) → [`tests/test_all_command_scenarios.py`](../../tests/test_all_command_scenarios.py)
5. **전체 무캐시 검증 게이트 실행**:

```bash
# 캐시 제거 후 린트 + C 시뮬레이터 + 오프라인 전수 테스트 + 정적 쇼케이스 엄격 검증
find . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
ruff check --no-cache kray scripts playground tests
make clean && make sim-lib mock-binaries
make test-offline
make test-standalone
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/build_site.py --check --strict --json
```

---

## 4. 전체 파일 체크리스트 및 40회 검증 원장

저장소의 모든 소스 파일 목록(줄 수·선행 파일·역할·확인 명령)은 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)에서 1:1 체크리스트로 확인할 수 있으며, 본 저장소의 과대포장 제거·`glibc` 전환·결함 수정의 모든 40회 무맥락·무캐시 감사 내역은 [`references/audit_rounds/40_rounds_audit_log.md`](../../references/audit_rounds/40_rounds_audit_log.md)에 기록되어 있습니다.
