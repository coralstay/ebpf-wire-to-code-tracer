# [제작하기 09] 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축하기

> **학습 단계**: **Stage 3 · 제작하기 (3/3장 · 전체 커리큘럼 완결 · 전체 9/9장)** — 외부 `pip` 의존성 `0`개인 `Python 3.9+` 제어 평면(`kray/`)의 계층형 아키텍처, POSIX 실패 닫힘 명령줄 계약, `SSH ControlMaster` 원격 스트리밍, 그리고 이 저장소가 문서-코드 불일치와 실사용 결함을 차단하는 **4중 자동 검증 게이트**를 직접 설계·확장하는 방법입니다.
>
> **이전 장**: [[제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기](08_build_static_daemon_and_uprobe.md) · **전체 목차**: [문서 허브 (`docs/README.md`)](../README.md)

---

## 1. 제어 평면 계층 아키텍처 (`Functional Core, Imperative Shell (함수형 코어, 명령형 셸)` & `FF-01..09`)

`kray/` 패키지는 외부 라이브러리 없이 표준 라이브러리만 사용하며, [`tests/test_advanced_quality.py`](../../tests/test_advanced_quality.py)의 아키텍처 적합도 함수 (Architectural Fitness Functions, `FF-01..09`)가 매 변경마다 아래 규칙을 자동 강제합니다.

| 계층 | 디렉터리 | 역할 및 순수성 규칙 | 아키텍처 적합도 게이트 |
| :--- | :--- | :--- | :--- |
| **L0 순수 도메인** | `kray/abi/`, `kray/proto/`, `kray/sla/openloop_stats.py` | 64B `ctypes` ABI, 22/30 프로토콜 해부, Open-Loop 통계(네트워크·파일 입출력 `0`건) | `FF-04/05/09`: 순환 의존 `0`건, 입출력 모듈 로드 `0`건 |
| **L1 전송·보안 어댑터** | `kray/transport/` | `SSH ControlMaster`, `NO_COLOR`, 정규식 서비스 거부 공격 (Regular Expression Denial of Service, ReDoS) 방어, 안전한 프로세스 종료 | `FF-01..03`: 함수 `<= 65`줄, 파라미터 `<= 7`, 중첩 `<= 3`, 순환 복잡도 (Cyclomatic Complexity, CC) `<= 12` |
| **L2 런타임·상관·렌더** | `kray/runtime/`, `kray/correlator/`, `kray/render/`, `kray/gateway/` | 라이브 캡처 파서, 7계층 진단 JSON(`L7_APP_PROCESSING_GAP` 포함), SVG/HTML 대시보드, 게이트웨이 | `FF-06`: 모듈당 `imports <= 15`, 외부 결합도 (Efferent Coupling, Ce) `<= 12` |
| **L3 명령줄 진입점** | `bin/kray`, `kray/cli/` | 지연 디스패치(`importlib`), `--host`/`--daemon` 전파, 실패 닫힘 `EX_USAGE (64)` | `test_cli_installable.py`: `stdout`/`stderr` 순수성 및 격리 설치 검증 |

---

## Step 1. 실패 닫힘(Fail-Closed) 명령줄 계약 구현 패턴

운영자가 프로덕션 `kray trace`에 데모 전용 옵션(`--proto`, `-u/--url`, `--no-autostart`)을 실수로 넘겼을 때 조용히 무시하거나 가짜 데이터를 돌려주지 않도록, [`_reject_demo_only_flags_in_production`](../../kray/cli/kray_trace.py#L195)이 실행 직전 `BSD <sysexits.h>` `EX_USAGE (64)`로 즉시 차단합니다.

```python
# kray/cli/kray_trace.py 실패 닫힘 가드 패턴
# --demo 없이 데모 전용 플래그가 들어오면 stderr에 안내 후 EX_USAGE(64) 반환
if flag in ("--proto", "-u", "--url", "--custom-url", "--no-autostart"):
    sys.stderr.write(f"Error: Option '{flag}' is not supported in direct trace mode...\n")
    return EX_USAGE  # 64
```

---

## Step 2. 64바이트 C ↔ Python `ctypes` ABI 1:1 패킹 검증

커널 [`struct kray_event_t`](../../progs/kray_abi.h#L172-L189)와 Python [`KrayEvent`](../../kray/abi/events.py#L64)의 바이트 크기가 단 1바이트라도 어긋나면 모든 텔레메트리가 깨집니다. 오프라인 단위 테스트에서 `ctypes.sizeof(KrayEvent) == 64`를 항상 검증합니다:

```bash
python3 -B -c 'import ctypes; from kray.abi.events import KrayEvent; assert ctypes.sizeof(KrayEvent) == 64; print("ABI OK:", ctypes.sizeof(KrayEvent), "bytes")'
```

---

## Step 3. 4중 자동 검증 게이트 직접 실행·확장하기

새 프로브, 런타임, 또는 학습 문서를 추가한 뒤에는 아래 4개 게이트를 모두 통과시켜 **문서·코드·실동작·웹 쇼케이스**의 일치를 확정합니다.

```bash
# 게이트 1) 아키텍처 적합도(FF-01..09) · 변이 테스트(>=85%) · 설치/보안 단위 스위트
python3 -B -m unittest tests.test_advanced_quality tests.test_cli_installable tests.test_round5_security_regressions -v

# 게이트 2) 문서-코드 줄 번호·심볼 앵커 회귀 및 정적 웹 (OWASP Application Security Verification Standard, ASVS · GIF89a · 경로 살균) 엄격 감사
python3 -B -m unittest tests.test_all_command_scenarios.TestAllCommandScenarios.test_scen_105_documentation_consistency_and_clickable_links tests.test_showcase_site -v
python3 -B scripts/build_site.py --check --strict --json

# 게이트 3) 모의 서버 없는 6단계 실제 런타임 종단 간 검증 (Node.js · 자바 가상 머신 · Python · Native C)
python3 -B scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer

# 게이트 4) 선언형 VHS 터미널 녹화 문법 검증 + 100대 단일 가상 머신 랩 전수 검증
vhs validate tapes/*.tape
kray --host ebpf-wire-to-code-tracer verify all-100 --live
```

---

## 4. 확장 시 지켜야 할 경계와 다음 과제

- **코드 스타일·헤더 규칙**: 모든 Python 소스·테스트 파일은 `ruff check` `0`건과 coralstay 워크스페이스 주석 검사 도구인 `source-header lint` (`YAML` 헤더 + `[왜] [동작] [확인] [한계]` 4절)를 통과해야 합니다.
- **향후 보류 과제 (`ADR-01` 경계 및 `ADR-02 Proposed`)**: 본 커리큘럼과 `v2.0.4`은 1:1 운영체제 스레드 및 순차 HTTP/1.1 모델을 정격으로 삼습니다. **1차 보류 설계 제안서 ([ADR-02](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md))** 는 Java (`Virtual Thread` · `WebFlux / Netty`), Node.js (`libuv` 동시 인터리빙), Python (`asyncio / FastAPI / Uvicorn`)의 `M:N` 소켓 경로 교차 오염 차단과 멀티 커널 `Step 0` 이식성·꼬리 스택 수집을 다루며, **Go `goroutine (runtime.g)` · Rust `Tokio`** 와 **HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리 ([ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md))** 는 `ADR-02` 1차 범위에서도 제외된 별도 보류 경계로 유지합니다.

**이론 (`01`~`03`) → 사용하기 (`04`~`06`) → 제작하기 (`07`~`09`)** 전체 9장 커리큘럼을 모두 마쳤습니다. 심화 원전·포스트모템·10권 아카이브는 [문서 허브 (`docs/README.md`)](../README.md)와 [외부 원전 허브 (`ref/README.md`)](../../ref/README.md)에서 이어서 탐색할 수 있습니다.
