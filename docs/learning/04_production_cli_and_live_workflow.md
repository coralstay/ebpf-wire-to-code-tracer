# 04. 실무 프로덕션 명령줄 매뉴얼과 비모의(Non-Mock) 검증 워크플로우

> **학습 목표**: `kray`의 모든 프로덕션 명령어(`doctor`, `trace`, `agent`, `proto`, `bench`, `verify`), 프로덕션 vs `--demo` 실패 닫힘(Fail-Closed) 계약, 그리고 실제 Node.js·Python·C 서버를 대상으로 커널 텔레메트리를 녹화·검증하는 워크플로우를 익힙니다.
>
> **이전 장**: [03. Always-On 히스토그램과 역추적](03_always_on_histogram_and_backfill.md) · **다음 장**: [05. ARM64 · Verifier · 실커널 장애 포스트모템](05_arm64_verifier_and_production_postmortems.md)

---

## 1. 핵심 프로덕션 명령어 일람 (`kray` / `krayctl`)

진입점 [`bin/kray`](../../bin/kray)와 도움말 모듈 [`kray/cli/kray_help.py`](../../kray/cli/kray_help.py)가 정의하는 공식 명령 체계입니다.

| 명령어 | 실행 위치 | 역할 및 출력 계약 | 대표 실행 예시 |
| :--- | :---: | :--- | :--- |
| **`kray doctor`** | Linux · macOS(`--host`) | `/sys/kernel/btf/vmlinux`, `bpf_jit_enable`, `tracefs`, 권한, `kray-daemon` 준비 여부 진단 (`--json` 기계 판독 지원) | `kray doctor --host ebpf-vm --json` |
| **`kray trace`** | Linux · macOS(`--host`) | L2~L7 실커널 계측 (`--always-on`, `-p`, `-t`, `-L`, `-i`, `-b`, `-s`, `-m`, `-d`, `-c`, `--ringbuf-mb`, `-j` JSONL) | `sudo kray trace --always-on -p 8080 -m 10000 -d 10` |
| **`kray agent`** | Linux · macOS(원격) | 실커널 캡처(`--mode live`) 또는 시뮬레이션(`--mode simulate`) 기반 7계층 병목 진단 JSON, Graphviz SVG, HTML 대시보드, MCP/REST 게이트웨이 | `kray agent --mode live --port 8080 --ai-report /tmp/ai.json --html-out /tmp/dash.html` |
| **`kray proto`** | Linux · macOS(오프라인) | `22`종 핵심(`30`종 카탈로그) 통신 프로토콜 및 IEEE 802 프레임 비트 해부 (`list`, `ports`, `ieee`, `test`, `inspect`) | `kray proto inspect http2` |
| **`kray bench`** | Linux · macOS(`--remote`) | `bpf_stats_enabled` 훅별 CPU%, `bpftool` 잠금 메모리, `kretprobe nmissed`, 오픈루프 Zero-Drop SLA 벤치마크 | `kray bench --remote` |
| **`kray verify`** | Linux · macOS(원격) | `100`대 실무 I/O·커널 검증 랩 브리핑(`verify <id>`) 및 원격 실커널 라이브 실행(`--live`) | `kray verify 11 --live` |
| **`kray selftest`** | Linux | 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트(`test_progs`) | `sudo kray selftest all` |

---

## 2. 프로덕션 vs `--demo` 실패 닫힘(Fail-Closed) 경계

운영 환경에서 실수로 랩 전용 옵션을 넘겼을 때 묵살하지 않고 즉시 오류로 차단하는 것이 [`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195)의 계약입니다.

- **프로덕션 기본 모드 (`kray trace ...`)**:
  - 저장소 소스나 `mock_server` 없이 설치된 `kray-daemon`만으로 실제 대상 포트/프로세스(`-p`, `-t`)를 추적합니다.
  - 데모 전용 플래그(`--proto`, `-u/--url`, `--no-autostart`)를 프로덕션 모드에 전달하면 **`EX_USAGE` (종료 코드 `64`)** 로 즉시 실패하고 `--demo` 전환 안내를 표준 오류(`stderr`)에 출력합니다.
  - `-i <iface>`를 생략하면 임의 인터페이스를 건드리지 않는 트레이스포인트 전용 모드(`Interface: none (tracepoint-only; pass -i <dev> for XDP)`)로 실행됩니다.
  - `-b <binary> -s <symbol>`을 생략하면 네이티브 Uprobe를 부착하지 않으며, 대신 `recv→send` 애플리케이션 처리 시간을 `L7 (App Processing Gap: recv->send)`로 분리 집계합니다.
- **데모·랩 모드 (`kray trace --demo ...`)**:
  - 로컬/원격 저장소의 `mock_server`를 자동 기동해 학습용 7계층 트래픽을 재현할 때만 명시적으로 `--demo`를 붙입니다.

---

## 3. 실전 운영 레시피 4선

### 레시피 1 — 원격 리눅스 서버 상시 관측 + 기계 판독 JSON 파이프
```bash
# macOS 운영 단말에서 원격 리눅스 서버(SSH ControlMaster)의 10ms 초과 꼬리 지연과 커널 히스토그램 추출
kray --host ebpf-vm trace --always-on -p 8080 -m 10000 -d 10 -j | jq -c 'select(.type == "kernel_histogram" or .osi >= 4)'
```

### 레시피 2 — 네이티브 C/C++/Rust 바이너리 L7 Uprobe `On-CPU` / `Off-CPU` 분리
```bash
# .symtab 또는 스트립된 공유 라이브러리(.so) .dynsym에서 함수명을 자동 오프셋 해석
sudo kray trace -p 8080 -b /usr/local/bin/api_server -s handle_request -d 5 -j
```

### 레시피 3 — 실제 Python/Node.js 서버 대상 `kray agent --mode live` 자동 진단 및 대시보드
```bash
# 실제 서버 포트(18190)에서 실커널 캡처 -> /proc/<pid>/maps 원격 심볼화 -> ai_diagnosis.json & trace_dashboard.html 생성
kray agent --mode live --port 18190 --iface lo --out /tmp/live_diag/trace --ai-report /tmp/live_diag/ai_diagnosis.json --html-out /tmp/live_diag/trace_dashboard.html
```
- 구현 위치: [`run_agent_cli`](../../kray/cli/agent_cli.py#L205), [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py).
- 라이브 모드에서 `--binary`를 명시하지 않으면 `mock_server` Uprobe를 억지로 부착하지 않으며, 대시보드([`kray/render/dashboard_html.py`](../../kray/render/dashboard_html.py))의 SVG 계층 필터와 HTTP 전용 Bearer 인증이 일관되게 동작합니다.

### 레시피 4 — 오프라인 `22`종 핵심(`30`종 카탈로그) 프로토콜 비트 해부
```bash
kray proto list --json | jq '{total: .summary.total, sample: [.items[:5][] | {id, name, osi}]}'
kray proto inspect http2
kray proto inspect tls
kray proto test
```
- 단일 정본 레지스트리: [`_PROTOCOL_SPECS`](../../kray/proto/catalog.py#L114), [`PROTOCOLS_CATALOG`](../../kray/proto/catalog.py#L104).

---

## 4. 비모의(Non-Mock) 실사용 종단간(E2E) + VHS 녹화 검증 게이트

문서·유닛테스트·모의 서버만 통과하고 실제 서비스에서 깨지는 회귀를 원천 차단하기 위해, [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py)가 5단계 비모의 게이트를 실커널(`ebpf-vm`)에서 자동 검증합니다.

| 게이트 | 검증 대상 (모의 서버 `mock_server` 0% 사용) | 판정 기준 (Verify) |
| :---: | :--- | :--- |
| **Gate 1** | [`_gate_1_doctor`](../../scripts/verify_real_usage_e2e.py#L182): `kray doctor --host ebpf-vm --json` | 커널 BTF, BPF JIT, tracefs, `kray-daemon` 모두 `READY` |
| **Gate 2** | [`_gate_2_node_keepalive_splitwrite`](../../scripts/verify_real_usage_e2e.py#L197): 실제 Node.js HTTP/1.1 Keep-Alive 분할 쓰기 + 35ms 지연 | `SKB Drops: 0`, `L7 (App Processing Gap: recv->send)` 정확 귀속, 6계층 역추적 및 7계층 히스토그램 복원 |
| **Gate 3** | [`_gate_3_python_http_agent_live`](../../scripts/verify_real_usage_e2e.py#L247): 실제 Python `http.server` + `kray agent --mode live` | `ai_diagnosis.json` 7계층 매트릭스 생성, `trace_dashboard.html` 생성, `mock_server` 미참조 |
| **Gate 4** | [`_gate_4_native_c_uprobe`](../../scripts/verify_real_usage_e2e.py#L305): 즉석 컴파일한 네이티브 C 바이너리 + `-b -s real_app_compute` Uprobe | `osi: 7` Uprobe 이벤트에서 `On-CPU` 연산과 `Off-CPU` 수면 시간을 단일 `req_id`로 분리 |
| **Gate 5** | [`_gate_5_cli_contract_and_zero_leaks`](../../scripts/verify_real_usage_e2e.py#L380): CLI 계약 + 커널 잔류 누수 점검 | 프로덕션 데모 플래그 `EX_USAGE(64)` 거부, 종료 후 잔류 `kray-daemon`·`kray_rp_*`·XDP 링크 `0`건 |

```bash
# 전체 5단계 비모의 실사용 게이트 및 VHS 터미널 녹화 실행
python3 scripts/verify_real_usage_e2e.py --host ebpf-vm
```
