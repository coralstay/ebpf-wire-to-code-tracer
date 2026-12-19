# [사용하기 06] 100대 검증 랩 전수 실행, 6단계 비모의 종단 간 (End-to-End) 게이트, 7계층 셀프테스트 및 서비스 수준 협약 벤치마크

> **학습 단계**: **Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장)** — 100대 검증 랩(`kray verify all-100 --live`)의 **실제 실행 계층 분류와 전수 검증 방법**, 모의 서버 없는 6단계 실제 런타임 종단 간 (End-to-End) 게이트(`scripts/verify_real_usage_e2e.py`), 네이티브 C 7계층 BPF 검증기 셀프테스트(`test_progs`), 커널 서비스 수준 협약 (Service Level Agreement, SLA) 벤치마크(`kray bench --remote`)를 정직하게 구분해 실행합니다.
>
> **이전 장**: [[사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)](05_use_live_runtimes_node_jvm_py_c.md) · **다음 장**: [[제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기](07_build_kernel_bpf_probe_and_maps.md)

---

## 1. 두 가지 검증 스위트의 정직한 구분 (모의 100랩 vs 비모의 6게이트)

문서와 실동작의 괴리를 없애기 위해 `kray`의 두 가지 자동 검증 스위트가 **무엇을 실제로 테스트하는지** 정확히 분리해 둡니다.

| 검증 스위트 | 실행 명령 | 대상 트래픽·런타임 | 실제 검증 내용 |
| :--- | :--- | :--- | :--- |
| **비모의(Non-Mock) 6단계 실사용 종단 간 (E2E) 게이트** | `python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer` | **모의 서버 `0`개** — 실제 Node.js `v24` · 자바 가상 머신 `OpenJDK 25.0.5 LTS` · Python 3 · 즉석 `gcc` 컴파일 C *(1:1 OS 스레드·순차 HTTP/1.1 기준)* | 실서비스 Always-On 히스토그램, `SKB Drops: 0`, `L7 App Gap`, 네이티브 Uprobe `On-CPU`/`Off-CPU`, `kray agent --mode live`, 명령줄 `EX_USAGE(64)` 계약, 종료 후 커널 누수 `0`건 |
| **100대 단일 가상 머신 검증 랩** | `kray --host ebpf-wire-to-code-tracer verify all-100 --live` | 결정론적 C++ `mock_server` + `libcrypto_mock.so` + 네이티브 `test_progs` + 오프라인 `kray proto` | **100/100 전수 통과**: 실커널 eBPF 추적 `59`건(`trace` `58` + `proto_trace` `1`, Always-On `#59` 포함) + 실커널 BPF 검증기 셀프테스트 `7`건 + 실커널 `kray agent --mode live` `5`건 + 실커널 호스트·실증 점검 `6`건(`claims`/`ELF`/훅 격리/이벤트 상한 `-c`/포트/상태) + 오프라인 와이어 프로토콜 해부 `23`건 |

---

## 2. 6단계 비모의(Non-Mock) 실사용 종단 간 게이트 한 번에 실행하기

> **전제 조건**: 이 절의 `scripts/verify_real_usage_e2e.py`는 저장소 체크아웃 루트(`git clone ... && cd ebpf-wire-to-code-tracer`)에서 실행하며, 원격 가상 머신 `ebpf-wire-to-code-tracer`에 `kray-daemon`과 4대 런타임(Node.js · OpenJDK 25 · Python 3 · `gcc`)이 설치되어 있어야 합니다.

```bash
python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer
```
- **검증되는 6개 게이트 (전원 `passed: true`, 종료 코드 `0`)**:
  1. `Gate 1/6`: `kray doctor --host ebpf-wire-to-code-tracer --json` (`ready: true`, BTF · JIT · `kray-daemon`)
  2. `Gate 2/6`: **Node.js `v24`** 순차 HTTP/1.1 Keep-Alive 분할 쓰기 Always-On (`SKB Drops: 0`, `L7 App Processing Gap`, 인그레스 4-튜플 정방향)
  3. `Gate 3/6`: **자바 가상 머신 (`OpenJDK 25.0.5 LTS`)** 1:1 `HttpServer` 스레드 풀 Always-On (`SKB Drops: 0`, `L7 App Processing Gap`, 7계층 히스토그램)
  4. `Gate 4/6`: **Python 3 `http.server`** + `kray agent --mode live` (`agent_live_ai.json` `total_rtt_ms > 0` · 비어 있지 않은 `hop_timeline` + 계층 필터 HTML 대시보드 `<svg` · `filterLayer(` · `KRAY_API_TOKEN` 생성 확인; 런타임 `bottleneck_summary`에 `L7_APP_PROCESSING_GAP` 출력)
  5. `Gate 5/6`: **즉석 컴파일 네이티브 C** L7 Uprobe (`real_app_compute` 동일 `req_id` `On-CPU` vs `Off-CPU` 분리)
  6. `Gate 6/6`: 프로덕션 명령줄 실패 닫힘(`EX_USAGE 64`) 및 종료 후 잔류 데몬(`kray-daemon`/`tracer_daemon`), 핀 고정 `/sys/fs/bpf/kray_runtime_config_map`, tracefs `kprobe_events`/`uprobe_events` 누수 `0`건

---

## 3. 100대 단일 가상 머신 검증 랩 (`kray verify all-100 --live`) 실행하기

> **전제 조건**: 100대 랩의 `--live` 실행은 소스 저장소 체크아웃 및 원격 가상 머신 `ebpf-wire-to-code-tracer`에 `tracer_daemon` · `test_progs` · `mock_server` · `libcrypto_mock.so` 빌드가 완료된 환경에서 동작합니다(`kray sync && kray build`).

```bash
# 1) 오프라인 카탈로그·개별 브리핑 조회 (macOS/Linux 즉시 실행)
kray verify list
kray verify incidents
kray verify 1                  # 랩 #1 (sk_rcvbuf 체류) 브리핑
kray verify 59                 # 랩 #59 (Always-On 7계층 log2 히스토그램) 브리핑

# 2) 개별 랩 실커널 단건 검증 (배치와 동일한 엄격 단언 실행)
kray --host ebpf-wire-to-code-tracer verify 59 --live
kray --host ebpf-wire-to-code-tracer verify 92 --live

# 3) 1번~100번 전체 100개 시나리오 실커널 전수 검증 (~10분 소요)
kray --host ebpf-wire-to-code-tracer verify all-100 --live
```

- **정상 기대 출력 마지막 2줄**:
  ```text
  [+] TARGET VM LIVE VERIFICATION COMPLETE: 100/100 SCENARIOS PASSED (breakdown: live_ebpf_trace=59, live_bpf_selftest=7, live_agent=5, live_host_checks=6, offline_proto=23).
  [+] VERIFIED ALL 100/100 REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100) PASSED.
  ```
- 전수 검증의 기계 판독 가능한 실제 실행 증빙 파일은 [`docs/assets/verify_100_live_report.json`](../assets/verify_100_live_report.json)에 저장되어 GitHub Pages 100대 랩 탐색기에 그대로 표시됩니다.

---

## 4. 네이티브 C 7계층 BPF 셀프테스트 · 커널 직접 검사 · 서비스 수준 협약 벤치마크

*(소스 저장소 체크아웃 + `kray sync && kray build` 완료 환경 전용)*

```bash
# 1) 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트 (7/7 PASSED)
ssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'

# 2) 커널에 실제 적재된 BPF 프로그램·맵 직접 관찰 (eBPF 심화 학습용)
ssh ebpf-wire-to-code-tracer 'sudo bpftool prog show | head -n 20'
ssh ebpf-wire-to-code-tracer 'sudo bpftool map show | head -n 20'

# 3) 실커널 표준 BPF CPU% · 잠금 메모리 · kretprobe nmissed · Open-Loop Zero-Drop 서비스 수준 협약 벤치마크
#    (참고: 18맵 기준선 21.21 MiB 및 54훅 ABABAB 마이크로벤치마크 p99.9 +104.78% 주의 포함 — docs/audit_and_verification/03 참조)
kray bench --remote
```

이제 `kray`의 이론(Stage 1)과 실전 사용·전수 검증(Stage 2)을 모두 마쳤습니다. 다음 **Stage 3 · 제작하기**([[제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기](07_build_kernel_bpf_probe_and_maps.md))에서는 이 도구의 커널 `.bpf.c` 모듈, 정적 C 데몬, 무의존 Python 제어 평면과 검증 게이트를 직접 밑바닥부터 설계하고 빌드하는 방법을 다룹니다.
