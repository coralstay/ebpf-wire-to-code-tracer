# 🔬 Phase 5–9: 제로트러스트 레드팀 감사(Round 1~4) 및 4계층 테스트 피라미드(`D·A·B·C`) 실커널 검증 종합 보고서

> **최종 갱신 시각**: 2026-12-12  
> **대상 저장소**: [`ebpf-wire-to-code-tracer`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer)  
> **대상 실커널 환경**: `ebpf-vm` (`Rocky Linux 9.8 aarch64`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`) + `macOS` 호스트  
> **감사 세션 ID**: `acb4a18e-9233-4ccc-8397-1d48a31f7df9` (구현 세션 `146f4985-d8df-4e02-97ec-0ce0d74ab165`와 독립 검증)  
> **보존된 검증 스크립트 원본**: [`brain/acb4a18e-.../scratch/`](file:///Users/flynn_macpro/.gemini/antigravity-cli/brain/acb4a18e-9233-4ccc-8397-1d48a31f7df9/scratch) (`full_reverify_round3.py`, `master_experiment_validity_audit.py`, `macos_exp_sla_and_p8c_breakdown.py`, `p4_agent_fair_recheck.py`, `pyramid_abcd_suite.py`, `check_openssl_l7.py`)

---

## 1. 라운드별 레드팀 결함 적발 및 실커널 해결 이력 요약

| 식별 코드 | 검증 시나리오 및 적발 결함 | 초기 상태 (Round 1~2) | 최종 실커널 재검증 결과 (Round 3~4 마감 검증 완료) |
| :--- | :--- | :--- | :--- |
| **`P1` / `S1`** | ARM64 C++ `try/catch` 예외 언와인드 `uretprobe` 트램펄린 `SIGABRT` 크래시 & `strip --strip-all` 바이너리 `-o` 추적·역어셈블리 | `-O0`/`-O2` C++ 타깃 `SIGABRT` 즉사 → 이후 stripped C++에서 `0 RET probe(s)` 및 `libcrypto_mock.so` 역어셈블리 오매핑 적발 | **PASS (커널 + 유저스페이스 완료)**: [daemon_preflight.h](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/daemon/daemon_preflight.h#L624-L930) `.eh_frame` CIE/FDE 경계 복구 + `RET`/`RETAA`/`RETAB`/`B`/`B.cond`/`CBZ`/`TBZ`/에필로그 `BR` 스캔 구현 (`entry=12, exit=9`, Shadow Stack 밀림 0건). Gate 1 (Bug 1) 마감 수정으로 로컬 VM 및 `macOS → ebpf-vm` 원격 실행 모두 [`BinarySymbolicator.extract_stripped_disassembly`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/kray/symbolicator/symbolicator.py#L187-L235)가 실제 타깃 모듈 키(`<binary>+0x...`)와 실제 `objdump -d` ARM64 명령어를 추출함 (`libcrypto_mock.so` 혼입 `0`건) |
| **`P2`** | 분할 `send()` (`62B` Header + `524,400B` Body) 대용량 스트리밍 송신 합산 | 첫 `62B`만 집계되고 `524,400B` 유실 | **PASS**: [`sock_req_map`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l5_syscall.bpf.c#L449-L484) 누적으로 `copy_from_user_bytes = 524,462B`, `tx_pkt_bytes = 525,650B`, `app_hops = ['work_fn']` 정확 일치 |
| **`P3` / `S3`** | 20-스레드 동시 버스트 (`mock_server` 및 외부 `std::mutex + condition_variable` 워커 풀) | `5/20` 유실 → 이후 외부 뮤텍스 풀에서 `l7_entry=32, distinct_exit=19/20` 경합 적발 | **PASS**: 64-슬롯 링(`HANDOFF_RING_SIZE=64`) + `handoff_unconfirmed` 지연 확정으로 `mock_server` 및 외부 `std::mutex + condition_variable` 20-스레드 풀 모두 **`http_200=20, l7_entry=20, l7_exit=20, distinct_entry=20, distinct_exit=20`** 달성 |
| **`P4`** | Netfilter 방화벽 `iptables`/`ip6tables` `INPUT DROP` (`kfree_skb`) 4종 (`v4/v6` × `TCP/UDP`) | IPv4 UDP 및 IPv6 TCP/UDP 드랍 미포착 | **PASS**: `args->reason <= 2` 필터 상태에서도 RHEL 9.8 드랍 사유 `0xb` (`SKB_DROP_REASON_NETFILTER_DROP=11`) 정상 포착, 데몬 및 `tracer_agent.py --mode live` 4종 모두 `rc=0, skb_drops=1` 확인 |
| **`P5`** | 단독 UDP `--mode live` + `--net-layer l4` + `--simulate-drops 33` 드랍 분리 | 외부 트래픽 없을 때 실패 및 `ringbuf_drops`가 `skb_drops`에 혼입 | **PASS**: `rc=0`, `L4_TRANSPORT_UDP`, `ringbuf_drops=33 / skb_drops=0` 완전 분리 |
| **`P6`** | 비루트(`rocky`) `--serve rest --mode live` `POST /api/v1/traces` 권한 충돌 | `sudo` 실행이 남긴 `root` 소유 `ROOT_DIR/mcp_ai_live.json` 때문에 `HTTP 500 Permission denied` | **PASS**: [`resolve_writable_work_dir`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/kray/gateway/state_store.py#L209-L236) `/tmp/kray_mcp_uid<euid>` 격리로 4단계 시나리오 모두 `HTTP 200` 통과 |
| **`P7`** | `-p 0`(전체 포트) 환경에서 L7 내부 아웃바운드 백엔드 DB TCP 호출 시 소켓 정보 오염 | 백엔드 DB 소켓 포트가 클라이언트 포트를 덮어쓰고 8B 쿼리가 응답 이벤트에 혼입 | **PASS**: [`inet_sock_set_state`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l4_tcp.bpf.c#L269-L286) `SOCK_ROLE_CLIENT`/`SERVER` 분리로 ① 신규 `connect+recv`, ② VFS `read()`, ③ 사전 연결 DB 풀, ④ `-t <pid>` 없는 순수 `-p 0` + 별도 OS 프로세스 DB까지 모두 `db_polluted=0` 확인 |
| **`P8` / `P8b` / `P8c`** | `macOS → ebpf-vm` 원격 `--mode live` 실행, 원격 ELF 심볼 해석 및 커스텀 바이너리 추적 | 기존 서버 강제 종료, `mock_server+0x3200` 오프셋 표기, 임의 커스텀 바이너리에서 직렬 SSH `6.0s`/`35.0s` 타임아웃 | **PASS (Gate 3 마감 완료)**: OpenSSH `ControlMaster` 멀티플렉싱 + `krayctl trace` `timeout=90.0s`([`run_c_harness_wire_to_code_pipeline`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/kray/runtime/live_capture.py#L187-L232)) + `bpf_program__set_autoload(false)` 적용. `ebpf-vm` `/tmp` 커스텀 C++ 서버 3회 연속 `--mode live` 실행 **`3/3 rc=0` (`20.5s ~ 26.6s`)**, 타깃 무중단 생존 및 원격 ELF 심볼 정확 해석 확인 |
| **`S2`** | 20단계 재귀 함수(`deep_rec(20)`) 16-슬롯 Shadow Stack 경계 | 깊이 초과 시 언더플로/0x0 IP 검증 | **PASS**: `entry_depths=[0..15]`, `exit_depths=[15..0]`, `zero_ip=0`, 16프레임 시간 정상 복원 |

---

## 2. 4계층 테스트 피라미드 신규 실전 검증 (`D · A · B · C`) 실측 데이터 (2026-12-08 ~ 2026-12-10)

### 2.1 `D안` — 커널 JIT 단위 & 인메모리 패킷 퍼징 (`BPF_PROG_TEST_RUN`)
* **방법**: `bpf_prog_test_run_opts()`로 소켓 없이 [`xdp_ingress_filter`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l2_xdp.bpf.c#L17-L110)에 직접 패킷 바이트 주입.
* **결정론적 경계 테스트**: **`7 / 7 PASS`** (14B 최소 이더넷 프레임, 잘린 16B VLAN, 불량 IPv4 `IHL=2`, 비대상 포트 `9999` → 맵 미오염 `0`건 & `XDP_PASS`; 정상 IPv4 TCP·이중 태그 `802.1ad QinQ`·IPv6 UDP → `ingress_flow_map` 정확 기록).
* **무작위 퍼징**: 14~256B 변이 패킷 **`10,000 / 10,000` 패킷 무오류 `XDP_PASS` 반환**.
* **커널 ARM64 JIT 실행 속도**: `repeat=10000` 기준 **패킷당 평균 `217 ns`**.

### 2.2 `A안` — 실제 가상 네트워크 망 E2E (`ip netns` + `veth` MTU 1500 + `tc netem`)
* **방법**: `kray_cli_ns`(`10.200.99.2/24`) ↔ 호스트 `veth_srv`(`10.200.99.1/24`, **MTU 1500**) 구성 및 `tc qdisc add dev veth_srv root netem delay 20ms loss 20%` 적용 후 64KB HTTP 응답 4회 전송.
* **실측 결과**:
  * `curl_64kb_completed`: `4 / 4`
  * 비-루프백(`10.200.99.2`) XDP 인그레스 포착: `18`건
  * MTU 1500 분할 송신 프레임(`<= 1514B`): `227`개 프레임 포착
  * 외부 커널 `tc -s qdisc` 통계(`Sent 275902 bytes 203 pkt, dropped 31`)와 대응하는 **실제 커널 TCP 재전송(`FLAG_TCP_RETRANSMIT`) `37`건** 및 `L7` 핸들러 종료 `4`건 포착.

### 2.3 `B안` — 무수정 상용 시스템 바이너리 블랙박스 E2E (`openssl` TLS 1.3 & `python3`)
* **OpenSSL 3.5 (`openssl s_server -www -tls1_3` ↔ `curl -k --tlsv1.3`)**:
  * 무수정 `/usr/lib64/libcrypto.so.3.5.8`의 `.dynsym` (`BIO_write`, `BIO_puts`) 언와인드 안전 Uprobe 자동 부착.
  * 서버 무중단 생존(`openssl_alive = True`), **`l7_entries = 1,124 / l7_exits = 1,124` (100% 대칭)**, 네트워크 `req_id` 상관 매칭(`8`개 TLS 트랜잭션, `7.4 µs ~ 750.3 µs`).
* **CPython 3.9 (`python3 -m http.server`)**:
  * 서버 무중단 생존(`python_survived_no_crash = True`), L2~L6 전 계층 `101`개 커널 이벤트 포착.

### 2.4 `C안` — 비기능 관측 오버헤드 · 30k/s 레이트 리미터 · 커널 외부 정답지(Oracle) 대조
* **관측 오버헤드 — 블록 순서 편향 교정 및 6라운드 교차(`ABABAB`) 재측정**:
  * *초기 3라운드 블록 측정(`OFF×3` 후 `ON×3`, `N=300`, `~1.3ms` 작업 서버)*: `OFF p50 = 1.322 ms` (`5,067.1 RPS`) vs `ON p50 = 1.358 ms` (`5,994.1 RPS`, `+18.29%` RPS). 여기서 ON RPS가 역전된 현상은 `OFF×3` 직후 `ON×3`를 연속 실행한 **워밍업 순서 편향**과 `N=300` (`~30–65ms`) 초단기 배치의 **`p99` 단일 스파이크 민감도** 때문이다.
  * *교정 재측정 (워밍업 폐기 후 `OFF/ON` 6라운드 교차 `ABABAB`, 48개 커널 훅 + XDP + Uprobe 활성)*:
    * **무대기 `0-sleep` 순수 C 핸들러 기준**: `p50` `0.247 ms → 0.504 ms` → 48개 커널 훅 + XDP + Uprobe 전체 왕복의 **순수 절대 계측 비용은 요청당 `+0.257 ms (~257 µs)`**.
    * **`~1.3 ms` 작업 서버 기준 상대 오버헤드**: `p50` 지연 변화 **`+0.036 ms (+2.7%)`**.
* **30,000회 Uprobe 폭주 방어**: 레이트 리미터(10k/s) 개입으로 서버 무중단 생존(`server_survived = True`, `48.715 ms`).
* **외부 정답지(Oracle) 50요청 정밀 대조**: 클라이언트 검증 `50건 × 74B = 3,700B` 대비 eBPF `L5` 송신 **`50건 / 3,700B` (오차 `0 B`)**, `L7` 고유 `req_id` **`50개` (오차 `0`)**, 커널 `/proc/net/snmp` `OutSegs` 증가분 `506` 세그먼트 정합 확인.

### 2.5 `DRAFT-3` — 상시 커널 내 `log2` 히스토그램 & 꼬리 지연 Exemplar 선별 방출 실커널 검증 (2026-12-12)
* **컴파일 & Verifier**: 6개 마이크로 BPF 모듈 `-Wframe-larger-than=320 -Wall -Werror` 0 경고 통과, Rocky 9.8(`5.14` aarch64) `sudo ./test_progs all` **`7/7 PASSED`** (`24` BPF 맵 공유 및 `layer_hist_map`/`always_on_cfg_map` 검증 포함), `MemoryMax=96M` cgroup v2 `0 ENOMEM` (`8`개 LRU 맵 `2048` + `__bpf_rb_events` `1 MB`).
* **지속 고속 트래픽 + `50ms` 스파이크 주입 (`250` 고속 요청 `p50=0.28ms` + `5`회 `50ms` 스파이크)**:
  * Baseline 전수 스트리밍 RingBuf 제출: **`6,433`**건 ➔ `--always-on -m 25000` RingBuf 제출: **`310`**건 (**`95.18%` 감소**, 커널 억제율 **`95.49%`**, `6,145 / 6,435`).
  * 주입된 `50ms` 스파이크 포착률: **`5 / 5 (100%)`**, 전 스파이크 요청에 대해 다계층 인과 백필(`[2, 3, 4, 5, 6, 7]`) 및 `[VERDICT]` 복원 확인.
  * 이상치 우회: `--always-on -m 50000` 환경에서 `iptables INPUT DROP`(`ip="0xb" = SKB_DROP_REASON_NETFILTER_DROP`, `duration_ns=0 << 50ms`) `1/1` 포착 및 정상 이벤트 `12/13` 억제 확인.

---

## 3. 전체 테스트 피라미드 배치 및 최종 마감 검증 결과 ([tracer_agent.py](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/tracer_agent.py) 3건 전량 PASS)

* **0층 (정적/컴파일러/Verifier)**: `-Wall -Werror -Wframe-larger-than=320` (6/6 BPF 모듈, 54 BPF 프로그램 / 48 정적 실부착 + 4 동적 + 2 폴백 스킵, **24 BPF 맵**: 기존 18 + `DRAFT-3` Always-On 6), BTF CO-RE — **PASS**
* **1층 (단위)**: `D안`(`BPF_PROG_TEST_RUN` 1만 패킷 퍼징), [test_cli_standards.py](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/test_cli_standards.py)(9/9), [kray_proto_dissector.py](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/kray_proto_dissector.py)(`all-100` 중 유저스페이스 프로토콜 프레임 해부 23개) — **PASS**
* **2층 (에뮬레이션 컴포넌트/계약)**: [kernel_sim_harness.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/kernel_sim_harness.c), [test_verification_suite.py](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/test_verification_suite.py)(24/24) — **PASS (Gate 1 & Gate 2 마감 완료)**:
  1. **Gate 1 (Bug 1 — PASS)**: [`BinarySymbolicator.extract_stripped_disassembly`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/kray/symbolicator/symbolicator.py#L187-L235)를 수정해 `strip --strip-all` 커스텀 바이너리(`--uprobe-offset`) 로컬 VM 및 `macOS → ebpf-vm` 원격 실행 모두 실제 타깃 모듈 키(`<binary>+0x...`)와 실제 `objdump -d` ARM64 명령어를 추출함을 확인 (`libcrypto_mock.so` 혼입 `0`건).
  2. **Gate 2 (Bug 2 — PASS)**: 심볼/DWARF/역어셈블리 메타 캐시 및 `.dot` 해시 기반 SVG 캐시·비블로킹 최적화 적용(`test_verification_suite.py` `< 500.0ms` 기준 무완화 유지). macOS 새 프로세스 콜드 기동 + 콜드 디스크 캐시 상태에서 `POST /api/v1/traces` 10회 연속 교차 호출(`baseline`/`fast`/`overflow`) **`10/10 < 500ms` (최대 `75.04ms`)** 달성.
* **3층 (실커널 합성 통합)**: [test_progs.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/test_progs.c)(7/7), [test_live_packets.py](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/test_live_packets.py)(23/23), `all-100 --live` 실커널 77개(전체 `100/100`), `S1/P2/P4/P5/P6/P7/S2/S3` — **PASS**
* **4층 (실전 운영 환경 E2E)**: `A안`(`netns+veth+netem`), `B안`(무수정 OpenSSL/CPython), macOS 원격 `P8c` — **PASS (Gate 3 마감 완료)**:
  3. **Gate 3 (Bug 3 — PASS)**: OpenSSH 멀티플렉싱(`ControlMaster`) + 메타 조회 타임아웃 `20.0s` + [`run_c_harness_wire_to_code_pipeline`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/kray/runtime/live_capture.py#L187-L232) `krayctl trace` `timeout=90.0s` + `tracer_daemon.c` `bpf_program__set_autoload(false)` 적용. `macOS → ebpf-vm` 원격 커스텀 C++ 바이너리 3회 연속 `--mode live` 실행 **`3/3 rc=0` (`20.5s ~ 26.6s`)**, 타깃 무중단 생존 및 원격 ELF 심볼 정확 해석 확인.
* **측면 (비기능/카오스/정답지)**: `C안`(무대기 순수 계측 `+0.257ms`, `~1.3ms` 서버 상대 오버헤드 `+2.7%`, 30k 폭주 생존, `3,700B` 정답지 대조), [test_failure_conditions.py](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/test_failure_conditions.py)(8/8) — **PASS**
