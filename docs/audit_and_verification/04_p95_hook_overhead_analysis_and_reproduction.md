---
title: p95-hook-overhead-analysis-and-reproduction
description: 'kray 53훅 동시 부착 시 p95/p99 지연·BPF CPU 급등 현상, 7대 커널·데몬 병목 원인, 최적화(K-Opt) 전후 실측 및 재현 가이드'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-29'
updated_date: '2026-12-29'
---

# 커널 훅 `p95`/`p99` 지연·BPF CPU 오버헤드 분석, 최적화(`K-Opt`) 및 재현 가이드

<!-- [왜] 28+1(29)맵 기준 53개 전 훅을 루프백 1,000 RPS에 동시 부착할 때 BPF CPU가 최대 4.26%까지 치솟고 순수 서비스 지연 p99가 +191.3%(p95 미계측) 증가한 현상의 근본 원인을 코드·커널 실측으로 규명하고, 최적화(K-Opt) 전후 결과와 누구나 재현 가능한 명령을 단일 정본으로 보존한다. -->
<!-- [동작] 현상·기준선 실측 -> 7대 커널·데몬 병목 원인 -> 최적화 설계(Why·How·Verify·Limit) -> 전후·4모드 실측 비교 -> 반증 시험 F-01..F-04 -> 단계별 재현 명령 순으로 정리한다. -->
<!-- [확인] Rocky Linux 9.8 aarch64(5.14.0-687.10.1.el9_8.0.1.aarch64)에서 kray bench --remote(8단계 500..8,000 RPS, 9/9 PASS), test_progs 7/7, verify_phase1_live_e2e 8/8, verify_live_kernel_packets 9/9, verify_real_usage_e2e 6/6 및 F-01..F-04 실측으로 확인했다. -->
<!-- [한계] 모든 수치는 단일 4 vCPU ARM64 UTM 가상 머신 루프백(XDP_SKB Generic 모드) 실측 기준이며, 호스트 부하 지터와 물리 NIC XDP_DRV·타 배포판 실부팅 차이는 미검증 경계로 남긴다. -->

> **원시 성적표 단일 정본**: [03_bpf_profiling_and_zero_drop_sla_benchmark.md](03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [bpf_sla_benchmark_report.json](bpf_sla_benchmark_report.json) · [과대포장·트레이드오프·미검증 원장](../../references/01_claim_and_metric_audit.md)

---

## 1. 관찰된 현상 (BEFORE · `origin/main` `29`맵 미최적화 기준선)

`PR #3/#4`(`28`개 kray 맵 + `.kconfig` = `29`맵) 반영 직후 `origin/main`(`9b043131`)을 `Rocky Linux 9.8 aarch64` 4 vCPU 가상 머신 루프백 `1,000 RPS` 개방 루프 `ABABAB`로 실측한 결과, 과거 `25`맵 기준선(`2.485%`)보다 오버헤드가 악화되었다.

- **커널 프로브 CPU (`1,000 RPS`, 53훅)**: 3라운드 평균 **`2.8861%`**(4-core) / `11.5444%`(1-core), 6라운드 피크 **`4.2608%`**(4-core, `< 3.0%` 목표 초과). 전체 7계층 `mock_server` Pillar 1도 `1.2181%`로 상승했다.
- **서비스 지연 급등 (`OFF -> ON` 중앙값)**:
  - `Service Latency p50`: `0.100 -> 0.204 ms` (`+0.105 ms`, **`+105.02%`**)
  - `Service Latency p95`: 기존 `kray bench` 하네스에 **`service_p95_ms` 항목 자체가 누락**되어 미계측 상태
  - `Service Latency p99`: `0.745 -> 2.171 ms` (`+1.426 ms`, **`+191.32%`**)
  - `Intended Latency p95`: `1.706 -> 1.923 ms` (`+0.217 ms`, `+12.72%`), `p99`: `4.035 -> 5.231 ms` (`+1.196 ms`, `+29.65%`)
- **상위 지연 훅 (BEFORE `1,000 RPS`, `5.0s`)**:
  - `tracepoint__net__netif_receive_skb`: `10,065`회, `217.0 ms`, 평균 **`21,559.6 ns`** (`1.0572%` 4-core — 전체 BPF CPU의 `24.8%`)
  - `kretprobe__skb_copy_datagram_iter`: `10,446`회, `126.1 ms`, 평균 **`12,068.2 ns`** (`0.6142%` — `14.4%`)
  - `xdp_ingress_filter` (`4,946.5 ns`), `kprobe__tcp_sendmsg` (`4,977.4 ns`), `kprobe__ip_output` (`4,621.5 ns`), `tracepoint__sched__sched_wakeup` (`20`명령어인데 **`1,366.4 ns`**), `tracepoint__syscalls__sys_enter_write` (`76,855`회/5초)

---

## 2. 7대 근본 원인 (코드·커널 실측 대조)

1. **`events.ringbuf_submit(ev, 0)`의 홉별 `irq_work` 자가 인터럽트(self-IPI) 폭주 (`progs/kray_always_on.h`)**: 적응형 `flags=0`은 링버퍼가 비어 있다가 첫 레코드가 들어올 때마다 `irq_work_queue()`를 호출한다. 4모드 분리 실험에서 동일 `netif_receive_skb`가 스트리밍 시 `19,987 ns`, `--always-on` 시 `3,391 ns`(`-83.0%`)로 급감했고, `netif_receive_skb`를 제거하자 첫 제출 훅이 된 `xdp_ingress_filter`가 `16,193 ns`로 이동해 ARM64 가상 GICv3 self-IPI·하이퍼바이저 트랩이 홉당 `13~16 us`를 소비함을 실증했다.
2. **전역 `BPF_MAP_TYPE_LRU_HASH` 스핀락 경합 (`progs/kray_bpf_core_compat.h`)**: `13`개 `LRU` 맵이 `BPF_F_NO_COMMON_LRU` 없이 단일 전역 `bpf_lru->lock`을 공유해 4개 ARM64 vCPU에서 20명령어 `sched_wakeup`까지 `1,366 ns`로 지연되었다.
3. **사용자 공간 매 이벤트 `fflush(stdout)` 폭주 (`daemon/daemon_fmt_event.c`)**: 이벤트 1건마다 `fflush(stdout)`을 호출해 5초간 `write()` 시스콜이 **`76,855`회** 발생했고, 매 `write()`가 `sys_enter_write`·`sched_wakeup`·`sched_switch` 연쇄를 유발하며 대상 서버와 vCPU를 경합했다.
4. **기본 `IPv4/TCP` 경로의 불필요한 LRU 쓰기 반복 (`progs/kray_sock_handoff.h`, `progs/l5_recv_helpers.h`)**: `record_meta_maps()`가 기본 `AF_INET + IPPROTO_TCP`에도 요청당 `req_meta_map`·`flow_meta_map` LRU 갱신을 `16`회 수행했고, `consume_tcp_recvmsg_ingress()`가 Keep-Alive 소켓마다 `sock_role_map.update`, `sock_req_map.update`, 비활성 상태의 `req_exemplar_map.delete`를 반복했다.
5. **포트 전용 모드(`target_pid == 0`)의 호스트 전역 `active_ctx_map` 오염 (`progs/tracer_l5_syscall.bpf.c`, `progs/l6_sched_helpers.h`)**: `sys_enter_read`와 `futex_record_wait_enter`가 호스트의 모든 프로세스 `tid`에 `active_ctx_map` 엔트리를 사전 할당해 클라이언트 `read()`까지 `kretprobe__skb_copy_datagram_iter` 느린 경로를 탔다.
6. **`netif_receive_skb`·`ip_output`·`tcp_v4_rcv`의 필터 전 다중 커널 읽기 (`progs/tracer_l2_xdp.bpf.c`, `progs/l2_parse_helpers.h`, `progs/tracer_l3_ip.bpf.c`, `progs/tracer_l4_tcp.bpf.c`)**: 비대상 패킷에서도 `vlan_tci`, `iphdr`, `tcphdr`, `skb->head`를 순차 읽고, `-i <iface>` XDP와 `netif_receive_skb`가 중복 실행되었다.
7. **`retire_handoff_slot` 무조건 64슬롯 스캔 및 `service_p95_ms` 계측 누락 (`progs/l5_send_helpers.h`, `kray/sla/`)**: 비핸드오프 요청에도 `retire_handoff_slot`을 호출했고, `kray bench`가 `Service Latency p95`를 계산·출력하지 않아 `p95` 추적이 불가능했다.

---

## 3. 최적화 설계 및 의사결정 (`Why · How · Verify · Limit & Trade-off`)

### 3.1 왜 필요한가 (Why)
- 전 훅 동시 부착 기준 `29`맵 환경에서 BPF CPU가 `< 3.0%` 목표를 초과(`4.26%` 피크)하고 서비스 `p99`가 `+191.3%` 급등했으며, `service_p95_ms`가 누락되어 꼬리 지연 회귀를 추적할 수 없었다.

### 3.2 어떻게 동작하는가 (How)
- **커널 핫패스 최적화 (`progs/`)**:
  1. `BPF_LRU_HASH` 매크로에 `BPF_F_NO_COMMON_LRU` 적용([`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h)): `13`개 LRU 맵을 CPU별 독립 프리리스트로 전환.
  2. 링버퍼 깨우기 배치([`progs/kray_always_on.h`](../../progs/kray_always_on.h), [`progs/kray_always_on_backfill.h`](../../progs/kray_always_on_backfill.h)): 중간 홉은 `BPF_RB_NO_WAKEUP`으로 self-IPI를 억제하고, 요청 완료(`LAYER_EGRESS_NIC`, `is_return == 1`)·이상(`DROP`/`RETRANS`/`RST`)·연결 생명주기(`req_id == 0`) 및 Always-On 최종 트리거에서만 `BPF_RB_FORCE_WAKEUP`을 전달한다.
  3. LRU 쓰기 제거: `record_meta_maps()`의 `AF_INET + IPPROTO_TCP` 빠른 생략([`progs/kray_sock_handoff.h`](../../progs/kray_sock_handoff.h)), `record_sock_req()` Keep-Alive 제자리 갱신, `ensure_server_sock_role()` 및 `maybe_evict_prev_exemplar()` 가드([`progs/l5_recv_helpers.h`](../../progs/l5_recv_helpers.h)), `cleanup_completed_tcp_sendmsg()`의 `handoff_state != 0`·활성 `flow_family` 단일 삭제([`progs/l5_send_helpers.h`](../../progs/l5_send_helpers.h)).
  4. 조기 필터링·오염 차단: `netif_parse_ipv4()` `40 B` 단일 읽기 및 `vlan_tci` 지연 읽기([`progs/l2_parse_helpers.h`](../../progs/l2_parse_helpers.h)), `ip_output`·`tcp_v4_rcv` 조기 포트 필터, `sys_enter_read`·`futex_record_wait_enter` 포트 모드 사전 할당 차단, `sched_switch`·`futex` 지연 타임스탬프 취득.
- **데몬·CLI·SLA 계측 (`daemon/`, `kray/`)**:
  1. `fflush(stdout)`를 `ring_buffer__poll(st->rb, 10)` 배치당 1회로 이동하고 타임아웃(`polled == 0`) 시 `ring_buffer__consume(st->rb)`로 무응답 계층 격리(`-L 2` 등)까지 `<= 10 ms` 내 드레인([`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c), [`daemon/daemon_fmt_event.c`](../../daemon/daemon_fmt_event.c)).
  2. `--profile <full|low-overhead>` 추가([`daemon/daemon_attach.c`](../../daemon/daemon_attach.c), [`daemon/daemon_cli.c`](../../daemon/daemon_cli.c), [`kray/cli/trace_args.py`](../../kray/cli/trace_args.py)): `low-overhead`는 호스트 전역 `sched/*`·`futex`·`read`·`write`·`mm_fault`·`block/*`·`epoll`·`skb_copy_datagram_*` 및 `-i <iface>` 병행 시 중복 `netif_receive_skb`를 `set_autoload(false)`로 적재 전 제거(`50 -> 31`훅).
  3. `service_p95_ms` (`Service Latency p95`)를 C 개방 루프 생성기·통계·성적표 렌더러 전 구간에 추가([`kray/sla/c_templates.py`](../../kray/sla/c_templates.py), [`kray/sla/openloop_stats.py`](../../kray/sla/openloop_stats.py), [`kray/sla/scorecard_sections.py`](../../kray/sla/scorecard_sections.py)), `_summarize_bpf_maps()`가 `__bpf_rb_events`(`4 MiB`)를 우선 선택하도록 보정([`kray/sla/pillars.py`](../../kray/sla/pillars.py)).

### 3.3 무엇으로 확인하는가 (Verify · 실커널 전후 비교 및 반증 루프)

#### A. 공식 8단계 SLA 벤치마크 (`29`맵 · `Rocky Linux 9.8` · `03_bpf_profiling...md` 정본)

| 지표 | BEFORE (`29`맵 `origin/main`) | AFTER (`29`맵 `K-Opt` 최종 바이너리) | 변화 |
| :--- | ---: | ---: | :--- |
| **맵 수 / 잠금 메모리 (`bytes_memlock`)** | `29`맵 / `25.99 MiB` | `29`맵 / **`25.99 MiB`** (`4 MiB` RingBuf) | 증가 `0.00 MiB` (`U-01` 실측 종결) |
| **최대 무손실 RPS (`drop_cnt_map == 0`)** | `8,000 RPS` (`25`맵 기준) | **`8,000 RPS`** (`500..8,000` 전 8구간 드롭 `0`) | 무손실 상한 유지 |
| **정격 ABABAB BPF CPU (4-core)** | `2.8861%` (피크 `4.2608%` @ `1,000 RPS`) | **`1.435%`** (@ `500 RPS` 정격) / **`1.514%`** (@ `1,000 RPS` 4모드) | **`-47.6%`** (피크 대비 `-64.5%`) |
| **`kretprobe nmissed` (`64`·`128` 소켓)** | `0` (`64` 기준) | **`0`** (`64`·`128` 양쪽 `entry==ret==256`, 잔류 `0`) | 무누락 유지 |
| **상위 훅 평균 실행 시간 (`avg_run_ns`)** | `netif` `21,560 ns` · `skb_copy` `12,068 ns` · `xdp` `4,947 ns` · `tcp_sendmsg` `4,977 ns` · `ip_output` `4,622 ns` | `netif` **`3,806 ns`** (`-82.3%`) · `skb_copy` **`4,173 ns`** (`-65.4%`) · `xdp` **`1,764 ns`** (`-64.3%`) · `tcp_sendmsg` **`2,472 ns`** (`-50.3%`) · `ip_output` **`2,016 ns`** (`-56.4%`) | 전 핫패스 훅 `45~82%` 단축 |
| **데몬 `write()` 시스콜 (`5.0s`, `1,000 RPS`)** | `76,855`회 (`18.41 ms`) | **`21,405`회** (`6.57 ms`) | **`-72.1%`** 시스콜 제거 |

#### B. 최종 배포 바이너리 4모드 `1,000 RPS` 비교 (`5.0s`, `8` Keep-Alive 연결, 전 모드 드롭 `0`건)

| 실행 모드 | 적재 훅 | BPF CPU% (4-core) | RingBuf Drops | `Service p50` (ms) | `Service p95` (ms) | `Service p99` (ms) | `Intended p95` (ms) |
| :--- | :---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **`OFF` (추적 미부착 기준선)** | `0` | `0.0000%` | `0` | `0.1037` | `0.3733` | `1.3541` | `2.2913` |
| **`FULL-STREAM` (`-i lo -j`)** | `50` | **`1.5137%`** | **`0`** | `0.1674` | `0.5055` | `1.4417` | `1.9559` |
| **`FULL-ALWAYSON` (`--always-on -m 10000`)** | `50` | **`1.7275%`** | **`0`** | `0.2018` | `0.7704` | `2.7830` | `2.7644` |
| **`LOWOVH-STREAM` (`--profile low-overhead -i lo -j`)** | `31` | **`1.6975%`** | **`0`** | `0.1573` | `0.6726` | `2.7949` | `3.2425` |
| **`LOWOVH-ALWAYS` (`--profile low-overhead --always-on`)** | `31` | **`1.0915%`** | **`0`** | **`0.1433`** | **`0.5630`** | `1.8925` | `2.4458` |

*(참고: 단일 4 vCPU VM에서 호스트 부하에 따라 5초 창 간 `±0.5%p` 및 `±0.2 ms` 편차가 존재하며, 별도 직전 창에서는 `LOWOVH-STREAM` `0.9741%`, `Service p95` `0.5561 ms` vs `OFF 0.5301 ms` (`+4.9%`)가 실측되었다.)*

#### C. 수정 코드 반증 루프 (`F-01` ~ `F-04` 및 전체 실커널 게이트)

| 검증 항목 | 검증 대상 가설 (반증 조건) | 실측 결과 |
| :--- | :--- | :---: |
| **`F-01` (`-L 2` 무-Egress 드레인)** | `BPF_RB_NO_WAKEUP`만 발생하고 `net_dev_xmit`이 없을 때 `epoll_wait` 기아·드롭이 발생하는가? | **PASS** — `ring_buffer__consume()` 10ms 타임아웃 경로로 `402`건 JSONL 정상 드레인 |
| **`F-02` (`--profile low-overhead` 경계)** | `low-overhead`가 `L2..L5·Egress` 상관을 유지하면서 의도대로 `L6` 훅을 `0`건으로 제거하는가? | **PASS** — `527`건 수집, `osi=[2, 3, 4, 5]`, `egress=200`, `l6_sched_events=0` |
| **`F-03` (`BPF_F_NO_COMMON_LRU` 활성)** | 커널 적재 후 `13`개 LRU 맵 전부에 `flags & 0x2`가 실제 적용되는가? | **PASS** — `bpftool map show`에서 `13/13` LRU 맵 `0x2` 확인 |
| **`F-04` (초기 `flags=0` 기아 반증 → 수정)** | `BPF_RB_NO_WAKEUP` 후 최종 홉에 적응형 `flags=0`을 쓰면 `cons_pos != prod_pos`로 깨우기가 생략되어 `1,000+ RPS`에서 `8,178..417,574`건 드롭이 발생함을 실측으로 포착 → `BPF_RB_FORCE_WAKEUP`으로 수정 후 재검증 | **PASS** — 수정 후 `500..8,000 RPS` 전 8단계 및 4모드 `1,000 RPS` 드롭 `0`건 |
| **전수 실커널 기능 회귀** | 최적화가 멀티플렉싱·패킷 샘플·실제 런타임·스냅샷을 깨뜨리는가? | **PASS** — `test_progs 7/7`, `verify_phase1_live_e2e 8/8`, `verify_live_kernel_packets 9/9`, `verify_draft4_snapshot PASS`, `verify_real_usage_e2e 6/6`, `make test-offline 210/210` |

### 3.4 대가와 한계 (Limit & Trade-off)
1. **`BPF_F_NO_COMMON_LRU` 코어별 슬롯 분할 대가 (`T-09`)**: 전역 락을 없앤 대가로 커널이 각 LRU 맵의 `max_entries`를 코어 수로 분할한다(4 vCPU에서 `8,192 -> 2,048` 슬롯/코어). 트래픽이 단일 코어(단일 RSS 큐)에 극도로 편중되면 공유 LRU보다 조기 축출이 발생할 수 있다.
2. **`--profile low-overhead`의 `L6`/시스콜 관측 포기**: `low-overhead`는 `sched_switch`·`runqlat`·`futex`·`sys_enter_read/write`·`handle_mm_fault`·`block_rq_*`·`epoll`·`skb_copy_datagram_*`을 부착하지 않는다. 락 경합·CPU 런큐 대기·디스크 지연이 의심되면 기본 `--profile full` 또는 `-L 6`을 사용해야 한다.
3. **`BPF_RB_NO_WAKEUP` + `10 ms` 타임아웃 지연 경계**: 정상 왕복 요청은 `net_dev_xmit`의 `BPF_RB_FORCE_WAKEUP`으로 즉시 전달되지만, Egress가 없는 단방향·`-L 2` 격리 추적에서는 사용자 공간 출력이 최대 `10 ms` 지연될 수 있다.
4. **단일 가상 머신·호스트 지터 한계**: 4 vCPU 루프백에서 호스트 백그라운드 부하가 `load average ~9`일 때 4초 스윕 창에서 일시 스파이크(`1,000 RPS 5.43%` vs `2,000 RPS 2.84%`)가 관찰되어 공식 스윕의 자동 정격 티어가 `500 RPS`로 선택되었다. 물리 Linux 서버(`XDP_DRV`) 기준 재실측은 미검증 경계(`U-07`)다.

---

## 4. 단계별 재현 가이드

```bash
# 1) Rocky Linux 9.8 원격 빌드 및 기능 회귀 점검 (macOS 제어 단말 기준)
python3 -m kray build
python3 -m kray selftest

# 2) 공식 8단계 SLA 벤치마크 재실행 (Service p95 포함, 29맵 memlock · BPF CPU% · 0-drop 상한)
python3 -m kray bench --remote \
  --tiers 500,1000,1500,2000,3000,4000,6000,8000 \
  --blocking-conns 64,128 --sweep-sec 4 --ababab-sec 5

# 3) 저오버헤드 프로파일 및 상시 관측 모드 실전 실행 (31훅 + XDP, L6/시스콜 프루닝)
sudo kray trace --profile low-overhead --always-on -i lo -p 8080 -m 10000 -d 10

# 4) 커널 훅별 나노초 비용 및 LRU 플래그 직접 점검 (Linux 호스트)
sudo sysctl -w kernel.bpf_stats_enabled=1
sudo bpftool -j prog show | jq '.[] | {name, run_cnt, run_time_ns}'
sudo bpftool -j map show  | jq '.[] | select(.type=="lru_hash") | {name, max_entries, flags, bytes_memlock}'
sudo sysctl -w kernel.bpf_stats_enabled=0   # 측정 종료 후 반드시 0 원복
```
