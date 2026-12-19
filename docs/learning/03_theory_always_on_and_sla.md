# [이론 03] Always-On 커널 내 히스토그램, Tail Exemplar 역추적 및 SLA 모델

> **파트 구분**: **Part 1 · 이론적 토대 (3/4장)** — 프로덕션 트래픽에서 관측자 효과 없이 전 계층 분포를 집계하고 꼬리 지연·패킷 드롭의 앞선 원인 구간까지 복원하는 2단 커널 엔진과 메모리·CPU 오버헤드 경계를 설명합니다.
>
> **이전 장**: [[이론 02] L2~L7 물리 경로와 64B ABI](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[이론 04] Verifier · ARM64 하드닝과 실커널 8대 포스트모템](04_theory_verifier_arm64_and_postmortems.md)

---

## 1. 왜 전수 스트리밍과 사용자 공간 필터링은 한계가 있는가?

1. **전수 스트리밍의 관측자 효과**: 요청 1건당 `20~25`개의 `64`바이트 이벤트를 링버퍼로 올리면 초당 수만 요청 환경에서 데몬 포맷팅 CPU와 링버퍼 오버런이 급증합니다.
2. **사용자 공간 사후 필터링의 인과 단절**: 사용자 공간에서 `duration_ns >= 10ms`인 홉만 출력하면, 느린 요청의 빠른 앞선 홉(`L2 6µs`, `L4 22µs`, `L5 256µs`)이 버려져 전체 인과 사슬을 복원할 수 없습니다.

---

## 2. Always-On 2단 커널 내 엔진 원리 ([`progs/kray_always_on.h`](../../progs/kray_always_on.h))

`--always-on` 모드는 [`progs/kray_maps.h`](../../progs/kray_maps.h#L41-L46)의 6개 전용 맵으로 아래 2단계를 커널 내부에서 처리합니다.

### Stage 1 — 7계층 × 32버킷 무잠금 `log2(µs)` 히스토그램
- [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41)가 이벤트를 7개 슬롯(`0: L2_XDP`, `1: L3_IP`, `2: L4_TCP`, `3: L4.5_SOCKET`, `4: L5_SYSCALL`, `5: L6_SCHED`, `6: L7_APP`)에 매핑합니다.
- [`kray_latency_bucket`](../../progs/kray_always_on.h#L30)이 지연을 32개 `log2(µs)` 버킷(`b[0] = <1µs`, `b[k] = [2^(k-1), 2^k)µs`)으로 변환해 `BPF_PERCPU_ARRAY`인 [`layer_hist_map`](../../progs/kray_maps.h#L43)에 코어별 락 없이 누적합니다.
- 정상 고속 요청은 여기서 즉시 반환해 **링버퍼 전송 `0`바이트**(통제 실험 억제율 `95.49%`, 실사용 Keep-Alive 시나리오 `85.1%`)를 달성합니다.

### Stage 2 — Tail Exemplar 6계층 인과 역추적 (Backfill)
- 정상 경로에서도 요청의 6개 인그레스 스냅샷과 최초 인그레스 4-튜플 방향을 [`req_exemplar_map`](../../progs/kray_maps.h#L44)에 기록해 둡니다.
- 단일 홉 또는 요청 누적 지연이 임계치(`-m`, 기본 `10,000µs = 10ms`)를 넘거나, 지연이 `0ms`라도 `FLAG_SKB_DROP` / `FLAG_TCP_RETRANSMIT` / `FLAG_TCP_RST`가 발생한 순간 [`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L99)가 보관된 앞선 인그레스 홉들을 인과 순서대로 한꺼번에 링버퍼로 방출합니다.
- **Keep-Alive 분할 쓰기(Split-Write) 수명 규칙**: 송신 이벤트는 인그레스 4-튜플과 인그레스 `stage_mask`를 덮어쓰지 않으며, 미트리거 `req_exemplar_map[req_id]`는 후속 분할 쓰기가 끝날 때까지 유지되다가 다음 요청의 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180)에서 안전하게 정리됩니다.
- 종료 시 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L645)이 전 코어의 `layer_hist_map`을 합산해 `p50` · `p95` · `p99` · `p999` · `max` 및 억제율을 출력합니다.

---

## 3. 소형 컨테이너 메모리 가드 (`cgroup v2`) 및 실커널 SLA 성적표

- **링버퍼 및 LRU 자동 축소**: 기본 링버퍼는 `4 MiB`([`KRAY_RINGBUF_DEFAULT_MB`](../../daemon/daemon_types.h#L100), `--ringbuf-mb 1..256` 조절)이며, [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c#L448)가 컨테이너 가용 메모리 `< 64 MiB`를 감지하면 적재 전 링버퍼를 `<= 2 MiB` (기본 `1 MiB`)로, 8개 `BPF_LRU_HASH` 맵(`req_exemplar_map` 포함)을 `2,048` 엔트리로 자동 축소합니다(`MemoryMax=96M` `0 ENOMEM` 검증).
- **실커널 SLA 실측치 ([SLA 보고서](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md), Rocky Linux 9.8 `4 vCPU` aarch64)**:
  - 정격 `1,000 RPS` 전체 54 BPF 프로그램 CPU 점유율: **`2.209%`** (`< 3.0%` 기준 통과)
  - 커널 잠금 메모리(`bytes_memlock`): **`21.21 MiB`**
  - 동시 `128` 블로킹 소켓 `kretprobe nmissed`: **`0`**
  - 통제 실험 `250` 고속 + `5`회 `50ms` 스파이크: 링버퍼 이벤트 `95.18%` 감소(커널 억제 `95.49%`), 스파이크 `5/5 (100%)` 포착.

---

## 4. 대가 및 한계 (Trade-off & Limit)

- **히스토그램 버킷 해상도**: `log2(µs)` 버킷은 고정 메모리와 `O(1)` 연산을 얻는 대신 버킷 경계 간 선형 보간 오차를 가집니다. 정밀 나노초 값은 임계치 초과 시 방출된 `Tail Exemplar` 이벤트로 확인합니다.
- **LRU 퇴거 경계**: `req_exemplar_map`은 기본 `8,192` 엔트리(저메모리 `2,048` 엔트리)이므로 동시 인플라이트 요청이 이를 크게 초과하면 오래된 미완료 요청의 백필 스냅샷이 조기 퇴거될 수 있습니다.
