# 03. Always-On 커널 내 히스토그램과 꼬리 지연 역추적(Tail Exemplar Backfill)

> **학습 목표**: 초당 수만 요청이 흐르는 프로덕션 서버에서 관측자 효과(Observer Effect) 없이 전 계층 지연 분포를 상시 집계하고, 임계치 초과·드롭·재전송 요청만 앞선 인그레스 원인 구간까지 복원해 사용자 공간으로 올리는 2단 엔진의 설계와 검증 원리를 이해합니다.
>
> **이전 장**: [02. L2~L7 커널 물리 경로 해부](02_wire_to_code_l2_to_l7_anatomy.md) · **다음 장**: [04. 실무 프로덕션 CLI 매뉴얼과 비모의 검증](04_production_cli_and_live_workflow.md)

---

## 1. 왜 필요한가 (Why · 전수 스트리밍의 대역폭 한계)

전수 스트리밍 모드(`--always-on` 미사용)에서는 요청 1건당 L2~L7·Egress에 걸쳐 `20~25`개의 `64`바이트 이벤트가 BPF 링버퍼로 전송됩니다. 초당 `10,000`요청이 유입되면 초당 `200,000`건 이상의 이벤트를 사용자 공간 데몬이 깨어나서 읽고 포맷팅해야 하며, 다음 두 문제가 동시에 발생합니다.

1. **관측자 효과와 링버퍼 유실**: 정상적인 `0.3ms` 고속 요청까지 모두 사용자 공간으로 복사하면 트레이서 자체가 CPU를 소모하고 링버퍼가 넘칩니다.
2. **사용자 공간 사후 필터링의 인과 파편화**: 단순히 사용자 공간에서 `duration_ns >= 10ms`인 홉만 출력하면, `50ms` 느린 요청의 빠른 앞선 홉(`L2 4us`, `L4 12us`, `L5 25us`)이 버려져 전체 인과 체인을 복원할 수 없습니다.

---

## 2. 어떻게 동작하는가 (How · 2단 커널 내 집계 + 인과 역추적)

`kray trace --always-on`은 [`progs/kray_maps.h`](../../progs/kray_maps.h#L41-L46)의 6개 상시 전용 맵과 [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) 함수로 **2단계 필터링**을 커널 안에서 끝냅니다.

### 2.1 Stage 1 — 무잠금 커널 내 7계층 × 32버킷 `log2(µs)` 히스토그램

모든 계층의 [`emit_kray_event`](../../progs/kray_always_on.h#L296)가 호출되면, 링버퍼에 쓰기 전에 먼저 다음을 `O(1)`로 실행합니다.

1. **계층 슬롯 매핑 ([`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41))**:
   - 슬롯 `0`: `L2_XDP`
   - 슬롯 `1`: `L3_IP`
   - 슬롯 `2`: `L4_TCP`
   - 슬롯 `3`: `L4.5_SOCKET` (순수 소켓 수신 버퍼 `sk_rcvbuf` 체류)
   - 슬롯 `4`: `L5_SYSCALL` (시스템 콜·복사·페이지 폴트·블록 입출력)
   - 슬롯 `5`: `L6_SCHED` (`futex`·핸드오프·런큐 대기)
   - 슬롯 `6`: `L7_APP` (네이티브 Uprobe **및** `LAYER_USER_EXIT` `is_return == 0` 애플리케이션 `recv→send` 처리 구간 — `L4.5_SOCKET`을 오염시키지 않음!)
2. **로그2 버킷 누적 ([`kray_latency_bucket`](../../progs/kray_always_on.h#L30))**:
   - 나노초 지연을 마이크로초로 변환해 `BPF_PERCPU_ARRAY`인 [`layer_hist_map`](../../progs/kray_maps.h#L43) (`7 × 32` 버킷, `b[0] = <1µs`, `b[k] = [2^(k-1), 2^k)µs`)에 코어별 락 없이 누적합니다.
3. **정상 요청 즉시 억제**:
   - 임계치(`-m`, `--always-on` 기본 `10,000µs = 10ms`) 미만이고 이상 플래그(`DROP` · `RETRANS` · `RST`)가 없으면 **링버퍼 전송 `0`바이트**로 즉시 반환합니다(실측 전송량 `94~98%` 억제).

### 2.2 Stage 2 — 꼬리 지연·이상치 역추적 (`Tail Exemplar Backfill`)

정상 경로에서도 요청의 핵심 인그레스 스냅샷(6개 구간: L2, L3, L4, L4.5 소켓 체류, L6 스케줄러, L7)과 최초 인그레스 4-튜플 방향을 `BPF_LRU_HASH`인 [`req_exemplar_map`](../../progs/kray_maps.h#L44)에 가볍게 기록해 둡니다.

- **트리거 조건**:
  1. 단일 계층 지연 또는 요청 누적 지연이 `-m` 임계치를 초과하거나,
  2. 지연이 `0ms`라도 패킷 드롭(`FLAG_SKB_DROP`), TCP 재전송(`FLAG_TCP_RETRANSMIT`), 또는 `RST`(`FLAG_TCP_RST`)가 발생한 순간!
- **역추적 방출 ([`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L99))**:
  - 트리거가 걸리는 즉시 `req_exemplar_map[req_id]`에 보관해 두었던 앞선 인그레스 홉들을 역순이 아닌 인과 순서대로 링버퍼에 한꺼번에 방출(Backfill)한 뒤 현재 트리거 이벤트를 이어서 보냅니다.
- **실커널 Keep-Alive 분할 쓰기(Split-Write) 보호**:
  - Node.js·Nginx 같은 실제 HTTP/1.1 서버는 응답 헤더와 본문을 `tcp_sendmsg` 여러 번으로 나누어 씁니다.
  - 송신(Egress) 이벤트는 인그레스 4-튜플 방향과 인그레스 `stage_mask`를 덮어쓰지 않으며, 트리거되지 않은 `req_exemplar_map[req_id]`는 같은 요청의 후속 분할 쓰기가 완료될 때까지 유지되고, 다음 Keep-Alive 요청이 `consume_tcp_recvmsg_ingress`에 도착할 때 안전하게 정리됩니다.

### 2.3 소형 컨테이너 메모리 가드 (`cgroup v2`)

- 기본 링버퍼 크기는 `4 MiB`([`KRAY_RINGBUF_DEFAULT_MB`](../../daemon/daemon_types.h#L100), `--ringbuf-mb 1..256` 조절 가능)입니다.
- [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c#L448)가 컨테이너 가용 메모리 `< 64 MiB`를 감지하면 커널 적재 전 `libbpf` 맵 크기 조정 API로 링버퍼를 `<= 2 MiB` (기본 `1 MiB`)로, 8개 `BPF_LRU_HASH` 맵(`req_exemplar_map` 포함)을 `2,048` 엔트리로 자동 축소해 메모리 부족(`ENOMEM`) 없이 기동합니다.

### 2.4 종료 시 백분위수 복원

캡처가 끝나면 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L645)이 `bpf_map_lookup_elem()`으로 모든 CPU 코어의 `layer_hist_map` 버킷을 합산해 `p50` · `p95` · `p99` · `p999` · `max`와 커널 링버퍼 억제율(`suppression_pct`)을 텍스트 또는 기계 판독용 JSON (`-j`)으로 출력합니다.

---

## 3. 무엇으로 확인하는가 (Verify · 실커널 실측 성적표)

1. **억제율 및 100% 꼬리 스파이크 포착 ([ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md))**:
   - Rocky Linux 9.8 `aarch64` 실커널에서 `250` 고속 요청(`p50 = 0.28ms`) + `5`회 `50ms` 지연 주입 통제 실험 결과:
     - 전수 스트리밍 `6,433`건 ➔ `--always-on -m 25000` `310`건 (**링버퍼 이벤트 `95.18%` 감소**, 커널 억제율 `95.49%`).
     - 주입된 `50ms` 스파이크 **`5/5 (100%)`** 포착 및 6계층 인과 백필 복원.
     - `-m 50000` 환경에서도 `iptables INPUT DROP`(`reason = 11`, `0ms << 50ms`) 이상치 즉시 우회 포착.
2. **소형 컨테이너 무결성**: `MemoryMax=96M` `cgroup v2` 슬라이스에서 `0 ENOMEM` 기동 검증 완료.
3. **오픈루프 서비스 수준 협약 벤치마크 ([SLA 벤치마크 보고서](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md))**:
   - `1,000 RPS` 정격 부하에서 54개 BPF 프로그램 전체 CPU 점유율 **`2.209%`** (`< 3.0%` 목표 통과), 커널 잠금 메모리 `21.21 MiB`, `kretprobe nmissed == 0`, 링버퍼 드롭 `0`건.

---

## 4. 어디까지이고 대가·한계는 무엇인가 (Limit & Trade-off)

- **버킷 해상도 대가**: 32구간 `log2(µs)` 히스토그램은 고정 메모리와 `O(1)` 연산을 얻는 대신 버킷 상·하한 사이(예: `16~32ms`)의 정밀 보간 오차를 감수합니다. 정확한 나노초 실측값은 임계치를 넘겨 방출된 `Tail Exemplar` 이벤트에서 확인합니다.
- **LRU 맵 용량 경계**: `req_exemplar_map`은 기본 `8,192` 엔트리(저메모리 컨테이너에서 `2,048` 엔트리)이므로 동시 인플라이트 요청이 이를 크게 초과하면 가장 오래된 미완료 요청의 백필 스냅샷이 조기 퇴거될 수 있습니다(히스토그램 누적과 트리거 이벤트 자체는 유지됩니다).
