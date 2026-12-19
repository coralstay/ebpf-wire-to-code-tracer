# [이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 목표(SLA) 및 실커널 8대 포스트모템

> **학습 단계**: **Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장)** — 프로덕션 트래픽에서 관측자 효과 없이 전 계층 분포를 집계하는 2단 커널 엔진, 검증기와 ARM64 하드닝 규칙, 그리고 실제 런타임 추적 과정에서 적발·수정한 8대 결함 포스트모템을 정리합니다.
>
> **이전 장**: [[이론 02] L2~L7 물리 경로와 64B ABI 정본](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[사용하기 04] 실행 환경 준비 · 사전 진단 · 오프라인 해부](04_use_setup_doctor_and_offline.md)

---

## 1. Always-On 2단 커널 내 엔진 원리 ([`progs/kray_always_on.h`](../../progs/kray_always_on.h))

전수 스트리밍은 요청 1건당 `20~25`개의 `64`바이트 이벤트를 링버퍼로 올려 고부하에서 관측자 효과를 키우고, 사용자 공간 사후 필터링은 느린 요청의 빠른 앞선 홉(`L2 6µs`, `L4 22µs`)을 잘라내 인과를 끊습니다. `--always-on` 모드는 [`progs/kray_maps.h`](../../progs/kray_maps.h#L41-L46)의 6개 전용 맵으로 아래 2단계를 커널 내부에서 처리합니다.

1. **Stage 1 — 7계층 × 32버킷 무잠금 `log2(µs)` 히스토그램**:
   - [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41)와 [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h#L29-L35)가 이벤트를 7개 슬롯(`0: L2_DATALINK`, `1: L3_IP`, `2: L4_TRANSPORT`, `3: L4.5_SOCKET`, `4: L5_SYSCALL`, `5: L6_SCHED`, `6: L7_APP`)에 매핑합니다.
   - [`kray_latency_bucket`](../../progs/kray_always_on.h#L30)이 지연을 32개 `log2(µs)` 버킷(`b[0] = <1µs`, `b[k] = [2^(k-1), 2^k)µs`)으로 변환해 `BPF_PERCPU_ARRAY`인 [`layer_hist_map`](../../progs/kray_maps.h#L43)에 락 없이 누적합니다.
   - 정상 고속 요청은 여기서 즉시 반환해 **링버퍼 전송 `0`바이트**(통제 실험 `250` 고속 + `5` 스파이크에서 커널 억제율 `95.49%`, 소규모 다중 Keep-Alive 세션에서는 고속 요청 비중만큼 억제)를 달성합니다.
2. **Stage 2 — Tail Exemplar 6계층 인과 역추적 (Backfill)**:
   - 정상 경로에서도 요청의 6개 인그레스 스냅샷과 최초 인그레스 4-튜플 방향을 [`req_exemplar_map`](../../progs/kray_maps.h#L44)에 기록합니다.
   - 임계치(`-m`, 기본 `10,000µs = 10ms`)를 넘거나, 지연이 `0ms`라도 `FLAG_SKB_DROP` / `FLAG_TCP_RETRANSMIT` / `FLAG_TCP_RST`가 발생한 순간 [`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L99)가 보관된 앞선 인그레스 홉을 인과 순서대로 한꺼번에 방출합니다.
   - **Keep-Alive 분할 쓰기 보호**: 송신 이벤트는 인그레스 4-튜플과 `stage_mask`를 덮어쓰지 않으며, 미트리거 `req_exemplar_map[req_id]`는 다음 요청의 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180)에서 안전하게 정리됩니다.
   - 종료 시 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L645)이 전 코어 버킷을 합산해 `p50` · `p95` · `p99` · `p999` · `max` 및 억제율을 출력합니다.

---

## 2. 검증기(Verifier) · ARM64(`aarch64`) 하드닝 · `cgroup v2` SLA 기준

| 영역 | 물리적 위험 | `kray v2.0.3` 정본 해법 |
| :--- | :--- | :--- |
| **스택 한도 (`-Wframe-larger-than=320`)** | 512B BPF 스택 초과 시 검증기 적재 거부 | [`zero_ctx_map`](../../progs/kray_maps.h#L23), `zero_ring_map`, `zero_exemplar_map` (`BPF_PERCPU_ARRAY`) 템플릿으로 스택 회피 |
| **패킷 경계 및 재귀 가드** | 범위 외 읽기 및 중첩 kprobe 무한 재귀 | `(void *)(hdr + 1) > data_end` 매 헤더 증명 + `kprobe_recursion_guard` (`>= 4` 조기 반환) |
| **AArch64 약한 메모리 순서** | Load/Store 재배치로 링버퍼 소비 순서 역전 가능 | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L417)에 `__atomic_thread_fence(__ATOMIC_ACQUIRE)` (`dmb ishld`) 배치 |
| **AArch64 C++ 예외 언와인딩 충돌** | 일반 `uretprobe`가 Link Register(`X30`)를 치환해 예외 시 `SIGABRT` 유발 | [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)가 `.eh_frame` FDE에서 `RET`/`RETAA`/`RETAB` 오프셋을 스캔해 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260) 직접 부착 |
| **`kretprobe` 풀 고갈 (`nmissed`)** | Linux 5.14 기본 `maxactive=10`에서 64~128 소켓 누락 | [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159) tracefs `r2048` 등록으로 `nmissed == 0` 달성 |
| **다중 훅 `synchronize_rcu` 탈착 지연** | 불필요한 훅까지 로드하면 탈착이 8~14초로 증가 | 적재 전 [`bpf_program__set_autoload`](../../daemon/tracer_daemon.c#L514) 프루닝 (`-i`/`-b`/`-L`에 따라 불필요 훅 생략) |
| **소형 컨테이너 OOM (`cgroup v2`)** | 고정 `256 MiB` 링버퍼로 `MemoryMax=96M` 적재 실패 | 기본 `4 MiB`([`KRAY_RINGBUF_DEFAULT_MB`](../../daemon/daemon_types.h#L100)), [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c#L448) `< 64 MiB` 감지 시 `1 MiB` + 8개 LRU `2,048` 엔트리 자동 축소 |

- **실커널 SLA 기준선 ([SLA 보고서](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md), Rocky Linux 9.8 `4 vCPU` aarch64)**:
  - 정격 `1,000 RPS` 전체 54 BPF 프로그램 CPU 점유율: **`2.209%`** (`< 3.0%` 기준 통과), `kretprobe nmissed == 0`, 최대 무손실 `8,000 RPS` (`drop_cnt_map == 0`).
  - 커널 잠금 메모리(`bytes_memlock`): `DRAFT-2` `18`맵 기준선 **`21.21 MiB`** (이후 `DRAFT-3` Always-On 6맵 추가 시에도 기본 링버퍼 `4 MiB` 및 저메모리 `MemoryMax=96M` `0 ENOMEM` 검증 완료).

---

## 3. 실커널·실사용 테스트에서 적발해 수정한 8대 결함 포스트모템

모의 테스트(`mock_server`)만으로는 보이지 않았으나, 실제 Node.js · 자바 가상 머신 · Python · 네이티브 C 서버를 Rocky Linux 9.8 실커널에 올려 적발·수정한 결함 목록입니다.

| # | 실사용에서 관찰된 증상 | 근본 원인 | 적용한 수정 (정본 코드) |
| :-: | :--- | :--- | :--- |
| **1** | 정상 TCP 종료마다 `SKB Drops > 0` 거짓 드롭 보고 | 정상 소켓 종료 시 수신 큐 비움 경로가 `kfree_skb`에 `SKB_DROP_REASON_QUEUE_PURGE`(`97`) 전달 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L654): CO-RE enum 조회로 `QUEUE_PURGE`만 정밀 제외 (`NETFILTER_DROP` 등 실제 드롭은 유지) |
| **2** | Uprobe 없이 느린 앱 추적 시 `L5 (Socket sk_rcvbuf)`가 병목으로 오판 | `tcp_sendmsg` 진입의 `recv→send` 처리 간격을 L5 통계 슬롯과 L4.5 히스토그램에 합산 | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (`L7 App Processing Gap`) 및 [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41) `L7_APP` 슬롯(`6U`)으로 분리 |
| **3** | Always-On에서 Keep-Alive 분할 쓰기 4-튜플 반전 및 백필 누락 | 송신 이벤트가 인그레스 4-튜플·`stage_mask`를 덮어쓰고 첫 쓰기 종료 시 엔트리 조기 삭제 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) 인그레스 방향 보존 + [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180) 다음 요청 시 정리 |
| **4** | `bpf_ringbuf_submit()`이 `kray-daemon`을 깨울 때 `req_id`가 데몬으로 오염 | `sched_waking`이 `comm` 앞 4바이트만 비교하고 데몬 제외 가드 부재 | [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L176): 16바이트 `comm` 전체 비교 및 `kray-daemon`/`tracer_daemon` 제외 |
| **5** | `-i <iface>` 없이 실행했는데 배너에 `Interface: auto/lo` 허위 출력 | 미지정 시 기본 문자열을 `auto/lo`로 하드코딩 | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352): `Interface: none (tracepoint-only; pass -i <dev> for XDP)`로 사실대로 표시 |
| **6** | 프로덕션 `kray trace`에 `--proto`/`-u` 데모 플래그를 넘겨도 무시 | 프로덕션 vs `--demo` 플래그 경계 검증 부재 | [`_reject_demo_only_flags_in_production`](../../kray/cli/kray_trace.py#L195): `EX_USAGE (64)` 실패 닫힘 차단 |
| **7** | `kray agent --mode live`가 원격에서 데모 플래그·없는 `mock_server` 경로 전달 | 라이브 모드가 시뮬레이터용 인자와 로컬 `/proc` 경로를 공유 | [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py): 실커널 유효 인자만 전달하고 원격 `/proc/<pid>/maps`를 SSH로 수집 |
| **8** | 8슬롯 핸드오프 링이 20+ 동시 워커 버스트에서 75% 유실·교착 | 만료 슬롯에서 `read_idx`를 전진시키지 않고 8슬롯이 즉시 포화 | [`pending_handoff_map`](../../progs/kray_maps.h#L24): 64슬롯 확장 및 원자적 CAS `read_idx` 전진 |

---

## 4. 대가 및 한계 (Trade-off & Limit)

- **히스토그램 버킷 해상도**: `log2(µs)` 버킷은 `O(1)` 연산과 고정 메모리를 얻는 대신 버킷 경계 간 보간 오차가 있으므로, 정밀 나노초 값은 임계치 초과 시 방출된 `Tail Exemplar`로 확인합니다.
- **LRU 퇴거 경계**: `req_exemplar_map`은 기본 `8,192` 엔트리(저메모리 `2,048` 엔트리)이므로 동시 인플라이트 요청이 이를 크게 초과하면 오래된 미완료 스냅샷이 조기 퇴거될 수 있습니다.
- **`M:N` 사용자 공간 다중화 보류**: 동일 OS 스레드(`TID`) 위에서 사용자 공간 코루틴이 교체되는 `M:N` 스케줄러 내부 추론은 현 단계에서 **명시적 보류(`ADR-02 Proposed`)** 로 유지합니다.
