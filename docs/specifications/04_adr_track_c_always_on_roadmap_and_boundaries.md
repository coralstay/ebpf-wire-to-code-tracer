# ADR-01: Track C Always-On Histogram & Production SLA Hardening Roadmap (Scope & Non-Goals)

- **Date**: 2026-12-10 (Updated: 2026-12-12)
- **Status**: Implemented & Empirically Verified (`backlog/decisions/decision-1`, `DRAFT-1` ~ `DRAFT-3` on Rocky Linux 9.8 `5.14` aarch64)
- **Target Architecture**: 7-Layer Wire-to-Code eBPF Telemetry Collector (`kray` / `tracer_daemon`)

---

## 1. Why (문제 배경 및 의사결정 필요성)

7계층 기능 정합성과 문서·링크 회귀 검증(`test_scen_105`)이 완료된 시점에서, 실운영 서버·컨테이너 상시 투입을 위해 다음 세 가지 간극을 해결해야 한다.

1. **컨테이너 메모리 한도 충돌 (`256 MB` 고정 RingBuf)**:
   - [kray_maps.h](../../progs/kray_maps.h#L34)의 `events` 링버퍼 선언은 [`BPF_RINGBUF_OUTPUT`](../../progs/kray_bpf_core_compat.h#L97-L115) 매크로를 통해 기존 `(1 << 16) * 4096 = 256 MB`의 스왑 불가 커널 메모리를 고정 점유했다.
   - 반면 [daemon_preflight.c](../../daemon/daemon_preflight.c#L131-L157)의 [`cgroup_low_headroom`](../../daemon/tracer_daemon.c#L268-L336) 가드(`< 64 MB`)는 기존에 7개 `BPF_LRU_HASH`만 `2048` 엔트리로 줄이고 `__bpf_rb_events` 크기는 조정하지 않아 `128~256 MB` 컨테이너에서 `ENOMEM`/OOM 위험이 남아 있었다.
2. **표준 커널·네트워크 SLA 기준선 부재**:
   - Linux 업스트림 BPF 런타임 통계(`kernel.bpf_stats_enabled=1`, `veristat`, `bpftool prog profile`), `kretprobe` 인스턴스 풀 고갈 카운터(`nmissed`), 그리고 개방 루프(Open-Loop, Coordinated Omission 교정) 부하 기준 최대 무손실(Zero-Drop) RPS 및 꼬리 지연 증폭률(`Δp99.9`) 성적표가 필요하다.
3. **유저 공간 사후 필터링의 대역폭 한계**:
   - 기존 [daemon_fmt_packet.c](../../daemon/daemon_fmt_packet.c#L129-L131)의 [`min_latency_ns`](../../daemon/daemon_fmt_event.c#L164-L179)(`-m`) 필터는 커널이 모든 64B 이벤트를 RingBuf로 전송한 뒤 유저 공간에서 개별 홉 출력을 생략하므로, 초당 수만 요청 환경에서 RingBuf 대역폭·CPU 깨움을 줄이지 못하며 느린 요청의 빠른 하위 홉이 잘려 인과 체인이 파편화된다.

---

## 2. How (채택 아키텍처: 트랙 C 3단계 실행 아젠다)

런타임 내부 구조체 결합 위험이 큰 전면 확장(트랙 B) 대신, 언어 비종속적 상시 관측 효율과 프로덕션 내실을 결합한 **트랙 C**를 3개 커밋 단위 아젠다로 추진한다.

| 단계 | Backlog ID | 핵심 구현 명세 (In ➔ Process ➔ Out) |
| :--- | :---: | :--- |
| **Agenda C-1** | `DRAFT-1` | **컨테이너 메모리 가드 하드닝**: 기본 RingBuf `4 MiB`(`1 << 10`), `--ringbuf-mb` 옵션 도입 및 [`cgroup_low_headroom`](../../daemon/tracer_daemon.c#L268-L336) 활성화 시 `skel->maps.__bpf_rb_events` 동적 축소(`<= 2 MB`, 기본 `1 MB`), `__bpf_rb_pkt_events` `256 KiB` 축소 및 LRU 맵 `2048` 축소 연동 |
| **Agenda C-2** | `DRAFT-2` | **공인 커널·부하 SLA 벤치마크**: [runner.py](../../kray/sla/runner.py)로 `bpf_stats_enabled` 훅별 `avg_run_ns`·CPU%(`< 3%`), `bpftool map show` `bytes_memlock`, `kretprobe` `nmissed == 0`([`kray_attach_kernel_program`](../../daemon/daemon_sweeper.c#L104-L124)), 개방 루프 일정 도착률 부하 하 Zero-Drop 최대 RPS 및 `Δp99.9`(IETF RFC 3393 / RFC 5481 지터 병행) 자동 계측 ➔ [03_bpf_profiling_and_zero_drop_sla_benchmark.md](../../docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) |
| **Agenda C-3** | `DRAFT-3` | **상시 관측(Always-On) 2단 엔진**: [kray_maps.h](../../progs/kray_maps.h#L41-L46) 6개 상시 맵(`always_on_cfg_map`, `always_on_stats_map`, `layer_hist_map`, `req_exemplar_map`, `zero_exemplar_map`, `always_on_scratch_map`, 총 **24 BPF 맵**)과 [`kray_always_on_handle`](../../progs/kray_always_on.h#L21-L79) 및 [`print_always_on_kernel_histogram`](../../daemon/daemon_fmt_summary.c#L74-L112)으로 평상시 커널 내 `O(1)` L2~L7 `log2` 히스토그램(`p50/p95/p99/p99.9`)만 집계하고 임계치(`--always-on`/`-m`) 초과·이상 플래그(`0x08` 드롭 / `0x04` 재전송 / `0x02` RST) 시 인과 백필 Tail Exemplar만 방출 |

---

## 3. Verify (판정 및 완료 검증 기준)

1. **소형 컨테이너 무결성**: `64~128 MB` cgroup 메모리 제한 또는 `s_cgroup_low_headroom` 시뮬레이션/실커널 환경에서 `ENOMEM` 없이 로드되고 `--ringbuf-mb` 설정값이 `bpftool map show`와 정확히 일치해야 한다.
2. **커널 오버헤드 & 유실 제로**: 정격 목표 RPS 구간에서 전체 BPF CPU 점유율 `< 3%`, `kretprobe` `nmissed == 0`, `drop_count == 0` 한계 RPS와 ABABAB 교차 `Δp99.9`가 재현 가능한 리포트로 검증되어야 한다.
3. **상시 모드 대역폭 절감 (`DRAFT-3` 실커널 검증 완료)**:
   - Rocky Linux 9.8(`5.14.0-687.10.1.el9_8.0.1.aarch64`)에서 `6`개 마이크로 BPF 모듈 `-Wframe-larger-than=320 -Wall -Werror` 0 경고 컴파일 및 `sudo ./test_progs all` **`7/7 PASSED`**, `MemoryMax=96M` cgroup v2 `0 ENOMEM`(8개 LRU 맵 `2048` + RingBuf `1 MB` 축소) 검증 완료.
   - `250` 고속 요청(`p50=0.28ms`) + `5`회 `50ms` 지연 주입 통제 실험에서 Baseline 전수 스트리밍 **`6,433`**건 ➔ `--always-on -m 25000` **`310`**건(**`95.18%` 감소**, 커널 억제율 **`95.49%`**, `6,145 / 6,435`)을 달성하면서도 주입된 `50ms` 스파이크 **`5/5 (100%)`** 전량 포착 및 다계층 인과 백필(`[2, 3, 4, 5, 6, 7]`)·`[VERDICT]` 복원, 그리고 `-m 50000` 하 `iptables INPUT DROP`(`0xb = SKB_DROP_REASON_NETFILTER_DROP`, `0ms << 50ms`) 이상치 우회 포착을 실증했다.
   - `kray verify all-100 --live` **`100/100`** 및 7대 마스터 스위트 전량 무회귀 통과.

---

## 4. Limit & Explicit Non-Goals (적용 경계 및 의도적 제외 범위)

다음 두 영역은 컴파일러 버전별 내부 구조체 ABI 파편화와 Rocky Linux 9.8(`5.14`) eBPF Verifier 명령어 복잡도 폭증을 막기 위해 현 단계에서 **의도적으로 지원 범위 밖(Explicit Non-Goals)** 으로 고정한다.

- **단일 소켓 다중 스트림 인터리빙(HTTP/2 · gRPC Multiplexing)**: 현행 [`sock_req_map`](../../progs/kray_maps.h#L32)은 `1 struct sock * ➔ 1 active req_id` 매핑을 사용하므로, 단일 TCP 연결 위에서 동시 인터리빙되는 HTTP/2 `Stream ID`별 분리 추적은 수행하지 않는다(HTTP/1.1 순차/파이프라인 및 연결당 단일 인플라이트 RPC를 정격 대상으로 함).
- **M:N 사용자 공간 다중화(Go `runtime.g`, Rust `Tokio`, Java 21+ Virtual Thread, Java WebFlux/Netty, Node.js `libuv` 동시 인터리빙, Python `asyncio`/FastAPI/Uvicorn 동시 코루틴) 문맥 추적 (아직 미지원 · 보류 / Deferred)**: 현행 [`active_ctx_map`](../../progs/kray_maps.h#L22)은 커널 스레드 `TID`(및 `futex`/`sched_waking` 64-슬롯 핸드오프 링)를 키로 사용하므로, 커널 스케줄링 개입 없이 동일 OS `TID` 위에서 여러 요청이 번갈아 실행되는 M:N 런타임 내부 코루틴 ID 추적은 현 단계(`v2.0.4`)에서 **명시적 보류(Deferred, `ADR-02 Proposed`)** 경계로 유지한다.
- **기타 `v2.0.4` 측정·부착 경계**:
  - **상시 관측 `log2` 버킷 보간 & LRU 상한**: `layer_hist_map`의 `p50/p95/p99/p99.9`는 32-버킷 `log2` 히스토그램 선형 보간 근사값이며, `req_exemplar_map`은 `8192` 엔트리(저메모리 `s_cgroup_low_headroom` 컨테이너에서는 `2048` 엔트리) `LRU_HASH` 상한을 가진다.
  - **L7 Uprobe 네이티브 ELF 전용 & 적응형 속도 제한**: `-b <bin> -s <sym>`은 C/C++/Rust 네이티브 ELF 실행 파일·공유 라이브러리(`.so`) 전용이며(JIT 바이트코드 메서드 직접 부착 미지원), 초당 `10,000`건 초과 폭주 시 1초 동안 샘플링을 자동 일시 억제한다.
