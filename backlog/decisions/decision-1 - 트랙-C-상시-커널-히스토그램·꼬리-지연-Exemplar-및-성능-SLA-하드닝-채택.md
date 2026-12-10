---
id: decision-1
title: '트랙 C 채택 — 프로덕션 자원·성능 SLA 하드닝 및 커널 내 상시 지연 히스토그램·꼬리 지연 Exemplar 2단 아키텍처 전환 (HTTP/2·코루틴 ABI 확장은 명시적 비목표로 분리)'
date: '2026-12-10 14:00'
status: accepted
---
## Context (왜 필요한가 · 문제와 배경)

`ebpf-wire-to-code-tracer`(`kray`)는 L2 XDP부터 L7 Uprobe 및 송신(`kfree_skb`/`tcp_retransmit_skb`)까지 7계층 유령 지연(Phantom Latency)을 단일 64비트 `req_id`로 추적하는 기능 정합성과 문서·링크 무결성(`test_scen_105` 및 7대 스위트)을 완결했다.

그러나 실제 운영 서버·컨테이너 환경에 투입하기 위해 차기 방향을 검토한 결과 세 가지 구조적 간극이 확인되었다.
1. **컨테이너 메모리 SLA 충돌**: [kray_common.h](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/kray_common.h#L354)의 `BPF_RINGBUF_OUTPUT(events, 1 << 16)`이 스왑 불가 커널 메모리 `256 MB`를 고정 점유하는데, [tracer_daemon.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/tracer_daemon.c#L330-L340)의 `s_cgroup_low_headroom`(`< 64 MB`) 가드는 7개 LRU 해시맵만 축소하고 링버퍼 크기를 줄이지 않아 소형 컨테이너(`128~256 MB`)에서 `ENOMEM`/OOM 위험이 있다.
2. **공인 커널·부하 SLA 성적표 부재**: Linux 표준 BPF 런타임 통계(`kernel.bpf_stats_enabled=1`, `veristat`, `bpftool prog profile`), `kretprobe` `maxactive` 풀 고갈(`nmissed`), 개방 루프(Open-Loop, Coordinated Omission 교정) 부하 기준 최대 무손실(Zero-Drop) RPS 및 꼬리 지연 증폭률(`Δp99.9`) 실측치가 아직 정립되지 않았다.
3. **단발성 전수 스트리밍 한계 vs 런타임 ABI 파편화 딜레마**:
   - 현재 [daemon_formatter.h](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/daemon/daemon_formatter.h#L230-L234)의 `-m`(`--min-latency-us`) 필터는 커널이 모든 64B 이벤트를 링버퍼에 제출한 뒤 유저 공간에서 출력을 버리는 방식이라 고부하에서 링버퍼 대역폭·CPU를 절감하지 못하고 개별 홉 단위로만 걸러 느린 요청의 7계층 전체 인과 사슬이 끊긴다.
   - 반면 Go 고루틴(`runtime.g` `goid`)·Rust `Tokio` 코루틴 추적 및 단일 소켓 HTTP/2 멀티플렉싱 스트림 분리(트랙 B)까지 한꺼번에 확장하면 언어·컴파일러 버전별 내부 오프셋 의존성과 Rocky 9.8(`5.14`) eBPF Verifier 명령어 한계 충돌이라는 과도한 유지보수 부채를 떠안게 된다.

## Decision (무엇을 결정했는가 · 동작 원리와 검증 기준)

수비형 내실 보강(트랙 A)과 언어 비종속적 상시 관측 엔진을 결합한 **트랙 C**를 프로젝트 공식 차기 아젠다(`DRAFT-1` ~ `DRAFT-3`)로 채택한다.

1. **`DRAFT-1` (Agenda C-1 — 컨테이너 메모리 가드 하드닝)**:
   - 기본 링버퍼 크기를 합리화·옵션화(`--ringbuf-mb`)하고, `s_cgroup_low_headroom` 감지 시 `tracer_kernel_bpf__load()` 전에 `__bpf_rb_events`에도 `bpf_map__set_max_entries()`를 호출해 `128 MB` 이하 cgroup 컨테이너에서도 `ENOMEM` 없이 기동하도록 보장한다.
2. **`DRAFT-2` (Agenda C-2 — 리눅스·업계 표준 성능 SLA 성적표 수립)**:
   - `bpf_stats_enabled`·`veristat` 훅별 `avg_run_ns` 및 전체 CPU 점유율(`< 3%`), `bpftool map show` `bytes_memlock`, `/sys/kernel/debug/kprobes/list` `kretprobe` `nmissed = 0`, 개방 루프 일정 도착률 부하 하 최대 무손실(Zero-Drop) RPS 및 `Δp99.9`를 자동 계측·검증한다.
3. **`DRAFT-3` (Agenda C-3 — 커널 내 상시 `log2` 히스토그램 + 꼬리 지연 Exemplar 2단 엔진)**:
   - 평상시 모든 정상 요청은 커널 `BPF_PERCPU_ARRAY` 맵 안에서 L2~L7 계층별 `log2` 지연 히스토그램(`p50/p95/p99/p99.9`)만 `O(1)`로 갱신하고 링버퍼 이벤트 전송을 생략(`0 B`)한다.
   - 요청 구간 지연이 `-m`(`min_latency_ns`) 임계치를 초과하거나 이상 플래그(`kfree_skb` 드롭·TCP 재전송·RST)가 발생한 꼬리 지연 스파이크 요청(Tail Exemplar)만 7계층 인과 이벤트를 방출하여 상시 운영(Always-On) 데몬으로 격상한다.

### 명시적 비목표 (Explicit Non-Goals · 적용 경계)

- **단일 TCP 소켓 위 HTTP/2 · gRPC 동시 스트림 멀티플렉싱 분리**: 현행 [`sock_req_map`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/kray_common.h#L352)(`1 struct sock * = 1 active req_id`) 모델을 유지하며, 커널 내 HTTP/2 프레임 파싱은 Rocky 9.8(`5.14`) Verifier 복잡도 억제를 위해 현 단계 범위에서 제외한다.
- **M:N 유저 공간 코루틴 스케줄러(Go `goid`, Rust `Tokio`, JVM Virtual Thread) ABI 추적**: 현행 [`active_ctx_map`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/kray_common.h#L339)(OS `TID` + `futex`/`sched_waking` 64-슬롯 핸드오프 링) 모델을 유지하며, 컴파일러 버전마다 깨지는 런타임 내부 구조체 오프셋 결합은 도입하지 않는다.

## Consequences (대가 · 한계와 기대 효과)

- **기대 효과**: 언어·프레임워크 내부 ABI에 종속되지 않으면서도 소형 컨테이너 호환성(`ENOMEM` 제거), 공인 커널·네트워크 SLA 기준선, 그리고 초당 수만 요청 환경에서 링버퍼 이벤트 전송량을 `95%+` 줄이는 상시 꼬리 지연 사냥 능력을 확보한다.
- **감수하는 한계**: 단일 연결에 여러 요청이 동시 인터리빙되는 HTTP/2·gRPC나 동일 OS `TID` 위에서 커널 `futex`/`sched_switch` 없이 문맥을 교체하는 M:N 코루틴 서버에서는 요청 간 `req_id` 덮어쓰기가 발생할 수 있으므로, 이 적용 경계를 문서에 정직하게 명시한다.
