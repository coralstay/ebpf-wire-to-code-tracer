# BPF 링버퍼(`BPF_MAP_TYPE_RINGBUF`)와 맵 동시성 모델 (`kray` 정본)

> **대상 커널 소스**: `kernel/bpf/ringbuf.c`, `kernel/bpf/hashtab.c`  
> **`kray v2.0.4` 구현 위치**: [`progs/kray_maps.h`](../../progs/kray_maps.h#L34), [`progs/kray_always_on.h`](../../progs/kray_always_on.h#L68), [`daemon/daemon_fmt_event.h`](../../daemon/daemon_fmt_event.h#L43-L56)

---

## 1. BPF Ring Buffer (`Linux 5.8+`) vs 구형 Perf Buffer

| 구분 | 구형 Perf Buffer (`PERF_EVENT_ARRAY`) | BPF Ring Buffer (`BPF_MAP_TYPE_RINGBUF`) |
| :--- | :--- | :--- |
| **메모리 구조** | CPU별 독립 링버퍼 할당 | 전 CPU 공유 다중 생산자-단일 소비자(MPSC) 버퍼 |
| **시간 순서** | 다중 CPU 간 이벤트 순서 역전 가능 | 전역 단조 시간 순서 보존 |
| **복사 비용** | `bpf_perf_event_output()` 복사 필요 | `bpf_ringbuf_reserve()` + `bpf_ringbuf_submit()` 무복사 |

---

## 2. `kray` 실제 무복사 방출 패턴과 ARM64 메모리 배리어

[`progs/kray_always_on.h`](../../progs/kray_always_on.h#L68)와 [`progs/kray_abi.h`](../../progs/kray_abi.h#L172-L189)의 실제 구현 규격은 다음과 같습니다:

```c
/* progs/kray_always_on.h — 실제 struct kray_event_t 무복사 방출 패턴 */
struct kray_event_t *ev = events.ringbuf_reserve(sizeof(*ev));
if (!ev) {
    /* 링버퍼 포화 시 drop_cnt_map[0] 원자적 증가 후 0 반환 */
    __sync_fetch_and_add(drop_cnt, 1);
    return 0;
}
ev->req_id      = req_id;
ev->timestamp   = bpf_ktime_get_ns();
ev->duration_ns = duration_ns;
ev->layer_type  = LAYER_KERNEL_NET; /* 2: 커널 네트워크 (L4 TCP는 call_depth = OSI_L4_TCP = 4) */
ev->call_depth  = OSI_L4_TCP;
events.ringbuf_submit(ev, 0);       /* 커널 측 smp_store_release 보장 */
```

- **AArch64 약한 메모리 순서 하드닝**: 사용자 공간 링버퍼 소비 측([`daemon/daemon_fmt_event.h`](../../daemon/daemon_fmt_event.h#L43-L56))에는 `__atomic_thread_fence(__ATOMIC_ACQUIRE)` (`dmb ishld` 기계어)를 배치해 ARM64에서도 메타데이터 맵 조회와 링버퍼 읽기 순서를 보장합니다.
- **메모리 상한 가드**: 기본 링버퍼 크기는 `4 MiB`([`KRAY_RINGBUF_DEFAULT_MB`](../../daemon/daemon_types.h#L100))이며, `cgroup v2` 가용 메모리 `< 64 MiB` 감지 시 `1 MiB`로 자동 축소합니다.

---

## 3. LRU 해시 맵 자동 퇴거와 Always-On 2단 구조

- `kray`는 12개의 상태 상관 맵(`ingress_flow_map`, `active_ctx_map`, `sock_req_map`, `req_exemplar_map` 등)에 `BPF_MAP_TYPE_LRU_HASH`를 사용해 연결 종료 패킷이 유실되더라도 맵 포화로 추적이 멈추지 않게 합니다.
- 동시에 Always-On 모드(`--always-on`)에서는 임계치 미만의 정상 고속 요청을 `BPF_PERCPU_ARRAY` 히스토그램(`layer_hist_map`)에만 누적해 정상 경로 링버퍼 전송을 100% 억제(`0 B`)합니다(전체 혼합 트래픽 억제율은 고속 요청 비중에 비례: `250` 고속 + `5` 스파이크 통제 실험 `95.49%`, 소규모 5건 Node.js `91.5%` · OpenJDK 25 `84.4%`). 대가로 `log2` 버킷 보간 해상도와 `req_exemplar_map` `8,192`(`cgroup v2` 저메모리 시 `2,048`) LRU 조기 퇴거 한계가 있습니다.
