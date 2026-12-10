# eBPF Ring Buffer & Map Concurrency Models

> **Target Kernel Files**: `kernel/bpf/ringbuf.c`, `kernel/bpf/hashtab.c`  
> **Relevance**: Lock-free multi-core event telemetry, atomic operations, map eviction hazards  

---

## 1. BPF Ring Buffer (`BPF_MAP_TYPE_RINGBUF`) vs Perf Buffer

Prior to Linux 5.8, eBPF relied on `BPF_MAP_TYPE_PERF_EVENT_ARRAY` (Perf Buffer). The Ring Buffer replaces it with significant architectural advantages:

| Dimension | Legacy Perf Buffer | Modern BPF Ring Buffer (Linux 5.8+) |
| :--- | :--- | :--- |
| **Memory Allocation** | Per-CPU separate ring buffers | Single shared multi-producer single-consumer circular buffer |
| **Ordering** | Events across CPUs arrive out-of-order | Global temporal monotonic ordering |
| **Memory Efficiency** | High risk of page overflow on active CPUs | Shared capacity dynamically absorbs CPU spikes |
| **API** | `bpf_perf_event_output()` (requires copying) | `bpf_ringbuf_reserve()` + `bpf_ringbuf_submit()` (zero-copy) |

---

## 2. Zero-Copy Reserve/Submit Pattern & Memory Barriers

```c
// Zero-Copy Event Emission Pattern
struct kray_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
if (!ev) {
    // Ring buffer full: record drop counter
    __sync_fetch_and_add(&drop_count, 1);
    return 0;
}

// Populate event fields directly in ring buffer memory (Zero Copy)
ev->req_id = req_id;
ev->timestamp = bpf_ktime_get_ns();
ev->duration_ns = duration;
ev->layer_type = 4; // L4 TCP

// Commit with memory barrier (smp_mb)
bpf_ringbuf_submit(ev, 0);
```

### Memory Ordering & Consumers
* `bpf_ringbuf_submit()` executes a store-release memory barrier (`smp_store_release`).
* The userspace consumer uses `ring_buffer__poll()` to wait via `epoll_wait()`.
* When consumer wakes up, it reads monotonically ordered events without CPU synchronization locks.

---

## 3. LRU Hash Map Eviction Hazards (The Orphan Trace Trap)

* **The Problem**:
  * An eBPF tracer uses a hash map (`BPF_MAP_TYPE_LRU_HASH`) to track active TCP connections and request spans.
  * Under heavy network bursts, map capacity is exhausted.
  * The kernel LRU eviction engine automatically deletes the oldest entry to make room for new connections.
  * When the long-running request finally completes, its start timestamp and metadata are gone. The trace becomes an **Orphan Span** with invalid or negative duration!
* **Architectural Remedies**:
  1. **Two-Stage Maps**: Separate high-churn short-lived probes (Per-CPU array) from connection state.
  2. **Active State Sweeping**: Maintain a userspace heartbeat sweeper that flushes timed-out connection contexts gracefully.
  3. **Capacity Dimensioning**: Size map to $2 \times$ the maximum concurrent connection limit.
