# RHEL 9.8 Probe Teardown Latency (`synchronize_rcu`), Autoload Pruning & Lock-Free Thread Handoff

> **Target Platform**: Rocky Linux 9.8 (`5.14.0-687.10.1.el9_8.0.1.aarch64`, `libbpf`, `bpftool v7.5.0`).

---

## 1. Why Detaching ~50 eBPF Probes Takes 8–15 Seconds (`synchronize_rcu` Multiplier)

### 1.1 Root Cause in Kernel Ftrace / Perf-Event Teardown
When `kray-daemon` (`tracer_daemon`) attaches `54` individual `kprobe`, `kretprobe`, `tracepoint`, and `uprobe` links via legacy per-program `bpf_program__attach()` and destroys them sequentially at exit (`for (i = 0; i < prog_link_cnt; i++) bpf_link__destroy(prog_links[i])`):
1. Each `kprobe`/`tracepoint` unregistration updates kernel `ftrace` / tracepoint jump labels and invokes **`synchronize_rcu()`** (or `synchronize_rcu_tasks_trace()`) to wait for all CPUs to exit grace periods before freeing trampoline structures.
2. Calling `bpf_link__destroy()` 54 times in a serial loop multiplies RCU grace-period waits (`54 * ~150-250ms` under VM scheduling jitter = **8 to 14+ seconds** of synchronous teardown delay!).
3. Because CLI wrappers (`kray/cli/agent_cli.py`, `kray/runtime/remote_vm_capture.py`) wait for `kray-daemon` process exit, adding new BPF hooks silently pushes total runtime over fixed subprocess timeouts!

### 1.2 Production Mitigations on RHEL 9 / Rocky Linux 9.8

1. **Use `bpf_program__set_autoload(prog, false)` BEFORE `tracer_kernel_bpf__load(skel)` When Layer Filters Are Set**:
   - Skipping `attach()` *after* `load()` still pays BPF verifier time for all 54 programs.
   - **Implemented in `kray v2.0.4` ([`apply_bpf_autoload_filters`](../../daemon/tracer_daemon.c#L264-L266))**: Calling `bpf_program__set_autoload(prog, false)` before `load()` skips:
     - `xdp` when `-i <iface>` is omitted, and `uprobe`/`uretprobe` when `-b` with `-s`/`-o` is omitted;
     - L6 `sched/` + `futex` hooks when `-L` is set to a non-6 layer (`filter_layer != 6`);
     - `block/` + `handle_mm_fault` + `epoll` hooks when `2 <= filter_layer <= 4`.
   - **Future Design Option (Not Yet Implemented in `kray-daemon`)**: Adding daemon-level `--proto udp|tcp` autoload pruning or skipping L2/L3 tracepoints under `-L 7` (currently `kray-daemon` does not accept `--proto` and keeps L2–L5 context alive for `req_id` correlation under `-L 7`).

2. **Short-Lived One-Shot CLI Exit Optimization (`-d` / `-c` Bounded Runs)**:
   - Note: XDP generic links (`bpf_xdp_attach(..., XDP_FLAGS_SKB_MODE, NULL)`) and pinned maps (`/sys/fs/bpf/...`) **must** still be explicitly detached/unpinned before exit because they outlive process FDs!
   - By contrast, anonymous `perf_event` / `bpf_link` file descriptors owned exclusively by `tracer_daemon` are automatically closed by the kernel `exit_files()` path when the process exits, or can be closed in a batch (`close(fd)`) before waiting, avoiding serial user-space `ioctl(PERF_EVENT_IOC_DISABLE)` + `close()` round-trips where appropriate.
   - Alternatively, consolidate multi-symbol `uprobe` attachments via `BPF_LINK_TYPE_UPROBE_MULTI` / `BPF_LINK_TYPE_KPROBE_MULTI` (`bpf_program__attach_uprobe_multi` / `bpf_program__attach_kprobe_multi` where supported by the running RHEL 9 kernel build) so 64 function hooks share **one** `bpf_link` and **one** RCU grace period on teardown!

3. **Subprocess Timeout Budgeting**:
   - Any host/remote Python wrapper waiting on `kray-daemon` (`dp.communicate(...)`) must budget `capture_duration_sec + 20s` (not `capture_duration_sec + 8s`) when all 54 hooks are active on virtualized ARM64 guests.

---

## 2. Lock-Free Multi-Thread Pool Handoff Without Ring Head-of-Line Deadlock

### 2.1 Why Small Per-TGID Rings (`HANDOFF_RING_SIZE = 8`) Drop Bursts
In Reactor / Thread-Pool servers (`Acceptor TID` reads socket -> pushes task to queue -> wakes `Worker TID` via `futex_wake` / `pthread_cond_signal`):
1. **Direct Waker->Target Path (`tracepoint:sched:sched_waking`)**:
   - Inside `sched_waking`, `current` is the waker (`Acceptor TID`) and `args->pid` is the **exact woken `Worker TID`**.
   - Updating `active_ctx_map[target_tid]` directly inside `sched_waking` is **`O(1)` per thread** (`active_ctx_map` holds 8,192 concurrent threads!) with **zero ring contention**.
2. **When Ring Fallback Is Used (`-L 7` Bypassing `sched_waking` or Pre-Awake Spin-Workers)**:
   - If workers spin or wake before `sched_waking` sees `wctx->req_id` (or when `-L 7` disables `sched_waking`), workers fall back to `pending_handoff_map[tgid]`.
   - **Failure Mode 1 (Head-of-Line Deadlock)**: Checking only `ring->read_idx & mask` and returning `false` without advancing `read_idx` when a slot expires (`now - wakeup_ts >= TTL`) or is already claimed permanently jams `read_idx`, causing **100% of subsequent requests to miss L7 attribution**.
   - **Failure Mode 2 (8-Slot Burst Overflow)**: Under a 20–32 concurrent request microburst (`Barrier(20)`), `write_idx` advances by 20 before all 20 workers enter `trace_uprobe_entry`, overwriting 12 unclaimed slots in an 8-slot ring (`60%` drop rate; `75%` under a 32-worker burst!).

### 2.2 Resilient Handoff Architecture Checklist
1. **Size `HANDOFF_RING_SIZE` to `32` or `64` Slots** (bounded scan `for (step = 0; step < 32; step++)` easily passes the Linux 5.14 eBPF 1M-instruction verifier limit; `sizeof(handoff_ring_t)` lives in `BPF_LRU_HASH` map value memory, **not** on the 512B BPF stack—just use `zero_ring_map` per-CPU template to initialize!).
2. **Future Option — Lightweight `sched_waking` Only in `-L 7` Mode**:
   - Currently in `v2.0.4`, `-L 7` prunes all 6 L6 hooks including `sched_waking` (`daemon/tracer_daemon.c#L522-L528`) and relies on the 64-slot `pending_handoff_map` fallback. Keeping `sched_waking` attached solely to propagate `wctx->req_id -> active_ctx_map[target_tid]` without emitting L6 events remains a future optimization option.
3. **Atomic `read_idx` Advancement on Expired/Claimed Slots (Implemented in `v2.0.4`)**:
   - Inside `claim_handoff_slot()`, whenever `cur == ring->read_idx` and `slots[cur & mask]` is already `claimed != 0`, `req_id == 0`, or expired (`now - wts >= TTL`), advance `read_idx` via `__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1)` and continue scanning up to `HANDOFF_RING_SIZE` (`64`) slots.
4. **IPv6 128-Bit Address Folding Limitation (Known Trade-off in `v2.0.4`)**:
   - Currently [`fold_ipv6_addr32`](../../progs/kray_abi.h#L125) uses 4-word XOR (`addr[0] ^ addr[1] ^ addr[2] ^ addr[3]`), which can collide on symmetric word pairs (e.g., `fd00::1` vs `fd00:0:1234:1234::1`).
   - Future improvement: mix word indices with asymmetric rotations/primes before XOR (`jhash`-style) or key full 128-bit `src_v6`/`dst_v6` in a dedicated per-`req_id` map.
