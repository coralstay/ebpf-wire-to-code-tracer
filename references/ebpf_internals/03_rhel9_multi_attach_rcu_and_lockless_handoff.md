# RHEL 9.8 Probe Teardown Latency (`synchronize_rcu`), Autoload Pruning & Lock-Free Thread Handoff

> **Target Platform**: Rocky Linux 9.8 (`5.14.0-687.10.1.el9_8.0.1.aarch64`, `libbpf`, `bpftool v7.5.0`).

---

## 1. Why Detaching ~50 eBPF Probes Takes 8–15 Seconds (`synchronize_rcu` Multiplier)

### 1.1 Root Cause in Kernel Ftrace / Perf-Event Teardown
When `tracer_daemon` attaches ~48 individual `kprobe`, `kretprobe`, `tracepoint`, and `uprobe` links via legacy per-program `bpf_program__attach()` and destroys them sequentially at exit (`for (i = 0; i < prog_link_cnt; i++) bpf_link__destroy(prog_links[i])`):
1. Each `kprobe`/`tracepoint` unregistration updates kernel `ftrace` / tracepoint jump labels and invokes **`synchronize_rcu()`** (or `synchronize_rcu_tasks_trace()`) to wait for all CPUs to exit grace periods before freeing trampoline structures.
2. Calling `bpf_link__destroy()` 48 times in a serial loop multiplies RCU grace-period waits (`48 * ~150-250ms` under VM scheduling jitter = **7 to 12+ seconds** of synchronous teardown delay!).
3. Because CLI wrappers (`tracer_agent.py` `timeout=22.0` or `remote_target.py` `proc.communicate(timeout=12)`) wait for `tracer_daemon` process exit, adding new BPF hooks silently pushes total runtime over fixed subprocess timeouts!

### 1.2 Production Mitigations on RHEL 9 / Rocky Linux 9.8

1. **Use `bpf_program__set_autoload(prog, false)` BEFORE `tracer_kernel_bpf__load(skel)` When Layer/Proto Filters Are Set**:
   - Skipping `attach()` *after* `load()` still pays BPF verifier time for all 48 programs.
   - Calling `bpf_program__set_autoload(prog, false)` **before** `load()` skips verifier analysis, kernel FD allocation, attachment, *and* RCU teardown for unneeded layers:
     - `-L 7` (Uprobe + minimal L4/L5 ingress context): skips L2/L3/L6 tracepoints.
     - `--proto udp`: skips TCP-only kprobes (`tcp_v4_rcv`, `tcp_v6_rcv`, `tcp_retransmit_skb`, `__tcp_transmit_skb`, `tcp_recvmsg`, `tcp_sendmsg`).
     - `--proto tcp`: skips UDP/UNIX/ARP/ICMP kprobes.

2. **Short-Lived One-Shot CLI Exit Optimization (`-d` / `-c` Bounded Runs)**:
   - Note: XDP generic links (`bpf_xdp_attach(..., XDP_FLAGS_SKB_MODE, NULL)`) and pinned maps (`/sys/fs/bpf/...`) **must** still be explicitly detached/unpinned before exit because they outlive process FDs!
   - By contrast, anonymous `perf_event` / `bpf_link` file descriptors owned exclusively by `tracer_daemon` are automatically closed by the kernel `exit_files()` path when the process exits, or can be closed in a batch (`close(fd)`) before waiting, avoiding serial user-space `ioctl(PERF_EVENT_IOC_DISABLE)` + `close()` round-trips where appropriate.
   - Alternatively, consolidate multi-symbol `uprobe` attachments via `BPF_LINK_TYPE_UPROBE_MULTI` / `BPF_LINK_TYPE_KPROBE_MULTI` (`bpf_program__attach_uprobe_multi` / `bpf_program__attach_kprobe_multi` where supported by the running RHEL 9 kernel build) so 64 function hooks share **one** `bpf_link` and **one** RCU grace period on teardown!

3. **Subprocess Timeout Budgeting**:
   - Any host/remote Python wrapper waiting on `tracer_daemon` (`dp.communicate(...)`) must budget `capture_duration_sec + 20s` (not `capture_duration_sec + 8s`) when all 48 hooks are active on virtualized ARM64 guests.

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
   - **Failure Mode 2 (8-Slot Burst Overflow)**: Under a 20–32 concurrent request microburst (`Barrier(20)`), `write_idx` advances by 20 before all 20 workers enter `trace_uprobe_entry`, overwriting 12 unclaimed slots in an 8-slot ring (`75%` drop rate!).

### 2.2 Resilient Handoff Architecture Checklist
1. **Size `HANDOFF_RING_SIZE` to `32` or `64` Slots** (bounded scan `for (step = 0; step < 32; step++)` easily passes the Linux 5.14 eBPF 1M-instruction verifier limit; `sizeof(handoff_ring_t)` lives in `BPF_LRU_HASH` map value memory, **not** on the 512B BPF stack—just use `zero_ring_map` per-CPU template to initialize!).
2. **Keep Lightweight `sched_waking` Context Propagation Active Even in `-L 7` Mode**:
   - In `-L 7` (Selective Layer Isolation), skip `sys_enter_futex`, `sys_exit_futex`, `sched_wakeup`, and `sched_switch` (the highest-frequency hooks), OR keep `sched_waking` attached solely to propagate `wctx->req_id -> active_ctx_map[target_tid]` **without emitting L6 ringbuf events** (`config.filter_layer == 7` suppresses L6 emission in kernel). `sched_waking` filtered early by `active_ctx_map.lookup(&waker_tid)` costs <20ns and gives 100% exact `O(1)` thread handoff even across 1,000 concurrent worker threads!
3. **Atomic `read_idx` Advancement on Expired/Claimed Slots**:
   - Inside `claim_handoff_slot()`, whenever `cur == ring->read_idx` and `slots[cur & mask]` is already `claimed != 0`, `req_id == 0`, or expired (`now - wts >= TTL`), advance `read_idx` via `__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1)` and continue scanning up to `HANDOFF_RING_SIZE` slots.
4. **IPv6 128-Bit Address Fidelity Without 32-Bit Hash Collisions**:
   - Folding 128-bit IPv6 addresses via 32-bit XOR (`addr[0] ^ addr[1] ^ addr[2] ^ addr[3]`) collides whenever two symmetric word pairs cancel (e.g., `fd00::1` vs `fd00:0:1234:1234::1`).
   - Mix word indices with asymmetric primes/rotations before XOR (e.g., `jhash`-style: `addr[0] ^ ((addr[1] << 7) | (addr[1] >> 25)) ^ ((addr[2] << 13) | (addr[2] >> 19)) ^ (addr[3] * 2654435761U)`), or store full `u8 src_v6[16], dst_v6[16]` keyed by `req_id` in `req_meta_map` so user-space `daemon_formatter.h` always formats exact collision-free IPv6 addresses!
