# Execution Context Boundaries: Process Context vs SoftIRQ Context

> **Target Kernel Files**: `kernel/softirq.c`, `include/linux/interrupt.h`, `net/core/dev.c`  
> **Key Problem**: `bpf_get_current_pid_tgid()` ambiguity in interrupt contexts  

---

## 1. The Architectural Divide: Two Execution Worlds

An eBPF program runs directly inside the kernel execution context of whatever CPU core it was triggered on. There are two fundamentally different context types:

| Metric | Process Context (Thread Context) | SoftIRQ Context (Interrupt Context) |
| :--- | :--- | :--- |
| **Typical Hooks** | `sys_enter_*`, `sys_exit_*`, `kprobe/tcp_sendmsg`, `uprobe` | `netif_receive_skb`, `napi_gro_receive`, `net_rx_action`, TC ingress |
| **`current` Task Pointer** | Points to actual application `task_struct` | Points to arbitrary worker thread or `swapper/0` (Idle task) |
| **`bpf_get_current_pid_tgid()`** | **VALID**: Returns real user process TGID/PID | **INVALID / MEANINGLESS**: Returns `0` or irrelevant worker PID |
| **Memory Access** | Can safely access user memory with page fault helpers | Cannot access user memory; can only access kernel SKB |
| **Preemption** | Preemptible (unless holding spinlock) | Cannot sleep or block; atomic execution |

---

## 2. The PID Attribution Hazard & Socket Reverse-Lookup Rule

When an incoming packet arrives on the wire:
1. It hits the NIC driver and is processed inside `napi_poll()` under SoftIRQ.
2. If an eBPF program attached to `tracepoint/net/netif_receive_skb` calls `bpf_get_current_pid_tgid()`, the resulting PID is almost always `0` (`ksoftirqd/X` or `swapper/0`).
3. **The Solution (Socket Reverse-Lookup)**:
   - In eBPF, do not rely on `current->tgid` for RX packets.
   - Instead, look up the destination socket using `bpf_sk_lookup_tcp(ctx, tuple, ...)` or read `skb->sk`.
   - From `struct sock *sk`, traverse to `struct socket *sk_socket`, then inspect the socket's file descriptor inode, or read the socket ownership table maintained during `sys_socket` / `sys_connect` / `sys_accept`.

```c
// Correct RX Socket Lookup Pattern:
struct bpf_sock_tuple tuple = {};
// Fill 5-tuple from IP/TCP headers...
struct bpf_sock *sk = bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple), BPF_F_CURRENT_NETNS, 0);
if (sk) {
    // sk is valid! Retrieve socket state and release reference
    bpf_sk_release(sk);
}
```

---

## 3. Thread Handoff Tracking (`sched_waking` -> `sched_wakeup`)

When SoftIRQ finishes queuing data to the socket receive queue, it issues:
```c
wake_up_interruptible(sk_sleep(sk));
```
This moves the sleeping application thread from `TASK_INTERRUPTIBLE` to `TASK_RUNNING`.
To trace the handoff accurately:
1. Hook `tracepoint/sched/sched_waking`: Capture the `waker_tid` and the target `woken_tid`.
2. Hook `tracepoint/sched/sched_switch`: Measure the delay until the `woken_tid` is actually scheduled onto a CPU core.
3. This delta is the **Runqueue Wakeup Latency (L6 Sched Latency)**.
