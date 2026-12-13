# Linux Kernel Scheduler (L6) & Lock Contention Subsystems

> **Target Kernel Files**: `kernel/sched/core.c`, `kernel/futex/core.c`, `kernel/locking/mutex.c`  
> **Key Metrics**: Runqueue Latency, Context Switching, CPU Migration, Futex Contention  

---

## 1. Scheduler States & Latency Attribution

In microservices, network latency anomalies are frequently caused not by network congestion, but by **CPU starvation or thread scheduling delays**.

```
[Packet Queued to Socket]
          |
          v
   wake_up_interruptible()
          |
          +-----> [sched_waking] (Waker records timestamp T0)
          |
          +-----> [sched_wakeup] (Target placed on Runqueue at T1)
          |
          |       <--- Runqueue Queueing Latency (T2 - T1) --->
          v
   [sched_switch] (Target task assigned CPU core at T2)
          |
          v
   Application executes read() / epoll_wait() resumes
```

### 1.1 eBPF Tracing Formula
* **Runqueue Latency**:

```math
\text{Latency}_{\text{runqueue}} = \text{Time}(\texttt{sched\_switch into PID}) - \text{Time}(\texttt{sched\_wakeup on PID})
```

* **CPU Migration Penalty**:
  If the previous CPU of the task $`\neq`$ current CPU, cache lines (L1/L2 data caches) are invalidated, resulting in a 2–5$`\mu`$s memory stall during initial packet processing.

---

## 2. Fast Userspace Mutex (Futex) Contention

When an application thread wakes up to handle an incoming request, it frequently contends on an application-level mutex (e.g. database connection pool lock, session store lock).

### 2.1 Syscall Tracepoints
* `tracepoint/syscalls/sys_enter_futex`: Thread fails to acquire userspace fast atomic lock and traps into kernel space to sleep.
* `tracepoint/syscalls/sys_exit_futex`: Thread is woken by lock owner and resumes execution.

### 2.2 Telemetry Bitmask Representation
In the Kray event model:
* `layer_type == 3` (OS/Kernel Event), `call_depth == 8`:
  * `ip >> 16`: Lock wait duration in nanoseconds.
  * `(ip >> 8) & 0xff`: Previous CPU ID.
  * `ip & 0xff`: Target CPU ID.
  * Formatted output: `[futex:12.4us cpu:2->3 MIGRATED]`
