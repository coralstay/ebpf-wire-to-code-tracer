# Asynchronous Runtimes & Coroutine Tracing (Go, Node.js, Python)

> **Target Runtimes**: Golang (Goroutines), Node.js (V8 / libuv event loop), Python (asyncio)  
> **Key Challenge**: Thread-agnostic interleaved execution contexts  

---

## 1. The Thread-to-Request Illusion

In traditional synchronous multi-threaded applications (e.g. Apache MPM, Spring Boot on Tomcat with platform threads):

```math
\text{One Request} \equiv \text{One OS Thread (TID)}
```

In modern asynchronous microservices, this identity breaks completely:

```math
\text{One OS Thread (TID)} \equiv \text{Hundreds of Concurrent Interleaved Requests}
```

```
Thread TID 1042
Timeline:
|-- Req A (chunk 1) --|-- Req B (chunk 1) --|-- Req A (chunk 2) --|-- Req C --|
```

If an eBPF tracer groups telemetry solely by `bpf_get_current_pid_tgid()`, the latencies and payloads of Requests A, B, and C merge into a completely corrupted trace.

---

## 2. Go Runtime Tracing (Goroutine Context Extraction)

### 2.1 The `runtime.g` Structure
* Every Goroutine in Go is represented by a `struct g` (`src/runtime/runtime2.go`).
* Each Goroutine has a unique 64-bit integer identifier: `g.goid`.
* In x86_64 Go binaries:
  * Thread Local Storage (TLS) register `fs:0xfffffff0` holds the pointer to the currently running `g`.
  * In Go 1.17+, `r14` is often reserved for the current `g` pointer (`runtime.getg()`).

### 2.2 eBPF Extraction Strategy
1. Attach `uprobe` to `runtime.newproc` or HTTP handler entry.
2. Read the `goid` from `r14` or TLS offset:
   ```c
   struct g *cur_g = (struct g *)PT_REGS_PARM_G(ctx);
   int64_t goid = BPF_CORE_READ(cur_g, goid);
   ```
3. Use `goid` instead of kernel `tid` as the correlation key for all subsequent Layer 7 events.

---

## 3. Node.js & Python Asyncio Event Loop Correlation

* **Node.js**:
  * Traced via `AsyncLocalStorage` or V8 Inspector domain context.
  * Uprobes attach to `uv__io_poll` in `libuv` to measure event loop lag.
* **Python**:
  * Traced via `contextvars.ContextVar` and `asyncio.Task` IDs.
