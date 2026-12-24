# ADR-02 & Phase 1 Engineering Specification: `M:N` Async Multiplexing Safety, Tail-Only User Stack Capture & 5-Tier eBPF Test Pyramid

> **Status**: Implemented (Step 0 + Phase 1; Phase 2/3 Deferred)  
> **현재 구현 및 실측 상태 (`Step 0 + Phase 1` 구현 완료)**:  
> - **Step 0 (`C-01..C-05`)**: `kfree_skb`(`rx_sk`/`reason`), `block_rq_complete`(`completion`/`complete` CO-RE 분기), `bpf_get_attach_cookie`(`bpf_core_enum_value_exists`), `tcp_recvmsg`(`PARM4`/`PARM5`) 5종 CO-RE 가드를 `progs/`에 반영했다.  
> - **Phase 1 + Option 2 하드닝 (핵심 구현)**: `28`개 BPF 맵(`tid_inflight_map`, `req_async_meta_map`, `user_stack_map` 및 선택형 `-P` 전용 링버퍼 `pkt_events` `1 MiB` 추가 · `64 B` `kray_event_t` ABI 불변), `KRAY_SOCK_REQ_TTL_NS = 60s`, `sock_req_state_t.inflight_counted` 기반 정확한 `M:N` 소켓 증감 및 상호 `MULTIPLEXED_TID` 승격, 프로세스 문맥 전용 꼬리 사용자 스택 캡처(`BPF_F_USER_STACK | BPF_F_REUSE_STACKID`), 보안 `/tmp/perf-<pid>.map` 파서 + `16`슬롯 멀티 프로세스 최근 최소 사용(LRU) 캐시(`daemon/daemon_perfmap.c`, `daemon/daemon_perfmap_lru.c`, `kray/symbolicator/perf_map.py`), `19`개 독립 `.c` 번역 단위 및 명시적 `struct kray_daemon_ctx *`(가변 정적 전역 `0`개)를 구현했다.  
> - **실측 증거**: 오프라인 Tier 0+1 `tests/test_phase1_mn_and_stack.py` (`19/19 PASS`, `T1-08` 16슬롯 LRU · `T1-09` 전용 `pkt_events` · `T1-10` 명시적 컨텍스트 격리 포함), Rocky Linux 9.8 (`5.14.0-687.10.1.el9_8.0.1.aarch64`) 실커널 `sudo ./test_progs all` (`7/7 PASS`, `28`맵 공유 및 `BPF_MAP_TYPE_STACK_TRACE` · 이중 링버퍼 검증), `sudo python3 -B scripts/verify_live_kernel_packets.py` (`9/9 PASS`), `sudo python3 -B scripts/verify_phase1_live_e2e.py` (`8/8 PASS`: Python `asyncio` 교차 오염 `0`건 · `1:1` 대조군 · 네이티브 C `perf_map` 꼬리 스택 · Node.js v24 `libuv` 교차 오염 `0`건 · OpenJDK 25 NIO 교차 오염 `0`건 · 컨테이너 `NSpid=1` · Keep-Alive/분할쓰기/외부 DB 소켓 · TCP RST 누수 `0`건).  
> - **남는 경계 (미검증 · 보류)**: `Phase 2` (`OTEP 4947` 비소켓 훅 정밀 코루틴 귀속), `Phase 3` (`-fomit-frame-pointer` `.eh_frame`/`.sframe` 언와인딩), `HTTP/2` 단일 소켓 다중 스트림, Go/Tokio, `28`+1=`29`맵 기준 `bpf_sla_benchmark_report.json` 잠금 메모리 재실측(현행 JSON은 `25`맵 `23.08 MiB` 기준선), 로컬 Ubuntu/Debian/AL2023 가상 머신 실부팅 교차 검증(`T2-03`), `T2-00` 멀티 BTF 오프라인 매트릭스, `T3-04` Python 3.12+ `-X perf`(Rocky 9.8 Python 3.9), `T3-06` Java `perf-map-agent` 실커널 심볼 해석, 외부 `k3s` `DRAFT-4` 직접 부착은 보류·미검증 상태다.  
> **Target Release**: `v2.1.0` / `v3.0-phase1`  
> **Execution Order**:
>   1. **Step 0 (Prerequisite)**: Production Linux `5.15`–`7.0` + RHEL/Rocky 9 (`5.14` backport) Multi-Kernel CO-RE Portability Hardening (Ubuntu 22.04 `5.15`/`6.8`, Debian 12 `6.1`, Amazon Linux 2023 `6.1`, Ubuntu 24.04 `6.8`/`6.11+`, Debian 13/RHEL 10 `6.12`)
>   2. **Phase 1 (Core)**: Zero-Touch `M:N` Socket-First Attribution + `FLAG_MULTIPLEXED_TID` Honest Guard + Tail-Only `bpf_get_stackid(BPF_F_USER_STACK)` + `/tmp/perf-<pid>.map` Unified Symbol Resolution
> **Primary Target Runtimes (3 Runtimes)**: **Java** (`HotSpot JVM` — Spring Boot / Netty / Java 21+ Virtual Threads), **Python** (`CPython 3.12+` — `asyncio` / FastAPI / uvicorn), and **Node.js** (`V8` + `libuv` — Express / Fastify / NestJS), plus native C/C++/Rust (`-fno-omit-frame-pointer`) baseline.
> **Non-Goals (Deferred to Phase 2/3 or Separate Track)**: `OTEP 4947` 28B User-Space Context Window (Phase 2), Tail-Only `4 KiB` Raw Stack Snapshot User-Space `.eh_frame`/`.sframe` Unwinding (Phase 3), Language-Specific Zero-Touch Runtime Struct Parsers (`CPython PyThreadState`, `JVM HotSpot`, `V8` internals), and **Go (`runtime.g` / `.gopclntab`)** (explicitly excluded from the 3-runtime target scope).

---

## 0. Prerequisite Step 0: Production Linux `5.15`–`7.0` Multi-Kernel CO-RE Portability

Before implementing Phase 1, the following **5 audited kernel-version incompatibilities** MUST be guarded with standard `libbpf` CO-RE primitives (`bpf_core_field_exists`, `bpf_core_type_exists`, `bpf_core_enum_value_exists`, and `___flavor` structs) so a single Rocky Linux 9 `GNU C Library (glibc 2.34+)` `kray-daemon` binary loads cleanly across **Ubuntu 22.04 (`5.15`/`6.8`), Debian 12 (`6.1`), Amazon Linux 2023 (`6.1`), Ubuntu 24.04 (`6.8`/`6.11+`), RHEL/Rocky/Alma 9 (`5.14`), and Debian 13/RHEL 10 (`6.12`)**:

| # | Current Location | Failing Vanilla Kernels | Upstream Linux Commit | Required CO-RE Fix & Fallback |
| :---: | :--- | :--- | :--- | :--- |
| **C-01** | `progs/tracer_l4_tcp.bpf.c` `kfree_skb` `args->rx_sk` | Vanilla `5.15`–`6.10` (Ubuntu 22.04, Debian 12, AL2023, Ubuntu 24.04 GA `6.8`) | `c53795d48ee8` (`Linux 6.11`, backported in RHEL 9.8) | Guard `rx_sk` read with `bpf_core_field_exists(args->rx_sk)`; when absent, skip Stage 2 and fall through to existing Stage 3 `sk_buff` L3/L4 header parsing |
| **C-02** | `progs/tracer_l4_tcp.bpf.c` `kfree_skb` `args->reason` | Vanilla `5.15`–`5.16` (Ubuntu 22.04 GA `5.15`) | `c504e5c2f964` (`Linux 5.17`, backported in RHEL 9) | Guard `reason` read with `bpf_core_field_exists(args->reason)`; when absent, assign default `SKB_DROP_REASON_NOT_SPECIFIED` (`2`) / allow Stage 1–3 matching without rejecting |
| **C-03** | `progs/kray_bpf_core_compat.h` `tp_args_block_block_rq_complete_t` (`trace_event_raw_block_rq_completion`) | Vanilla `5.15`–`5.17` (Ubuntu 22.04 GA `5.15`) | `d5869fdc189f` (`Linux 5.18`, backported in RHEL 9) | Apply `bcc/libbpf-tools` `core_fixes.bpf.h` / `biopattern.bpf.c` pattern: `bpf_core_type_exists(struct trace_event_raw_block_rq_completion___x)` branching between `___x` flavors of `trace_event_raw_block_rq_completion` and `trace_event_raw_block_rq_complete` |
| **C-04** | `progs/tracer_l7_uprobe.bpf.c` `bpf_get_attach_cookie(ctx)` | Vanilla `<= 5.14` lacking backport | `7adfc6c9b315` (`Linux 5.15`, backported in RHEL 9) | Guard with `bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_get_attach_cookie)` so BPF Verifier DCEs the helper call when unavailable |
| **C-05** | `progs/tracer_l5_syscall.bpf.c` `kprobe__tcp_recvmsg` `PT_REGS_PARM5(ctx)` (`MSG_PEEK` flags) | Vanilla `>= 5.19` (Debian 12 `6.1`, AL2023 `6.1`, Ubuntu 24.04 `6.8`/`6.11+`, RHEL 10 `6.12`) | `ec095263a965` (`Linux 5.19` removed `nonblock` parameter, shifting `flags` from `PARM5` to `PARM4`) | Detect `tcp_recvmsg` 5-arg vs 6-arg signature via BTF/CO-RE (or `fentry/tcp_recvmsg`) so `flags` is read from `PARM4` on Linux `>= 5.19` and `PARM5` on RHEL/Rocky 9 `5.14` |

- **Offline Multi-Kernel Verification Gate (`T2-00`)**: Validate compiled `tracer_kernel_bpf.o` CO-RE relocations via `bpftool gen min_core_btf` against distro `vmlinux` BTF profiles (`5.15`, `6.1`, `6.8`, `5.14` RHEL 9, `7.0` CI) in addition to live `ebpf-wire-to-code-tracer` (`5.14`) and GitHub Actions (`7.0`) kernel execution.
- **Primary Sources Synced in `ref/`**: `nakryiko_core_reference`, `ebpfio_core`, `linux_commit_rx_sk`, `linux_commit_dropreason`, `linux_commit_block_rq_completion`, `linux_commit_cookie`, `linux_doc_bpftool_gen`, `kernel_org_lts_releases`, `oss_libbpf` (`src/bpf_core_read.h`), `oss_bcc` (`libbpf-tools/core_fixes.bpf.h`, `biopattern.bpf.c`).

---

## 1. Problem Statement (`Why`)

1. **Silent `Context Bleed` on `M:N` Async Runtimes**:
   - In `progs/tracer_l5_syscall.bpf.c`, `kprobe__tcp_recvmsg` unconditionally overwrites `active_ctx_map[tid]` when the same OS thread (`TID`) reads a second concurrent socket `sk_B` before replying on `sk_A` (the default execution model of **Java** Netty / Java 21+ Virtual Threads, **Python** `asyncio`, and **Node.js** `libuv` event loops).
   - Non-socket kernel hooks (`handle_mm_fault`, `block_rq_complete`, `futex`, `sched_switch`, `uprobe`) executing on that shared `TID` then silently attribute `sk_A`'s latency to `sk_B` without warning.
   - `sock_req_map` currently enforces a `5s` TTL (`5000000000ULL`), dropping correlation for legitimate `10s–60s` async upstream waits, and `kretprobe__tcp_sendmsg` clears `active_ctx_map[tid]` even when other sockets remain in-flight on that same `TID`.
2. **Missing User-Space Call Stack on Slow/Tail Events**:
   - When `kray` flags a tail latency bottleneck (`sk_rcvbuf` dwell, `futex` contention, `Off-CPU` stall, or `block_rq` fsync), operators know *which kernel layer* stalled, but lack the *application call stack* unless they pre-attached a manual `-b <bin> -s <sym>` Uprobe.
   - Running continuous `99 Hz` profiling or in-kernel DWARF interpreters adds heavy Verifier complexity and CPU overhead. Capturing a user stack **only on Tail Exemplar / anomaly events** via standard `bpf_get_stackid(ctx, &user_stack_map, BPF_F_USER_STACK)` + `/tmp/perf-<pid>.map` keeps normal-path overhead at **0%** and works uniformly across all 3 target runtimes (**Java**, **Python**, **Node.js**) plus native C/C++/Rust (`-fno-omit-frame-pointer`).

### 1.1 Target 3-Runtime Matrix (`Java` · `Python` · `Node.js`)

All 3 target runtimes share the **same single Phase 1 mechanism** (kernel Frame Pointer walk + Linux `/tmp/perf-<pid>.map` JIT/interpreter symbol standard) and **same Phase 2 evolution path** (`OTEP 4947` user-space context slot):

| Runtime | `M:N` Concurrency Model | Phase 1 Recommended Launch Flags | `/tmp/perf-<pid>.map` Symbol Pattern | Runtime-Specific Gotchas & Hardening | Phase 2 Context Hook |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Java** (`HotSpot JVM` 17 / 21+) | **Java 21+ Virtual Threads** (`M` virtual threads on `ForkJoinPool` carrier OS threads) & **Netty** event-loop `epoll` threads | `-XX:+PreserveFramePointer` + `perf-map-agent` (or `async-profiler` / `jmaps`) | `Ljava/net/...;` or `com/example/OrderService.handle` | JIT tier recompilation & code cache GC append/replace entries at overlapping addresses → daemon MUST hot-reload on file growth/inode change and prefer latest overlapping entry (`T0-04`, `T0-08`). Virtual Thread carrier pinning (`synchronized` / native JNI) surfaces directly as L6 `futex`/`sched_switch` + `user_stack`. | `ScopedValue` / `ThreadLocal` / Netty channel attr |
| **Python** (`CPython 3.12+`) | Single-thread **`asyncio`** `epoll` loop (`FastAPI`, `uvicorn`, `aiohttp`) + worker threads | `PYTHONPERFSUPPORT=1` or `python3 -X perf` (`-X perf_jit` on 3.13+) | `py::handle_order:/app/server.py:42` | CPython 3.12+ inserts small trampoline frames per Python call so kernel FP walker sees Python frames alongside C extensions; requires `Python >= 3.12` (older Python 3.9 falls back to native C frames cleanly). | `contextvars.ContextVar` |
| **Node.js** (`V8` + `libuv` 18 / 20 / 22 LTS) | Single-thread **`libuv`** `epoll` event loop (`Express`, `Fastify`, `NestJS`) + `UV_THREADPOOL_SIZE=4` blocking I/O pool | `node --perf-basic-prof-only-functions --interpreted-frames-native-stack` | `JS:*handleOrder /app/server.js:42` / `LazyCompile:*...` | Full `--perf-basic-prof` grows unboundedly over days; recommend `--perf-basic-prof-only-functions` + `16 MiB` size cap + hot-reload (`T0-08`). Blocking `fs`/`dns`/`crypto` offloads onto `libuv` worker threads, exercising `L6` handoff tracking cleanly. | `AsyncLocalStorage` |

- **Primary Sources Synced in `ref/`**: `linux_doc_perf_jit_map`, `python_perf_profiling_howto`, `nodejs_cli_perf_prof`, `libuv_design_overview`, `java_jep444_virtual_threads`, `oss_perf_map_agent`, `brendangregg_perf_stacks`, `oss_otel_ebpf_profiler`.

---

## 2. Exact Binary & Functional Specification (`How`)

### 2.1 Zero-Breakage 64-Byte `kray_event_t` ABI Preservation
- `struct kray_event_t` (`progs/kray_abi.h`) and `KrayEvent` (`kray/abi/events.py`) **MUST remain strictly 64 bytes** (`sizeof(struct kray_event_t) == 64`, `KRAY_EVENT_STRUCT.size == 64`).
- `enum kray_flags_e` TCP wire bits (`0x10..0x80`) **MUST NOT be overloaded**.

### 2.2 New Kernel Maps & Sidecar Metadata Struct (`progs/kray_abi.h` & `progs/kray_maps.h`)

```c
#define KRAY_MAX_USER_STACK_DEPTH  32U
#define KRAY_SOCK_REQ_TTL_NS       60000000000ULL /* 60s async wait TTL (was 5s) */

enum kray_attr_mode_e {
    KRAY_ATTR_EXACT_1_TO_1    = 0, /* Single in-flight socket on TID */
    KRAY_ATTR_MULTIPLEXED_TID = 1, /* >=2 concurrent in-flight sockets on same TID */
    KRAY_ATTR_USER_CTX_EXACT  = 2  /* Reserved for Phase 2 (OTEP 4947 28B slot) */
};

struct tid_inflight_t {
    u64 primary_sk;
    u64 secondary_sk;
    u64 last_update_ns;
    u32 count;             /* Active concurrent server sockets on this TID */
    u32 pad;
};

struct kray_async_meta_t {
    s32 user_stack_id;        /* >=0 index in user_stack_map; -1 when not captured */
    u32 stack_pid;            /* TGID at stack capture time */
    u32 stack_tid;            /* TID at stack capture time */
    u16 inflight_socks;       /* Max concurrent sockets observed on TID during request */
    u8  attribution_mode;     /* enum kray_attr_mode_e */
    u8  stack_trigger_layer;  /* OSI layer that triggered stack capture (0 if none) */
    u64 stack_trigger_dur_ns; /* Latency delta (ns) that triggered stack capture */
    u64 active_sk_ptr;        /* Authoritative struct sock *sk for L2..L5 */
};
```

- **Kernel BPF Maps**:
  1. `tid_inflight_map`: `BPF_LRU_HASH(tid_inflight_map, u32, struct tid_inflight_t, 8192)` — keyed by `tid`.
  2. `req_async_meta_map`: `BPF_LRU_HASH(req_async_meta_map, u64, struct kray_async_meta_t, 8192)` — keyed by `req_id`.
  3. `user_stack_map`: `BPF_MAP_TYPE_STACK_TRACE` (`key_size = 4`, `value_size = 32 * sizeof(u64) = 256`, `max_entries = 2048` -> `~512 KiB` locked memory).

### 2.3 Kernel `M:N` State Machine Invariants (`progs/tracer_l5_syscall.bpf.c` & `tracer_l4_tcp.bpf.c`)

1. **On Inbound Server Socket Read (`tcp_recvmsg` consuming a new `req_id` on `sk`)**:
   - **Role & Return-Code Guard (War-Story Hardening — `EAGAIN` / `MSG_PEEK` / Outbound DB Socket)**:
     - ONLY track sockets confirmed as `SOCK_ROLE_SERVER` (never count outbound `SOCK_ROLE_CLIENT` DB/API sockets opened by a 1:1 server thread into `tid_inflight_map`, preventing false-positive `MULTIPLEXED_TID`).
     - Increment `tid_inflight_map[tid]` ONLY when a new `req_id` is actually consumed (`state->consumed == 0` -> `1` and `copied > 0`, never on `-EAGAIN` / `<= 0` / `MSG_PEEK` non-consuming calls).
   - Bind `sock_req_map[(u64)sk] = { req_id, now, tgid, tid, ... }` (authoritative L2..L5 owner).
   - Look up `tid_inflight_map[tid]`:
     - If `sk` is NOT already tracked on `tid` (idempotent guard for Keep-Alive reuse and multi-read): increment `count`, record `primary_sk` / `secondary_sk`.
     - If `count > 1`:
       - Mark current `req_id` in `req_async_meta_map` with `attribution_mode = KRAY_ATTR_MULTIPLEXED_TID`, `inflight_socks = count`.
       - Also mark the prior socket's `req_id` (looked up via `sock_req_map[primary_sk]`) with `attribution_mode = KRAY_ATTR_MULTIPLEXED_TID`, `inflight_socks = count` so **neither** request claims false 1:1 attribution.
2. **On Server Socket Send (`kprobe__tcp_sendmsg` / `kretprobe__tcp_sendmsg`)**:
   - Resolve `req_id` from `sock_req_map[(u64)sk]` FIRST with `KRAY_SOCK_REQ_TTL_NS (60s)`.
   - **Partial-Write / Multi-Chunk & Keep-Alive Safety**:
     - Track `sk` membership in `tid_inflight_map[tid]` idempotently so a response sent across 2+ `tcp_sendmsg()` calls (e.g., HTTP header write + body write, chunked transfer, TLS record split) NEVER double-decrements `count` or steals a sibling socket's count, and preserves `sock_req_map[(u64)sk]` across rapid multi-chunk writes until the next `req_id` supersedes it or `TCP_CLOSE` fires.
   - On `kretprobe__tcp_sendmsg` completion (`ret > 0`):
     - If `sk` was currently marked active on `tid_inflight_map[tid]`: decrement `count` once (saturating at 0) and remove `sk` from `primary_sk`/`secondary_sk`.
     - If `tid_inflight_map[tid].count > 0`, **preserve** the remaining sibling socket's `sock_req_map` entry and restore `active_ctx_map[tid]` to the surviving sibling `req_id` (instead of blindly deleting `active_ctx_map[tid]`).
3. **On Socket Close (`tracepoint/sock/inet_sock_set_state` -> `TCP_CLOSE`)**:
   - Clean up `sock_req_map[(u64)sk]` and decrement `tid_inflight_map[sreq->tid]` if `sk` is still tracked, preventing leaked `count` when a client disconnects mid-request without a response.

### 2.4 Tail-Only User Stack Capture Rules
- **Context Safety**: `bpf_get_stackid(ctx, &user_stack_map, BPF_F_USER_STACK | BPF_F_REUSE_STACKID)` MUST ONLY run in **process-context** hooks (`L4.5` `tcp_recvmsg`/`tcp_sendmsg`, `L5` `block_rq`/`handle_mm_fault`, `L6` `futex`/`sched_switch`, `L7` `uprobe`) — NEVER in `XDP`/SoftIRQ `L2`–`L4` ingress hooks.
- **Collision & Saturation Safety (`kernel/bpf/stackmap.c` War-Story Hardening)**:
  - Pass `BPF_F_USER_STACK | BPF_F_REUSE_STACKID` so hash collisions do not silently abort with `-EEXIST`; handle negative return values cleanly (`user_stack_id = -1`, increment diagnostic counter instead of emitting bogus slot 0).
  - Record `stack_pid` and `stack_tid` alongside `user_stack_id` in `req_async_meta_map` and enforce strict Tail-Only capture rate so user-space readers drain `user_stack_map[stack_id]` well before slot wrap-around (minimizing TOCTOU overwrite risk).
- **Trigger Condition (Zero Normal-Path Overhead)**:
  - Capture ONLY when `req_id != 0` AND (`dur_ns >= stack_threshold_ns` OR anomaly flag `FLAG_SKB_DROP`/`FLAG_TCP_RETRANSMIT`/`FLAG_TCP_RST` is set).
  - Default `stack_threshold_ns`: equals Always-On threshold (`-m`, default `10ms`) when `--always-on` is active, or `-m` when explicitly passed (`0` disables automatic stack capture unless `--capture-stack` is set or `--always-on` is active).
  - Store at most one highest-duration trigger stack per `req_id` in `req_async_meta_map[req_id]` (`if (ameta.user_stack_id < 0 || dur_ns > ameta.stack_trigger_dur_ns)`).

### 2.5 User-Space `/tmp/perf-<pid>.map` Parser & Symbol Resolution Contract
- **File Format** (Linux `perf` JIT map standard — `tools/perf/Documentation/jit-interface.txt`, used by Python 3.12+ `-X perf`, JVM `perf-map-agent`, Node.js `--perf-basic-prof`):
  - Each line: `<hex_start_addr> <hex_size> <symbol_name...>` (optional `0x` prefix allowed on addr/size; whitespace-delimited; trailing `\r\n` stripped).
- **Container PID & Mount Namespace Resolution (War-Story Hardening — `proc_pid_status(5)` `NSpid`)**:
  - Parse `NSpid:` from `/proc/<host_pid>/status` (outermost host PID -> innermost container PID `ns_pid`, matching OpenTelemetry eBPF Instrumentation `pids_linux.go`).
  - When `ns_pid != host_pid`, attempt `/proc/<host_pid>/root/tmp/perf-<ns_pid>.map` FIRST (verifying path safety via `O_NOFOLLOW` + regular file `S_ISREG` + owner match, blocking container-escape symlinks), then fall back to `/tmp/perf-<host_pid>.map`.
- **Dynamic Hot-Reload & Security Rules (`daemon/daemon_perfmap.h` + `kray/symbolicator/perf_map.py`)**:
  1. Open target perf-map file with `O_RDONLY | O_NOFOLLOW` (reject symlinks — `CWE-59`) and verify `fstat()` regular-file mode (`S_ISREG`) + ownership (`st_uid == target_proc_uid || st_uid == 0`, matching `tools/perf/Documentation/jit-interface.txt` line 15).
  2. **Dynamic Append & PID-Reuse Safety**: Cache `(st_ino, st_size, st_mtime_ns)` and process start time (`starttime` from `/proc/<pid>/stat`); re-parse when the file grows/replaces (runtime JIT append), ignore incomplete trailing lines lacking `\n` (concurrent writer race), and reject stale maps whose `mtime` predates process creation (PID reuse protection).
  3. Enforce max file size cap (`16 MiB`) and max entries cap (`262,144` entries) to prevent DoS / memory exhaustion.
  4. Reject malformed lines gracefully (skip without aborting), handle `size == 0`, integer overflow (`start + size < start`), unsorted input (sort by `start_addr` ascending; on duplicate/overlapping ranges, keep latest/innermost entry).
  5. Binary-search `O(log N)` lookup for `start <= ip < start + size`.
  6. Strip/escape control characters (`C0`/`C1` ANSI/OSC escape sequences — `CWE-117`) and JSON-escape symbol names before printing.
- **Fallback Chain for Each User Stack IP**:
  1. `/tmp/perf-<pid>.map` lookup (`source: "perf_map"`)
  2. `/proc/<pid>/maps` + ELF `.symtab`/`.dynsym` lookup (`source: "elf"`)
  3. Fallback module+offset (`libfoo.so+0x1a2b`, `source: "offset"`) or raw hex (`0x...`, `source: "raw"`).

### 2.6 Output Schema Contract (`daemon_formatter.h` & `kray` JSONL)
- When `req_async_meta_map[req_id]` exists:
  - **JSON (`-j`)**: adds optional fields (backward-compatible additive fields):
    ```json
    {
      "attribution_mode": "MULTIPLEXED_TID",
      "inflight_socks": 4,
      "user_stack_trigger_layer": "L6",
      "user_stack_trigger_us": 24500,
      "user_stack": [
        {"ip": "0x7f12340010", "symbol": "py::handle_order:/app/server.py:42", "source": "perf_map"},
        {"ip": "0x55a0123400", "symbol": "main+0x120", "source": "elf"}
      ]
    }
    ```
  - **Text mode**: appends `[MULTIPLEXED_TID socks=4]` when `attribution_mode == 1`, and prints indented `stack: frame0 <- frame1 <- frame2` when `user_stack` is non-empty.

---

## 3. The 5-Tier eBPF Test Pyramid (Input / Output / Oracle Matrix)

Real production eBPF systems (Linux `selftests/bpf`, Cilium, Grafana Beyla, Parca) cannot rely solely on unit tests (which miss kernel Verifier rejections and real TCP/scheduler behavior) OR solely on slow VM E2E tests (which give slow feedback and poor edge-case coverage). Therefore Phase 1 is verified across **5 strictly layered tiers**:

| Tier | Name & Execution Environment | Speed | What It Catches | Test Files |
| :---: | :--- | :---: | :--- | :--- |
| **Tier 0** | **Pure Unit & Property-Based Tests** (macOS / Linux, offline) | `< 1s` | `/tmp/perf-<pid>.map` parsing edge cases, CWE-59 symlink/CWE-117 injection, 64B ABI invariance, state-machine & threshold math | `tests/test_phase1_mn_and_stack.py` |
| **Tier 1** | **Real C eBPF Code Execution Harness (`libtracer_kernel_sim`) & Daemon C I/O Tests** (macOS / Linux, offline via `ctypes`) | `< 3s` | Executes actual production `progs/tracer_kernel.c` C hooks (`KRAY_USER_SIM=1`) + `daemon/daemon_perfmap.h` via `tests/native/kernel_sim_harness.c`: `M:N` socket interleaving (`sk_A recv -> sk_B recv -> sk_A send -> sk_B send`), sibling preservation, `TCP_CLOSE` leak prevention, C `perf-<pid>.map` parser & JSON/text formatter schema | `tests/test_phase1_mn_and_stack.py`, `tests/native/kernel_sim_harness.c` |
| **Tier 2** | **BPF Compiler · Verifier · Skeleton Load · `tests/native/test_progs.c`** (Linux kernel / `ebpf-wire-to-code-tracer` / CI `amd64`+`arm64`) | `5–15s` | `clang -Wall -Werror -Wframe-larger-than=320` (512B stack guard), kernel BPF Verifier 1M insn / bounds proofs, `BPF_MAP_TYPE_STACK_TRACE` map creation, `bpf_get_stackid` context legality across all 54+ progs | `tests/native/test_progs.c`, `Makefile`, `.github/workflows/release.yml` |
| **Tier 3** | **Real-Kernel 3-Runtime (`Java` · `Python` · `Node.js`) E2E** (Live `ebpf-wire-to-code-tracer` Linux `5.14` + CI Linux `7.0`) | `20–45s` | Real kernel TCP + `Python asyncio`, `Node.js libuv`, `Java Virtual Threads / Netty` interleaving, real `bpf_get_stackid(BPF_F_USER_STACK)` frames, real `/tmp/perf-<pid>.map` resolution across all 3 runtimes, 1:1 vs `M:N` differential verification | `tests/test_phase1_live_e2e.py` (invoked via `ebpf-wire-to-code-tracer` & CI `kernel-live`) |
| **Tier 4** | **Overhead SLA · Chaos · Hygiene Gate** (Live `ebpf-wire-to-code-tracer` Linux `5.14`) | `30–60s` | `kernel.bpf_stats_enabled=1` BPF CPU `< 3.0%`, `bytes_memlock` budget, 0% stack capture on normal fast traffic, abrupt client RST mid-multiplexing (0 leaked `tid_inflight` counts), `SIGINT` 0 leftover hooks | `kray/sla/runner.py`, `scripts/verify_release_gate.py` |

### Detailed Input -> Expected Output Contract per Tier (TDD Red-First Checklist)

#### Tier 0 — Pure Unit & Security Tests (`test_phase1_mn_and_stack.py`)
| Test ID | Exact Input (`In`) | Exact Expected Output (`Out`) | Pass/Fail Oracle |
| :--- | :--- | :--- | :--- |
| **`T0-01`** | `KrayEvent` & `KRAY_EVENT_STRUCT` inspection | `sizeof == 64`, `KRAY_EVENT_STRUCT.size == 64` | Exact equality (`64`) |
| **`T0-02`** | Unsorted valid `perf-<pid>.map` (hex with & without `0x`, 5 entries) + lookup IPs at start, middle, end-1, end, outside | `start..end-1` resolves exact symbol; `end` and outside return `None` | Exact symbol string match |
| **`T0-03`** | Malformed lines (blank, bad hex, missing symbol, `size=0`, `uint64` overflow `0xffffffffffffffff 0x10 foo`) | Malformed lines skipped without exception; valid lines still resolve | 0 crashes, valid entries intact |
| **`T0-04`** | Overlapping/duplicate address ranges in `perf-<pid>.map` | Deterministic lookup (latest/innermost range wins after sort) | Exact expected symbol |
| **`T0-05`** | Symlink `/tmp/perf-99999.map -> /etc/passwd` + ANSI escape `\x1b[31mevil\x1b[0m` in symbol name | Symlink rejected (`O_NOFOLLOW` -> empty/error); ANSI escapes stripped/escaped | Security assertion (`CWE-59`, `CWE-117`) |
| **`T0-06`** | Pure `M:N` state-machine transitions: `1:1` (`A recv -> A send`), `M:N` (`A recv -> B recv -> A send -> B send`), `RST mid-flight` (`A recv -> B recv -> A close -> B send`), `60s TTL` (`59s` valid, `61s` expired) | `1:1` stays `EXACT_1_TO_1`; `M:N` flags BOTH `A` & `B` `MULTIPLEXED_TID`, preserves `B` after `A` finishes, returns `count=0` at end; `A close` decrements count cleanly | Exact state dict equality at every step |
| **`T0-07`** | Tail-only stack trigger predicate across fast (`500µs < 10ms`), slow (`15ms >= 10ms`), fast+`FLAG_SKB_DROP`, L2 SoftIRQ (`OSI_L2_DATALINK` + `20ms`) | Fast -> `False`; Slow L5/L6/L7 -> `True`; Fast+Drop L4.5 -> `True`; L2 SoftIRQ -> `False` (process-context only!) | Exact bool matrix |
| **`T0-08`** | **Dynamic `perf-<pid>.map` Append & Truncated-Tail Race**: load file -> append new JIT entry -> test partial unterminated tail line (`"7f0010 100 half_wr"` without `\n`) -> replace inode | New complete entry resolves after hot-reload; partial trailing line safely ignored without poisoning index; replaced inode refreshes cache | Exact reload + 0 corruption |
| **`T0-09`** | **Container `NSpid` Parser & Path Safety**: parse `/proc/<pid>/status` `NSpid:\t48291\t1`, verify candidate resolution order (`/proc/48291/root/tmp/perf-1.map` -> `/tmp/perf-48291.map`) & reject symlink escape + stale pre-process-start file | Extracts innermost `ns_pid=1`, selects container path first, rejects symlink & stale PID-reused map | Exact path & security rejection |
| **`T0-10`** | **Pure `M:N` Edge-Case State Machine**: `EAGAIN` x100 + `MSG_PEEK` + 2-chunk `send()` (header + body) + HTTP Keep-Alive 10x sequential reuse + outbound `SOCK_ROLE_CLIENT` DB socket during 1:1 server request | `EAGAIN`/`MSG_PEEK` cause 0 count increments; 2-chunk `send()` causes 0 underflow; Keep-Alive 10x stays `EXACT_1_TO_1`; outbound DB socket on 1:1 server stays `EXACT_1_TO_1` | Exact zero-leak, zero-false-positive state assertions |

#### Tier 1 — Real C eBPF Harness (`libtracer_kernel_sim` via `ctypes`) & Daemon I/O Contract Tests (`test_phase1_mn_and_stack.py` + `kernel_sim_harness.c`)
| Test ID | Exact Input (`In`) | Exact Expected Output (`Out`) | Pass/Fail Oracle |
| :--- | :--- | :--- | :--- |
| **`T1-01`** | Drive production `tracer_kernel.c` via `libtracer_kernel_sim` (`KRAY_USER_SIM=1`): single `TID=500` runs `xdp/tcp_v4_rcv(sk_A) -> tcp_recvmsg(sk_A)` -> `xdp/tcp_v4_rcv(sk_B) -> tcp_recvmsg(sk_B)` -> `tcp_sendmsg(sk_A)` -> `tcp_sendmsg(sk_B)` | `req_A` egress bound strictly to `req_A`, `req_B` egress bound strictly to `req_B`, **0 cross-bleed**, `sim_get_async_meta(req_A)` & `sim_get_async_meta(req_B)` BOTH report `attribution_mode == KRAY_ATTR_MULTIPLEXED_TID (1)`, `inflight_socks == 2`; final `tid_inflight_map[500].count == 0` | Exact C struct field & RingBuf `req_id` assertions |
| **`T1-02`** | Drive production `tracer_kernel.c` via `libtracer_kernel_sim`: single `TID=501` runs sequential `1:1` (`recv(sk_A) -> send(sk_A) -> recv(sk_B) -> send(sk_B)`) + mid-flight `TCP_CLOSE` chaos (`recv(sk_A) -> recv(sk_B) -> inet_sock_set_state(sk_A, TCP_CLOSE) -> send(sk_B) -> recv(sk_C) -> send(sk_C)`) | Sequential `A` & `B` report `attribution_mode == KRAY_ATTR_EXACT_1_TO_1 (0)`, `inflight_socks == 1`; after `TCP_CLOSE` cleanup, `sk_C` reports `EXACT_1_TO_1` (`count == 0` leaked) | 0 false-positive `MULTIPLEXED_TID`, 0 leaked `tid_inflight` count |
| **`T1-03`** | Drive production `tracer_kernel.c` Always-On + `sim_set_fake_user_stack(...)`: 40 fast (`200µs`) + 1 slow (`25ms`) request, then invoke production C `daemon/daemon_perfmap.h` (`sim_perfmap_load` / `sim_perfmap_lookup`) against temp `/tmp/perf-<pid>.map` (including symlink/ANSI negative fixtures) | Fast 40 requests have `user_stack_id == -1` (0 captures); slow request captures valid `user_stack_id >= 0`, `sim_get_user_stack` returns exact IPs, and C `daemon_perfmap.h` resolves exact sanitized symbol name (`O_NOFOLLOW` rejects symlink) | `fast_stacks == 0`, exact C symbol string match |
| **`T1-04`** | `kray/runtime/capture_parser.py` + `daemon_formatter.h` JSON/text formatting & parsing with `attribution_mode`, `inflight_socks`, and `user_stack` | Existing `KrayEvent` parsing 100% intact + new additive metadata (`attribution_mode`, `inflight_socks`, `user_stack`) round-trips cleanly without breaking legacy consumers | Backward compatibility + exact JSON field assertions |
| **`T1-05`** | **Stack Map Saturation & `-EEXIST` Collision (`kernel/bpf/stackmap.c` War Story)**: saturate `user_stack_map` beyond capacity + inject simulated `-EEXIST` error return from `bpf_get_stackid` in `libtracer_kernel_sim` | Negative stack ID cleanly stored as `-1` (never dereferenced as slot `0`), collision counter increments, `BPF_F_REUSE_STACKID` reuses slot deterministically with matching `stack_pid`/`stack_tid` | 0 bogus slot-0 reads, exact counter & metadata match |
| **`T1-06`** | **`EAGAIN` Storm + 2-Chunk Split `send()` + Keep-Alive 10x Reuse** via `libtracer_kernel_sim` on real `tracer_kernel.c`: 50x `tcp_recvmsg` returning `-EAGAIN`, then `recv(sk_A)` -> `send_chunk1(sk_A)` -> `send_chunk2(sk_A)`, then 10 sequential Keep-Alive requests on `sk_A` | `EAGAIN` leaves `count == 0`; 2nd chunk preserves `req_id` without underflow; all 10 Keep-Alive requests get distinct `req_id` and `EXACT_1_TO_1` | 0 count leak, 0 underflow, 10/10 clean Keep-Alive |
| **`T1-07`** | **1:1 Server + Outbound DB Client Socket** via `libtracer_kernel_sim`: `TID=502` receives server `sk_srv` (`SOCK_ROLE_SERVER`), opens outbound client `sk_db` (`SOCK_ROLE_CLIENT`), does `send(sk_db) -> recv(sk_db)`, then `send(sk_srv)` | `sk_srv` remains `attribution_mode == EXACT_1_TO_1`, `inflight_socks == 1` (outbound DB socket does NOT trigger false `MULTIPLEXED_TID`) | 0 false-positive `MULTIPLEXED_TID` |

#### Tier 2 — Kernel BPF Compile, Cross-Kernel CO-RE, Verifier & Native C Selftest (`test_progs.c`, `ebpf-wire-to-code-tracer`, CI)
| Test ID | Exact Input (`In`) | Exact Expected Output (`Out`) | Pass/Fail Oracle |
| :--- | :--- | :--- | :--- |
| **`T2-00`** | **Offline Multi-Kernel CO-RE Relocation Matrix**: `bpftool gen min_core_btf` on compiled `tracer_kernel_bpf.o` against distro `vmlinux` BTF profiles (`5.15`, `6.1`, `6.8`, `5.14` RHEL 9, `7.0` CI) | 0 missing field/type relocation failures across `kfree_skb` (`rx_sk`, `reason`), `block_rq_complete`/`completion`, and `bpf_get_attach_cookie` | `rc == 0` across all target BTFs |
| **`T2-01`** | `make all` (`clang -O2 -g -target bpf -Wall -Werror -Wframe-larger-than=320`) on ARM64 & x86_64 | 0 warnings, 0 errors, all 6 modular BPF objects + unified skeleton built | `rc == 0` |
| **`T2-02`** | `sudo ./test_progs all` on real Linux kernel (`5.14` Rocky 9.8 & `7.0` CI) | All BPF programs pass kernel Verifier; `tid_inflight_map`, `req_async_meta_map`, and `user_stack_map` (`BPF_MAP_TYPE_STACK_TRACE`) load and share kernel map IDs across modular skeletons | `rc == 0`, `verify_modular_map_sharing` + `test_unified_composite` PASS |
| **`T2-03`** | **Real LTS Kernel Verifier Regression Gate (`Cilium`/`Datadog` War Story)**: load `tracer_kernel_bpf.o` on real intermediate LTS kernel verifiers (`5.15`, `6.1`, `6.12` via `virtme-ng` / CI matrix) + `veristat` instruction count tracking | 0 Verifier rejections (`EINVAL` / complexity explosion) across `5.15`, `6.1`, `6.12` real kernels; instruction count within budget | `rc == 0` on all LTS kernels |

#### Tier 3 — Real-Kernel 3-Runtime (`Java` · `Python` · `Node.js`) E2E (`ebpf-wire-to-code-tracer` & CI `kernel-live`)
| Test ID | Exact Input (`In`) | Exact Expected Output (`Out`) | Pass/Fail Oracle |
| :--- | :--- | :--- | :--- |
| **`T3-01`** | **Python `asyncio` `M:N` E2E**: single-thread server handling 20 concurrent HTTP requests with staggered `await asyncio.sleep(...)` + `sudo kray trace -p <port> -j` | All 20 requests complete L2->L5->Egress with `0` socket cross-bleed (`src_port` 1:1 matches `req_id` across RX and TX) AND `attribution_mode == "MULTIPLEXED_TID"` with `inflight_socks >= 2` | `bleed_count == 0`, `multiplexed_detected == True` |
| **`T3-02`** | **1:1 Control Group** (sequential single-request server or 1-thread-per-request C server) + `sudo kray trace -p <port> -j` | `attribution_mode == "EXACT_1_TO_1"`, `inflight_socks == 1` | `false_multiplex_count == 0` |
| **`T3-03`** | **Tail-Only User Stack Native Baseline E2E** (C binary `-fno-omit-frame-pointer` + `/tmp/perf-<pid>.map` fixture) with 1 fast (`<1ms`) + 1 slow (`30ms` futex/sleep) request under `sudo kray trace --always-on -m 10000 -j` | Fast request suppressed (0 stack); slow Tail Exemplar includes non-empty `"user_stack"` resolving real user function symbol via ELF / `perf-<pid>.map` | `len(user_stack) >= 1` and target symbol resolved |
| **`T3-04`** | **Python 3.12+ `-X perf` E2E** (`PYTHONPERFSUPPORT=1`, runs on Ubuntu 24.04 CI & `python3 >= 3.12` hosts; gracefully skipped with explicit reason on Rocky 9.8 Python 3.9) | `PYTHONPERFSUPPORT=1` writes `/tmp/perf-<pid>.map` and slow request captures real `py::...` frame in `user_stack` | `any("py::" in f["symbol"] for f in user_stack)` |
| **`T3-05`** | **Node.js `libuv` `M:N` + V8 `--perf-basic-prof-only-functions --interpreted-frames-native-stack` E2E** (runs when `node >= 18` is installed on `ebpf-wire-to-code-tracer` / CI): 20 concurrent HTTP requests + 1 slow `30ms` handler under `sudo kray trace --always-on -m 10000 -j` | `0` socket cross-bleed, `attribution_mode == "MULTIPLEXED_TID"` (`inflight_socks >= 2`), and slow Tail Exemplar resolves real V8 JS frame (`JS:` / `LazyCompile:`) from `/tmp/perf-<pid>.map` | `bleed_count == 0`, V8 frame resolved via `perf_map` |
| **`T3-06`** | **Java (`HotSpot JVM`) `-XX:+PreserveFramePointer` + `perf-map-agent` + Virtual Threads / NIO `M:N` E2E** (runs when `java >= 21` & `perf-map-agent` are available on `ebpf-wire-to-code-tracer` / CI): 20 concurrent HTTP requests on Virtual Threads (or single-thread NIO selector) + slow `30ms` handler | `0` socket cross-bleed, `attribution_mode == "MULTIPLEXED_TID"` (`inflight_socks >= 2`), and slow Tail Exemplar resolves real Java method symbol from `/tmp/perf-<pid>.map` (including after JIT hot-reload) | `bleed_count == 0`, JVM frame resolved via `perf_map` |
| **`T3-07`** | **Container Namespace Isolation E2E (`Parca`/`OTel` War Story)**: run target server inside isolated PID+Mount namespace (`unshare --pid --mount --fork --mount-proc`, `NSpid=1 != HostPID`) writing `/tmp/perf-1.map` inside its own mount namespace | Host `kray-daemon` reads `NSpid=1` from `/proc/<host_pid>/status`, opens `/proc/<host_pid>/root/tmp/perf-1.map`, and resolves symbol cleanly | Exact container symbol resolved from host |
| **`T3-08`** | **Production Traffic Mix E2E (Keep-Alive + Split Write + Outbound Upstream)**: real HTTP/1.1 Keep-Alive 10 consecutive requests + 2-chunk header/body responses + 1:1 server making an outbound loopback TCP call to a mock DB | 10/10 Keep-Alive requests traced with distinct `req_id`, 0 count leak on 2-chunk responses, 1:1+DB server reports `EXACT_1_TO_1` | 0 cross-bleed, 0 false `MULTIPLEXED_TID` |

#### Tier 4 — Chaos, Hygiene & Overhead SLA (`ebpf-wire-to-code-tracer`)
| Test ID | Exact Input (`In`) | Exact Expected Output (`Out`) | Pass/Fail Oracle |
| :--- | :--- | :--- | :--- |
| **`T4-01`** | **Abrupt Client Disconnect Chaos**: open 10 concurrent sockets on single `asyncio` thread, kill 5 clients with TCP `RST` mid-flight, finish 5, then run 1 sequential request | `TCP_CLOSE` cleans `tid_inflight_map`; final sequential request reports `EXACT_1_TO_1` (`inflight_socks == 1`), proving 0 counter leak | Final request `inflight_socks == 1` |
| **`T4-02`** | **Always-On Overhead SLA**: `1,000 RPS` under `kernel.bpf_stats_enabled=1` | Total BPF CPU `< 3.0%`, `user_stack_map` adds `<= 1 MiB` memlock, `ringbuf_drops == 0`, `SIGINT` leaves `0` orphan hooks | SLA gates PASS |
| **`T4-03`** | **Multi-Tenant XDP Coexistence & Security Preflight (`Cilium`/`Datadog` War Story)**: attach a dummy XDP program on `lo` before starting `kray` (`EBUSY` scenario) + run `kray doctor` | `kray` NEVER force-overwrites existing XDP hook, falls back gracefully to `netif_receive_skb`, and `kray doctor` reports BTF / bpffs / XDP occupancy / kernel hardening flags | Existing XDP hook intact, trace still succeeds |

---

## 4. Boundaries, Trade-Offs & Limitations (`Limit`)

1. **Non-Socket Kernel Hooks During `M:N` Multiplexing (Honest Degradation, Not Magic)**:
   - On `L2`–`L5` socket paths (`XDP`, `ip_rcv`, `tcp_v4_rcv`, `tcp_recvmsg`, `tcp_sendmsg`, `net_dev_xmit`), `sock_req_map[(u64)sk]` provides exact 1:1 request attribution even when 20+ coroutines share one OS thread (`TID`).
   - However, on **non-socket** kernel hooks (`handle_mm_fault`, `futex`, `block_rq`, `sched_switch`) executing on a multiplexed `TID`, the Linux kernel itself has no knowledge of which user-space coroutine is currently scheduled. Phase 1 intentionally refuses to pretend 1:1 certainty and explicitly marks `attribution_mode = "MULTIPLEXED_TID"` with `inflight_socks`. Exact coroutine-level attribution for non-socket hooks is deferred to **Phase 2** (`OTEP 4947` 28-byte user-space context slot).
2. **Frame Pointer Dependency for `bpf_get_stackid(BPF_F_USER_STACK)`**:
   - Standard kernel `BPF_F_USER_STACK` walks frame pointers (`RBP` on x86_64, `FP`/`X29` on ARM64). Binaries compiled with `-fomit-frame-pointer` (such as some stripped C/C++/Rust distro builds without `-fno-omit-frame-pointer`) will return only the top frame (`PC`/`IP`) until **Phase 3** (Tail-Only `4 KiB` raw stack snapshot + user-space `.eh_frame`/`.sframe` unwinding) is implemented.
   - **Java** (`-XX:+PreserveFramePointer` + `perf-map-agent`), **Python 3.12+** (`-X perf` / `PYTHONPERFSUPPORT=1`), **Node.js** (`--perf-basic-prof-only-functions --interpreted-frames-native-stack`), and native binaries on modern distros built with frame pointers (Fedora 38+, Ubuntu 24.04+) work out of the box in Phase 1. Go (`runtime.g` / `.gopclntab`) is intentionally outside the 3-runtime target scope.
3. **Single-Socket Multi-Stream Interleaving (HTTP/2 · gRPC) Remains Out of Scope**:
   - `sock_req_map` maps one `struct sock *` to one active `req_id`. Concurrent HTTP/2 streams multiplexed inside one TCP socket remain outside Phase 1's scope.
4. **Memory, Cache & Build-Graph Trade-Offs (`PR #3` + `PR #4`)**:
   - **Kernel Locked Memory (`24 -> 28` kray BPF maps)**: Adding `tid_inflight_map` (`8192` LRU), `req_async_meta_map` (`8192` LRU), `user_stack_map` (`2048 × 256B = 512 KiB`), and the dedicated `pkt_events` ring buffer (`1 MiB` default, `256 KiB` under `daemon_ctx->cgroup_low_headroom`) raises locked BPF memory above the `2026-12-23` `25`-map (`24` + `.kconfig`) `23.08 MiB` baseline by `~2.5 MiB` (estimated; exact `29`-map `bytes_memlock` in `bpf_sla_benchmark_report.json` is currently **unverified** until `kray bench --remote` is re-run). Even when `-P`/`--packets` is disabled, the `pkt_events` ring buffer map is allocated by the skeleton (`1 MiB` / `256 KiB` low-headroom) as the trade-off for eliminating size-based demux (`sz == 200` vs `64`) and telemetry drop interference.
   - **Fixed `16`-Slot Multi-PID `perf-map` LRU Boundary (`daemon/daemon_perfmap_lru.c`)**: `-t 0` system-wide tracing hits in-memory for up to `16` concurrent active JIT/interpreter PIDs without dynamic linked-list churn, at the cost of LRU eviction and re-parse when `>= 17` concurrent active PIDs emit tail stacks (and up to `16 × 16 MiB` theoretical worst-case userspace RSS if all `16` slots hit the per-file size cap simultaneously).
   - **Multi-TU Split & Explicit `struct kray_daemon_ctx *` (`daemon/`: `11` `.h` + `19` `.c`)**: Eliminates mutable `static` globals (sole exception: POSIX signal flag `volatile sig_atomic_t g_kray_exiting`) and keeps every file `<= 400` lines, at the trade-off of a wider compile/link manifest (`Makefile`, `kray/remote_target.py`, `c_harness_bridge.py`, `test_verification_suite.py`, CI) and internal symbols crossing TU boundaries.
   - **`tid_inflight_t` 2-Pointer Sibling Cap**: `tid_inflight_t` tracks up to 2 direct sibling pointers (`primary_sk`, `secondary_sk`) plus an exact `count` to keep BPF stack frames `< 320B` and Verifier instruction counts strictly `O(1)` without unbounded loops.
5. **Explicit Postmortem-Driven Non-Goals (Deferred — See `ref/PRODUCTION_EBPF_POSTMORTEMS.md`)**:
   - **`io_uring` Kernel Worker (`io_wqe`) Offload**: Phase 1 targets standard `epoll`/`poll`/`read`/`write` servers; asynchronous `io_uring` kernel worker execution is explicitly out of scope.
   - **Full `BPF_MAP_TYPE_SK_STORAGE` Migration**: Eliminating rapid slab `struct sock *` address reuse (ABA) via kernel-GC `SK_STORAGE` is deferred to a dedicated tracing-hook modernization agenda; Phase 1 mitigates via `TCP_CLOSE` cleanup + 4-tuple/`req_id` validation.
   - **Paged-Out User Stack Memory**: Kernel BPF runs with page faults disabled; if a process's user stack pages are swapped out, `bpf_get_stackid(BPF_F_USER_STACK)` returns a partial/empty stack (documented hardware/kernel boundary).

### 4.1 Explicit Unverified Boundaries Matrix (`미검증 경계`)

| Unverified Item | Verified So Far | Unverified Boundary |
| :--- | :--- | :--- |
| **`28`+1 (`29`-map) SLA Memlock & CPU% (`T4-02`)** | `25`-map (`24` + `.kconfig`) `23.08 MiB`, `2.485%` BPF CPU, `8,000 RPS` (`2026-12-23`); `28`-map functional load (`test_progs 7/7`, `verify_phase1_live_e2e 8/8`, `verify_live_kernel_packets 9/9`) | Post-`PR #3/#4` `29`-map `bytes_memlock`, `1,000 RPS` BPF CPU%, and `ABABAB` `Δp99.9` re-benchmark in `bpf_sla_benchmark_report.json` |
| **Multi-Distro Live Kernels (`T2-03`) & Multi-BTF Matrix (`T2-00`)** | Rocky Linux 9.8 (`5.14` backport) live VM + Ubuntu 24.04 CI offline build/tests | Vanilla `5.15`, `6.1`, `6.8`, `6.12` real-kernel boot load/trace (`Ubuntu 22.04/24.04`, `Debian 12`, `AL2023`) and offline `bpftool gen min_core_btf` matrix |
| **`Python 3.12+` `-X perf` Live Stack (`T3-04`)** | Offline `py::...` parser unit + C harness tests (`T0-02`, `T1-03`) | Live kernel `PYTHONPERFSUPPORT=1` execution (skipped on Rocky 9.8 Python `3.9.25`) |
| **Java `perf-map-agent` Live Symbol (`T3-06` symbols)** | Rocky 9.8 `OpenJDK 25` NIO `M:N` 0-bleed (`verify_phase1_live_e2e.py`) + offline JIT hot-reload tests (`T0-04`, `T0-08`) | Live kernel symbol extraction from `perf-map-agent`-generated `/tmp/perf-<pid>.map` (`perf-map-agent` not installed on Rocky 9.8 VM) |
| **External `k3s` `DRAFT-4` Live Attach & Physical NIC `XDP_DRV`** | Rocky 9.8 loopback/`veth` `tc netem` `verify_draft4_snapshot.py` PASS (`XDP_SKB` Generic mode) | Unmodified attach against running external `k3s` (`react-next-spring-postgresql-terraform-aws`) and physical NIC native `XDP_DRV` multi-core production load |

---

## 5. Multi-Phase Architecture Continuity (Phase 1 -> Phase 2 -> Phase 3)

| Phase | Core Mechanism | User Action Required | Target Accuracy & Coverage |
| :---: | :--- | :--- | :--- |
| **Phase 1 (This Spec)** | Socket-first `sock_req_map` (60s TTL) + `tid_inflight_map` + `MULTIPLEXED_TID` guard + Tail-Only `bpf_get_stackid(BPF_F_USER_STACK)` + `/tmp/perf-<pid>.map` | **Zero-Touch** (optional runtime perf-map flag for JIT/interpreter symbols) | `L2`–`L5` `0` cross-bleed on `M:N`; honest `MULTIPLEXED_TID` flag; Tail user stacks on FP-enabled & `perf-map` runtimes |
| **Phase 2 (Planned)** | `OTEP 4947` 28-byte user-space context slot (`KRAY_ATTR_USER_CTX_EXACT = 2`) read via `bpf_probe_read_user` | Optional tiny runtime middleware / SDK hook (no kernel ABI change) | Exact 1:1 coroutine attribution even on non-socket hooks (`futex`, `block_rq`, `sched_switch`) under `M:N` |
| **Phase 3 (Planned)** | Tail-Only `4 KiB` raw user stack snapshot to RingBuf + user-space `.eh_frame` / GNU `.sframe` unwinder | **Zero-Touch** (even for `-fomit-frame-pointer` stripped binaries) | Full user call stack on stripped C/C++/Rust binaries without frame pointers |
