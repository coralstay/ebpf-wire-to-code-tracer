# Telemetry Data Contracts & W3C Trace Context Specification

> **Target Domain**: Distributed Tracing & Semantic Correlation  
> **Standards**: W3C Trace Context Level 2, OpenTelemetry Semantic Conventions  

---

## 1. The 3-Tier Lifecycle Separation Principle

A common failure mode in eBPF network tracers is treating all kernel hook emissions as equal events. To produce coherent telemetry, the tracer MUST enforce a strict separation between **three distinct lifecycles**:

```
+=============================================================================+
| 1. Session / Connection Lifecycle (Transport Layer)                         |
|    - Scope: 5-tuple (src_ip, src_port, dst_ip, dst_port, proto)            |
|    - Lifetime: 3-way Handshake -> TCP ESTABLISHED -> 4-way Teardown (FIN/RST)|
+=============================================================================+
                                      |
                                      v (Carrier of multiple transactions)
+=============================================================================+
| 2. Transaction / Request Lifecycle (Application Layer)                      |
|    - Scope: req_id / Stream ID / traceparent (W3C)                          |
|    - Lifetime: HTTP Request Headers -> Body -> Processing -> Response EOF   |
+=============================================================================+
                                      |
                                      v (Executes during transaction lifetime)
+=============================================================================+
| 3. Kernel Micro-Execution Events (OS & Hardware Layer)                      |
|    - Scope: per-event duration_ns, CPU, PID/TID                             |
|    - Hooks: syscall enter/exit, sched_switch, dev_queue_xmit, kprobe/kret   |
+=============================================================================+
```

---

## 2. W3C Trace Context Standard (`traceparent`)

### 2.1 Wire Format
The W3C `traceparent` header carries distributed trace state across network hops:
```text
traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
             |  |                                |                |
             |  |                                |                +-- trace-flags (8-bit, 01 = sampled)
             |  |                                +------------------- parent-id / span-id (16 hex chars, 64-bit)
             |  +---------------------------------------------------- trace-id (32 hex chars, 128-bit)
             +------------------------------------------------------- version (2 hex chars, currently '00')
```

### 2.2 eBPF Extraction Contract (In-Kernel Synthesis + Optional L7 `traceparent` Extension)
1. **Current Production Kernel Implementation (In-Kernel `req_id` Synthesis)**:
   - Because kernel XDP/L4 probes run before L7 HTTP/TLS payload decryption and parsing, the active BPF dataplane ([`progs/tracer_l2_xdp.bpf.c`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l2_xdp.bpf.c), [`progs/tracer_l4_tcp.bpf.c`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l4_tcp.bpf.c)) synthesizes a 64-bit monotonic `req_id` directly in-kernel from the normalized 5-tuple (`struct flow_key_t`), TCP/socket state, and `bpf_ktime_get_ns()` timestamp, then propagates it across `ingress_flow_map`, `active_ctx_map`, `pending_handoff_map`, and `egress_flow_map`.
2. **Optional / Planned L7 W3C `traceparent` Extension**:
   - Parsing HTTP `traceparent:` / `x-trace-id` headers (e.g., via L7 TLS `SSL_read`/`SSL_write` uprobes or userspace payload dissection) to join the in-kernel 64-bit `req_id` with an upstream 128-bit W3C `trace-id` + 64-bit `span-id` is a planned/optional L7 correlation extension and is **not** parsed inside current kernel hooks.

---

## 3. Telemetry Event Schema (Data Contract — 64-Byte Packed ABI)

All telemetry events emitted via BPF Ring Buffer to user space conform to the exact 64-byte packed binary ABI in [`progs/kray_common.h`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/kray_common.h#L173-L190) (`sizeof(struct kray_event_t) == 64`):

```c
/* 64-Byte Shared Telemetry Event Struct (C <-> Python ctypes 1:1 ABI) */
struct __attribute__((packed)) kray_event_t {
    u64 req_id;        /* [Bytes 0..7]   Unique 64-bit correlated request ID */
    u64 ip;            /* [Bytes 8..15]  Instruction Pointer (or encoded pkt_len/cpu_id/hook metadata) */
    u64 timestamp;     /* [Bytes 16..23] bpf_ktime_get_ns() monotonic nanoseconds */
    u64 duration_ns;   /* [Bytes 24..31] Stage delta, runqueue latency, block I/O wait, or function duration in ns */
    u32 pid;           /* [Bytes 32..35] Process ID (TGID) */
    u32 tid;           /* [Bytes 36..39] Thread ID (PID) */
    u32 parent_tid;    /* [Bytes 40..43] Dispatcher/Waker TID if handed off across threads (0 otherwise) */
    u32 src_ip;        /* [Bytes 44..47] IPv4 Source Address (network byte order) or folded hash */
    u32 dst_ip;        /* [Bytes 48..51] IPv4 Destination Address (network byte order) or folded hash */
    u16 src_port;      /* [Bytes 52..53] Source Port (host byte order) */
    u16 dst_port;      /* [Bytes 54..55] Destination Port (host byte order) */
    u8  layer_type;    /* [Byte  56]     1..6 (enum kray_layer_e) */
    u8  is_return;     /* [Byte  57]     0: Entry / Point Event, 1: Function Return (uprobe/uretprobe) */
    u8  call_depth;    /* [Byte  58]     Call depth (0..15) ONLY when layer_type==LAYER_USER_FUNC; OSI layer otherwise */
    u8  flags;         /* [Byte  59]     Bitmask (enum kray_flags_e) */
    u32 drop_count;    /* [Bytes 60..63] Cumulative ring-buffer drop counter snapshot */
};
```

---

## 4. Anomaly Flags Bitmask Definitions (`enum kray_flags_e`)

Matches [`enum kray_flags_e`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/kray_common.h#L147-L161) (`u8 flags`, Byte 59):

| Bit | Mask | Constant | Semantic Meaning | Critical Diagnostic Action |
| :--- | :--- | :--- | :--- | :--- |
| `-` | `0x00` | `FLAG_NONE` | Normal event | Standard telemetry progression |
| `0` | `0x01` | `FLAG_THREAD_HANDOFF` | Cross-thread wakeup/fork handoff | Track latency between `parent_tid` waker and woken worker (`sched_waking`/`sched_switch`) |
| `1` | `0x02` | `FLAG_STRIPPED_SYMBOL` / `FLAG_TCP_RST` | Stripped binary/library offset (L7) or TCP RST alias (L4) | Disassemble stripped `.so`/binary offset (`objdump -d`) or inspect TCP connection reset |
| `2` | `0x04` | `FLAG_TCP_RETRANSMIT` | TCP retransmission (`tcp_retransmit_skb`) | Network packet loss, congestion, or RTO expiration |
| `3` | `0x08` | `FLAG_SKB_DROP` | Kernel SKB drop (`kfree_skb`, `reason > 2`) | Decode `enum skb_drop_reason` packed in `event.ip` |
| `4` | `0x10` | `FLAG_TCP_SYN` | TCP SYN | Connection initiation / SYN epoch rollover |
| `5` | `0x20` | `FLAG_TCP_ACK` | TCP ACK | Acknowledgment segment |
| `6` | `0x40` | `FLAG_TCP_PSH` | TCP PSH | Push data to application layer |
| `7` | `0x80` | `FLAG_TCP_FIN` | TCP FIN | Connection graceful termination |
