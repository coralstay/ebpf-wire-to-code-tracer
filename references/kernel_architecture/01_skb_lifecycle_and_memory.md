# Linux Kernel SKB (Socket Buffer) Lifecycle & Memory Model

> **Target Kernel Files**: `include/linux/skbuff.h`, `net/core/dev.c`, `net/core/skbuff.c`  
> **Relevance**: Packet representation in kernel memory, GSO/GRO offload, fragment handling  

---

## 1. Physical Structure of `struct sk_buff`

An `sk_buff` (SKB) is the fundamental data structure representing network packets in the Linux kernel:

```
+-------------------------------------------------------------------+
| struct sk_buff                                                    |
|   skb->head ----> +---------------------------------------------+ |
|                   | Headroom (Room for prepending L2/L3/L4 hdrs)| |
|   skb->data ----> +---------------------------------------------+ |
|                   | Packet Header & Linear Payload              | |
|   skb->tail ----> +---------------------------------------------+ |
|                   | Tailroom (Room for appending data)          | |
|   skb->end  ----> +---------------------------------------------+ |
|                   | struct skb_shared_info                      | |
|                   |   nr_frags, gso_size, gso_type, frags[...]  | |
|                   +---------------------------------------------+ |
+-------------------------------------------------------------------+
```

---

## 2. Linear Data vs Paged Fragments (The eBPF Verifier Hazard)

### 2.1 The Two Memory Regions
1. **Linear Buffer (`skb->data` to `skb->tail`)**:
   - Continuous virtual address space.
   - Size accessible directly: `skb_headlen(skb) = skb->tail - skb->data`.
   - eBPF packet pointers (`ctx->data`, `ctx->data_end` in TC/XDP) only reference this linear region.
2. **Non-Linear Paged Fragments (`skb_shinfo(skb)->frags`)**:
   - Zero-copy pages allocated from physical memory page pools (`page_frag_cache`).
   - Not mapped continuously in virtual address space.
   - Total non-linear size: `skb->data_len`. Total packet size: `skb->len = skb_headlen + skb->data_len`.

### 2.2 Generic Segmentation Offload (GSO) & GRO
Under high throughput, the kernel batches packets:
* **GSO (Transmit)**: The TCP stack constructs a giant 64KB SKB. It travels through IP and TC layers as a single SKB and is only chopped into 1500-byte wire frames right before the NIC ring buffer.
* **GRO (Receive)**: The NIC driver/NAPI aggregates multiple incoming TCP segments into a single non-linear SKB before feeding it into the TCP stack.

> [!CAUTION]
> If an eBPF program blindly attempts to read past `skb_headlen(skb)` using pointer arithmetic, the BPF verifier will reject the program, or reading will return zeroes.
> In socket filters or TC programs, you MUST use `bpf_skb_load_bytes()` to cross linear/paged fragment boundaries.

---

## 3. SKB Cloning vs Copying Rules

* `skb_clone(skb, GFP_ATOMIC)`:
  - Duplicates only the `struct sk_buff` descriptor.
  - The underlying packet data buffer is shared (`skb->cloned = 1`).
  - **Memory Safety Contract**: Tracers must NEVER write to packet data if `skb->cloned != 0` without calling `skb_unshare()`.
* `kfree_skb()` & Kernel Drop Reasons:
  - Starting with Linux 5.17+, `kfree_skb_reason(skb, reason)` records the exact hardware or software drop reason (e.g., `SKB_DROP_REASON_TCP_CSUM`, `SKB_DROP_REASON_NO_SOCKET`).
  - Kray tracer attaches to `tracepoint/skb/kfree_skb` to capture drop events with microsecond precision.
