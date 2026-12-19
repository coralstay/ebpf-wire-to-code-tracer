# RHEL 9.8 Packet Drop Reasons (`kfree_skb`), Socket Role Disambiguation & Streaming TX Accounting

> **Target Platform**: Rocky Linux 9.8 (`5.14.0-687.10.1.el9_8.0.1.aarch64` — RHEL 9 kernel with upstream 5.17+ `skb_drop_reason` backports).

---

## 1. Complete `skb:kfree_skb` Drop Architecture Across IPv4/IPv6 & TCP/UDP

### 1.1 Backport Status on Rocky Linux 9.8 (`5.14.0-687.el9`)
Upstream Linux introduced `kfree_skb_reason()` and `enum skb_drop_reason` in **Linux 5.17** (commit `c504e5c2f964`). Red Hat backported core and extended `skb_drop_reason` support into RHEL 9 starting in **RHEL 9.2 / 9.3**, so `tracepoint/skb/kfree_skb` on Rocky 9.8 exposes `args->skbaddr`, `args->location`, and `args->reason` (`enum skb_drop_reason`).
- `reason <= 2` (`SKB_NOT_DROPPED_YET = 0`, `SKB_CONSUMED = 1`, `SKB_DROP_REASON_NOT_SPECIFIED = 2` depending on kernel enum offset): normal consumption must be ignored (`SKB_CONSUMED`), **however** note that some older/driver paths still call plain `kfree_skb()` which maps to `SKB_DROP_REASON_NOT_SPECIFIED` (`2`)! Check `/sys/kernel/debug/tracing/events/skb/kfree_skb/format` BTF enum values on Rocky 9.8:
  - `SKB_CONSUMED` = normal free (never a drop). Additionally, `SKB_DROP_REASON_QUEUE_PURGE` (`97` on Rocky Linux 9.8) fires during normal TCP socket teardown queue purging; [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L641-L664) filters `SKB_DROP_REASON_QUEUE_PURGE` via `enum skb_drop_reason___kray` + CO-RE `bpf_core_enum_value()` inside `is_benign_skb_drop_reason()` so normal connection closes report `SKB Drops: 0` while genuine drops (`NETFILTER_DROP`, `SOCKET_RCVBUFF`, etc.) remain 100% captured.
  - `SKB_DROP_REASON_NOT_SPECIFIED`, `SKB_DROP_REASON_NO_SOCKET`, `SKB_DROP_REASON_PKT_TOO_SMALL`, `SKB_DROP_REASON_TCP_CSUM`, `SKB_DROP_REASON_SOCKET_FILTER`, `SKB_DROP_REASON_UDP_CSUM`, `SKB_DROP_REASON_NETFILTER_DROP`, `SKB_DROP_REASON_OTHERHOST`, `SKB_DROP_REASON_IP_CSUM`, `SKB_DROP_REASON_NET_RATELIMIT`, `SKB_DROP_REASON_QDISC_DROP`, `SKB_DROP_REASON_SOCKET_RCVBUFF`, `SKB_DROP_REASON_TCP_FLAGS`, etc. are all genuine drops!

### 1.2 Why Netfilter / Pre-Socket Drops Have `rx_sk == NULL` and Require Full IPv4/IPv6 + TCP/UDP Parsing
Depending on *where* in the stack a packet is dropped, `struct sk_buff *skb = args->skbaddr` is in different states:

| Drop Layer / Mechanism | `args->rx_sk` | `skb->network_header` | Required Correlation Key Lookup |
| :--- | :--- | :--- | :--- |
| **XDP (`XDP_DROP`)** | N/A (`kfree_skb` **never fires**!) | N/A (`xdp_buff`) | Must count inside `xdp_ingress_filter` or `tracepoint:xdp:xdp_exception` (not `kfree_skb`). |
| **L3 / Netfilter `INPUT DROP` (`iptables` / `ip6tables` / `nftables`)** | `NULL` (not demuxed to socket yet) | Valid offset from `skb->head` | Parse `iphdr` (`ip_ver == 4`) **AND `ipv6hdr` (`ip_ver == 6`, skipping extension headers 0/43/44/51/60)** + `tcphdr` **AND `udphdr`** -> lookup `ingress_flow_map`. |
| **L4 No-Listener (`NO_SOCKET`) / Bad Checksum** | `NULL` | Valid offset from `skb->head` | Same L3+L4 header parse -> lookup `ingress_flow_map` (`xdp` / `netif_receive_skb` / `ip_rcv` / `ipv6_rcv` populated it!). |
| **Socket Backlog / `SO_RCVBUF` Full (`SOCKET_RCVBUFF`)** | Non-`NULL` (`struct sock *`) | Valid | Lookup `rx_sk` for **both** `IPPROTO_TCP` and `IPPROTO_UDP` (`AF_INET` and `AF_INET6`) in `ingress_flow_map`. |
| **Egress TC Qdisc / `OUTPUT DROP`** | `NULL` (`skb->sk` may be set) | Valid | Lookup `(u64)skb` in `skb_egress_map`, fallback to direct L3+L4 egress tuple lookup in `egress_flow_map` (`progs/tracer_l4_tcp.bpf.c`). |

### 1.3 Strict Separation of Observer Drops vs Network Drops
- **`ringbuf_drops`** (`bpf_ringbuf_reserve() == NULL` -> `drop_cnt_map[0]`): Telemetry observer backpressure (events lost in user/kernel ring buffer).
- **`skb_drops`** (`tracepoint:skb:kfree_skb` with `FLAG_SKB_DROP`): Actual kernel packet loss on the traced network flow.
- **Invariant**: Never add `ringbuf_drops` or `--simulate-drops` (ringbuf overflow test flag) into `layers.L4.skb_drops`. Keep `network_layer_diagnostics.ringbuf_drops` and `layers.L4.skb_drops` strictly orthogonal so SREs never misdiagnose observer buffer saturation as NIC/TCP packet loss.

---

## 2. Inbound Server Socket vs Outbound Downstream Client Socket (`-p 0` & Service Mesh / DB Calls)

In production microservices, a 1:1 OS-thread worker handling an inbound HTTP/1.1 request (`req_id = R1` on server port `8080`) frequently opens or reuses an **outbound client TCP/UDP socket** to query PostgreSQL (`5432`), Redis (`6379`), or another localhost service before sending the HTTP response back to the original client. *(Single-socket HTTP/2·gRPC multi-stream interleaving and M:N user-space coroutine multiplexing are explicitly deferred in `v2.0.4`; see `ADR-01` & `ADR-02`.)*

### 2.1 Failure Mode When Using Port-0 (`-p 0`) or Same-Host RPC
`tcp_sendmsg(struct sock *sk, ...)` fires for **both** outbound client requests and inbound server responses, and `sk->sk_protocol` is `IPPROTO_TCP (6)` for both!
If `-p 0` (wildcard port tracing) is active and `kprobe__tcp_sendmsg` does not check socket role:
1. Worker thread (`tid_W`, holding `req_id = R1`) calls `send()` to Redis (`127.0.0.1:51234 -> 127.0.0.1:6379`).
2. `kprobe__tcp_sendmsg` mistakenly marks `in_target_sendmsg = 1` and overwrites `tctx->saddr/daddr/sport/dport` with the Redis connection.
3. `kretprobe__tcp_sendmsg` deletes `active_ctx_map[tid_W]` **before the worker has even received the Redis reply or sent the HTTP response**!

### 2.2 Authoritative Kernel Disambiguation Methods
1. **Lifecycle Socket Role Tagging (`inet_sock_set_state` + L5 `recvmsg`/`sendmsg` secondary tagging)**:
   - **Passive Inbound Server Socket (`SOCK_ROLE_SERVER = 1`)**: Tagged in `tracepoint/sock/inet_sock_set_state` when `oldstate == TCP_SYN_RECV (3)` transitions to `TCP_ESTABLISHED (1)` (`progs/tracer_l4_tcp.bpf.c`), and reinforced on inbound request consumption in `consume_tcp_recvmsg_ingress` (`progs/tracer_l5_syscall.bpf.c`), recording `(u64)sk -> SOCK_ROLE_SERVER` in `BPF_LRU_HASH(sock_role_map, u64, u8, 8192)`.
   - **Active Outbound Client Socket (`SOCK_ROLE_CLIENT = 2`)**: Tagged in `tracepoint/sock/inet_sock_set_state` on `newstate == TCP_SYN_SENT (2)` or `oldstate == TCP_SYN_SENT (2) -> TCP_ESTABLISHED (1)` (`progs/tracer_l4_tcp.bpf.c`), and reinforced in `kprobe__tcp_sendmsg` under `target_port == 0` when an unbound socket emits outbound traffic (`progs/tracer_l5_syscall.bpf.c`), recording `(u64)sk -> SOCK_ROLE_CLIENT`.
2. **`sock_req_map` Binding Check**:
   - In `kprobe__tcp_recvmsg` / `kretprobe__skb_copy_datagram_iter`, when an inbound request `req_id` is consumed from `ingress_flow_map`, bind `sock_req_map[(u64)sk] = req_id`.
   - In `kprobe__tcp_sendmsg(sk, ...)`: if `target_port == 0` and `tctx->req_id != 0`, verify that `sock_req_map.lookup(&(u64)sk)` matches `tctx->req_id` (or `sock_role_map[(u64)sk] != SOCK_ROLE_CLIENT`) before treating `tcp_sendmsg` as the final server response! Outbound client `tcp_sendmsg` calls are therefore kept separate without tearing down the parent server `req_id`.

---

## 3. Streaming / Multi-`send()` / `writev()` / >64KB Payload Byte Accounting

### 3.1 Why Real Servers Call `tcp_sendmsg` Multiple Times per Response
HTTP/1.1 servers (`nginx`, `envoy`, 1:1 thread servers, sequential Node.js/Python/OpenJDK handlers, chunked transfer encoding, or `send(headers)` + `send(body)`) routinely invoke `send()` / `write()` / `writev()` **2 to N times** for a single HTTP response *(note: concurrent `M:N` multiplexing such as Go `goroutine` or interleaved Node.js `libuv`/Python `asyncio` requests on one OS thread is explicitly deferred in `v2.0.4`)*:
- **Bug Pattern A (Premature Context Deletion)**: Deleting `active_ctx_map[tid]` in the first `kretprobe__tcp_sendmsg` causes `send(body)` #2..#N to lose `req_id` (unless restored via `sock_req_map[(u64)sk]`).
- **Bug Pattern B (`u16` Truncation & Overwrite)**:
  - Storing `size` in `u16 pkt_len` wraps or clamps at `65,535` bytes (`512 KB` becomes `65535` or `size & 0xFFFF`).
  - Overwriting `obs_tx_bytes = pkt_len` on every L2/L3/L4 egress segment replaces a `524,400 B` payload with the final TCP segment's wire length (e.g., `62 B` header or `1500 B` MTU segment)!

### 3.2 Canonical Accounting Rules
1. **Keep `sock_req_map[(u64)sk]` Alive Until Request Boundary**:
   - Maintain `(u64)sk -> req_id` across all `tcp_sendmsg` chunks of the response.
   - Retire/overwrite `sock_req_map[(u64)sk]` only when:
     - A **new** inbound request arrives on `sk` (`kprobe__tcp_recvmsg` / `skb_copy_datagram_iter` consumes a new `ingress_flow_map` `req_id`), OR
     - `tracepoint:sock:inet_sock_set_state` transitions `sk` to `TCP_TIME_WAIT (6)` / `TCP_CLOSE (7)` / `TCP_LAST_ACK (9)` (the exact teardown states cleaned in `progs/tracer_l4_tcp.bpf.c`).
2. **Accumulate (`+=`), Never Overwrite, Application & Wire Bytes**:
   - In `kprobe__tcp_sendmsg` / `udp_sendmsg`: emit the full `(u64)size` in the event payload metadata (`copied_or_sent_bytes` / `pkt_len`).
   - In user-space per-request aggregation (`kray/runtime/layer_metrics.py`: `_record_socket_exit`, `_record_l2_egress`, `finalize`; note `daemon/daemon_formatter.h` computes per-event `compute_traffic_bytes` only):
     - **SUM (`+=`)** `copied_or_sent_bytes` across all `LAYER_USER_EXIT` (`is_return == 0`) events sharing `req_id` for `copy_from_user_bytes`.
     - **SUM (`+=`)** wire packet lengths across `net_dev_xmit` (`is_return == 1`) events into `obs_xmit_bytes`, setting `obs_tx_bytes = obs_xmit_bytes` when `obs_xmit_bytes > 0` and falling back to `obs_copy_out` (`elif obs_copy_out > 0 and obs_tx_bytes < obs_copy_out`) when `obs_xmit_bytes == 0` so multi-`send()` `62B + 524,400B` reports the true `524,462 B` total instead of `62 B`.
