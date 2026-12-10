# IETF Protocol RFCs & Wire Framing Specifications

> **Target Layer**: L4 (Transport) & L7 (Application) Wire Protocol Behaviors  
> **Audience**: Systems Engineers, eBPF Developers, Network Architects  

---

## 1. Overview & Architectural Role

IANA numbers only provide constant identifiers (e.g. TCP port 80 or Protocol 6). They provide **zero** information about state transitions, byte stream delimitation, or multiplexing. The following RFC specifications define the mandatory behavioral contracts that an eBPF Wire-to-Code tracer must implement.

```
+-------------------------------------------------------------------------+
| L7 Protocols (HTTP/1.1 RFC 9112, HTTP/2 RFC 9113, TLS 1.3 RFC 8446)     |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
| L4 Transport Protocol (TCP State Machine RFC 9293 / QUIC RFC 9000)      |
+-------------------------------------------------------------------------+
```

---

## 2. Mandatory RFC Specifications Matrix

| RFC | Protocol | Scope & Key Behaviors to Trace | eBPF Instrumentation Point |
| :--- | :--- | :--- | :--- |
| **RFC 9293** (obs. RFC 793) | TCP Specification | 3-Way Handshake, 4-Way Teardown, Sliding Window, Sequence/Ack Wrap-around, Retransmit, TCP Options (MSS, WScale, SACK) | `tracepoint/sock/inet_sock_set_state`, `kprobe/tcp_sendmsg`, `kprobe/tcp_v4_rcv` |
| **RFC 9112** (obs. RFC 7230) | HTTP/1.1 Framing | CRLF delimiters, Start-Line/Headers, `Transfer-Encoding: chunked`, `Content-Length`, Keep-Alive connection persistence | `uprobe` on userspace HTTP parser, payload dissecting in L5/L7 bpf |
| **RFC 9113** (obs. RFC 7540) | HTTP/2 Framing | Binary framing, 9-byte header (Length, Type, Flags, Stream ID), HPACK decompression (RFC 7541), Stream Multiplexing | Uprobe on TLS/HTTP2 library (`nghttp2`, Envoy, Go `net/http`) |
| **RFC 8446** | TLS 1.3 Encryption | Record Layer (0x17 AppData, 0x16 Handshake), ClientHello SNI/ALPN, Ephemeral Key Exchange | Uprobe on `libssl.so` (`SSL_read`, `SSL_write`) paired with Kernel SKB trace |
| **RFC 9000 & 9001** | QUIC & TLS over UDP | UDP datagram multiplexing, Connection ID (CID) tracking, Monotonic packet numbers, Packet coalescing | XDP/TC parser + User-space TLS uprobe |

---

## 3. Deep Dive: Protocol State Machines & Tracing Contracts

### 3.1 TCP State Machine (RFC 9293)
An eBPF tracer must distinguish between **Connection Lifecycle Events** and **Data Transaction Events**.

```
      +---------+
      | CLOSED  |
      +---------+
           |  SYN sent (Client) / SYN received (Server)
           v
      +---------+
      |  SYN_*  |  <--- 3-Way Handshake (Do NOT confuse with L7 Transactions!)
      +---------+
           |  ACK received
           v
      +-------------+
      | ESTABLISHED | <--- L7 Data Transmit (HTTP/RPC) occurs exclusively here
      +-------------+
           |  FIN / RST
           v
      +-------------+
      | TIME_WAIT / | <--- 4-Way Teardown
      |   CLOSED    |
      +-------------+
```

* **CRITICAL RULE**: TCP state transitions (`SYN`, `ESTABLISHED`, `FIN_WAIT`, `TIME_WAIT`) belong to the **Session Lifecycle**. They must **NOT** increment L7 request transaction counters or be formatted as payload transactions. Doing so leads to transaction count bloat (e.g. 7 events instead of 3).

### 3.2 HTTP/1.1 Framing & Keep-Alive Delimitation (RFC 9112)
* **Single Connection, Multiple Requests**: A single 5-tuple TCP session carries sequential HTTP transactions.
* **Transaction Boundary Detection**:
  * Request: Starts with `Method SP Request-URI SP HTTP-Version CRLF`.
  * Request Ends: When `Content-Length` bytes are consumed, or when terminating `0\r\n\r\n` chunk is received.
  * Response: Starts with `HTTP-Version SP Status-Code SP Reason-Phrase CRLF`.
  * Response Ends: Either by `Content-Length`, chunked EOF, or connection close (`Connection: close`).

### 3.3 HTTP/2 Binary Multiplexing (RFC 9113)
* **Frame Header Format**:
  ```
  +-----------------------------------------------+
  |                 Length (24)                   |
  +---------------+---------------+---------------+
  |   Type (8)    |   Flags (8)   |
  +-+-------------+---------------+---------------+
  |R|                 Stream ID (31)              |
  +=+=============================================+
  |                   Frame Payload               |
  +-----------------------------------------------+
  ```
* **Multiplexing Trap**: In HTTP/2, dozens of requests/responses interleave on the same TCP socket simultaneously. **Correlating by 5-tuple alone collapses distinct user transactions into a single distorted stream.** Tracers MUST extract the 31-bit `Stream ID` to isolate transaction lifetimes.

---

## 4. Verification Checkpoint
* [x] Are TCP SYN/FIN packets classified under `Connection Lifecycle` rather than application transactions?
* [x] Does the L7 parser correctly identify `Transfer-Encoding: chunked` vs `Content-Length` boundaries?
* [x] In multiplexed protocols (HTTP/2, gRPC), is correlation keyed by `Stream ID` instead of 5-tuple?
