# Linux Kernel TCP Call-Graph & Execution Path Ordering

> **Target Kernel Files**: `net/ipv4/tcp.c`, `net/ipv4/tcp_output.c`, `net/ipv4/tcp_input.c`, `net/core/dev.c`  
> **Key Insight**: Synchronous syscall execution vs asynchronous NIC queue dispatch  

---

## 1. Transmit (TX) Call-Graph & Causal Ordering

Understanding the exact sequence of kernel function invocations is critical for preventing causality inversion bugs in simulation harnesses and trace collectors.

```
Userspace Application
       |
       | sys_write() / sys_sendto() [L5 Syscall Entry]
       v
+------------------------------------------------------------------------+
| 1. tcp_sendmsg(sk, msg, size) [L4 TCP Entry]                           |
|    - Copies user iovec bytes into sk_buff write_queue                  |
|    - Calls tcp_push() -> __tcp_push_pending_frames()                   |
+------------------------------------------------------------------------+
       |
       v
+------------------------------------------------------------------------+
| 2. tcp_write_xmit(sk, mss_now, ...) [L4 TCP Core]                      |
|    - Evaluates Congestion Window (cwnd) and Receiver Window (rwnd)     |
|    - Builds TCP Header (seq, ack, flags)                               |
+------------------------------------------------------------------------+
       |
       v
+------------------------------------------------------------------------+
| 3. __tcp_transmit_skb(sk, skb, ...) -> ip_queue_xmit() [L3 IP]        |
|    - Prepends IP Header (src_ip, dst_ip, TTL, Checksum)                |
+------------------------------------------------------------------------+
       |
       v
+------------------------------------------------------------------------+
| 4. dev_queue_xmit(skb) -> dev_hard_start_xmit() [L2 Net Device]        |
|    - Triggers `tracepoint/net/net_dev_xmit`                            |
|    - Hands SKB to NIC driver TX Ring Buffer (DMA to physical wire)     |
+------------------------------------------------------------------------+
       |
       v
+------------------------------------------------------------------------+
| 5. Return from tcp_sendmsg() [kretprobe__tcp_sendmsg]                  |
|    - Returns written bytes (size) to userspace                         |
+------------------------------------------------------------------------+
       |
       v
Application resumes execution (sys_write returned)
```

---

## 2. The Causality Rule: `net_dev_xmit` occurs BEFORE `kretprobe__tcp_sendmsg`

In Linux TCP:
1. `tcp_sendmsg` synchronously attempts to push SKBs down to the device driver via `tcp_write_xmit` → `dev_queue_xmit`.
2. Therefore, the network device transmit tracepoint (`net_dev_xmit`) fires **INSIDE** the execution context of `tcp_sendmsg`.
3. The return probe (`kretprobe__tcp_sendmsg`) fires **AFTER** the packet has already been queued to the network driver.

> [!IMPORTANT]
> A harness or tracer that emits `kretprobe__tcp_sendmsg` BEFORE `net_dev_xmit` violates kernel physics. Doing so causes downstream analysis tools to falsely report that user code completed before the network write happened.

---

## 3. Receive (RX) Call-Graph & SoftIRQ Handoff

```
NIC DMA -> Physical Ring Buffer
       |
       v
+------------------------------------------------------------------------+
| 1. Hard IRQ (Hardware Interrupt)                                       |
|    - Disables NIC interrupts, raises NET_RX_SOFTIRQ                    |
+------------------------------------------------------------------------+
       |
       v
+------------------------------------------------------------------------+
| 2. SoftIRQ: net_rx_action() -> napi_poll() [Interrupt Context]         |
|    - Reads SKB from NIC ring buffer                                    |
|    - Triggers `tracepoint/net/net_dev_queue` / `netif_receive_skb`     |
|    - Passes to ip_rcv() -> tcp_v4_rcv()                                |
|    - Enqueues SKB to socket receive queue: sk->sk_data_ready()         |
|    - Wakes up sleeping application thread: wake_up_interruptible()     |
+------------------------------------------------------------------------+
       |
       v
+------------------------------------------------------------------------+
| 3. Application Thread Context (Process Context)                        |
|    - sys_read() / sys_recvfrom() wakes up                              |
|    - tcp_recvmsg() copies payload from sk_buff to user buffer          |
|    - kfree_skb() frees packet memory                                   |
+------------------------------------------------------------------------+
```
