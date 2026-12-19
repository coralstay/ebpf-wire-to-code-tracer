# 리눅스 커널 TCP 호출 그래프와 물리적 인과 순서

> **대상 커널 소스**: `net/ipv4/tcp.c`, `net/ipv4/tcp_output.c`, `net/ipv4/tcp_input.c`, `net/core/dev.c`  
> **`kray v2.0.3` 적용 지점**: [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c), [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c), [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c)

---

## 1. 송신(TX) 호출 그래프와 인과 순서 불변식

리눅스 TCP 송신 경로는 시스템 호출 문맥 안에서 동기적으로 하위 계층을 호출합니다.

```text
사용자 공간 애플리케이션 (write() / sendto())
       |
       v
1. kprobe/tcp_sendmsg [L4.5/L5 송신 진입 -> L7 App Processing Gap(recv->send) 정산]
       |  사용자 버퍼를 sk_buff write_queue로 복사 후 tcp_push() 호출
       v
2. tcp_write_xmit() -> kprobe/__tcp_transmit_skb [L4 TCP 헤더 생성·cwnd 검사]
       |
       v
3. ip_queue_xmit() -> kprobe/ip_output [L3 IP 헤더·라우팅]
       |
       v
4. dev_queue_xmit() -> tracepoint/net/net_dev_queue -> tracepoint/net/net_dev_xmit [L2 Qdisc/NIC 송신]
       |
       v
5. kretprobe/tcp_sendmsg [L5 송신 복귀 — sk_sndbuf 역압 대기 포함]
       |
       v
애플리케이션 복귀
```

- **물리 인과 불변식**: `tracepoint/net/net_dev_xmit`은 `tcp_sendmsg()` 실행 **내부**에서 발생하므로, 타임스탬프와 이벤트 순서상 항상 `kretprobe__tcp_sendmsg`보다 먼저 기록됩니다.

---

## 2. 수신(RX) 호출 그래프와 SoftIRQ ➔ 프로세스 문맥 인계

```text
NIC DMA -> 물리 수신 링버퍼
       |
       v
[1. XDP 고속 경로 (-i <iface> 지정 시) / Hard IRQ -> NET_RX_SOFTIRQ]
       |
       v
[2. SoftIRQ: net_rx_action() -> napi_poll() (인터럽트 문맥)]
  - xdp_ingress_filter (XDP 지정 시) 또는 tracepoint/net/netif_receive_skb [L2 진입 · req_id 채번]
  - kprobe/ip_rcv / ipv6_rcv [L3 라우팅 · Netfilter]
  - kprobe/tcp_v4_rcv / tcp_v6_rcv [L4 TCP 수신 · tcp_rcv_ts 기록]
  - sk_buff를 소켓 수신 큐(sk_rcvbuf)에 적재하고 wake_up_interruptible() 호출
  (참고: tracepoint/net/net_dev_queue는 송신 전용이며 수신 경로에서 발화하지 않습니다.)
       |
       v
[3. 프로세스 문맥 (애플리케이션 스레드 기상)]
  - sched_waking -> sched_wakeup -> sched_switch [L6 런큐 대기 runqlat]
  - kprobe/tcp_recvmsg [L4.5 sk_rcvbuf 체류 시간 dwell_ns = now - tcp_rcv_ts 산출]
  - skb_copy_datagram_iter [L5 커널->사용자 복사 및 페이지 폴트]
```
