# 리눅스 커널 `sk_buff` 생명주기와 메모리 모델

> **대상 커널 소스**: `include/linux/skbuff.h`, `net/core/dev.c`, `net/core/skbuff.c`  
> **`kray v2.0.4` 적용 지점**: [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) (`xdp_buff` vs `sk_buff`), [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c), [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) (`kfree_skb`)

---

## 1. `struct sk_buff` 물리 구조

리눅스 커널 네트워크 스택에서 패킷 1개를 표현하는 핵심 서술자가 `struct sk_buff` (Socket Buffer)입니다.

```text
+-------------------------------------------------------------------+
| struct sk_buff                                                    |
|   skb->head ----> +---------------------------------------------+ |
|                   | Headroom (L2/L3/L4 헤더 선두 추가 여유)     | |
|   skb->data ----> +---------------------------------------------+ |
|                   | 패킷 헤더 및 선형 페이로드 (skb_headlen)    | |
|   skb->tail ----> +---------------------------------------------+ |
|                   | Tailroom (후미 추가 여유)                   | |
|   skb->end  ----> +---------------------------------------------+ |
|                   | struct skb_shared_info                      | |
|                   |   nr_frags, gso_size, gso_type, frags[...]  | |
|                   +---------------------------------------------+ |
+-------------------------------------------------------------------+
```

---

## 2. 선형 영역(Linear) vs 페이지 프래그먼트(Non-Linear)와 검증기 규칙

1. **선형 버퍼 (`skb->data` ~ `skb->tail`)**: 연속된 가상 주소 공간(`skb_headlen(skb) = skb->tail - skb->data`)입니다. `XDP` (`xdp_buff->data` ~ `data_end`)는 `sk_buff` 할당 이전의 선형 DMA 프레임 버퍼를 직접 참조합니다.
2. **비선형 페이지 프래그먼트 (`skb_shinfo(skb)->frags`)**: 무복사 페이지 풀에서 할당된 비연속 페이로드(`skb->data_len`)입니다.
3. **GSO / GRO 오프로드**:
   - **GSO (송신)**: TCP가 최대 64KB 대형 `sk_buff`를 만들어 IP/Qdisc를 통과시킨 뒤 NIC 직전에 MTU 단위로 분할합니다.
   - **GRO (수신)**: NAPI 드라이버가 연속 수신 TCP 세그먼트를 하나의 대형 `sk_buff`로 병합해 상위 스택으로 올립니다.
   - 따라서 `kray`의 `kprobe`/`tracepoint` 훅은 `bpf_probe_read_kernel()`로 `skb->head + network_header/transport_header`의 선형 헤더를 안전하게 읽고, `XDP`는 `(void *)(hdr + 1) > data_end` 경계 검사를 모든 헤더 접근마다 수행합니다.

---

## 3. `skb_clone`, `kfree_skb` 및 정상 소켓 종료(`QUEUE_PURGE`) 필터링

- `skb_clone()`은 `sk_buff` 서술자만 복제하고 데이터 버퍼를 공유하므로 eBPF 추적기는 패킷 데이터를 수정하지 않고 읽기 전용으로만 관측합니다.
- Linux 5.17+ (및 RHEL/Rocky 9 백포트)의 `tracepoint/skb/kfree_skb`는 `args->reason` (`enum skb_drop_reason`)을 제공하며, 수신 소켓 포인터 `args->rx_sk`는 업스트림 `Linux 6.11+` 또는 RHEL/Rocky 9.5+ 백포트가 필요합니다(`rx_sk` 백포트가 없는 바닐라 `Linux 5.8~6.10` 커널에서는 적재 불가하며, 비수정 원형 전체는 L5 `tcp_recvmsg` `PT_REGS_PARM5` `<5.19` 시그니처까지 결합되어 RHEL/Rocky 9.5–9.8 기준입니다).
- [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L666)는 `reason <= 2`(`SKB_CONSUMED` 등)뿐 아니라 정상 TCP 종료 시 소켓 수신 큐를 정리하며 발생하는 **`SKB_DROP_REASON_QUEUE_PURGE`** (`bpf_core_enum_value()` 조회)도 제외해, 실제 드롭(`NETFILTER_DROP`, `SOCKET_RCVBUFF` 등)만 `FLAG_SKB_DROP`으로 집계합니다.
