# 텔레메트리 데이터 계약, 64바이트 ABI 및 W3C Trace Context 경계

> **문서 경계 (`v2.0.4` 정본 기준)**:
> - **실제 구현 정본**: 3계층 생명주기 분리, 64바이트 고정 바이너리 이벤트 규격([`progs/kray_abi.h`](../../progs/kray_abi.h#L172-L189)), 커널 내 64비트 `req_id` 합성, 이상 플래그 비트마스크([`enum kray_flags_e`](../../progs/kray_abi.h#L146-L160)), Always-On 7계층 히스토그램 및 사용자 공간 9슬롯 요약([`daemon/daemon_types.h`](../../daemon/daemon_types.h#L97-L98)).
> - **미착수 확장(계획)**: W3C `traceparent` 128비트 `trace-id` 헤더 추출은 현재 커널 훅에서 수행하지 않으며 향후 L7 확장 경계로 분리되어 있습니다.

---

## 1. 3계층 생명주기 분리 원칙

```text
+=============================================================================+
| 1. 연결 생명주기 (Connection Lifecycle — L4 Transport)                      |
|    - 범위: 4-튜플 (src_ip, src_port, dst_ip, dst_port) + proto              |
|    - 사건: 3-Way Handshake -> ESTABLISHED -> FIN/RST 종료                   |
+=============================================================================+
                                      |
                                      v
+=============================================================================+
| 2. 요청 생명주기 (Transaction Lifecycle — Single 64-bit req_id)             |
|    - 범위: 커널 내 채번된 64비트 단조 req_id                                |
|    - 사건: L2 NIC 수신 -> L4.5 소켓 체류 -> L6 핸드오프 -> L7 -> Egress     |
+=============================================================================+
                                      |
                                      v
+=============================================================================+
| 3. 커널 미세 실행 사건 (Kernel Micro-Execution Events — 64B kray_event_t)   |
|    - 범위: 홉별 duration_ns, pid/tid, parent_tid, cpu_id, flags             |
|    - 훅: xdp, kprobe/kretprobe, tracepoint, uprobe                          |
+=============================================================================+
```

---

## 2. 커널 내 `req_id` 합성 vs W3C `traceparent` 경계

1. **현재 프로덕션 커널 구현 (커널 내 `req_id` 채번)**:
   - [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c#L136)와 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L20)는 L7 복호화·파싱 이전에 실행되므로, 정규화된 4-튜플(`struct flow_key_t`)과 `bpf_ktime_get_ns()` 기반으로 64비트 `req_id`를 커널에서 직접 합성해 `ingress_flow_map` ➔ `sock_req_map` ➔ `active_ctx_map` ➔ `pending_handoff_map` ➔ `skb_egress_map`으로 전파합니다.
2. **향후 선택 확장 (W3C Trace Context `traceparent`)**:
   - W3C `traceparent: 00-<32hex trace-id>-<16hex span-id>-01` 헤더 파싱은 현재 커널 BPF 프로그램에 포함되지 않습니다.

---

## 3. 64바이트 고정 바이너리 이벤트 규격 (`struct kray_event_t`)

BPF 링버퍼(`events`)를 통해 커널에서 사용자 공간 데몬(`kray-daemon`)으로 전달되는 모든 이벤트는 [`struct kray_event_t`](../../progs/kray_abi.h#L172-L189) (`sizeof(struct kray_event_t) == 64`) 단일 규격을 따릅니다.

```c
struct __attribute__((packed)) kray_event_t {
    u64 req_id;        /* [Bytes 0..7]   단일 64비트 요청 상관 식별자 */
    u64 ip;            /* [Bytes 8..15]  명령어 포인터(L7) 또는 패킷 크기·드롭 사유·CPU/futex 패킹 메타데이터 */
    u64 timestamp;     /* [Bytes 16..23] bpf_ktime_get_ns() 단조 나노초 시각 */
    u64 duration_ns;   /* [Bytes 24..31] 구간 지연, sk_rcvbuf dwell_ns, runqlat, 블록 I/O, 함수 실행 시간(ns) */
    u32 pid;           /* [Bytes 32..35] 프로세스 ID (TGID) */
    u32 tid;           /* [Bytes 36..39] 커널 스레드 ID (TID) */
    u32 parent_tid;    /* [Bytes 40..43] 스레드 핸드오프 시 깨워 준 원본 스레드 ID (없으면 0) */
    u32 src_ip;        /* [Bytes 44..47] 출발지 IPv4 (네트워크 바이트 순서) 또는 32비트 XOR 폴딩 IPv6 키(fold_ipv6_addr32; 대칭 워드 충돌 한계 존재) */
    u32 dst_ip;        /* [Bytes 48..51] 목적지 IPv4 (네트워크 바이트 순서) 또는 32비트 XOR 폴딩 IPv6 키 */
    u16 src_port;      /* [Bytes 52..53] 출발지 포트 (호스트 바이트 순서) */
    u16 dst_port;      /* [Bytes 54..55] 목적지 포트 (호스트 바이트 순서) */
    u8  layer_type;    /* [Byte  56]     1..6 (enum kray_layer_e) */
    u8  is_return;     /* [Byte  57]     0: 진입/단발 이벤트, 1: 함수 복귀(Uprobe/Uretprobe) */
    u8  call_depth;    /* [Byte  58]     layer_type==LAYER_USER_FUNC(4)일 때 호출 깊이(0..15), 그 외 OSI 계층 코드 */
    u8  flags;         /* [Byte  59]     비트마스크 (enum kray_flags_e) */
    u32 drop_count;    /* [Bytes 60..63] 누적 링버퍼 오버런 드롭 카운터 스냅샷 */
};
```

### 3.1 사용자 공간 요약 슬롯 분리 (`L5` vs `L7 App Processing Gap`)
- Always-On 커널 내 히스토그램([`progs/kray_always_on.h`](../../progs/kray_always_on.h#L41), [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h#L29-L35))은 `7`계층(`L2_DATALINK`, `L3_IP`, `L4_TRANSPORT`, `L4.5_SOCKET`, `L5_SYSCALL`, `L6_SCHED`, `L7_APP`)을 분리하며, `LAYER_USER_EXIT` (`is_return == 0`, `recv→send` 앱 처리 구간)는 `L7_APP` 슬롯(`6U`)에 기록합니다.
- 사용자 공간 포매터([`daemon/daemon_types.h`](../../daemon/daemon_types.h#L97), [`daemon/daemon_fmt_event.c`](../../daemon/daemon_fmt_event.c#L195))는 슬롯 `8` (`KRAY_STAT_SLOT_APP_GAP`)을 **`L7 (App Processing Gap: recv->send)`** 전용으로 분리해, Uprobe 미부착 시 애플리케이션 처리 지연이 `L5 (Socket sk_rcvbuf Dwell & Copy)`로 오귀속되지 않게 합니다.

---

## 4. 이상 플래그 비트마스크 (`enum kray_flags_e`)

[`enum kray_flags_e`](../../progs/kray_abi.h#L146-L160) (`u8 flags`, Byte 59) 정본 정의:

| Bit | Mask | 상수명 | 의미 | 진단 해석 |
| :-: | :--- | :--- | :--- | :--- |
| `-` | `0x00` | `FLAG_NONE` | 정상 이벤트 | 일반 텔레메트리 진행 |
| `0` | `0x01` | `FLAG_THREAD_HANDOFF` | 스레드 간 핸드오프/포크 | `parent_tid` ➔ `tid` 핸드오프 및 런큐 대기 확인 |
| `1` | `0x02` | `FLAG_STRIPPED_SYMBOL` / `FLAG_TCP_RST` | L7 스트립 심볼 오프셋 또는 L4 TCP RST | 스트립 바이너리 오프셋 역어셈블 또는 연결 강제 초기화 확인 |
| `2` | `0x04` | `FLAG_TCP_RETRANSMIT` | TCP 재전송 (`tcp_retransmit_skb`) | 패킷 유실·혼잡·RTO 만료 확인 |
| `3` | `0x08` | `FLAG_SKB_DROP` | 커널 SKB 드롭 (`kfree_skb`, `reason > 2` 및 정상 종료 `QUEUE_PURGE` 제외) | `event.ip`에 패킹된 `enum skb_drop_reason` 코드 해독 |
| `4` | `0x10` | `FLAG_TCP_SYN` | TCP SYN | 연결 수립 |
| `5` | `0x20` | `FLAG_TCP_ACK` | TCP ACK | 응답 확인 |
| `6` | `0x40` | `FLAG_TCP_PSH` | TCP PSH | 즉시 앱 버퍼 전달 요청 |
| `7` | `0x80` | `FLAG_TCP_FIN` | TCP FIN | 정상 연결 종료 |
