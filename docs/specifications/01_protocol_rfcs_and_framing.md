# IETF 프로토콜 RFC 및 와이어 프레이밍 규격 (이론적 토대 및 `kray` 적용 경계)

> **문서 경계 (`v2.0.4` 정본 기준)**:
> - **일반 프로토콜 원리**: RFC 9293 (TCP), RFC 9112 (HTTP/1.1), RFC 9113 (HTTP/2), RFC 8446 (TLS 1.3), RFC 9000 (QUIC)의 프레이밍·생명주기 원리.
> - **`kray v2.0.4` 실제 구현 범위**:
>   - **커널 eBPF 데이터 평면 (`progs/`)**: L2~L4 (`TCP` 상태 전이·재전송·`kfree_skb` 드롭 사유, `UDP`, `ICMP`, `ARP`, `AF_UNIX`), L4.5/L5 소켓 큐(`sk_rcvbuf`/`sk_sndbuf`), L6 스케줄러, L7 네이티브 `Uprobe`.
>   - **오프라인 프로토콜 해부기 (`kray proto`, [`kray/proto/catalog.py`](../../kray/proto/catalog.py))**: `22`종 핵심(`30`종 전체 카탈로그) 와이어 프레임 바이트 해부(`HTTP/1.1`, `HTTP/2 + gRPC`, `TLS 1.2/1.3`, `WebSocket`, `DNS`, `Redis`, `MySQL`, `PostgreSQL`, `Kafka`, `MQTT` 등).
> - **의도적 비목표 (`ADR-01`, [04_adr_track_c_always_on_roadmap_and_boundaries.md](04_adr_track_c_always_on_roadmap_and_boundaries.md))**: 커널 eBPF 내부에서의 HTTP/2 단일 소켓 `Stream ID` 다중화 분리, `QUIC` 커널 파싱, `libssl.so` TLS 평문 복호화 Uprobe는 현 단계 커널 구현 범위에서 명시적으로 제외합니다.

---

## 1. 개요 및 아키텍처 역할

IANA 포트·프로토콜 번호는 정적 상수 식별자(예: TCP 포트 `80`, 프로토콜 번호 `6`)일 뿐이며, 연결 상태 전이·바이트 스트림 경계·다중화 동작을 알려주지 않습니다. 네트워크 관측 도구는 아래 두 계층의 프로토콜 계약을 구분해 해석해야 합니다.

```text
+-------------------------------------------------------------------------+
| L7 응용 계층 프레이밍 (HTTP/1.1 RFC 9112 · HTTP/2 RFC 9113 · TLS 1.3)   |
|   -> kray 오프라인 해부기(kray proto)가 와이어 바이트 단위로 해석       |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
| L4 전송 계층 상태 머신 (TCP RFC 9293 · UDP RFC 768 · AF_UNIX)           |
|   -> kray 커널 eBPF(progs/tracer_l4_tcp.bpf.c)가 실시간 실측            |
+-------------------------------------------------------------------------+
```

---

## 2. 핵심 RFC 규격 및 `kray v2.0.4` 구현 매트릭스

| RFC | 프로토콜 | 핵심 동작 원리 | `kray v2.0.4` 실제 구현 상태 |
| :--- | :--- | :--- | :--- |
| **RFC 9293** (구 RFC 793) | TCP | 3-Way Handshake, 4-Way 종료, 혼잡·수신 윈도우, 재전송, 옵션(MSS·WScale·SACK) | **커널 실측 + 오프라인 해부**: `inet_sock_set_state`, `tcp_v4_rcv`/`tcp_v6_rcv`, `tcp_sendmsg`, `tcp_retransmit_skb`, `kfree_skb` |
| **RFC 9112** (구 RFC 7230) | HTTP/1.1 | `CRLF` 구분, `Content-Length` / `Transfer-Encoding: chunked`, Keep-Alive 연결 재사용 | **커널 Keep-Alive 순차 요청 단위 추적 + 오프라인 해부**: `consume_tcp_recvmsg_ingress`가 Keep-Alive 다음 요청 경계 처리(라이브 `kray-daemon`은 커널에서 L7 페이로드를 복호화하지 않고 포트 `80`/`8080`만 휴리스틱 `HTTP` 표기); 프레임 바이트 해부는 `kray proto inspect http1` |
| **RFC 9113** (구 RFC 7540) | HTTP/2 | 9바이트 이진 헤더(Length·Type·Flags·Stream ID), HPACK, 단일 TCP 다중 스트림 | **오프라인 해부만 구현 (`kray proto inspect http2`)**: 커널 eBPF의 단일 소켓 다중 `Stream ID` 분리는 `ADR-01` 의도적 비목표 |
| **RFC 8446** | TLS 1.3 | 레코드 계층(`0x16` Handshake / `0x17` AppData), ClientHello SNI/ALPN | **오프라인 해부만 구현 (`kray proto inspect tls`)**: `libssl.so` 평문 복호화 Uprobe는 자동 부착하지 않음(사용자가 `-b libssl.so -s SSL_write`로 수동 함수 지연만 계측 가능) |
| **RFC 9000 / 9001** | QUIC | UDP 기반 Connection ID 다중화 | **이론 참고 전용**: 현재 `kray` 커널·오프라인 해부기 구현 범위 밖 |

---

## 3. 프로토콜 상태 머신 핵심 불변식

### 3.1 TCP 연결 생명주기 vs 응용 트랜잭션 분리 (RFC 9293)

```text
  CLOSED --(SYN)--> SYN_SENT / SYN_RECV --(ACK)--> ESTABLISHED --(FIN/RST)--> FIN_WAIT / CLOSE
                         [연결 생명주기]            [데이터 전송]                 [연결 종료]
```

- **불변식**: `SYN`, `ESTABLISHED`, `FIN_WAIT`, `TIME_WAIT` 같은 TCP 상태 전이는 **연결 생명주기**에 속하며, 응용 요청 건수나 L7 처리 시간으로 오인하지 않습니다.
- 정상 TCP 연결 종료 시 커널이 수신 큐 잔여 패킷을 비우며 호출하는 `SKB_DROP_REASON_QUEUE_PURGE`는 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L265-L281)에서 CO-RE enum 조회로 제외하여 정상 종료가 패킷 드롭으로 오집계되지 않게 합니다.

### 3.2 HTTP/1.1 Keep-Alive 분할 쓰기(Split-Write) 처리 (RFC 9112)
- 단일 TCP 4-튜플 연결에서 여러 순차 HTTP 요청이 재사용되며, 서버(Node.js·Nginx 등)는 응답 헤더와 본문을 `tcp_sendmsg` 2회 이상으로 나누어 보냅니다.
- `kray`는 첫 번째 `tcp_sendmsg` 직후 `req_exemplar_map[req_id]`를 조기 삭제하지 않고, 다음 인바운드 요청이 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13-L71)에 도착할 때 이전 요청 엔트리를 정리합니다.

### 3.3 HTTP/2 이진 다중화 경계 (RFC 9113)
- HTTP/2는 단일 TCP 소켓 위에서 수십 개 스트림이 31비트 `Stream ID`로 인터리빙됩니다.
- 현행 `kray` 커널 맵 [`sock_req_map`](../../progs/kray_maps.h#L32)은 `1 struct sock * ➔ 1 active req_id` 모델이므로, 단일 소켓 다중 스트림 인터리빙 환경에서는 요청별 분리 추적을 주장하지 않고 명시적 한계로 기록합니다.

---

## 4. `v2.0.4` 검증 체크포인트

- [x] TCP `SYN`/`FIN` 상태 전이가 연결 생명주기(`inet_sock_set_state`)로 분리되며 정상 종료 `QUEUE_PURGE`가 `SKB Drops`를 오염시키지 않는가?
- [x] HTTP/1.1 Keep-Alive 순차 요청 및 분할 쓰기가 `req_id` 반전·백필 유실 없이 유지되는가? (`scripts/verify_real_usage_e2e.py` Gate 2 통과)
- [x] 오프라인 `kray proto inspect http1` / `http2` / `tls`가 RFC 9112 / 9113 / 8446 와이어 바이트를 정확히 해부하는가? (`kray proto test` 22/22 통과)
- [ ] *(의도적 비목표 — `ADR-01`)* 커널 eBPF 내부 HTTP/2 `Stream ID` 다중화 분리 및 TLS 평문 복호화 페이로드 추적
