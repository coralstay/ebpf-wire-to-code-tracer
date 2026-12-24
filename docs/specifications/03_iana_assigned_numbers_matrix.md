# IANA 할당 번호 및 프로토콜 상수 매트릭스 (`kray` 구현 매핑)

> **문서 경계 (`v2.0.4` 정본 기준)**:
> - **일반 원리**: IANA IP 프로토콜 번호 및 서비스 포트 레지스트리(RFC 6335)는 헤더 라벨링과 기본 힌트에만 사용하며, 페이로드 프레이밍 검증을 대체하지 않습니다.
> - **`kray v2.0.4` 실제 구현**: 커널에서는 `runtime_config_map`의 동적 `target_port`(`0` = 전체 포트) 필터를 사용하고(`BPF_MAP_TYPE_PROG_ARRAY` tail-call 미사용), 포트-프로토콜 기본 매핑과 22종 핵심(30종 카탈로그) 페이로드 해부는 사용자 공간 단일 정본 레지스트리 [`kray/proto/catalog.py`](../../kray/proto/catalog.py)와 매직 바이트 감지기 [`kray/proto/detector.py`](../../kray/proto/detector.py)가 담당합니다.

---

## 1. IANA 상수 계층과 고정 포트 가정의 함정

```text
[Ethernet Header] -> EtherType (0x0800=IPv4, 0x86DD=IPv6, 0x0806=ARP, 0x8100/0x88A8=VLAN)
       |
       v
[IP Header]       -> Protocol  (1=ICMP, 6=TCP, 17=UDP, 58=ICMPv6)
       |
       v
[TCP/UDP Header]  -> Port Hint (80=HTTP, 443=TLS, 3306=MySQL, 5432=PostgreSQL, 6379=Redis)
```

> **주의**: 포트 `8080`이나 `80`이라고 해서 항상 HTTP/1.1 평문은 아닙니다(HTTP/2, gRPC, WebSocket, 커스텀 이진 프로토콜 공존). 오프라인 [`kray/proto/detector.py`](../../kray/proto/detector.py)는 포트 힌트보다 실제 페이로드 매직 바이트(`PRI * HTTP/2.0`, TLS Record `0x16 0x03`, RESP `+`/`*`/`$` 등)를 우선 판별합니다. 반면 라이브 커널 `kray-daemon`([`daemon/daemon_fmt_labels.h`](../../daemon/daemon_fmt_labels.h#L181))은 커널에서 L7 페이로드를 복호화하지 않으므로 포트 `80`/`8080`만 휴리스틱 `HTTP`로 표기합니다.

---

## 2. L3/L4 핵심 프로토콜 번호와 `kray` 커널 처리

| 번호 | 프로토콜 | RFC | `kray` 커널 모듈 (`progs/`) |
| :-: | :--- | :--- | :--- |
| `1` | ICMP | RFC 792 | [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) (`kprobe/icmp_rcv`) |
| `6` | TCP | RFC 9293 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) + [`tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) |
| `17` | UDP | RFC 768 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) (`udp_rcv`/`udpv6_rcv`/`udp_sendmsg`/`udpv6_sendmsg`) + [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) (`udp_recvmsg`/`udpv6_recvmsg`) |
| `58` | ICMPv6 | RFC 4443 | ABI·포매터 정의([`progs/kray_abi.h`](../../progs/kray_abi.h#L110), [`daemon/daemon_fmt_labels.h`](../../daemon/daemon_fmt_labels.h#L174)); `kprobe__ipv6_rcv`는 현재 TCP/UDP만 통과시키며 별도 `icmpv6_rcv` 커널 훅은 미부착 |
| `-` | ARP (`0x0806`) / AF_UNIX | RFC 826 / `unix(7)` | `kprobe/arp_rcv` (`L3`), `unix_stream_recvmsg`/`sendmsg` (`L4`) |

---

## 3. 사용자 공간 단일 정본 포트 레지스트리 (`kray proto ports`)

- 전체 포트 매핑과 `22`종 핵심 / `30`종 전체 카탈로그 정의는 [`_PROTOCOL_SPECS`](../../kray/proto/catalog.py#L114) 한 곳에서만 관리합니다.
- 터미널에서 즉시 확인: `kray proto ports` 또는 `kray proto list --json`.
- 커널 추적 시 비표준 포트(예: `18080`, `3000`, `16379`)는 `-p <포트>` 또는 `-p 0`(전체 포트)으로 커널 재컴파일 없이 `runtime_config_map`을 통해 동적 지정합니다.
