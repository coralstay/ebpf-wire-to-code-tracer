# IANA Assigned Numbers & Protocol Constants Matrix

> **Target Domain**: Header Constant Resolution & Port Numbers  
> **Source Standards**: IANA Service Name and Transport Protocol Port Number Registry, IANA IP Protocol Numbers  

---

## 1. Scope & Inherent Limitations of IANA Registries

IANA numbers provide **static constant definitions**. They are used exclusively in Layer 2, Layer 3, and Layer 4 header decoders to populate string labels and guide dissector routing:

```
[Ethernet Header] -> EtherType (IANA: 0x0800=IPv4, 0x86DD=IPv6)
       |
       v
[IP Header]       -> Protocol (IANA: 6=TCP, 17=UDP, 1=ICMP)
       |
       v
[TCP/UDP Header]  -> Port (IANA: 80=HTTP, 443=HTTPS, 3306=MySQL, 6379=Redis)
```

> [!WARNING]
> **Common Fallacy**: "If port is 8080 or 80, the payload is guaranteed to be HTTP/1.1."  
> Modern systems frequently run gRPC (HTTP/2), WebSockets, or custom binary framing over ports 80 and 8080. Tracers must perform payload inspection / framing validation rather than relying solely on IANA port mappings.

---

## 2. Core Protocol Number Registry (Layer 3/4)

| Value (Dec) | Keyword | Protocol Name | RFC Reference | eBPF Handling |
| :--- | :--- | :--- | :--- | :--- |
| `1` | ICMP | Internet Control Message Protocol | RFC 792 | Echo request/reply, unreachable type/code parsing |
| `6` | TCP | Transmission Control Protocol | RFC 9293 | Full state machine & sequence tracking |
| `17` | UDP | User Datagram Protocol | RFC 768 | Length check, DNS/QUIC payload dispatch |
| `58` | ICMPv6 | ICMP for IPv6 | RFC 4443 | Neighbor Discovery, Echo |
| `132` | SCTP | Stream Control Transmission Protocol | RFC 4960 | Multi-streaming transport |

---

## 3. Standard Well-Known & Registered Ports (Layer 7 Dispatch)

| Port (TCP/UDP) | Keyword | Application Protocol | Dissector Logic |
| :--- | :--- | :--- | :--- |
| `53` | DNS | Domain Name System (RFC 1035) | Extract query type, domain name, response code |
| `80` | HTTP | Hypertext Transfer Protocol | Scan for `GET`, `POST`, `HTTP/1.1`, headers |
| `443` | HTTPS | HTTP over TLS | TLS Record parser (SNI extraction) + Uprobe fallback |
| `3306` | MySQL | MySQL Database Protocol | Packet length + sequence ID + command byte (`COM_QUERY`) |
| `5432` | PostgreSQL | PostgreSQL Frontend/Backend | Startup message, query type (`'Q'`), ready for query |
| `6379` | REDIS | REdis Serialization Protocol (RESP) | Simple strings (`+`), Errors (`-`), Integers (`:`), Bulk (`$`) |
| `8080` / `8443` | HTTP-Alt | Alternate Web / Microservices | Same as port 80/443 |
| `9090` | Prometheus | Metrics Scrape Endpoint | HTTP text/plain metrics exposition parser |

---

## 4. eBPF Integration Guideline
* **Use Fast BPF Map Lookup**: Store port-to-dissector function pointers in a `BPF_MAP_TYPE_PROG_ARRAY` for tail-calls.
* **Never Hardcode Fixed Structs**: Dynamic application traffic often overrides IANA defaults (e.g. Redis on 16379, HTTP on 3000). Support dynamic port configuration via user daemon configuration maps.
