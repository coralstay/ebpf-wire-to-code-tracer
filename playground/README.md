# `playground/` — 1,000시나리오 인터랙티브 eBPF 장난감놀이

> `kray v2.0.4`이 실제 제공하는 **7계층 커널 추적(`L2~L7`), Always-On `log2` 히스토그램, 30종 와이어 프로토콜 비트 해부, CLI 표준·운영 검증**을 **10개 트랙 × 100개 = 총 1,000개 시나리오(`PLAY-0001` ~ `PLAY-1000`)** 로 구성해, 예상 입력·예상 출력·실제 실행 결과를 한 화면에서 직접 눌러보며 학습하는 무의존성 로컬 플레이그라운드입니다.

---

## 1. 바로 실행하기 (웹 UI & 터미널 CLI)

```bash
# ① 무의존성 인터랙티브 로컬 웹 플레이그라운드 실행 (Node.js/빌드 0 · 127.0.0.1:8765)
python3 playground/play.py ui

# ② 브라우저 자동 열기 없이 포트 지정 실행
python3 playground/play.py ui --port 8765 --no-open

# ③ 터미널에서 바로 놀기
python3 playground/play.py stats                  # 10개 트랙 × 100개 현황표
python3 playground/play.py show PLAY-0705         # 특정 시나리오 예상 입력·출력 카드 조회
python3 playground/play.py show random            # 1,000개 중 랜덤 장난감 뽑기
python3 playground/play.py run PLAY-0801          # HTTP/1.1 프로토콜 디섹터 실시간 실행·검증
python3 playground/play.py run PLAY-0705          # Always-On log2 버킷·Tail Exemplar 실행·검증
python3 playground/play.py run PLAY-0001 --host ebpf-wire-to-code-tracer  # 원격 Linux 실커널 라이브 추적
python3 playground/play.py search "futex"         # 1,000개 전체 키워드 검색

# ④ 배치 자동 검증
python3 playground/play.py verify-all --track Proto       # 100/100 프로토콜 디섹터 전수 검증
python3 playground/play.py verify-all --track Always-On   # 100/100 히스토그램·억제 규칙 전수 검증
python3 playground/play.py verify-all --track CLI         # 100/100 CLI·종료코드·브리핑 전수 검증
python3 playground/play.py verify-all --sample 50         # 10개 트랙 균등 50개 빠른 점검
```

---

## 2. 10개 트랙 × 100개 = 1,000 시나리오 구성

| 트랙 | 번호 범위 | 건수 | 로컬(macOS) 실행 방식 | 리눅스 / `--host ebpf-wire-to-code-tracer` | 다루는 핵심 기능 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`L2`** | `PLAY-0001`..`0100` | 100 | `OFFLINE_SIM` (시뮬 파이프라인 + L2 디섹터) | `LIVE_REMOTE_KERNEL` | XDP Native/SKB, Ethernet II, 802.1Q VLAN, QinQ, `netif_receive_skb`, Qdisc 송신 |
| **`L3`** | `PLAY-0101`..`0200` | 100 | `OFFLINE_SIM` (시뮬 파이프라인 + L3 디섹터) | `LIVE_REMOTE_KERNEL` | IPv4/IPv6 헤더, RFC 8200 확장 헤더 언롤링, 단편화, Netfilter, ICMP, ARP |
| **`L4`** | `PLAY-0201`..`0300` | 100 | `OFFLINE_SIM` (시뮬 파이프라인 + L4 디섹터) | `LIVE_REMOTE_KERNEL` | TCP 상태 전이, `kfree_skb(reason)` 드롭 귀속, 재전송, UDP, `AF_UNIX`, `set_autoload` |
| **`L4.5`** | `PLAY-0301`..`0400` | 100 | `OFFLINE_SIM` (시뮬 파이프라인) | `LIVE_REMOTE_KERNEL` | `sk_rcvbuf` 체류(`dwell_ns`), JVM GC/asyncio 정지, `sk_sndbuf` 역압, 소켓 역할 분리 |
| **`L5`** | `PLAY-0401`..`0500` | 100 | `OFFLINE_SIM` (시뮬 파이프라인) | `LIVE_REMOTE_KERNEL` | `epoll_pwait`, `skb_copy_datagram_iter`, `handle_mm_fault`, `blk-mq` `fsync` 디스크 I/O |
| **`L6`** | `PLAY-0501`..`0600` | 100 | `OFFLINE_SIM` (시뮬 파이프라인) | `LIVE_REMOTE_KERNEL` | `futex` 경합(GIL/Lock), 64슬롯 락프리 핸드오프, `runqlat`, 코어 이주, `cgroup v2` |
| **`L7`** | `PLAY-0601`..`0700` | 100 | `OFFLINE_SIM` (시뮬 파이프라인) | `LIVE_REMOTE_KERNEL` | `.symtab`/`.dynsym` 자동 해석, 16단계 Shadow Stack, `On/Off-CPU` 분리, `ARM64 .eh_frame` |
| **`Always-On`** | `PLAY-0701`..`0800` | 100 | `OFFLINE_SIM` (커널 `log2` 수식+파이프라인) | `LIVE_REMOTE_KERNEL` | 32버킷 `log2(µs)`, 정상 요청 100% 억제 (`0 B`; 통제 `250+5` `95.49%`), Tail Exemplar, `DROP`/`RETRANS`/`RST` 강제 통과 |
| **`Proto`** | `PLAY-0801`..`0900` | 100 | **`LIVE_PROTO` (100% 실제 즉시 실행)** | **`LIVE_PROTO`** | 등록된 30종 전체 프로토콜 표준 해부·Hex덤프·4B 절단 방어·자동 탐지(`detect_protocol`) |
| **`CLI`** | `PLAY-0901`..`1000` | 100 | **`LIVE_CLI` (100% 실제 즉시 실행)** | **`LIVE_CLI`** | `kray`/`krayctl` 도움말·`doctor`·자동완성·BSD 종료코드(`0/2/64`)·`ref/`·`prompts/`·실전 60랩 |

---

## 3. 보안 · 출력 무결성 불변식

- **명령 주입 0건**: 웹 UI `POST /api/run`은 `PLAY-0001..1000` 카탈로그 ID 화이트리스트와 `^[A-Za-z0-9._-]+$` 호스트 별칭만 허용하며 임의 셸 문자열을 실행하지 않습니다(`subprocess.run(..., shell=False)`).
- **루프백 전용 + CSRF 방어**: `127.0.0.1`에만 바인딩하며 프로세스별 192비트 난수 `X-Kray-Play-Token` 헤더와 보안 응답 헤더(`X-Frame-Options: DENY`, `Content-Security-Policy`)를 강제합니다.
- **시뮬레이션과 실커널 구분 명시**: macOS 로컬 실행 시 `L2~L7` 트랙은 반드시 `OFFLINE_SIM` 배지로 표시되며, 원격 리눅스 커널 실행 시에만 `LIVE_REMOTE_KERNEL` 배지를 표시합니다.
