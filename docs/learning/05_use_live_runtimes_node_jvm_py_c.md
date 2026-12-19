# [사용하기 05] 4대 비모의(Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)

> **학습 단계**: **Stage 2 · 사용하기 (2/3장 · 전체 5/9장)** — 모의 서버(`mock_server`)를 단 한 번도 쓰지 않고, Rocky Linux 9.8 가상 머신 **`ebpf-wire-to-code-tracer`** 내부에서 **실제 Node.js `v24` · 실제 자바 가상 머신 (`OpenJDK 25.0.5 LTS`) · 즉석 `gcc` 컴파일 네이티브 C · 실제 Python 3 `http.server`** 4대 런타임을 직접 기동·추적·해석·정리합니다.
>
> **선행 조건**: [[사용하기 04] 실행 환경 구성 · `kray doctor`](04_use_setup_doctor_and_offline.md)에서 `Status: READY` 확인.
> **다음 장**: [[사용하기 06] 100대 랩 전수 검증 · 6단계 자동 게이트 · 7계층 셀프테스트 · SLA 벤치마크](06_use_verify_100_selftest_and_e2e.md)

---

## 실습 1. 실제 Node.js (`v24`) HTTP/1.1 Keep-Alive 분할 쓰기 + Always-On (포트 `18201`)

> **무엇을 확인하는가**: `-b/-s` Uprobe 없이 실제 Node.js 서버(정상 `/fast` + `35ms` 지연 `/slow`, 2회 분할 쓰기)를 추적해 `SKB Drops: 0`, **`[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)`**, 7계층 `log2` 히스토그램 억제를 확인합니다.

### Track B (macOS에서 원격 가상 머신 `ebpf-wire-to-code-tracer` 실행)
```bash
# 1) 실제 Node.js Keep-Alive 서버 기동 + 워밍업 완료 + 커널 준비 시점 연동 curl 예약
python3 scripts/showcase_workload.py start-node --host ebpf-wire-to-code-tracer --port 18201

# 2) Always-On 상시 관측 실행 (10ms 초과 꼬리 지연만 6계층 역추적 방출)
kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4

# 3) 원격 Node.js 서버 프로세스 및 임시 파일 정리
python3 scripts/showcase_workload.py stop-node --host ebpf-wire-to-code-tracer --port 18201
```

### Track A (리눅스 호스트 로컬 직접 실행 — 터미널 2개)
```bash
# [터미널 1] 실제 Node.js 서버 기동
node -e "const http=require('http');http.createServer((req,res)=>{const d=req.url.includes('slow')?35:0;setTimeout(()=>{res.writeHead(200,{'Content-Type':'text/plain','Connection':'keep-alive'});res.write('chunk1-');setTimeout(()=>res.end('chunk2-ok\n'),2);},d);}).listen(18201,'127.0.0.1',()=>console.log('NODE_READY'));"

# [터미널 2] 워밍업 1회 후 Always-On 추적 및 요청 전송
curl -sS http://127.0.0.1:18201/fast >/dev/null
(sleep 1.5; curl -sS --http1.1 http://127.0.0.1:18201/fast http://127.0.0.1:18201/slow >/dev/null) &
sudo kray trace --always-on -p 18201 -m 10000 -d 4
```

### 정상 기대 출력 판정
- 배너: `Interface: none (tracepoint-only; pass -i <dev> for XDP)`.
- 요약표: `SKB Drops: 0 | TCP Retransmits: 0 | RingBuf Drops: 0`, **`[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)`**.
- 하단 히스토그램: `L2_DATALINK`~`L7_APP` 7개 계층과 억제율(`Suppressed: ...%`).

---

## 실습 2. 실제 자바 가상 머신 (`OpenJDK 25.0.5 LTS`) `HttpServer` 스레드 풀 + Always-On (포트 `18204`)

> **무엇을 확인하는가**: 실제 `javac`로 컴파일해 실행한 자바 가상 머신 `com.sun.net.httpserver.HttpServer` (`Executors.newFixedThreadPool(4)`, 정상 `/fast` + `35ms` 지연 `/slow`)에서, **자바 에이전트(`-javaagent`)나 바이트코드 조작 없이** 리눅스 커널 수준에서 스레드 풀 핸드오프(`L6`), 소켓 수신 체류(`L5`), 자바 핸들러 지연(`L7 App Processing Gap`), `SKB Drops: 0`, 7계층 `log2` 히스토그램을 실측합니다.

### Track B (macOS에서 원격 가상 머신 `ebpf-wire-to-code-tracer` 실행)
```bash
# 1) 원격 가상 머신에서 KrayJvmServer.java 컴파일 · OpenJDK 25 기동 · 워밍업 완료
python3 scripts/showcase_workload.py start-jvm --host ebpf-wire-to-code-tracer --port 18204

# 2) Always-On 실커널 추적 (10ms 초과 자바 요청만 6계층 인과 역추적 방출)
kray --host ebpf-wire-to-code-tracer trace --always-on -p 18204 -m 10000 -d 4

# 3) 원격 자바 프로세스 및 /tmp/KrayJvmServer.* 정리
python3 scripts/showcase_workload.py stop-jvm --host ebpf-wire-to-code-tracer --port 18204
```

### 정상 기대 출력 판정
- 인그레스 역추적 홉(`L3:KERNEL_IP` → `L4:KERNEL_TCP` → `L5:SOCKET_RECV`)이 모두 `127.0.0.1:<client> -> 127.0.0.1:18204` 정방향 유지.
- `SKB Drops: 0` 및 **`[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)`** (`~35ms` `/slow` 핸들러 구간 정확 귀속).
- `[KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]`에 `L7_APP`를 포함한 7계층 분포 출력.

> **자바 가상 머신 적용 경계 (`M:N` 보류 명시)**: 본 실습은 1:1 운영체제 스레드(`Executors.newFixedThreadPool`) 기반 자바 가상 머신 서버(Spring Tomcat, Jetty, 전통적 Netty 워커 풀)를 실측합니다. 자바 21+ 가상 스레드(`Virtual Thread`)처럼 동일 운영체제 캐리어 스레드(`TID`) 위에서 사용자 공간 코루틴이 교체되는 **`M:N` 다중화 내부 코루틴 귀속은 명시적 보류(`ADR-02 Proposed`)** 범위입니다.

---

## 실습 3. 즉석 컴파일 네이티브 C 바이너리 `L7` Uprobe `On-CPU` vs `L6 Off-CPU` 분리 (포트 `18202`)

> **무엇을 확인하는가**: `real_app_compute()` 함수가 순수 연산 루프(`~1ms` On-CPU)와 `usleep(14000)`(`~14ms` Off-CPU 수면)을 모두 수행할 때, ELF `.symtab` 자동 해석 Uprobe(`-b -s`)로 **동일한 `req_id` 안에서 `L6 Off-CPU (~14ms)`와 `L7 순수 On-CPU (~0.6~1.5ms)`를 분리**합니다.

```bash
# 1) 원격 가상 머신에 /tmp/kray_vhs_c_app.c 작성·gcc 컴파일·기동 및 curl 예약
python3 scripts/showcase_workload.py start-c --host ebpf-wire-to-code-tracer --port 18202

# 2) 네이티브 L7 Uprobe(-b -s) 부착 및 JSON Lines 파이프 필터링
kray --host ebpf-wire-to-code-tracer trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 \
  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'

# 3) 원격 C 서버 및 /tmp 바이너리 정리
python3 scripts/showcase_workload.py stop-c --host ebpf-wire-to-code-tracer --port 18202
```

### 정상 기대 출력 해석
```json
{"req_id":"0xee626687795a","osi":7,"is_ret":0,"ms":0}
{"req_id":"0xee626687795a","osi":6,"is_ret":0,"ms":13.85}
{"req_id":"0xee626687795a","osi":7,"is_ret":1,"ms":1.3}
```
- `osi: 7, is_ret: 0`: 함수 진입 → `osi: 6, ms: 13.85`: `usleep(14000)` Off-CPU 수면 → `osi: 7, is_ret: 1, ms: 1.3`: 벽시계에서 Off-CPU를 차감한 **순수 On-CPU 연산 시간**.

---

## 실습 4. 실제 Python `http.server` 대상 `kray agent --mode live` 자동 진단 JSON 및 HTML 대시보드 (포트 `18203`)

```bash
# 1) 로컬 산출물 디렉터리 생성 및 원격 Python 3 HTTP 서버 기동
mkdir -p /tmp/kray_live_lab
python3 scripts/showcase_workload.py start-py --host ebpf-wire-to-code-tracer --port 18203

# 2) 실커널 캡처 + 원격 /proc/<pid>/maps 수집 -> 진단 JSON + SVG/HTML 대시보드 생성
KRAY_HOST=ebpf-wire-to-code-tracer kray agent --mode live --port 18203 --iface lo \
  --out /tmp/kray_live_lab/trace \
  --ai-report /tmp/kray_live_lab/ai.json \
  --html-out /tmp/kray_live_lab/dash.html

# 3) 진단 JSON 핵심 필드 확인
jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_live_lab/ai.json

# 4) 정리
python3 scripts/showcase_workload.py stop-py --host ebpf-wire-to-code-tracer --port 18203
rm -rf /tmp/kray_live_lab
```

---

## 실무 4대 런타임 출력 해석표

| `kray` 관측 계층 | 커널 물리 사건 | 자바 가상 머신 (`Spring`/`Tomcat`/`HttpServer`) | Node.js · Python (`FastAPI`/`http.server`) | 네이티브 C / C++ (`.so` 포함) |
| :--- | :--- | :--- | :--- | :--- |
| **`L2 ~ L4`** | NIC 수신 · IP/TCP 드롭·재전송 | 가상 머신 도달 전 병목: `accept-count` 백로그 포화, 넷필터 드롭, 재전송 | `--backlog` 포화, 방화벽 드롭(`NETFILTER_DROP`), TCP 재전송 | NIC 큐 포화, MTU 단편화, 커널 `kfree_skb` 드롭 |
| **`L4.5` 소켓 큐** | `sk_rcvbuf` 체류 (`dwell_ns`) | Stop-the-World 가비지 컬렉션 멈춤, 1:1 워커 스레드 풀 고갈 | 이벤트 루프 내 동기 블로킹 호출로 `read()` 지연 | `accept`/`recv` 스레드 포화 |
| **`L5` 시스콜·메모리·I/O** | 복사 · 페이지 폴트 · 블록 I/O | 대용량 직렬화 페이지 폴트, 동기 `fsync` 로그 파일 스톨 | 대용량 버퍼 페이지 폴트, 동기 디스크 I/O | `mmap` 요구 페이징, 대용량 소켓 복사 비용 |
| **`L6` 스케줄러·락** | `futex` 대기 · `runqlat` · 이주 | 커넥션 풀 대기, `ReentrantLock` 경합, `cgroup v2 cpu.max` 스로틀링 | Python 전역 인터프리터 락(`GIL`) 경합, 워커 풀 핸드오프 지연 | `pthread_mutex` 락 호송(Convoy), 코어 이주 |
| **`L7` 앱 구간 / Uprobe** | `recv→send` 처리 간격 / 네이티브 `On-CPU` | `-b/-s` 미지정 시 `L7 App Processing Gap`, 네이티브 JNI(`.so`)는 `.dynsym` Uprobe 부착 | `-b/-s` 미지정 시 `L7 App Processing Gap`, C 확장(`.so`)은 Uprobe 부착 | `.symtab`/`.dynsym` Uprobe로 `On-CPU` vs `Off-CPU` 정밀 분리 |
