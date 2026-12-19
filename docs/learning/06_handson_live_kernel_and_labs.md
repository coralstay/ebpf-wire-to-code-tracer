# [따라치기 06] 비모의(Non-Mock) 실커널 3대 추적 실습, 자동 E2E 게이트 및 100대 랩

> **파트 구분**: **Part 2 · 따라치기 실습 (2/2장 · 실습 완결)** — 모의 서버(`mock_server`) 없이 **실제 Node.js · 즉석 컴파일한 C 바이너리 · 실제 Python 서버**를 직접 띄우고 호출해 커널 지연을 실측한 뒤 깨끗하게 정리합니다.
>
> **선행 조건**: [[따라치기 05] 환경 준비 · `kray doctor`](05_handson_setup_doctor_and_offline.md)에서 `Status: READY`를 확인한 상태.
> **전체 목차**: [문서 허브 (`docs/README.md`)](../README.md)

---

## 실습 1. 실제 Node.js Keep-Alive 분할 쓰기 + Always-On 히스토그램 (포트 `18201`)

> **무엇을 확인하는가**: `-b/-s` Uprobe 없이 실제 Node.js `HTTP/1.1` 서버(정상 `/fast` + `35ms` 지연 `/slow`)를 추적했을 때,
> 1) 정상 TCP 종료에서 `SKB Drops: 0`이 유지되고,
> 2) 느린 앱 처리 시간이 `L5`가 아닌 **`L7 (App Processing Gap: recv->send)`** 으로 정확히 분리되며,
> 3) Always-On 7계층 `log2` 히스토그램이 정상 이벤트를 억제하고 꼬리 지연만 역추적 방출하는지 직접 눈으로 확인합니다.

### Track B (macOS에서 원격 `ebpf-vm` 1회 실행 — 복사해 그대로 실행)
*(저장소 루트에서 실행합니다. [`scripts/showcase_workload.py`](../../scripts/showcase_workload.py)가 실제 Node.js 서버를 띄우고 `kray-daemon` 준비 완료 시점에 맞춰 실제 `curl` Keep-Alive 요청을 보냅니다.)*
```bash
# 1) 실제 Node.js Keep-Alive 분할 쓰기 서버 기동 및 커널 준비 연동 curl 예약
python3 scripts/showcase_workload.py start-node --host ebpf-vm --port 18201

# 2) Always-On 상시 관측 실행 (10ms 초과 꼬리 지연만 역추적 방출)
kray --host ebpf-vm trace --always-on -p 18201 -m 10000 -d 4

# 3) 실습 종료 후 원격 Node.js 서버 및 임시 파일 정리
python3 scripts/showcase_workload.py stop-node --host ebpf-vm --port 18201
```

### Track A (리눅스 호스트 로컬 직접 실행 — 터미널 2개 사용)
```bash
# [터미널 1] 실제 Node.js HTTP/1.1 Keep-Alive 분할 쓰기 서버 실행
node -e "
const http = require('http');
http.createServer((req, res) => {
  const delay = req.url.includes('slow') ? 35 : 0;
  setTimeout(() => {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'keep-alive' });
    res.write('chunk1-');
    setTimeout(() => res.end('chunk2-ok\n'), 2);
  }, delay);
}).listen(18201, '127.0.0.1', () => console.log('NODE_READY 18201'));
"
```
```bash
# [터미널 2] Always-On 추적 시작 후 1.5초 뒤 실제 Keep-Alive 요청 전송
(sleep 1.5; curl -sS --http1.1 http://127.0.0.1:18201/fast http://127.0.0.1:18201/slow >/dev/null) &
sudo kray trace --always-on -p 18201 -m 10000 -d 4
# 종료 후 [터미널 1]에서 Ctrl-C로 Node.js 서버 종료
```

### 정상 기대 출력 및 해석
- 배너에 `Interface: none (tracepoint-only; pass -i <dev> for XDP)`가 표시됩니다(`-i` 미지정 기본 동작).
- 요약표에 `SKB Drops: 0 | TCP Retransmits: 0 | RingBuf Drops: 0`이 출력됩니다.
- 요약표에 `L5 (Socket sk_rcvbuf Dwell & Copy)`와 **`L7 (App Processing Gap: recv->send)`** 이 분리되어 표시되며, 하단 `[KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]`에 `L2_DATALINK`~`L7_APP` 7개 계층과 억제율(`Suppressed: ...%`)이 출력됩니다.

---

## 실습 2. 즉석 컴파일 C 바이너리 `L7` Uprobe `On-CPU` vs `L6 Off-CPU` 분리 (포트 `18202`)

> **무엇을 확인하는가**: `real_app_compute()` 함수가 내부에서 CPU 루프(`~1ms` On-CPU)와 `usleep(14000)`(`~14ms` Off-CPU 수면)을 모두 실행할 때, `kray`가 ELF `.symtab`에서 함수 오프셋을 자동 해석해 **동일한 `req_id`로 `L6 Off-CPU (~14ms)`와 `L7 순수 On-CPU (~0.6~1.5ms)`를 분리**해 내는지 JSON Lines(`-j`)로 확인합니다.

### Track B (macOS에서 원격 `ebpf-vm` 실행 — 복사해 그대로 실행)
```bash
# 1) 원격 ebpf-vm에 /tmp/kray_vhs_c_app.c 작성·컴파일·서버 기동 및 curl 예약
python3 scripts/showcase_workload.py start-c --host ebpf-vm --port 18202

# 2) 네이티브 L7 Uprobe(-b -s) 부착 및 JSONL 파이프 필터링
kray --host ebpf-vm trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 \
  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'

# 3) 원격 C 서버 프로세스 및 /tmp 바이너리 정리
python3 scripts/showcase_workload.py stop-c --host ebpf-vm --port 18202
```

### 정상 기대 출력 및 해석
```json
{"req_id":"0xee626687795a","osi":7,"is_ret":0,"ms":0}
{"req_id":"0xee626687795a","osi":6,"is_ret":0,"ms":13.85}
{"req_id":"0xee626687795a","osi":7,"is_ret":1,"ms":1.3}
```
- **같은 `req_id` (`0xee626687795a`)** 안에서:
  - `osi: 7, is_ret: 0`: `real_app_compute()` 진입.
  - `osi: 6, ms: 13.85`: `usleep(14000)`으로 인한 스케줄러 수면(`Off-CPU`).
  - `osi: 7, is_ret: 1, ms: 1.3`: 전체 벽시계 시간(`~15ms`)에서 `Off-CPU`를 차감한 **순수 `On-CPU` ALU 연산 시간**.

---

## 실습 3. 실제 Python HTTP 서버 대상 `kray agent --mode live` 자동 진단 및 대시보드 (포트 `18203`)

> **무엇을 확인하는가**: `kray agent --mode live`가 실커널 텔레메트리와 원격 `/proc/<pid>/maps`를 수집해 7계층 병목 진단 JSON(`ai.json`)과 SVG 계층 필터가 내장된 HTML 대시보드(`dash.html`)를 생성하는지 확인합니다.

### Track B (macOS에서 원격 `ebpf-vm` 실행 — 복사해 그대로 실행)
```bash
# 1) 산출물 폴더 생성 및 실제 Python HTTP 서버 기동
mkdir -p /tmp/kray_live_lab
python3 scripts/showcase_workload.py start-py --host ebpf-vm --port 18203

# 2) 실커널 캡처 -> 진단 JSON + HTML 대시보드 생성
KRAY_HOST=ebpf-vm kray agent --mode live --port 18203 --iface lo \
  --out /tmp/kray_live_lab/trace \
  --ai-report /tmp/kray_live_lab/ai.json \
  --html-out /tmp/kray_live_lab/dash.html

# 3) 생성된 기계 판독용 병목 진단 JSON 핵심 필드 확인
jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_live_lab/ai.json

# 4) 정리 (대시보드 /tmp/kray_live_lab/dash.html 을 브라우저로 열어본 뒤 삭제)
python3 scripts/showcase_workload.py stop-py --host ebpf-vm --port 18203
rm -rf /tmp/kray_live_lab
```

- **정상 기대 출력**: `total_rtt_ms > 0`, `drop_count: 0`, `hops >= 4`, `bottleneck.primary_suspect` 및 `root_cause`가 채워진 JSON이 출력되고 `/tmp/kray_live_lab/dash.html`이 생성됩니다.

---

## 실습 4. 5단계 비모의(Non-Mock) 실사용 자동 E2E 게이트 한 번에 돌리기

위 실습 1~3과 CLI 계약·커널 잔류 누수 `0`건 점검까지 한 번에 자동 검증하려면 [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py)를 실행합니다.

```bash
python3 scripts/verify_real_usage_e2e.py --host ebpf-vm
```
- **정상 기대 출력**: 5개 게이트(`doctor`, `node_keepalive_splitwrite`, `python_http_agent_live`, `native_c_uprobe`, `cli_contract_and_zero_leaks`) 전부 `passed: true` 및 종료 코드 `0`.

---

## 실습 5. 100대 실무 검증 랩(`kray verify`) · 네이티브 C 셀프테스트 · 프레임워크 해석표

### 100대 검증 랩 & 7계층 C 셀프테스트 명령
```bash
# 100대 실무 핸즈온 랩 목록 조회 (오프라인)
kray verify list
kray verify incidents
kray verify 1                  # 랩 #1 (L4.5 sk_rcvbuf 체류 가설) 브리핑 조회

# 원격 VM 라이브 커널 시나리오 검증 (1..100)
kray verify 11 --live

# 대상 리눅스 커널의 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트
ssh ebpf-vm 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'

# 커널에 로드된 BPF 프로그램·맵 직접 관찰 (eBPF 심화 학습용)
ssh ebpf-vm 'sudo bpftool prog show | head -n 20'
ssh ebpf-vm 'sudo bpftool map show | head -n 20'
```

### Java Spring · Python FastAPI · Node.js 실무 출력 해석표

| `kray` 관측 계층 | 커널 물리 사건 | Java Spring (`Tomcat`/`Netty`) | Python FastAPI · Node.js |
| :--- | :--- | :--- | :--- |
| **`L2 ~ L4`** | NIC 수신 · IP/TCP 드롭·재전송 | JVM 도달 전 병목: `accept-count` 백로그 포화, 넷필터 드롭, MTU 단편화 | `--backlog` 포화, 방화벽 드롭(`NETFILTER_DROP`), TCP 재전송 |
| **`L4.5` 소켓 큐** | `sk_rcvbuf` 체류 (`dwell_ns`) | JVM Stop-the-World 가비지 컬렉션 멈춤, 워커 스레드 풀 고갈 | 이벤트 루프 내 동기 블로킹 호출로 `read()` 지연 |
| **`L5` 시스콜·메모리·I/O** | 복사 · 페이지 폴트 · 블록 I/O | 대용량 직렬화 페이지 폴트, 동기 `fsync` 로그 파일 스톨 | 대용량 버퍼 페이지 폴트, 동기 디스크 I/O |
| **`L6` 스케줄러·락** | `futex` 대기 · `runqlat` · 이주 | 커넥션 풀 대기, `ReentrantLock` 경합, `cgroup v2 cpu.max` 스로틀링 | Python 전역 인터프리터 락(`GIL`) 경합, 워커 풀 핸드오프 지연 |
| **`L7` 앱 구간 / Uprobe** | `recv→send` 처리 간격 / 네이티브 `On-CPU` | JNI/네이티브(`.so`) 연산 또는 `-b/-s` 미지정 시 `L7 App Processing Gap` | C 확장(`.so`) 연산 분리 또는 순수 애플리케이션 로직 지연 확인 |
