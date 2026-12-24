# [사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기

> 학습 단계: Stage 2 · 사용하기 (2/3장 · 전체 5/9장) — 미리 만든 모의 서버에 기대지 않고 Node.js · OpenJDK 25 · 네이티브 C · Python 미니 서버를 직접 띄워 패킷을 흘려보낸 뒤, L2~L7 지연 숫자와 -P/--packets 입출력 패킷 디스플레이를 한 줄씩 실측·해석합니다.

**이전 장**: [[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부](04_use_setup_doctor_and_offline.md) · **다음 장**: [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md)

---

## 1. 비모의 미니 서버 실습의 목적과 1:1 및 `M:N` 1단계 경계

추적기가 출력하는 숫자가 꾸며낸 값이 아니라 실제 커널 측정치인지 확인하는 가장 확실한 방법은 내부 지연을 정확히 아는 미니 서버(예: `35 ms` 수면)를 직접 띄워 패킷을 보내는 것입니다. 패킷이 `L2` 입구로 들어가 소켓 수신 버퍼(`L4.5`)를 거쳐 서버의 수면 구간(`L7`)을 지나 응답 송신(`Egress`)으로 돌아올 때 각 구간 수치가 주입한 지연과 일치하는지 즉시 대조할 수 있습니다. 아래 2~6절은 1:1 운영체제 스레드·순차 요청 기준이며, 7절에서는 `ADR-02 Phase 1`으로 구현한 `M:N` `Python asyncio` 동시 요청(`L2–L5` 교차 오염 `0`건 · `MULTIPLEXED_TID`)과 꼬리 사용자 스택까지 실측합니다.

---

## 2. 패킷 입구부터 응답까지 — Node.js 순차 Keep-Alive와 `L7 앱 처리 구간`

첫 번째 실습에서는 Keep-Alive 연결 위에서 빠른 응답(`/fast`)과 `35 ms` 분할 쓰기 응답(`/slow`)을 순차 전송하는 Node.js 미니 서버를 띄워 상시 관측 모드(`--always-on -m 10000`)의 동작을 확인합니다. `/fast` 3건은 `10 ms` 임계치 미만이므로 커널 `log2` 히스토그램에만 집계되고 링버퍼에 올라오지 않으며, `/slow` 2건만 앞선 `L3~L5` 홉이 역추적 방출되면서 `L7 (App Processing Gap: recv->send)`가 약 `35~38 ms`로 판정됩니다. 출력 하단에서 정상 연결 종료가 `SKB Drops: 0`으로 유지되는지와 커널 억제율 대비 역추적 포함 방출 건수 차이를 함께 확인합니다.

```bash
# 터미널 1: Node.js 순차 Keep-Alive 서버 실행
node -e "
const http = require('http');
const srv = http.createServer((req, res) => {
  res.writeHead(200, {'Content-Type': 'text/plain', 'Connection': 'keep-alive'});
  if (req.url.includes('slow')) {
    res.write('chunk1-');
    setTimeout(() => res.end('chunk2\n'), 35);
  } else { res.end('fast\n'); }
});
srv.listen(18201, '127.0.0.1', () => console.log('node ready on 18201'));
"
# 터미널 2: Always-On 추적 / 터미널 3: 빠른 3회 + 느린 2회 요청
kray trace --always-on -p 18201 -m 10000 -d 6
curl -s http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast \
        http://127.0.0.1:18201/slow http://127.0.0.1:18201/slow >/dev/null
```

---

## 3. 스레드 풀 경계 추적 — OpenJDK 25 플랫폼 스레드 서버의 무계측 계측

두 번째 실습은 자바 가상 머신(`OpenJDK 25`)의 고정 크기 플랫폼 스레드 풀(`Executors.newFixedThreadPool(4)`)을 사용해 `-javaagent`나 바이트코드 수정 없이 커널 레벨에서 지연을 분리하는 과정을 확인합니다. 요청 패킷이 커널 소켓 버퍼에 도착한 뒤 워커 스레드가 꺼내기까지의 소켓 체류(`L5:SOCKET_RECV`)와, 워커 스레드가 `Thread.sleep(35)`을 수행한 뒤 응답을 쓰기까지의 `L7 앱 처리 구간`이 같은 `req_id` 아래에서 분리 집계됩니다. 바이트코드 런타임 내부 함수를 직접 Uprobe하지 못하더라도 커널 소켓 경계만으로 네트워크·버퍼·앱 처리 중 어느 구간이 병목인지 판별할 수 있습니다.

```bash
cat <<'EOF' > /tmp/KrayDemoJvm.java
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
public class KrayDemoJvm {
    public static void main(String[] args) throws Exception {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 18204), 32);
        srv.createContext("/", ex -> {
            if (ex.getRequestURI().getPath().contains("slow")) {
                try { Thread.sleep(35); } catch (InterruptedException ignored) {}
            }
            byte[] body = "jvm-ok\n".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(body); }
        });
        srv.setExecutor(Executors.newFixedThreadPool(4));
        srv.start();
    }
}
EOF
javac /tmp/KrayDemoJvm.java && java -cp /tmp KrayDemoJvm
# 다른 터미널: kray trace --always-on -p 18204 -m 10000 -d 6 && curl -s http://127.0.0.1:18204/fast http://127.0.0.1:18204/slow >/dev/null
```

---

## 4. 함수 내부 진입 — 네이티브 C 서버와 `L7 Uprobe`의 `On-CPU`/`Off-CPU` 분리

세 번째 실습에서는 즉석 컴파일한 네이티브 C 서버의 `real_app_compute` 함수에 `-b /tmp/kray_demo_c -s real_app_compute`로 `L7 Uprobe`를 부착해 함수 실행 시간을 중앙 처리 장치 점유(`On-CPU`)와 비실행 대기(`Off-CPU`)로 쪼개 봅니다. 함수 안에서 `usleep(12000)`으로 `12 ms` 수면한 뒤 정수 연산 루프를 돌리면, `L6` `sched_switch` 훅이 누적 `Off-CPU`를 기록하고 `L7` 복귀 훅이 전체 경과 시간에서 수면 시간을 뺀 순수 연산 시간을 계산합니다. JSON Lines 출력에서 같은 `req_id` 아래 `osi: 6`(`12~15 ms`)과 `osi: 7, is_ret: 1`(`1 ms` 미만)이 분리되어 찍히는 것을 직접 확인할 수 있습니다.

```bash
cat <<'EOF' > /tmp/kray_demo_c.c
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
__attribute__((noinline)) int real_app_compute(int req_num) {
    usleep(12000);
    volatile int acc = req_num;
    for (int i = 0; i < 200000; i++) acc = (acc * 31) ^ i;
    return acc;
}
int main(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0), opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(18202) };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    listen(srv, 16);
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nc-ok";
    char buf[512];
    for (int i = 0; i < 6; i++) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) break;
        if (recv(cfd, buf, sizeof(buf) - 1, 0) > 0) {
            (void)real_app_compute(i + 1);
            (void)send(cfd, resp, strlen(resp), 0);
        }
        close(cfd);
    }
    return 0;
}
EOF
gcc -O0 -g -fno-inline /tmp/kray_demo_c.c -o /tmp/kray_demo_c && /tmp/kray_demo_c
# 다른 터미널:
kray trace -p 18202 -b /tmp/kray_demo_c -s real_app_compute -j -d 6 \
  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'
```

---

## 5. 입출력 와이어 바이트 실시간 확인 — `-P`/`--packets` 패킷 디스플레이

지연 시간뿐 아니라 실제로 어떤 요청과 응답 바이트가 커널 입구(`IN`)와 출구(`OUT`)를 오갔는지 눈으로 검증하려면 `-P`(`--packets`)와 `--packet-format`(`compact`, `detail`, `hex`, `json`)을 함께 사용합니다. 이 옵션을 켜면 커널이 최대 `160`바이트의 실제 프레임·페이로드를 전용 `pkt_events`(`1 MiB`) 링버퍼로 `200`바이트 `kray_pkt_sample_t` 레코드에 담아 올리고, [`daemon/daemon_fmt_packet.c`](../../daemon/daemon_fmt_packet.c)와 [`kray/proto/packet_display.py`](../../kray/proto/packet_display.py)가 동일한 `req_id` 옆에 프로토콜 요약과 16진수·ASCII 덤프를 표시합니다. 이때 `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` 같은 민감 헤더는 기본값으로 자동 마스킹(`***REDACTED***`)되어 터미널 노출을 차단합니다.

```bash
# 실시간 입출력 패킷 요약(compact) 또는 16진수 덤프(hex) 표시
kray trace -p 18201 --packets --packet-format compact -d 6
kray trace -p 18201 --packets --packet-format hex -d 6
# JSON Lines 스트림에서 실제 입출력 패킷 레코드만 필터링
sudo kray-daemon -p 18201 -P -j -d 6 | jq --unbuffered -c 'select(.type == "packet") | {req_id, dir, proto, cap_len, hex}'
```

---

## 6. 전체 진단 번들 생성 — Python `ThreadingHTTPServer`와 `kray agent --mode live`

네 번째 실습은 Python `ThreadingHTTPServer`에 `25 ms` 지연을 넣고 `kray agent --mode live`로 패킷 수집부터 `L2~L7` 집계, 병목 판정 JSON(`ai.json`, 권한 `0600`), 인터랙티브 HTML 대시보드(`dash.html`) 생성까지 전 과정을 한 번에 연결합니다. `kray agent`는 내부적으로 `kray-daemon`만 `sudo`로 실행하므로 생성되는 리포트 파일은 현재 사용자 소유로 안전하게 남습니다. 또한 `-i` 지정 시 [`daemon/daemon_sweeper.c`](../../daemon/daemon_sweeper.c#L35-L43)는 `kray_is_owned_xdp_prog()`로 `kray` 소유 XDP만 회수하고 타사 XDP를 덮어쓰지 않으며, 운영 네트워크 카드에서는 `-i`를 생략해 트레이스포인트 전용으로 부착하는 방식이 기본입니다.

```bash
python3 -c "
import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(0.025)
        self.send_response(200); self.send_header('Content-Length', '5'); self.end_headers()
        self.wfile.write(b'py-ok')
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('127.0.0.1', 18203), H).serve_forever()
"
mkdir -p /tmp/kray_py_diag
kray agent --mode live --port 18203 --iface lo --out /tmp/kray_py_diag/trace --ai-report /tmp/kray_py_diag/ai.json --html-out /tmp/kray_py_diag/dash.html
jq '{req_id, total_rtt_ms, drop_count, bottleneck: .bottleneck_summary}' /tmp/kray_py_diag/ai.json
```

---

## 7. `M:N` 비동기 `Python asyncio` 동시 요청(`MULTIPLEXED_TID`)과 꼬리 스택 실측

다섯 번째 실습에서는 단일 운영체제 스레드에서 10개 이상의 요청을 동시에 겹쳐 처리하는 `Python asyncio` 서버를 띄워 `ADR-02 Phase 1`의 소켓 우선 귀속과 꼬리 스택 수집을 확인합니다. 커널은 각 요청을 `sock_req_map[(u64)sk]`로 분리해 `L2–L5` 송수신 `src_port` 교차 오염을 `0`건으로 유지하는 동시에, 동일 `TID`에 동시 소켓 2개 이상이 겹쳤음을 `attribution_mode: "MULTIPLEXED_TID"`와 `inflight_socks` 필드로 정직하게 표기합니다. `--always-on -m 10000 --capture-stack`을 함께 주면 느린 요청에서만 `user_stack` 배열이 채워지고 `/tmp/perf-<pid>.map` 심볼이 해석됩니다.

```bash
# 터미널 1: 단일 스레드 Python asyncio 동시 서버 (요청별 30ms 비동기 대기)
python3 -c "
import asyncio
async def handle(reader, writer):
    await reader.read(256)
    await asyncio.sleep(0.03)
    writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nasync')
    await writer.drain(); writer.close(); await writer.wait_closed()
async def main():
    srv = await asyncio.start_server(handle, '127.0.0.1', 18205)
    async with srv: await srv.serve_forever()
asyncio.run(main())
"
# 터미널 2: M:N + 꼬리 스택 JSONL 수집 / 터미널 3: 10건 동시 요청
sudo kray-daemon -p 18205 --always-on -m 10000 --capture-stack -j -d 6 | jq --unbuffered -c 'select(.attribution_mode != null) | {req_id, attribution_mode, inflight_socks, stack_frames: (.user_stack // [] | length)}'
seq 1 10 | xargs -P 10 -I{} curl -s http://127.0.0.1:18205/ >/dev/null
```

- **5장 자가 점검 질문**: (1) Node.js `/fast` 3건이 링버퍼에 나타나지 않고 `/slow` 2건만 역추적 방출되는 조건은 무엇인가? (2) 네이티브 C `real_app_compute`에서 `osi: 6`과 `osi: 7, is_ret: 1` 지연 합이 전체 함수 경과 시간과 어떻게 관계되는가? (3) `Python asyncio` 동시 요청에서 `L2–L5`는 0교차오염이지만 비소켓 훅에 `MULTIPLEXED_TID`가 붙는 이유는 무엇인가?

다음 [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md)에서는 저장소에 포함된 7대 자동 검증 스위트가 실제로 무엇을 어디까지 검증하는지 정직하게 해부합니다.
