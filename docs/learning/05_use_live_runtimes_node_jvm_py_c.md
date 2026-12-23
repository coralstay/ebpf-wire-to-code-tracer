# [사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)

> 학습 단계: Stage 2 · 사용하기 (2/3장 · 전체 5/9장) — 미리 만들어진 스크립트나 모의 서버(mock_server)에 기대지 않고, Node.js · OpenJDK · 네이티브 C · Python 미니 서버를 직접 작성해 띄운 뒤 kray로 커널 지연을 실측하고 출력 숫자를 한 줄씩 해석합니다.

**이전 장**: [[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md) · **다음 장**: [[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기](06_use_verify_100_selftest_and_e2e.md)

---

## 1. 실습 전제와 정직한 범위 (`Why & Limit`)

- **왜 미니 서버를 직접 치는가**: 내부 지연을 정확히 아는 서버(예: `35 ms` 수면)를 띄워 추적해 보면, `kray`가 출력하는 `L2`~`L7` 숫자가 진짜인지 즉시 검증할 수 있습니다.
- **적용 경계**: 아래 4개 실습은 모두 **1:1 운영체제 스레드 또는 순차 HTTP/1.1 요청** 기준입니다. `M:N` 동시 인터리빙(Node.js 동시 요청, Java 가상 스레드, Python `asyncio`, Go 고루틴, Rust Tokio)에서는 `active_ctx_map[tid]` 덮어쓰기가 발생하므로 현행 `v2.0.4` 지원 범위 밖입니다.

---

## 2. 실습 1 · Node.js 순차 Keep-Alive 분할 쓰기 (`L7 App Processing Gap`)

### 서버 작성 및 실행 (리눅스 터미널 1)

```bash
node -e "
const http = require('http');
const srv = http.createServer((req, res) => {
  res.writeHead(200, {'Content-Type': 'text/plain', 'Connection': 'keep-alive'});
  if (req.url.includes('slow')) {
    res.write('chunk1-');
    setTimeout(() => res.end('chunk2\n'), 35);
  } else {
    res.end('fast\n');
  }
});
srv.listen(18201, '127.0.0.1', () => console.log('node ready on 18201'));
"
```

### 추적 및 요청 발송 (리눅스 터미널 2·3)

```bash
# 터미널 2: Always-On 모드 (임계치 10,000 us = 10 ms; kray가 내부적으로 kray-daemon만 sudo로 승격 실행)
kray trace --always-on -p 18201 -m 10000 -d 6

# 터미널 3: 빠른 요청 3회 + 느린 요청 2회
curl -s http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast \
        http://127.0.0.1:18201/slow http://127.0.0.1:18201/slow >/dev/null
```

### 출력 해석 체크포인트
- `SKB Drops: 0` (정상 종료 `QUEUE_PURGE`가 드롭으로 오탐되지 않음).
- `/fast` 3건은 `10 ms` 미만이므로 링버퍼에 안 올라오고, `/slow` 2건만 `L3`·`L4`·`L5` 앞선 홉이 역추적(Backfill)되며 **`L7 (App Processing Gap: recv->send)`가 약 `35,000 ~ 38,000 us`**로 판정됩니다.
- 히스토그램 요약에서 커널 억제율(`Suppressed / Observed`)과 실제 링버퍼 방출 건수(`Exemplars Emitted`)가 다름(역추적 홉 추가 방출 때문)을 함께 확인합니다.

---

## 3. 실습 2 · OpenJDK `HttpServer` 플랫폼 스레드 풀

### 서버 작성 및 실행 (리눅스 터미널 1)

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
        System.out.println("jvm ready on 18204");
    }
}
EOF
javac /tmp/KrayDemoJvm.java && java -cp /tmp KrayDemoJvm
```

### 추적 및 확인
```bash
kray trace --always-on -p 18204 -m 10000 -d 6
# 다른 터미널에서:
curl -s http://127.0.0.1:18204/fast http://127.0.0.1:18204/slow >/dev/null
```

`-javaagent`나 자바 코드 계측 없이도 `L5:SOCKET_RECV`와 `L7 (App Processing Gap: recv->send)` 약 `35 ms` 이상이 분리 집계됩니다.

---

## 4. 실습 3 · 네이티브 C 서버와 `L7 Uprobe` (`On-CPU` vs `Off-CPU` 분리)

### 서버 작성 및 컴파일 (리눅스 터미널 1)

```bash
cat <<'EOF' > /tmp/kray_demo_c.c
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((noinline)) int real_app_compute(int req_num) {
    usleep(12000); /* 12 ms Off-CPU 수면 */
    volatile int acc = req_num;
    for (int i = 0; i < 200000; i++) acc = (acc * 31) ^ i; /* On-CPU 연산 */
    return acc;
}

int main(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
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
    close(srv);
    return 0;
}
EOF
gcc -O0 -g -fno-inline /tmp/kray_demo_c.c -o /tmp/kray_demo_c
/tmp/kray_demo_c
```

### Uprobe 부착 및 JSON Lines 확인
```bash
kray trace -p 18202 -b /tmp/kray_demo_c -s real_app_compute -j -d 6 \
  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'
# 다른 터미널에서:
curl -s http://127.0.0.1:18202/test >/dev/null
```

같은 `req_id` 아래에서 `osi: 6` (`Off-CPU` 수면 약 `12~15 ms`)과 `osi: 7, is_ret: 1` (순수 `On-CPU` 연산 `~1 ms` 미만)이 분리되어 출력됩니다.

---

## 5. 실습 4 · Python `ThreadingHTTPServer`와 `kray agent --mode live`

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
```

```bash
mkdir -p /tmp/kray_py_diag
# kray agent는 내부적으로 kray-daemon에만 sudo를 적용하므로, 산출물 ai.json(0600)은 현재 사용자 소유로 안전하게 생성됩니다.
kray agent --mode live --port 18203 --iface lo \
  --out /tmp/kray_py_diag/trace \
  --ai-report /tmp/kray_py_diag/ai.json \
  --html-out /tmp/kray_py_diag/dash.html
jq '{req_id, total_rtt_ms, drop_count, bottleneck: .bottleneck_summary}' /tmp/kray_py_diag/ai.json
```

> **주의**: `-i lo`를 주면 `daemon_sweeper.h`가 해당 인터페이스의 기존 XDP 프로그램을 `bpf_xdp_detach()`로 해제합니다. 운영 네트워크 인터페이스에서 기존 XDP(예: Cilium·방화벽)가 돌고 있다면 `-i`를 생략하고 트레이스포인트 전용으로 실행해야 합니다.

다음 [[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기](06_use_verify_100_selftest_and_e2e.md)에서는 저장소의 모든 자동 검증 스위트가 실제로 무엇을 검사하는지 투명하게 분해합니다.
