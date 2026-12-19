# 비동기 런타임과 M:N 코루틴 추적의 이론적 한계 (명시적 비목표 배경 문서)

> **중요 경계 선언 (`v2.0.3` 정본 기준)**:
> - **이 문서는 현재 구현된 기능 설명서가 아닙니다.**
> - `kray v2.0.3`은 **1:1 OS 스레드(`tid`) + 64슬롯 무잠금 워커 스레드 핸드오프**까지 실커널 구현·검증되어 있으며, 단일 스레드 위에서 수백 개 코루틴이 인터리빙되는 M:N 런타임 내부 코루틴 ID 추적은 **`ADR-01`([04_adr_track_c_always_on_roadmap_and_boundaries.md](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md))의 명시적 비목표**입니다.
> - 향후 다중 소켓 M:N 안전성(`FLAG_MULTIPLEXED_TID`)과 꼬리 사용자 스택 캡처 설계 초안은 미착수 제안서인 `ADR-02`([05_adr_phase1_mn_multiplex_and_tail_stack.md](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md))에 별도 분리되어 있습니다.

---

## 1. 왜 단일 OS 스레드(`tid`) 상관만으로는 M:N 비동기 런타임에 한계가 있는가?

전통적인 1:1 스레드 모델(Tomcat 플랫폼 스레드, C/C++ 워커 풀)에서는 요청 1개가 OS 스레드 1개(`tid`)에 대응되거나, `futex`/`sched_waking`으로 다른 워커 `tid`에 넘겨지므로 `kray`의 `active_ctx_map[tid]` + 64슬롯 `pending_handoff_map`이 정확하게 작동합니다.

반면 단일 OS 스레드 위에서 여러 비동기 요청이 번갈아 실행되는 M:N 런타임(Node.js `libuv`, Python `asyncio`/FastAPI/Uvicorn, Java 21+ Virtual Threads, Java WebFlux/Netty, Go `goroutine`, Rust `Tokio`)에서는 다음과 같은 인터리빙이 발생합니다:

```text
단일 OS 스레드 TID 1042 타임라인:
|-- 요청 A (chunk 1) --|-- 요청 B (chunk 1) --|-- 요청 A (chunk 2) --|-- 요청 C --|
```

- **현재 `v2.0.3`에서 정확히 보이는 것**: 순차 요청, Keep-Alive 요청, 소켓 수신 버퍼 체류(`sk_rcvbuf dwell_ns`), 블로킹 `recv→send` 처리 구간(`L7 App Processing Gap`), 워커 풀(`libuv` I/O 스레드 등) 핸드오프, TCP 드롭·재전송.
- **현재 `v2.0.3`에서 의도적으로 선을 긋는 한계**: 동일 `tid`에 동시에 2개 이상 인플라이트 요청이 겹칠 때 커널 훅(`handle_mm_fault`, `block_rq_complete`)을 코루틴 ID별로 분리 귀속하는 기능.

---

## 2. 런타임별 비동기 문맥 구조 (배경 지식 참고)

| 런타임 | 사용자 공간 문맥 단위 | 참고 메커니즘 (현재 `kray v2.0.3` 미구현) |
| :--- | :--- | :--- |
| **Java (HotSpot JVM 21+)** | Virtual Thread / Netty Channel | `-XX:+PreserveFramePointer` + `/tmp/perf-<pid>.map` (`ADR-02` Phase 1 검토 대상) |
| **Python (`CPython 3.12+`)** | `asyncio.Task` / `contextvars.ContextVar` | `PYTHONPERFSUPPORT=1` + `/tmp/perf-<pid>.map` (`ADR-02` Phase 1 검토 대상) |
| **Node.js (`V8` + `libuv`)** | `AsyncLocalStorage` / `uv__io_poll` | `--perf-basic-prof-only-functions` (`ADR-02` Phase 1 검토 대상) |
| **Go (`runtime.g`)** | `g.goid` (`r14` / TLS) | 컴파일러 버전별 내부 구조체 파편화로 인해 `ADR-01` · `ADR-02` 모두 범위 제외 |
