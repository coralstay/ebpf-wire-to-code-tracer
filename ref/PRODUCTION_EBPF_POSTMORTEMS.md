# Production eBPF Postmortems & War-Story Field Guide (`ref/`)

> 실전 대규모 프로덕션 환경에서 **확장 버클리 패킷 필터(Extended Berkeley Packet Filter, eBPF)** 기반 추적기·프로파일러·보안 에이전트를 개발·운영한 팀들(**Datadog Workload Protection**, **Polar Signals / Parca**, **Cilium**, **Grafana Beyla / OpenTelemetry eBPF Instrumentation**, **Brendan Gregg**, **Linux Kernel `bpf/stackmap.c`·`veristat.c`**)이 공개한 실제 장애·삽질 사례를 정리하고, 각 사례가 **`kray`의 Step 0(멀티커널 호환성) · Phase 1(다대다 안전장치 · 꼬리 스택 · 5계층 테스트)** 설계와 테스트 케이스에 어떻게 직접 반영되는지 1:1로 매핑한 문서입니다.
>
> 모든 인용은 [`ref/snapshots/`](README.md) 및 [`ref/oss/`](README.md)에 로컬 동기화된 1차 원전·소스코드에서 직접 확인한 사실만 기록합니다.

---

## 1. 멀티커널 검증기 회귀 · 인라이닝 · "내 커널에선 됐는데" (Datadog · Cilium)

- **원전 근거**:
  - `datadog_ebpf_lessons` (`ref/snapshots/datadog_ebpf_lessons.txt:873-918`) — *"Hardening eBPF for runtime security: Lessons from Datadog Workload Protection"*
  - `cilium_bpf_testing_docs` (`ref/snapshots/cilium_bpf_testing_docs.txt`) — Cilium BPF Unit / Integration (`BPF_PROG_RUN`) & Verifier Complexity Testing
  - `linux_src_veristat` (`ref/snapshots/linux_src_veristat.txt`) — Linux 업스트림 `veristat.c`
- **실제 삽질 사례**:
  1. **CO-RE(`BTF`)가 구조체 오프셋을 맞춰줘도 커널 검증기(`verifier.c`)는 거절한다**: 커널 버전(`5.15` ↔ `6.1` ↔ `6.6` ↔ `6.12`)마다 검증기의 상태 가지치기(State Pruning), 32/64비트 스칼라 범위 추적, 메모리 경계 검사, 명령어 상한이 달라져 같은 바이트코드가 특정 LTS 커널에서만 `EINVAL`로 적재 실패.
  2. **컴파일러 함수 인라이닝 변동**: 배포판 커널 빌드 옵션에 따라 `kprobe` 대상 비공개 함수가 인라이닝되어 훅 자체가 사라지거나 호출되지 않음(Datadog 교훈: `EXPORT_SYMBOL` 함수와 안정 tracepoint 우선, *"CI에서 실테스트하지 않은 커널은 지원한다고 치지 않는다"* — `datadog_ebpf_lessons.txt:911`).
  3. **하드웨어 인터럽트 재진입 제약 & `kretprobe` `maxactive` 고갈**: 동시 반환이 폭증하면 `kretprobe`가 `nmissed`로 조용히 누락됨(`datadog_ebpf_lessons.txt:955-957`).
- **`kray` 설계 · 테스트 반영**:
  - Step 0 (`C-01`~`C-04`): `kfree_skb` (`rx_sk`, `reason`), `block_rq_complete`/`block_rq_completion`, `bpf_get_attach_cookie` 4곳을 `libbpf` CO-RE 가드로 봉합.
  - 테스트 보강 **`T2-00` + `T2-03`**: `bpftool gen min_core_btf` 오프라인 재배치 검증에 더해, 실무 주력 LTS 커널 경계(`5.15`, `6.1`, `6.12`) 실커널 검증기 로드 테스트 및 `veristat` 명령어 수 추적을 명시.

---

## 2. `BPF_MAP_TYPE_STACK_TRACE` 해시 충돌(`-EEXIST`)과 시간차 덮어쓰기(TOCTOU) (Linux Kernel · Parca · Datadog)

- **원전 근거**:
  - `linux_src_stackmap` (`ref/snapshots/linux_src_stackmap.txt:553-641`) — `kernel/bpf/stackmap.c`
  - `polarsignals_dwarf_ebpf` (`ref/snapshots/polarsignals_dwarf_ebpf.txt`) — Polar Signals: DWARF-based Stack Walking Using eBPF
  - `brendangregg_perf_stacks` (`ref/snapshots/brendangregg_perf_stacks.txt`) — Brendan Gregg: Linux `perf` Frame Pointers & Broken Stacks
- **실제 삽질 사례**:
  1. **`-EEXIST` 조용한 스택 유실**: `kernel/bpf/stackmap.c:561-562, 610-612`에서 `if (stackid->bucket && !(flags & BPF_F_REUSE_STACKID)) return -EEXIST;` — 해시 버킷이 겹치거나 맵이 차면 `bpf_get_stackid()`가 음수(`-EEXIST`)를 반환해 꼬리 지연 스택이 통째로 증발.
  2. **시간차(Time-of-Check to Time-of-Use, TOCTOU) 스택 오염**: 반대로 `BPF_F_REUSE_STACKID`를 켜면 맵이 찬 상태에서 커널이 슬롯을 덮어쓰고, 데몬이 링 버퍼를 읽어 `user_stack_map[stack_id]`를 조회할 때 이미 다른 프로세스/요청의 스택으로 바뀌어 엉뚱한 함수명이 붙음.
  3. **프레임 포인터 생략(`-fomit-frame-pointer`) & 페이징 아웃(`bpf_probe_read_user` 실패)**: `bpf_get_stackid(BPF_F_USER_STACK)`는 프레임 포인터가 없으면 최상위 IP 1줄만 반환하고, 사용자 공간 메모리가 스왑·파일 백업으로 페이징 아웃된 상태에서는 eBPF 페이지 폴트 금지 규칙 때문에 읽기가 조용히 실패함(`datadog_ebpf_lessons.txt:985`).
- **`kray` 설계 · 테스트 반영**:
  - 꼬리 표본 전용 캡처(평상시 `0`회 호출)로 맵 포화 확률을 구조적으로 낮추고, `BPF_F_USER_STACK | BPF_F_REUSE_STACKID` 사용 + 충돌/재사용 메트릭 기록 + `stack_pid`/`stack_tid` 일치 확인.
  - 테스트 보강 **`T1-05`**: `user_stack_map`을 고의로 가득 채운 포화·해시 충돌 상황에서 크래시 0건, 음수 ID 안전 처리, 재사용/충돌 카운터 검증.

---

## 3. 컨테이너 `PID` · `Mount` 네임스페이스에서 `/tmp/perf-<pid>.map` 누락 및 심볼릭 링크 탈출 (Parca · OTel eBPF · `man7`)

- **원전 근거**:
  - `man_proc_pid_status` (`ref/snapshots/man_proc_pid_status.txt`) — `proc_pid_status(5)` `NSpid:` 규격
  - `linux_doc_perf_jit_map` (`ref/snapshots/linux_doc_perf_jit_map.txt:1-15`) — `/tmp/perf-%d.map` 형식 및 파일 소유자 일치 규칙
  - 로컬 실제 구현 참조: `ref/oss/oss_otel_ebpf/pkg/internal/procs/pids_linux.go:56-95` (`FindNamespacedPids`)
- **실제 삽질 사례**:
  1. **호스트 PID vs 컨테이너 `NSpid` 불일치**: Docker/Kubernetes 컨테이너 안의 Python/JVM/Node.js 프로세스는 컨테이너 내부 PID(`NSpid=1`)로 컨테이너 내부 `/tmp/perf-1.map`을 기록하지만, 호스트 데몬이 `bpf_get_current_pid_tgid()`로 받은 호스트 PID(`48291`)로 호스트 `/tmp/perf-48291.map`을 열면 `ENOENT`로 100% 실패.
  2. **컨테이너 탈출 심볼릭 링크 공격(`CWE-59`)**: `/proc/<host_pid>/root/tmp/perf-<ns_pid>.map` 조회 시 악의적 컨테이너가 심볼릭 링크를 호스트 파일로 걸어둘 수 있으므로 `O_NOFOLLOW` + 일반 파일(`S_ISREG`) + 프로세스 소유자(`st_uid == target_uid || st_uid == 0`) 검증이 필수.
  3. **동적 추가 쓰기(Append) · 불완전 마지막 줄 · PID 재사용 오염**: 실행 중 JIT/인터프리터가 파일 끝에 계속 이어 쓰므로 1회 정적 캐시는 새 심볼을 영영 놓치고, 쓰기 도중 개행 없는 반쪽 줄을 읽으면 오파싱되며, 죽은 프로세스의 잔여 파일이 PID 재사용 시 엉뚱한 심볼을 붙임(`datadog_ebpf_lessons.txt:1027`).
- **`kray` 설계 · 테스트 반영**:
  - 탐색 순서: `NSpid` 파싱 ➔ `/proc/<host_pid>/root/tmp/perf-<ns_pid>.map` (네임스페이스 격리 시) ➔ `/tmp/perf-<host_pid>.map` 폴백.
  - `(st_ino, st_size, st_mtime)` 변경 시 증분/재로딩 + 개행 없는 미완성 마지막 줄 무시 + 프로세스 시작 시각 비교.
  - 테스트 보강 **`T0-08` · `T0-09` · `T3-05`**: 동적 추가 쓰기·반쪽 줄·inode 변경 재로딩, `NSpid` 파싱 및 `unshare --pid --mount` 컨테이너 격리 `perf.map` 해석 검증.

---

## 4. 비동기 `tcp_recvmsg`의 `EAGAIN` 폭탄 · 분할 `send()` · Keep-Alive 재사용 · 아웃바운드 DB 소켓 오탐 (Grafana Beyla · Pixie · Linux Net)

- **원전 근거**:
  - `grafana_beyla_distributed` (`ref/snapshots/grafana_beyla_distributed.txt`) — 인바운드/아웃바운드 소켓 상관 및 비동기 문맥 전파
  - `datadog_ebpf_lessons` (`ref/snapshots/datadog_ebpf_lessons.txt:1017-1024`) — 블로킹/비정상 시스템 콜 종료 누락 시 맵 엔트리 누수, `BPF_MAP_TYPE_LRU_HASH` 조기 축출(eviction)
  - 우리 코드 직접 감사 발견: `progs/tracer_l5_syscall.bpf.c:571-640` (첫 `kretprobe__tcp_sendmsg` 종료 즉시 컨텍스트 삭제로 인한 2-chunk 분할 응답·Keep-Alive 위험)
- **실제 삽질 사례**:
  1. **`EAGAIN` 폭탄 및 `MSG_PEEK`**: 비동기 이벤트 루프(`asyncio`/`epoll`/Go `netpoll`)는 빈 소켓에 `tcp_recvmsg`를 호출해 `-EAGAIN`을 수만 번 받음. `kprobe__tcp_recvmsg` 진입 시 `tid_inflight_map.count`를 올리고 `kretprobe`에서 `copied <= 0`로 리턴하면 카운터가 영구 누수. `MSG_PEEK` 역시 데이터를 소비하지 않으므로 새 요청으로 카운트하면 중복 집계.
  2. **응답 분할 송신(헤더 + 바디 2회 `send()`, HTTP Chunked, TLS 레코드 분할)**: 첫 `tcp_sendmsg` 직후 `tid_inflight_map`과 `sock_req_map`을 지워버리면 두 번째 청크가 `req_id`를 잃거나 형제 소켓의 카운트를 깎아먹음.
  3. **HTTP/1.1 Keep-Alive 소켓 재사용**: 같은 `struct sock *`에서 10개 요청을 연속 처리할 때 이전 요청 상태가 깔끔히 교체되지 않으면 2번째 요청부터 구 `req_id` 또는 `MULTIPLEXED_TID` 오염.
  4. **1:1 서버의 아웃바운드 DB/API 소켓 오탐**: 1:1 동기 서버가 요청 처리 중 DB 클라이언트 소켓을 열면 같은 `TID`가 소켓 2개를 쥠. `SOCK_ROLE_SERVER`만 집계하지 않으면 정상 1:1 서버까지 `MULTIPLEXED_TID`로 거짓 경고.
  5. **`BPF_MAP_TYPE_LRU_HASH` 조기 축출**: Datadog 교훈(`datadog_ebpf_lessons.txt:1019`)대로 커널 LRU 해시는 전체 맵이 가득 차지 않아도 per-CPU 버킷 편중으로 엔트리를 조기 축출할 수 있음.
- **`kray` 설계 · 테스트 반영**:
  - `tid_inflight_map`은 **실제 소비 성공(`copied > 0`, `SOCK_ROLE_SERVER`)** 시점에만 증가시키고, `sk` 중복 등록을 방지해(idempotent) 분할 `send()`·`EAGAIN`·`MSG_PEEK`에서 언더플로/누수를 원천 차단.
  - 테스트 보강 **`T0-10` · `T1-06` · `T1-07` · `T3-06`**: `EAGAIN` 100회 + `MSG_PEEK` + 헤더/바디 2회 분할 `send()` + Keep-Alive 10연속 재사용 + 1:1 서버의 아웃바운드 DB TCP 소켓 동반 호출 대조군.

---

## 5. 멀티 테넌트 `XDP` 점유(`EBUSY`) & 서버 보안 강화 설정 (Cilium · Datadog)

- **원전 근거**:
  - `datadog_ebpf_lessons` (`ref/snapshots/datadog_ebpf_lessons.txt:897, 915`) — 커널 보안 설정(`lockdown`, `unprivileged_bpf_disabled`, `kptr_restrict`) 의존성과 최소 필수 훅 검사
- **실제 삽질 사례**:
  - 실무 노드에 이미 Cilium/방화벽이 네트워크 인터페이스에 `XDP`를 부착한 경우 `XDP` 부착이 `EBUSY`로 실패하거나, `XDP_FLAGS_REPLACE` 없이 강제 덮어쓰기 시 기존 클러스터 네트워크가 단절됨.
- **`kray` 설계 · 테스트 반영**:
  - `XDP` 점유 충돌 시 기존 프로브를 절대 덮어쓰지 않고 `netif_receive_skb` 경로로 우아하게 폴백 + `kray doctor`에서 `BTF`, `bpffs`, `perf_event_paranoid`, `BPF JIT`, 기존 `XDP` 점유 상태를 사전 보고.
  - 테스트 보강 **`T4-03`**: `XDP` 충돌(`EBUSY`) 시 기존 훅 무훼손 + `netif_receive_skb` 폴백 동작 및 `kray doctor` 진단 검증.

---

## 6. 의도적 경계 (Explicit Non-Goals / Limit)

실전 포스트모템에서 확인되었으나 Phase 1에서 의도적으로 선을 긋고 문서화한 2가지 경계:
1. **`io_uring` 커널 워커(`io_wqe`) 비동기 소켓 오프로드** (`datadog_ebpf_lessons.txt:929`): 일반 `epoll`/`poll`/`read`/`write` 기반 서버를 Phase 1 정격 대상으로 한정.
2. **`BPF_MAP_TYPE_SK_STORAGE` 전면 이관**: `struct sock *` 슬랩 주소 즉시 재사용(ABA)을 커널 GC로 원천 제거하는 방안은 `5.15+` 트레이싱 훅 전면 개편과 함께 별도 아젠다로 분리(Phase 1은 `TCP_CLOSE` 정리 + 4-tuple/req_id 검증으로 방어).
