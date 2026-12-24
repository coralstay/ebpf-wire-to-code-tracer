---
title: full-follow-along-blueprint
description: '저장소의 모든 실행·빌드·테스트·웹·녹화·지속적 통합 소스 파일(100% 커버리지)을 Modern C17 멀티 번역 단위 및 전방 의존성 충돌 없이 맨바닥부터 따라치기 위한 파일별 역할·선행 의존·확인 명령 청사진'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-23'
updated_date: '2026-12-24'
---

# 반증 기반 코드 톺아보기 · 전체 코드 100% 따라치기 청사진 (총 219개 파일 · Modern C17 멀티 번역 단위 · AST·#include 위상 정렬)

이 문서는 **반증 기반 코드 톺아보기 (Falsification-Driven Code Walkthrough)** 방식(이미 안다고 생각하는 개념도 가설로 두고 원본 코드·검증기·1줄 파괴 실험으로 직접 반증하며 확인)에 맞춰, 저장소의 **실행·빌드·테스트·웹·VHS 녹화·지속적 통합 소스 파일 전체(219개, 100%)**를 패킷 물리 흐름(`L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress -> 이중 링버퍼 -> 멀티 번역 단위 데몬 -> 제어 평면 -> 검증`)과 전방 의존성 위상 순서에 맞춰 빠짐없이 따라칠 수 있도록 동기화한 1:1 체크리스트입니다.

- **Modern C17 · 멀티 번역 단위 원칙**: `progs/` 29개 C·헤더(`<= 379`줄 · 28 BPF 맵)와 `daemon/` 30개 C·헤더(`11` 공개 헤더 + `19` `.c` 번역 단위 · `<= 386`줄 · 가변 정적 전역 `0`개) 전체가 `ISO/IEC 9899:2018 (-std=gnu17)`, 전방 선언 기반 탑다운 읽기 순서, `<= 400`줄 파일 상한(`FF-10`)을 충족합니다.
- **명시적 제외 범위 (비실행 문서·생성 산출물·보관 아카이브)**: 산문 문서(`README.md`, `LICENSE`, `docs/*.md`, `docs/learning/`, `docs/specifications/` 등), 자동 생성·증거 데이터 산출물(`docs/data.json`, `docs/data.js`, `docs/samples/`, `docs/assets/`, `docs/audit_and_verification/*.json`, `docs/docsync/*.json`, `docs/experiment_archives/prompts/sessions.tsv`), 근거 허브(`references/`), 외부 원전 스냅샷·매니페스트(`ref/` 중 `ref/sync_ref.py` 제외 전부), 백로그(`backlog/`), 배지(`badges/`), 메타 설정(`.gitignore`, `.docsync.json`).
- **학습서 연계**: 이론(`docs/learning/01~03`) -> 실습(`04~06`) -> 제작(`07`: Phase 1, `08`: Phase 2~3, `09`: Phase 4~7).
- **무캐시 확인 원칙**: 모든 Python 확인 명령은 `PYTHONDONTWRITEBYTECODE=1 python3 -B`로 실행해 바이트코드 캐시 오염을 차단합니다.
## 학습 완주를 위한 3개 목표 (`1차 목표 -> 2차 목표 -> 3차 목표`)

전체 `219`개 파일(`76,930`줄)을 한 번에 평면 진행하기보다 아래 3개 목표로 끊어 검증하면 핵심 커널·데몬 계측 원리를 먼저 완주할 수 있습니다.

| 목표 | 대상 범위 | 파일 / 줄 수 | 통과 판정 기준 |
| :---: | :--- | :---: | :--- |
| **1차 목표 · 핵심 뼈대** | Phase 1(`progs/` 29 + `progs/Makefile` + `Makefile`) + Phase 2(`daemon/` 30) + Phase 3(`tests/native/` 5) | `66`파일 · `15,896`줄 (`20.7%`) | `make all` · `verify_release_gate.py elf` · `sudo ./test_progs all`(`7/7`, `28`맵) · `tracer_daemon` 단독 실커널 추적 |
| **2차 목표 · 제어 평면·검증** | Phase 3 패키징 3 + Phase 4(`kray/` + `bin/kray` 97) + Phase 5 실커널 검증기(`verify_*.py` 4) + Phase 7(`tests/*.py` 16) | `120`파일 · `49,440`줄 (`64.3%`) | `make test-offline`(`210/210`) · `test_live_packets`(`23/23`) · `test_verification_suite`(`24/24`) · `verify_phase1_live_e2e`(`8/8`) · `verify_live_kernel_packets`(`9/9`) |
| **3차 목표 · 확장·웹·배포** | Phase 5 잔여(웹 자산·VHS 테이프·릴리스/CI·`install.sh` 28) + Phase 6(`playground/` 5) | `33`파일 · `11,594`줄 (`15.1%`) | `build_site.py --check --strict --json` (`PASS`) · `test_scen_105` · `playground` 실행 · `sh -n install.sh` |

## Phase 1 · 커널 확장 버클리 패킷 필터 Modern C17 모듈 및 빌드 규칙 (`progs/` 29 C·헤더 + `progs/Makefile` + 루트 `Makefile`) (31파일 · 6,773줄)

학습서 7장 대응 (**1차 목표 · 핵심 뼈대**). [`progs/Makefile`](../progs/Makefile)을 `#1`에 먼저 배치해 `L2`~`L7` 모듈을 하나 완성할 때마다 `make -C progs <모듈>.bpf.o`로 즉시 컴파일 피드백을 받도록 정렬했습니다. 모든 C·헤더 파일을 `<= 380`줄(`FF-10 <= 400`줄), Modern C17(`-std=gnu17`), 전방 선언 기반 탑다운 순서로 분해했으며, 이중 링버퍼(`events` 4MiB + `pkt_events` 1MiB) 포함 `28`개 맵과 꼬리 포함 헤더 의존성을 준수합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 1 | [`progs/Makefile`](../progs/Makefile) | 66 | Modern C17(`-std=gnu17`) BPF 마이크로 모듈 컴파일·`bpftool` 링크·스켈레톤 자동 의존성 빌드 규칙 | 없음 (리프) | `make -n -C progs all` (규칙 구문 확인) |
| 2 | [`progs/kray_bpf_core_compat.h`](../progs/kray_bpf_core_compat.h) | 188 | BPF CO-RE 매크로, SEC(.maps) 선언, 23종 트레이스포인트 인자 구조체 | 없음 (리프) | `test -s progs/kray_bpf_core_compat.h` (`#14` 완료 시 `make -C progs tracer_l2_xdp.bpf.o` 검증) |
| 3 | [`progs/kray_abi_always_on.h`](../progs/kray_abi_always_on.h) | 112 | Always-On 커널 히스토그램(`32`버킷) · `req_exemplar_t` · 꼬리 지연 역추적 상수 ABI 헤더 | `kray_abi.h` 말미에서 꼬리 포함(선작성) | `test -s progs/kray_abi_always_on.h` |
| 4 | [`progs/kray_abi.h`](../progs/kray_abi.h) | 379 | 64B `kray_event_t` · 200B `kray_pkt_sample_t` · 16B `kray_runtime_cfg_t` · `_Static_assert` ABI 정본 (`<= 400`줄) | `kray_bpf_core_compat.h`, `kray_abi_always_on.h`(꼬리 포함) | `test -s progs/kray_abi.h` (`#14` 완료 시 `_Static_assert` 64B/200B 컴파일 검증) |
| 5 | [`progs/kray_pkt_sample.h`](../progs/kray_pkt_sample.h) | 264 | 전용 `pkt_events` 링버퍼로 200B 라이브 패킷 샘플(`kray_pkt_sample_t`)을 방출하는 XDP/`sk_buff`/유저 캡처 헬퍼 | `kray_maps.h` 말미에서 `28`맵 선언 직후 꼬리 포함(선작성) | `test -s progs/kray_pkt_sample.h` |
| 6 | [`progs/kray_sock_handoff.h`](../progs/kray_sock_handoff.h) | 319 | 소켓 4-튜플 추출(`populate_sock_flow_key`) 및 64슬롯 락프리 futex 핸드오프 링 헬퍼 | `kray_maps.h` 말미에서 `28`맵 선언 직후 꼬리 포함(선작성) | `test -s progs/kray_sock_handoff.h` |
| 7 | [`progs/kray_async_meta.h`](../progs/kray_async_meta.h) | 266 | ADR-02 Phase 1 `M:N` 소켓 동시성 추적(`tid_inflight_map`), 상호 `MULTIPLEXED_TID` 승격 및 꼬리 사용자 스택 캡처 헬퍼 | `kray_maps.h` 말미에서 `28`맵 선언 직후 꼬리 포함(선작성) | `test -s progs/kray_async_meta.h` |
| 8 | [`progs/kray_maps.h`](../progs/kray_maps.h) | 123 | 28개 BPF 맵 선언(`events` 4MiB + 전용 `pkt_events` 1MiB 이중 링버퍼·`tid_inflight_map`·`req_async_meta_map`·`user_stack_map` 포함) | `kray_abi.h`, 위 꼬리 포함 3헤더(`#5`~`#7`) | `test -s progs/kray_maps.h` (`#14` 완료 시 `28`맵 컴파일 검증) |
| 9 | [`progs/kray_always_on_backfill.h`](../progs/kray_always_on_backfill.h) | 254 | `log2(us)` 버킷 계산, 7슬롯 `req_exemplar_t` 누적 및 꼬리 지연 역추적 백필 방출 헬퍼 | `kray_always_on.h` 말미에서 꼬리 포함(선작성) | `test -s progs/kray_always_on_backfill.h` |
| 10 | [`progs/kray_always_on.h`](../progs/kray_always_on.h) | 243 | 전역 약결합(`weak`) `kray_always_on_handle`, `emit_kray_event` 및 64B 정렬 링버퍼 방출 진입점 (`<= 400`줄) | `kray_maps.h`, `kray_always_on_backfill.h`(꼬리 포함) | `test -s progs/kray_always_on.h` (`#14` 완료 시 `weak` 서브프로그램 컴파일 검증) |
| 11 | [`progs/kray_common.h`](../progs/kray_common.h) | 35 | kray_abi.h · kray_maps.h · kray_always_on.h 통합 우산 헤더 | `kray_abi.h`, `kray_maps.h`, `kray_always_on.h` | `test -s progs/kray_common.h` (`#14`부터 계층별 `.bpf.o` 단독 컴파일 가능) |
| 12 | [`progs/l2_flow_helpers.h`](../progs/l2_flow_helpers.h) | 220 | L2 수신 4-튜플 필터링·`req_id` 최초 발급(`record_l2_ingress_flow`) 및 포트 매칭 헬퍼 | `kray_common.h` | `test -s progs/l2_flow_helpers.h` |
| 13 | [`progs/l2_parse_helpers.h`](../progs/l2_parse_helpers.h) | 253 | XDP/sk_buff 2단 VLAN 언래핑 및 IPv4/IPv6/ARP/ICMP 헤더 경계 증명 파서 | `l2_flow_helpers.h` | `test -s progs/l2_parse_helpers.h` |
| 14 | [`progs/tracer_l2_xdp.bpf.c`](../progs/tracer_l2_xdp.bpf.c) | 210 | L2 XDP 수신·`netif_receive_skb`·`net_dev_queue`·`net_dev_xmit` 4훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l2_xdp.bpf.o` (모듈 단독 즉시 컴파일) |
| 15 | [`progs/l3_helpers.h`](../progs/l3_helpers.h) | 288 | L3 IPv4/IPv6/ICMP/ARP 패킷 헤더 추출 및 `skb_egress_map` 송신 상관 인라인 헬퍼 | `kray_common.h` | `test -s progs/l3_helpers.h` |
| 16 | [`progs/tracer_l3_ip.bpf.c`](../progs/tracer_l3_ip.bpf.c) | 317 | L3 IPv4/IPv6/ICMP/ARP 수신·송신 6훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l3_ip.bpf.o` (모듈 단독 즉시 컴파일) |
| 17 | [`progs/l4_tcp_helpers.h`](../progs/l4_tcp_helpers.h) | 217 | L4 TCP 수신(`handle_tcp_rcv_common`)·상태 전이·재전송·송신 공통 인라인 헬퍼 | `kray_common.h` | `test -s progs/l4_tcp_helpers.h` |
| 18 | [`progs/l4_drop_helpers.h`](../progs/l4_drop_helpers.h) | 204 | `kfree_skb` 정상 종료(`QUEUE_PURGE` 등) CO-RE 필터 및 패킷 손실 4-튜플 복원 헬퍼 | `kray_common.h` | `test -s progs/l4_drop_helpers.h` |
| 19 | [`progs/l4_udp_unix_helpers.h`](../progs/l4_udp_unix_helpers.h) | 335 | UDP IPv4/IPv6 송수신 및 `AF_UNIX` `unix_sock->peer` 정규화 인라인 헬퍼 | `kray_common.h` | `test -s progs/l4_udp_unix_helpers.h` |
| 20 | [`progs/tracer_l4_tcp.bpf.c`](../progs/tracer_l4_tcp.bpf.c) | 357 | L4 TCP·UDP·`AF_UNIX`·`kfree_skb`·재전송 14훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l4_tcp.bpf.o` (모듈 단독 즉시 컴파일) |
| 21 | [`progs/l5_recv_helpers.h`](../progs/l5_recv_helpers.h) | 212 | `tcp_recvmsg` 인그레스 소비(`consume_tcp_recvmsg_ingress`)·소켓 체류(`dwell_ns`)·`active_ctx_map` 인계 헬퍼 | `kray_common.h` | `test -s progs/l5_recv_helpers.h` |
| 22 | [`progs/l5_send_helpers.h`](../progs/l5_send_helpers.h) | 228 | `tcp_sendmsg` 송신 인계·기록(`record_tcp_sendmsg_egress`)·완료 이벤트 방출·분할 송신 회계 헬퍼 | `kray_common.h` | `test -s progs/l5_send_helpers.h` |
| 23 | [`progs/l5_udp_recv_helpers.h`](../progs/l5_udp_recv_helpers.h) | 198 | UDP IPv4/IPv6 `udp_recvmsg` 수신 소비 및 `active_ctx_map` 바인딩 헬퍼 | `l5_recv_helpers.h` | `test -s progs/l5_udp_recv_helpers.h` |
| 24 | [`progs/l5_io_epoll_helpers.h`](../progs/l5_io_epoll_helpers.h) | 155 | 공유 `epoll_wait`/`epoll_pwait` 핸들러, 페이지 폴트 및 블록 입출력(NVMe/BIO) 지연 헬퍼 | `l5_recv_helpers.h` | `test -s progs/l5_io_epoll_helpers.h` |
| 25 | [`progs/tracer_l5_syscall.bpf.c`](../progs/tracer_l5_syscall.bpf.c) | 342 | L5 `tcp_recvmsg`/`tcp_sendmsg`/`udp_recvmsg`/`epoll`/`mm_fault`/블록 입출력 21훅 탑다운 모듈 (`<= 350`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l5_syscall.bpf.o` (모듈 단독 즉시 컴파일) |
| 26 | [`progs/l6_sched_helpers.h`](../progs/l6_sched_helpers.h) | 204 | L6 `futex` 64슬롯 핸드오프, `sched_waking` 자기 깨움 제외, `runqlat`/`acc_off_cpu_ns` 누적 헬퍼 | `kray_common.h` | `test -s progs/l6_sched_helpers.h` |
| 27 | [`progs/tracer_l6_sched.bpf.c`](../progs/tracer_l6_sched.bpf.c) | 179 | L6 `futex`/`sched_waking`/`sched_wakeup`/`sched_switch` 6훅 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l6_sched.bpf.o` (모듈 단독 즉시 컴파일) |
| 28 | [`progs/l7_uprobe_helpers.h`](../progs/l7_uprobe_helpers.h) | 270 | L7 Uprobe 16단계 그림자 스택 푸시·팝, `SP` 워터마크 가드 및 예외 축소(collapse) 헬퍼 | `kray_common.h` | `test -s progs/l7_uprobe_helpers.h` |
| 29 | [`progs/tracer_l7_uprobe.bpf.c`](../progs/tracer_l7_uprobe.bpf.c) | 78 | L7 Uprobe 진입·반환·ARM64 `RET` 3훅 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l7_uprobe.bpf.o` (모듈 단독 즉시 컴파일) |
| 30 | [`progs/tracer_kernel.c`](../progs/tracer_kernel.c) | 37 | 6개 계층 .bpf.c를 단일 번역 단위로 결합하는 합본 및 시뮬레이터 진입점 | `kray_common.h`, `kray_abi.h`, `kray_maps.h`, `kray_always_on.h`, 외 6개 | `make -C progs all` (6모듈 합본 링크 + 스켈레톤 생성) |
| 31 | [`Makefile`](../Makefile) | 220 | Modern C17(`-std=gnu17`) 19개 `.c -> .o` 멀티 번역 단위 데몬·BPF·시뮬레이터(`daemon_perfmap*.c` 포함) 통합 빌드 | 없음 (리프) | `make -n test-offline` |

## Phase 2 · 사용자 공간 GNU C Library 데몬 Modern C17 멀티 번역 단위 (`daemon/` 11 헤더 + 19 `.c` = 30파일) (30파일 · 5,649줄)

학습서 8장 대응 (**1차 목표 · 핵심 뼈대**). 가변 정적 전역 변수를 제거(`g_kray_exiting` 1개만 유지)하고 명시적 `struct kray_daemon_ctx *`, 16슬롯 멀티 PID LRU perf-map 캐시, `ring_buffer__new` + `ring_buffer__add` 이중 링버퍼 소비를 30개 Modern C17 파일(`11` 공개 헤더 + `19` `.c` 번역 단위, 최대 `386`줄)로 분해했습니다. 각 `.c` 파일 직후 `make daemon/<이름>.o`로 즉시 컴파일을 확인합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 32 | [`daemon/daemon_hist.h`](../daemon/daemon_hist.h) | 200 | 순수 C17 `32`버킷 `log2(us)` 커널 히스토그램 집계·분위수 보간·JSON 직렬화 공용 인라인 헤더 | `progs/kray_common.h` | `test -s daemon/daemon_hist.h` |
| 33 | [`daemon/daemon_perfmap_parse.h`](../daemon/daemon_perfmap_parse.h) | 45 | 순수 C17 perf-map 엔트리/캐시 구조체 및 파서 공개 인터페이스 (OS I/O·libbpf 무의존) | 표준 C17 헤더 전용 | `test -s daemon/daemon_perfmap_parse.h` |
| 34 | [`daemon/daemon_perfmap_parse.c`](../daemon/daemon_perfmap_parse.c) | 214 | 순수 C17 `/tmp/perf-<pid>.map` 줄·16진수·오버플로·ANSI(CWE-117) 정제 파서 번역 단위 | `daemon_perfmap_parse.h` | `cc -std=gnu17 -Wall -Wextra -Werror -I. -c daemon/daemon_perfmap_parse.c -o /tmp/kray_p1.o && rm -f /tmp/kray_p1.o` |
| 35 | [`daemon/daemon_perfmap.h`](../daemon/daemon_perfmap.h) | 78 | 보안 perf-map 로더 및 16슬롯 멀티 PID LRU 캐시(`kray_perfmap_lru_t`) 공개 인터페이스 | `daemon_perfmap_parse.h` | `test -s daemon/daemon_perfmap.h` |
| 36 | [`daemon/daemon_perfmap.c`](../daemon/daemon_perfmap.c) | 275 | `O_NOFOLLOW`(CWE-59)·`S_ISREG`·UID·`16 MiB` 상한·컨테이너 `NSpid`·핫리로드 단일 파일 로더 | `daemon_perfmap.h` | `cc -std=gnu17 -Wall -Wextra -Werror -I. -c daemon/daemon_perfmap.c -o /tmp/kray_p2.o && rm -f /tmp/kray_p2.o` |
| 37 | [`daemon/daemon_perfmap_lru.c`](../daemon/daemon_perfmap_lru.c) | 140 | `-t 0` 다중 PID 스래싱을 차단하는 16슬롯 유계 멀티 PID LRU 캐시(`reload`/`hit`/`eviction` 계측) | `daemon_perfmap.h` | `cc -std=gnu17 -Wall -Wextra -Werror -I. -c daemon/daemon_perfmap_lru.c -o /tmp/kray_p3.o && rm -f /tmp/kray_p3.o` |
| 38 | [`daemon/daemon_types.h`](../daemon/daemon_types.h) | 173 | 명시적 컨텍스트 `struct kray_daemon_ctx`, 설정·맵 FD·카운터·`extern volatile sig_atomic_t g_kray_exiting` 선언(가변 정적 전역 0개) | `progs/kray_common.h`, `tracer_kernel.skel.h`, `daemon_perfmap.h` | `test -s daemon/daemon_types.h` |
| 39 | [`daemon/daemon_cli.h`](../daemon/daemon_cli.h) | 29 | POSIX/TLPI `getopt_long` 명령줄 파서 및 도움말/배너 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_cli.h` |
| 40 | [`daemon/daemon_cli.c`](../daemon/daemon_cli.c) | 349 | `struct kray_daemon_cfg`를 명시적으로 채우는 `getopt_long` 옵션 검증기(`-P`/`--capture-stack`/`--ringbuf-mb`) | `daemon_cli.h` | `make daemon/daemon_cli.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 41 | [`daemon/daemon_cli_usage.c`](../daemon/daemon_cli_usage.c) | 86 | `EX_USAGE(64)` 오류 보고, `--help` 도움말 및 기동 배너 출력 번역 단위 | `daemon_cli.h` | `make daemon/daemon_cli_usage.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 42 | [`daemon/daemon_elf_ehframe.h`](../daemon/daemon_elf_ehframe.h) | 71 | ELF 심볼, DWARF LEB128/포인터 디코더, `.eh_frame`, AArch64 `RET` 스캐너 통합 공개 헤더 | `daemon_types.h` | `test -s daemon/daemon_elf_ehframe.h` |
| 43 | [`daemon/daemon_elf_symbols.c`](../daemon/daemon_elf_symbols.c) | 219 | `libelf` `.symtab`/`.dynsym` 심볼 해석 및 `PT_LOAD` 가상주소->파일 오프셋 변환 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_elf_symbols.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 44 | [`daemon/daemon_dwarf_decode.c`](../daemon/daemon_dwarf_decode.c) | 163 | DWARF `ULEB128`/`SLEB128` 및 `DW_EH_PE_*` 포인터 인코딩 디코더 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_dwarf_decode.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 45 | [`daemon/daemon_dwarf_ehframe.c`](../daemon/daemon_dwarf_ehframe.c) | 283 | `.eh_frame` `CIE`/`FDE` 파서 및 스트립 바이너리 함수 경계(`[lo, hi)`) 해석 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_dwarf_ehframe.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 46 | [`daemon/daemon_aarch64_ret.c`](../daemon/daemon_aarch64_ret.c) | 343 | AArch64 예외 안전 `RET`/`RETAA`/`RETAB`·테일콜 명령 스캐너 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_aarch64_ret.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 47 | [`daemon/daemon_preflight.h`](../daemon/daemon_preflight.h) | 19 | 권한(`CAP_BPF`), 커널 BTF, `cgroup v2` 메모리 여유 사전 진단 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_preflight.h` |
| 48 | [`daemon/daemon_preflight.c`](../daemon/daemon_preflight.c) | 271 | 권한 검증(`EX_NOPERM=77`), `/sys/kernel/btf/vmlinux` 검사 및 `cgroup v2` 저메모리 플래그 판정 번역 단위 | `daemon_preflight.h` | `make daemon/daemon_preflight.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 49 | [`daemon/daemon_sweeper.h`](../daemon/daemon_sweeper.h) | 39 | 고아 XDP 청소, 30초 TTL 유휴 플로우 스위퍼 및 `tracefs r2048` kretprobe 레지스트리 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_sweeper.h` |
| 50 | [`daemon/daemon_sweeper.c`](../daemon/daemon_sweeper.c) | 322 | `flush_orphan_xdp`, `sweep_stale_flows`, `kray_attach_kernel_program`(`r2048:`) 및 회수 번역 단위 | `daemon_sweeper.h` | `make daemon/daemon_sweeper.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 51 | [`daemon/daemon_uprobe.h`](../daemon/daemon_uprobe.h) | 39 | 사용자 공간 Uprobe 오프셋 해석 및 AArch64 예외 안전 `RET` 프로브 부착 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_uprobe.h` |
| 52 | [`daemon/daemon_uprobe.c`](../daemon/daemon_uprobe.c) | 293 | `resolve_target_uprobe_offsets`, `attach_uprobe_set`, `cleanup_uprobe_links` 구현 번역 단위 | `daemon_uprobe.h`, `daemon_elf_ehframe.h` | `make daemon/daemon_uprobe.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 53 | [`daemon/daemon_attach.h`](../daemon/daemon_attach.h) | 52 | `struct kray_daemon_state`, BPF `autoload` 프루닝, 커널/XDP/Uprobe 부착 및 역순 정리 공개 인터페이스 | `daemon_types.h`, `daemon_sweeper.h`, `daemon_uprobe.h` | `test -s daemon/daemon_attach.h` |
| 54 | [`daemon/daemon_attach.c`](../daemon/daemon_attach.c) | 244 | `apply_bpf_autoload_filters`, `write_initial_bpf_configs`, `attach_kernel_programs`, `cleanup_daemon_state` 번역 단위 | `daemon_attach.h` | `make daemon/daemon_attach.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 55 | [`daemon/daemon_formatter.h`](../daemon/daemon_formatter.h) | 67 | 이중 링버퍼 콜백(`handle_telemetry_event`, `handle_packet_sample_event`)·비동기 스택·요약 공개 헤더 | `daemon_types.h` | `test -s daemon/daemon_formatter.h` |
| 56 | [`daemon/daemon_fmt_labels.c`](../daemon/daemon_fmt_labels.c) | 313 | 계층·색상(`NO_COLOR`)·IPv4/IPv6/UNIX 주소·프로토콜·TCP 플래그/이상 태그 포매팅 번역 단위 | `daemon_formatter.h` | `make daemon/daemon_fmt_labels.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 57 | [`daemon/daemon_fmt_packet.c`](../daemon/daemon_fmt_packet.c) | 146 | `__bpf_rb_pkt_events` 전용 콜백 `handle_packet_sample_event` 및 200B 패킷 JSONL/16진수/ASCII 출력 번역 단위 | `daemon_formatter.h` | `make daemon/daemon_fmt_packet.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 58 | [`daemon/daemon_fmt_async.c`](../daemon/daemon_fmt_async.c) | 198 | `daemon_ctx->perfmap_lru` 16슬롯 LRU 기반 `req_async_meta_map`·`user_stack_map` 심볼 해석·출력 번역 단위 | `daemon_formatter.h` | `make daemon/daemon_fmt_async.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 59 | [`daemon/daemon_fmt_event.c`](../daemon/daemon_fmt_event.c) | 332 | `__bpf_rb_events` 전용 64B 콜백 `handle_telemetry_event`(크기 분기 제거), ARM64 `__ATOMIC_ACQUIRE`, JSONL/텍스트 출력 | `daemon_formatter.h` | `make daemon/daemon_fmt_event.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 60 | [`daemon/daemon_fmt_summary.c`](../daemon/daemon_fmt_summary.c) | 260 | 종료 시 7×32 커널 히스토그램 분위수, 병목 판정(`[VERDICT]`) 및 Prometheus 텍스트파일 출력 번역 단위 | `daemon_formatter.h`, `daemon_hist.h` | `make daemon/daemon_fmt_summary.o` (Linux 번역 단위 단독 즉시 컴파일) |
| 61 | [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c) | 386 | `main()` 최상단 배치, `kray_daemon_ctx` 수명 주기, `ring_buffer__new` + `ring_buffer__add` 이중 링버퍼 폴링 루프 | 위 공개 헤더 6종 + 19 `.o` 링크 | `make tracer_daemon && python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs` |

## Phase 3 · 네이티브 C 하네스·목업 및 컨테이너·패키징 설정 (`tests/native/` 5파일 · `Dockerfile` · `.dockerignore` · `pyproject.toml`) (8파일 · 3,579줄)

학습서 8장 말미 대응 (**1차 목표 · 핵심 뼈대 완료**). `#1`~`#66` 완료 시 `make sim-lib mock-binaries test_progs && sudo ./test_progs all`(`7/7`) 및 실커널 `tracer_daemon` 단독 추적이 동작하는 `1차 목표`에 도달합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 62 | [`tests/native/mock_bpf_runtime.h`](../tests/native/mock_bpf_runtime.h) | 603 | KRAY_USER_SIM 사용자 공간 BPF 맵·링버퍼·시간 함수 모의 런타임 | 없음 (리프) | `make sim-lib mock-binaries` |
| 63 | [`tests/native/kernel_sim_harness.c`](../tests/native/kernel_sim_harness.c) | 1701 | progs/tracer_kernel.c를 ctypes 호출용 공유 라이브러리로 노출하는 C 시뮬레이터 | `tracer_kernel.c`, `daemon_hist.h` | `make sim-lib mock-binaries` |
| 64 | [`tests/native/libcrypto_mock.cpp`](../tests/native/libcrypto_mock.cpp) | 34 | strip -x로 .dynsym만 남긴 스트립 공유 라이브러리 테스트 대상 | 없음 (리프) | `make sim-lib mock-binaries` |
| 65 | [`tests/native/mock_server.cpp`](../tests/native/mock_server.cpp) | 496 | 10종 커널 워크로드 분기 및 워커 스레드 핸드오프를 구현한 C++ 테스트 서버 | 없음 (리프) | `make sim-lib mock-binaries` |
| 66 | [`tests/native/test_progs.c`](../tests/native/test_progs.c) | 640 | 6개 마이크로 모듈 및 합본 BPF 스켈레톤 커널 검증기 셀프테스트 | `kray_common.h` | `make test_progs && sudo ./test_progs all` (Linux) |
| 67 | [`Dockerfile`](../Dockerfile) | 43 | Rocky Linux 9 glibc 2.34 기반 kray CLI·데몬 컨테이너 빌드 명세 | 없음 (리프) | `test -s Dockerfile` |
| 68 | [`.dockerignore`](../.dockerignore) | 25 | Docker 빌드 컨텍스트에서 캐시·생성 산출물·보존 아카이브를 제외하는 규칙 | 없음 (리프) | `test -s .dockerignore` |
| 69 | [`pyproject.toml`](../pyproject.toml) | 37 | 외부 의존성 0개 PEP 517 패키징 및 Ruff/Pytest 정적 검사 설정 | 없음 (리프) | `test -s pyproject.toml` |

## Phase 4 · 무의존 Python 제어 평면 (`kray/` 96 `.py` + `bin/kray` = 97파일) (97파일 · 27,323줄)

학습서 9장 Stage 0~8 대응 (**2차 목표 · 제어 평면·검증**). 모든 하위 패키지의 `__init__.py`를 해당 패키지 말미에 배치해 전방·순환 임포트 `0`건(AST 증명 완료)을 보장하며, 모든 함수가 `ruff C901 <= 10`, 확장 순환 복잡도 `<= 12`, 모듈 임포트 팬아웃 `<= 15`를 충족합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 70 | [`kray/__init__.py`](../kray/__init__.py) | 143 | eBPF Wire-to-Code Tracer 루트 패키지 상수·원격 환경 설정 SSOT 및 PEP 562 지연 색상 정책 | 없음 (리프) | `python3 -B -W error -c 'import kray'` |
| 71 | [`kray/abi/constants.py`](../kray/abi/constants.py) | 118 | 64B KrayEvent 및 16B KrayRuntimeCfg 커널 ABI 상수·레이어 ID·분리된 IntFlag 정의 | 없음 (리프) | `python3 -B -W error -c 'import kray.abi.constants'` |
| 72 | [`kray/_pep517.py`](../kray/_pep517.py) | 216 | 외부 의존성 0개 순수 stdlib PEP 517/660 휠·편집모드·sdist 빌드 백엔드 | `constants.py` | `python3 -B -W error -c 'import kray._pep517'` |
| 73 | [`kray/abi/events.py`](../kray/abi/events.py) | 282 | 16B KrayRuntimeCfg·64B KrayEvent 바이너리 ABI 구조체와 순수 오프셋·이벤트 변환 유틸리티 | `constants.py` | `python3 -B -W error -c 'import kray.abi.events'` |
| 74 | [`kray/abi/metadata_decoder.py`](../kray/abi/metadata_decoder.py) | 176 | 64B KrayEvent의 (layer_type, call_depth) 및 비트 패킹 메타데이터 순수 디코더 | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.abi.metadata_decoder'` |
| 75 | [`kray/abi/__init__.py`](../kray/abi/__init__.py) | 148 | eBPF 커널 ABI 상수·구조체·메타데이터 디코더 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.abi'` |
| 76 | [`kray/catalog_100.py`](../kray/catalog_100.py) | 970 | 100종 실전 단일-VM eBPF Wire-to-Code 랩 시나리오 카탈로그 데이터 테이블 | 없음 (리프) | `python3 -B -W error -c 'import kray.catalog_100'` |
| 77 | [`kray/transport/cache_store.py`](../kray/transport/cache_store.py) | 530 | 범용 상한 LRU 인메모리 캐시·공용 0o700 소유자 검증 디렉터리·원자적 디스크 I/O 어댑터 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.cache_store'` |
| 78 | [`kray/transport/cli_policy.py`](../kray/transport/cli_policy.py) | 215 | 횡단 CLI 표준 커널(NO_COLOR·TERM=dumb·독립 스트림 색상·XDG·SIGPIPE·POSIX '--') | `cache_store.py` | `python3 -B -W error -c 'import kray.transport.cli_policy'` |
| 79 | [`kray/transport/process_runner.py`](../kray/transport/process_runner.py) | 228 | PID 단위 안전한 자식 프로세스 수명 관리 컨텍스트 매니저 및 종료 유틸리티 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.process_runner'` |
| 80 | [`kray/transport/safe_regex.py`](../kray/transport/safe_regex.py) | 229 | ReDoS(중첩 수량자·길이 상한) 방어 정규식 검증 및 컴파일 유틸리티 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.safe_regex'` |
| 81 | [`kray/transport/ssh_transport.py`](../kray/transport/ssh_transport.py) | 293 | SSH ControlMaster·rsync 전송 옵션 단일 진실 원천(SSOT) 및 프로세스 캐시 ControlPath | `kray/__init__.py`, `constants.py`, `cache_store.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.transport.ssh_transport'` |
| 82 | [`kray/transport/__init__.py`](../kray/transport/__init__.py) | 125 | L0 인프라 전송 어댑터(CLI 정책·안전 정규식·SSH·프로세스·범용 LRU 캐시) PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport'` |
| 83 | [`kray/cli/daemon_locator.py`](../kray/cli/daemon_locator.py) | 217 | 설치 경로·PATH·환경변수 기반 kray-daemon/tracer_daemon 바이너리 탐색 SSOT | `kray/__init__.py` | `python3 -B -W error -c 'import kray.cli.daemon_locator'` |
| 84 | [`kray/cli/kray_help.py`](../kray/cli/kray_help.py) | 147 | 통합 메인 CLI(kray) 도움말·버전·서브커맨드 매뉴얼 렌더러 | `kray/__init__.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.cli.kray_help'` |
| 85 | [`kray/cli/trace_args.py`](../kray/cli/trace_args.py) | 425 | krayctl trace 및 remote_target.py 공통 CLI 인자 파서(Value Object·EC-29/30 검증) | 없음 (리프) | `python3 -B -W error -c 'import kray.cli.trace_args'` |
| 86 | [`kray/cli/completion.py`](../kray/cli/completion.py) | 175 | kray CLI용 zsh·bash·fish 셸 자동완성 스크립트 생성기 | `kray/__init__.py`, `trace_args.py` | `python3 -B -W error -c 'import kray.cli.completion'` |
| 87 | [`kray/cli/doctor.py`](../kray/cli/doctor.py) | 311 | kray doctor 커널 BTF·JIT·tracefs·권한·데몬 설치 사전 진단기(로컬/원격·JSON 출력) | `kray/__init__.py`, `daemon_locator.py`, `trace_args.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.doctor'` |
| 88 | [`kray/help_docs.py`](../kray/help_docs.py) | 328 | krayctl 도움말·매뉴얼·치트시트 렌더러(stdout 전용 --help·NO_COLOR 동적 팔레트) | `kray/__init__.py`, `trace_args.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.help_docs'` |
| 89 | [`kray/correlator/request_correlator.py`](../kray/correlator/request_correlator.py) | 264 | 64B KrayEvent 요청별 상관기(CQS 분리·상한 버퍼·유한 샘플링률·불변 백필·LCOM4=1 응집) | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.correlator.request_correlator'` |
| 90 | [`kray/correlator/sim_correlator.py`](../kray/correlator/sim_correlator.py) | 395 | 64B KrayEvent 스트림의 단일 스레드 토폴로지 해석·요청 선택·메타데이터 디코딩 및 L7 심볼 상관기 | `constants.py`, `events.py`, `metadata_decoder.py`, `request_correlator.py` | `python3 -B -W error -c 'import kray.correlator.sim_correlator'` |
| 91 | [`kray/correlator/__init__.py`](../kray/correlator/__init__.py) | 52 | 64B KrayEvent 요청 상관기·스레드 토폴로지·시뮬레이터 상관 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.correlator'` |
| 92 | [`kray/proto/models.py`](../kray/proto/models.py) | 253 | 프로토콜 디섹터 핵심 값 객체(DissectedField, DissectedFrame, ProtocolSpec SSOT) 및 Hex 덤프 포매터 | 없음 (리프) | `python3 -B -W error -c 'import kray.proto.models'` |
| 93 | [`kray/proto/dissectors_l3_l4.py`](../kray/proto/dissectors_l3_l4.py) | 347 | L3/L4 전송 계층(TCP, UDP, SCTP, QUIC, ICMP/v6) 패킷 프레임 해부기 | `models.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.proto.dissectors_l3_l4'` |
| 94 | [`kray/proto/dissectors_l2_l4.py`](../kray/proto/dissectors_l2_l4.py) | 336 | OSI L2~L4 링크·네트워크·전송 프로토콜 디섹터(Ethernet/VLAN/QinQ/Wi-Fi/BT/ARP/ICMP/IPv4/IPv6/TCP/UDP/FullStack) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l2_l4'` |
| 95 | [`kray/proto/dissectors_l7_db_mq.py`](../kray/proto/dissectors_l7_db_mq.py) | 353 | L7 데이터베이스·메시지 브로커(MySQL, PostgreSQL, Redis, Kafka, AMQP, MQTT) 프레임 해부기 | `models.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.proto.dissectors_l7_db_mq'` |
| 96 | [`kray/proto/dissectors_l7_data.py`](../kray/proto/dissectors_l7_data.py) | 354 | 데이터·메시징·DNS L7 프로토콜 디섹터(DNS, Redis RESP2/3, MySQL, PostgreSQL, Kafka, MQTT) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_data'` |
| 97 | [`kray/proto/dissectors_l7_storage.py`](../kray/proto/dissectors_l7_storage.py) | 367 | 스토리지·파일·원격관리·캐시·IPC 프로토콜 디섹터(SSH, NTP, AF_UNIX, NFS, SMB2/3, FTP, iSCSI, Memcached) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_storage'` |
| 98 | [`kray/proto/dissectors_l7_web.py`](../kray/proto/dissectors_l7_web.py) | 635 | 웹·보안 L6/L7 프로토콜 디섹터(HTTP/1.1, HTTP/2+gRPC, TLS 1.2/1.3, WebSocket) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_web'` |
| 99 | [`kray/proto/sample_factories.py`](../kray/proto/sample_factories.py) | 321 | 30종 프로토콜 순수 와이어 샘플 바이트 팩토리 함수 집합(단일 진실 원천 등록용 리프 모듈) | 없음 (리프) | `python3 -B -W error -c 'import kray.proto.sample_factories'` |
| 100 | [`kray/proto/catalog.py`](../kray/proto/catalog.py) | 418 | 22종 핵심 + 8종 확장 프로토콜 단일 진실 원천(ProtocolRegistry) 및 파생 포트·카탈로그 테이블 | `dissectors_l2_l4.py`, `dissectors_l7_data.py`, `dissectors_l7_storage.py`, `dissectors_l7_web.py`, 외 2개 | `python3 -B -W error -c 'import kray.proto.catalog'` |
| 101 | [`kray/proto/detector.py`](../kray/proto/detector.py) | 345 | 위치 결합도 제거·SSOT 포트/강한 매직 우선 프로토콜 감지기 및 정규 ID 마스터 디섹터(EC-02) | `catalog.py`, `models.py` | `python3 -B -W error -c 'import kray.proto.detector'` |
| 102 | [`kray/proto/packet_display.py`](../kray/proto/packet_display.py) | 289 | 라이브 200B 커널 패킷 샘플(kray_pkt_sample_t) 16진수·ASCII·계층 해부 및 자격 증명 마스킹 디스플레이(compact/detail/hex/json) | `models.py`, `dissectors_l2_l4.py`, `detector.py` | `python3 -B -W error -c 'import kray.proto.packet_display'` |
| 103 | [`kray/proto/sample_builder.py`](../kray/proto/sample_builder.py) | 28 | ProtocolRegistry 단일 진실 원천에 위임하는 30종 프로토콜 샘플 와이어 프레임 생성 파사드 | `catalog.py` | `python3 -B -W error -c 'import kray.proto.sample_builder'` |
| 104 | [`kray/proto/formatter.py`](../kray/proto/formatter.py) | 487 | REGISTRY 파생 포트 분류·프로토콜 트리 포매터·IEEE 802 안내·22종 자동감지+디섹트 자가검증 CLI | `constants.py`, `catalog.py`, `detector.py`, `models.py`, 외 2개 | `python3 -B -W error -c 'import kray.proto.formatter'` |
| 105 | [`kray/proto/__init__.py`](../kray/proto/__init__.py) | 163 | 30종 프로토콜 디섹터·감지기·레지스트리·포매터 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.proto'` |
| 106 | [`kray/sla/c_templates.py`](../kray/sla/c_templates.py) | 779 | Open-Loop 벤치마크용 임베디드 C 서버(FAST_HTTP_SERVER_C) 및 부하생성기(OPENLOOP_GEN_C) 소스 템플릿 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla.c_templates'` |
| 107 | [`kray/sla/kernel_introspect.py`](../kray/sla/kernel_introspect.py) | 441 | Linux sysctl·bpftool·tracefs·/proc 조회 및 워커 스레드 안전 SysctlGuard 어댑터 | `constants.py`, `process_runner.py` | `python3 -B -W error -c 'import kray.sla.kernel_introspect'` |
| 108 | [`kray/sla/openloop_stats.py`](../kray/sla/openloop_stats.py) | 450 | Open-Loop 지연 퍼센타일·RFC 5481 PDV·RFC 3393/5481 IPDV·BPF 델타·ABABAB SLA 순수 통계 엔진 및 TypedDict 스키마 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla.openloop_stats'` |
| 109 | [`kray/sla/harness_runner.py`](../kray/sla/harness_runner.py) | 183 | SLA 벤치마크 C 하네스(fast_http_srv·openloop_gen) 컴파일·실행 및 준비 대기 어댑터 | `c_templates.py`, `kernel_introspect.py`, `openloop_stats.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.sla.harness_runner'` |
| 110 | [`kray/sla/bpf_introspect.py`](../kray/sla/bpf_introspect.py) | 118 | kernel_introspect·harness_runner 분리 후 하위 호환성을 유지하는 PEP 562 지연 파사드 | `harness_runner.py`, `kernel_introspect.py` | `python3 -B -W error -c 'import kray.sla.bpf_introspect'` |
| 111 | [`kray/sla/pillars.py`](../kray/sla/pillars.py) | 602 | SLA 벤치마크 3대 필러(ManagedSubprocess 수명관리·dropped_samples 전파·OpenLoopSlaConfig 직수용) | `constants.py`, `harness_runner.py`, `kernel_introspect.py`, `openloop_stats.py`, 외 1개 | `python3 -B -W error -c 'import kray.sla.pillars'` |
| 112 | [`kray/sla/scorecard_sections.py`](../kray/sla/scorecard_sections.py) | 364 | SLA 성적표 Pillar 1/2/3 마크다운 표 섹션 렌더러 및 이스케이프 헬퍼 | `openloop_stats.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.sla.scorecard_sections'` |
| 113 | [`kray/sla/scorecard_renderer.py`](../kray/sla/scorecard_renderer.py) | 401 | SLA 벤치마크 JSON 리포트를 순수 메모리 연산으로 결정론적 Markdown 성적표로 렌더링하는 모듈 | `constants.py`, `openloop_stats.py` | `python3 -B -W error -c 'import kray.sla.scorecard_renderer'` |
| 114 | [`kray/sla/runner.py`](../kray/sla/runner.py) | 329 | SLA 벤치마크 로컬/원격 실행 오케스트레이터·CLI 파서·SIGTERM 원복·RFC 8259 JSON 출력 | `kray/__init__.py`, `constants.py`, `harness_runner.py`, `kernel_introspect.py`, 외 4개 | `python3 -B -W error -c 'import kray.sla.runner'` |
| 115 | [`kray/sla/__init__.py`](../kray/sla/__init__.py) | 129 | SLA 벤치마크 순수 통계·C 템플릿·커널 어댑터·필러·렌더러 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla'` |
| 116 | [`kray/symbolicator/perf_map.py`](../kray/symbolicator/perf_map.py) | 351 | Linux `/tmp/perf-<pid>.map` 보안 파서(`O_NOFOLLOW`·CWE-117)·컨테이너 `NSpid`·핫리로드 심볼리케이터 | Python 3.9+ 표준 라이브러리 전용 | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.symbolicator.perf_map'` |
| 117 | [`kray/symbolicator/proc_maps.py`](../kray/symbolicator/proc_maps.py) | 61 | Linux /proc/<PID>/maps 실행 가능(r-xp) 메모리 세그먼트 순수 파서 | 없음 (리프) | `python3 -B -W error -c 'import kray.symbolicator.proc_maps'` |
| 118 | [`kray/symbolicator/toolchain.py`](../kray/symbolicator/toolchain.py) | 152 | ELF 매직 검증·네이티브 툴체인(readelf/nm/objdump/addr2line/dot) 조회 및 심볼리케이터 LRU 캐시 | `cache_store.py` | `python3 -B -W error -c 'import kray.symbolicator.toolchain'` |
| 119 | [`kray/symbolicator/elf_parser.py`](../kray/symbolicator/elf_parser.py) | 536 | ELF .text 섹션·.symtab/.dynsym(readelf/nm) 로컬 및 원격 SSH 배치 심볼 파서·오프셋 해석 SSOT | `toolchain.py`, `cache_store.py`, `ssh_transport.py` | `python3 -B -W error -c 'import kray.symbolicator.elf_parser'` |
| 120 | [`kray/symbolicator/disassembler.py`](../kray/symbolicator/disassembler.py) | 380 | Stripped 바이너리 objdump -d 역어셈블리·분기 타깃 탐색 및 도메인 Bounded LRU 캐시 | `events.py`, `elf_parser.py`, `toolchain.py`, `cache_store.py`, 외 1개 | `python3 -B -W error -c 'import kray.symbolicator.disassembler'` |
| 121 | [`kray/symbolicator/source_extractor.py`](../kray/symbolicator/source_extractor.py) | 258 | C/C++ DWARF(nm+addr2line) 및 소스 파일 스캔 기반 코드 증거 추출기 | `constants.py`, `toolchain.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.symbolicator.source_extractor'` |
| 122 | [`kray/symbolicator/symbolicator.py`](../kray/symbolicator/symbolicator.py) | 317 | 3-Tier ELF/DWARF/Stripped 심볼리케이터 파사드 클래스(BinarySymbolicator, LCOM4=1, 공개 경로 해석 API) | `constants.py`, `events.py`, `disassembler.py`, `elf_parser.py`, 외 5개 | `python3 -B -W error -c 'import kray.symbolicator.symbolicator'` |
| 123 | [`kray/symbolicator/__init__.py`](../kray/symbolicator/__init__.py) | 126 | 3-Tier ELF/DWARF/Stripped 심볼리케이터 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.symbolicator'` |
| 124 | [`kray/render/dashboard_html.py`](../kray/render/dashboard_html.py) | 323 | 인터랙티브 7-Layer 웹 대시보드 HTML 생성기(EC-19 허구 비교 수치 제거·XSS 방어) | `cache_store.py` | `python3 -B -W error -c 'import kray.render.dashboard_html'` |
| 125 | [`kray/render/graphviz_renderer.py`](../kray/render/graphviz_renderer.py) | 429 | 4-Tier Graphviz DOT/SVG 토폴로지 렌더러(자체 SVG_CACHE·동기/비동기 캡슐화·라벨 이스케이프) | `constants.py`, `dashboard_html.py`, `toolchain.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.render.graphviz_renderer'` |
| 126 | [`kray/render/text_exporters.py`](../kray/render/text_exporters.py) | 134 | Mermaid 시퀀스·FlameGraph 접힌 스택·7-Layer 터미널 매트릭스 텍스트 렌더러 | `constants.py` | `python3 -B -W error -c 'import kray.render.text_exporters'` |
| 127 | [`kray/render/__init__.py`](../kray/render/__init__.py) | 74 | L2 시각화 및 텍스트 내보내기 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.render'` |
| 128 | [`kray/runtime/bpf_map_ops.py`](../kray/runtime/bpf_map_ops.py) | 296 | Linux BPF 고정 맵(PINNED_RUNTIME_CONFIG_MAP)·/proc 스캔·루프백 프로브·uprobe 오프셋 해석 SSOT | `constants.py`, `events.py`, `process_runner.py` | `python3 -B -W error -c 'import kray.runtime.bpf_map_ops'` |
| 129 | [`kray/runtime/c_harness_bridge.py`](../kray/runtime/c_harness_bridge.py) | 176 | C 시뮬레이션 하네스(libtracer_kernel_sim) 원자적 컴파일 및 ctypes 브리지 | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.runtime.c_harness_bridge'` |
| 130 | [`kray/runtime/capture_parser.py`](../kray/runtime/capture_parser.py) | 274 | 라이브 JSONL 이벤트 파싱·와이어 네트워크 메타데이터 요약 및 프로토콜 필터 순수 도메인 모듈 | `constants.py`, `events.py`, `metadata_decoder.py` | `python3 -B -W error -c 'import kray.runtime.capture_parser'` |
| 131 | [`kray/runtime/slo_snapshot.py`](../kray/runtime/slo_snapshot.py) | 427 | DRAFT-4 비침습 타겟 프로파일(`spring-postgres`) 및 `R_net`·`R_tail`·`R_verdict`·`L2..L7` 분위수 정적 JSON 스냅샷 코어 | `kray/abi/constants.py`, `kray/runtime/capture_parser.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.slo_snapshot'` |
| 132 | [`kray/runtime/comparison.py`](../kray/runtime/comparison.py) | 114 | 패치 전/후 ai_diagnosis.json 비교기(EC-13 허용 루트 경로 탈출 차단) | `cache_store.py` | `python3 -B -W error -c 'import kray.runtime.comparison'` |
| 133 | [`kray/runtime/layer_metrics.py`](../kray/runtime/layer_metrics.py) | 366 | Stage-2 7-Layer 이벤트 나노초 누적 집계(LayerMetrics) 및 불변 값 객체(DiagnosisContext·HopSpec) | `constants.py`, `events.py`, `metadata_decoder.py`, `sim_correlator.py` | `python3 -B -W error -c 'import kray.runtime.layer_metrics'` |
| 134 | [`kray/runtime/diagnostics_layers.py`](../kray/runtime/diagnostics_layers.py) | 454 | Stage-3 7-Layer 진단 딕셔너리(L2~L7)·네트워크 레이어 진단·병목 분류 순수 조립기 | `constants.py`, `layer_metrics.py` | `python3 -B -W error -c 'import kray.runtime.diagnostics_layers'` |
| 135 | [`kray/runtime/diagnostics_timeline.py`](../kray/runtime/diagnostics_timeline.py) | 328 | 7계층 `hop_timeline` 조립, 병목 홉 판별 및 개선 전/후 권고안 생성기 | `constants.py`, `layer_metrics.py`, `symbolicator.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.diagnostics_timeline'` |
| 136 | [`kray/runtime/diagnostics_hops.py`](../kray/runtime/diagnostics_hops.py) | 274 | `HopSpec` 기반 L2~L7 홉 딕셔너리 조립 및 심볼·소스 메타데이터 부착기 | `constants.py`, `diagnostics_timeline.py`, `layer_metrics.py`, `safe_regex.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.diagnostics_hops'` |
| 137 | [`kray/runtime/diagnostics_builder.py`](../kray/runtime/diagnostics_builder.py) | 298 | Stage-3 HopSpec 타임라인·7-Layer 진단 번들·병목 분류 순수 도메인 조립기 | `constants.py`, `events.py`, `diagnostics_layers.py`, `layer_metrics.py`, 외 2개 | `python3 -B -W error -c 'import kray.runtime.diagnostics_builder'` |
| 138 | [`kray/runtime/linux_daemon_runner.py`](../kray/runtime/linux_daemon_runner.py) | 335 | 로컬 Linux eBPF 데몬(tracer_daemon) 기동·/proc/maps 스냅샷·Uprobe 심볼 선택 어댑터 | `constants.py`, `events.py`, `daemon_locator.py`, `bpf_map_ops.py`, 외 4개 | `python3 -B -W error -c 'import kray.runtime.linux_daemon_runner'` |
| 139 | [`kray/runtime/port_discovery.py`](../kray/runtime/port_discovery.py) | 279 | 0..65535 포트 명세 파서 및 활성 OS 소켓·8종 프로토콜 인벤토리 탐색기 | `constants.py` | `python3 -B -W error -c 'import kray.runtime.port_discovery'` |
| 140 | [`kray/runtime/remote_vm_capture.py`](../kray/runtime/remote_vm_capture.py) | 153 | macOS 호스트에서 원격 Linux VM으로 라이브 eBPF 트레이스를 위임하는 SSH 브리지 어댑터 | `constants.py`, `events.py`, `bpf_map_ops.py`, `capture_parser.py`, 외 3개 | `python3 -B -W error -c 'import kray.runtime.remote_vm_capture'` |
| 141 | [`kray/runtime/sim_capture.py`](../kray/runtime/sim_capture.py) | 66 | C 시뮬레이션 하네스(libtracer_kernel_sim) Wire-to-Code 이벤트 캡처 어댑터 | `events.py`, `c_harness_bridge.py` | `python3 -B -W error -c 'import kray.runtime.sim_capture'` |
| 142 | [`kray/runtime/live_capture.py`](../kray/runtime/live_capture.py) | 232 | Wire-to-Code 캡처 오케스트레이터(CaptureConfig·엄격 계약 검증·FF-06 분해 파사드) | `sim_correlator.py`, `bpf_map_ops.py`, `capture_parser.py`, `linux_daemon_runner.py`, 외 3개 | `python3 -B -W error -c 'import kray.runtime.live_capture'` |
| 143 | [`kray/runtime/pipeline.py`](../kray/runtime/pipeline.py) | 209 | 4단계(Capture → Aggregate → Diagnose → Emit) Wire-to-Code 트레이스 파이프라인 실행기 | `graphviz_renderer.py`, `bpf_map_ops.py`, `diagnostics_builder.py`, `live_capture.py`, 외 2개 | `python3 -B -W error -c 'import kray.runtime.pipeline'` |
| 144 | [`kray/runtime/__init__.py`](../kray/runtime/__init__.py) | 122 | L2 Wire-to-Code 실행 런타임 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.runtime'` |
| 145 | [`kray/cli/remote_trace_ops.py`](../kray/cli/remote_trace_ops.py) | 391 | 원격 Rocky Linux 9.8 게스트 라이브 eBPF 트레이스 실행기(SSOT 위임·FF-03 준수) | `trace_args.py`, `proto/__init__.py`, `bpf_map_ops.py`, `elf_parser.py`, 외 2개 | `python3 -B -W error -c 'import kray.cli.remote_trace_ops'` |
| 146 | [`kray/cli/remote_claims.py`](../kray/cli/remote_claims.py) | 133 | 원격 리눅스 게스트 5대 실증 클레임(Claims 1–5) 검증 실행기 | `kray/cli/trace_args.py`, `kray/runtime/bpf_map_ops.py`, `kray/transport/process_runner.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.remote_claims'` |
| 147 | [`kray/cli/remote_batch_handlers.py`](../kray/cli/remote_batch_handlers.py) | 209 | 100시나리오 배치 검증 비-트레이스 전략 핸들러(`proto`/`selftest`/`agent`/`remote_action`) 및 슬로우 컨슈머 프로브 | `kray/cli/trace_args.py`, `kray/transport/process_runner.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.remote_batch_handlers'` |
| 148 | [`kray/cli/remote_verify_ops.py`](../kray/cli/remote_verify_ops.py) | 277 | 원격 게스트 5대 실증 클레임 검증 및 100개 시나리오 배치 실행기(FF-03·SSOT) | `trace_args.py`, `bpf_map_ops.py`, `elf_parser.py`, `process_runner.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.remote_verify_ops'` |
| 149 | [`kray/cli/__init__.py`](../kray/cli/__init__.py) | 84 | L3 CLI 인자 파싱 및 원격 게스트 실행 오퍼레이션 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.cli'` |
| 150 | [`kray/remote_target.py`](../kray/remote_target.py) | 428 | Rocky Linux 9.8 게스트 원격 실행 파사드 및 진입점(L3 kray.cli·L2 bpf_map_ops 위임) | `cli/__init__.py`, `remote_trace_ops.py`, `remote_verify_ops.py`, `trace_args.py`, 외 3개 | `python3 -B -W error -c 'import kray.remote_target'` |
| 151 | [`kray/gateway/state_store.py`](../kray/gateway/state_store.py) | 303 | MCP/REST 공유 런타임 상태 저장소(펜싱 토큰·락 순서 보장·엄격 입력 검증) | `bpf_map_ops.py`, `c_harness_bridge.py`, `cache_store.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.gateway.state_store'` |
| 152 | [`kray/gateway/mcp_server.py`](../kray/gateway/mcp_server.py) | 502 | JSON-RPC 2.0 MCP 게이트웨이 서버(6개 도구·스냅샷 캡슐화·엄격 파라미터 계약) | `constants.py`, `state_store.py`, `bpf_map_ops.py`, `c_harness_bridge.py`, 외 4개 | `python3 -B -W error -c 'import kray.gateway.mcp_server'` |
| 153 | [`kray/gateway/rest_server.py`](../kray/gateway/rest_server.py) | 490 | HTTP REST API 게이트웨이 및 순수 인프로세스 요청 프로세서(EC-14 바디 한도·단일 위임) | `constants.py`, `mcp_server.py`, `port_discovery.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.gateway.rest_server'` |
| 154 | [`kray/gateway/tui.py`](../kray/gateway/tui.py) | 166 | 인터랙티브 터미널 TUI 진단 메뉴 디스패처(디스패치 테이블 기반 FF-03 준수) | `dashboard_html.py`, `graphviz_renderer.py`, `text_exporters.py`, `comparison.py`, 외 1개 | `python3 -B -W error -c 'import kray.gateway.tui'` |
| 155 | [`kray/gateway/__init__.py`](../kray/gateway/__init__.py) | 74 | L3 MCP·REST·TUI 게이트웨이 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.gateway'` |
| 156 | [`kray/cli/agent_cli.py`](../kray/cli/agent_cli.py) | 273 | 패키지 내장 kray agent(AI 진단·SVG/HTML·MCP·REST·TUI) CLI 실행기 | `constants.py`, `gateway/__init__.py`, `render/__init__.py`, `runtime/__init__.py`, 외 3개 | `python3 -B -W error -c 'import kray.cli.agent_cli'` |
| 157 | [`kray/cli/snapshot_cli.py`](../kray/cli/snapshot_cli.py) | 131 | `kray snapshot` 명령줄 진입점(JSONL 입력 -> DRAFT-4 정적 JSON 스냅샷 출력) | `kray/__init__.py`, `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.snapshot_cli'` |
| 158 | [`kray/host_ops_install.py`](../kray/host_ops_install.py) | 147 | `kray install` / `kray uninstall` PATH 심링크 설치·제거기 | `kray/__init__.py`, `kray/cli/trace_args.py`, `kray/transport/cli_policy.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.host_ops_install'` |
| 159 | [`kray/host_ops_suites.py`](../kray/host_ops_suites.py) | 224 | `kray chaos` / `claims` / `run-all` / `test` 호스트 측 스위트 오케스트레이터(`HostOpsSuiteDeps`) | `kray/__init__.py`, `kray/cli/trace_args.py`, `kray/help_docs.py`, `kray/transport/ssh_transport.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.host_ops_suites'` |
| 160 | [`kray/host_ops.py`](../kray/host_ops.py) | 417 | 호스트 측 krayctl 서브커맨드 실행기(PEP 562 __dir__·FF-03·SSOT SSH·R1 심링크) | `kray/__init__.py`, `trace_args.py`, `help_docs.py`, `cli_policy.py`, 외 3개 | `python3 -B -W error -c 'import kray.host_ops'` |
| 161 | [`kray/cli/kray_trace.py`](../kray/cli/kray_trace.py) | 335 | 프로덕션 우선 독립 실행 `kray trace` 실행기(로컬 kray-daemon·원격 SSH 직접 스트리밍·--demo 분리) | `kray/__init__.py`, `daemon_locator.py`, `kray_help.py`, `trace_args.py`, 외 4개 | `python3 -B -W error -c 'import kray.cli.kray_trace'` |
| 162 | [`kray/verify_scenarios.py`](../kray/verify_scenarios.py) | 238 | 100개 실전 I/O·커널 장애 검증 랩 카탈로그 조회 및 실행기(EC-31 fail-fast·FF-03) | `kray/__init__.py`, `catalog_100.py`, `trace_args.py`, `help_docs.py`, 외 2개 | `python3 -B -W error -c 'import kray.verify_scenarios'` |
| 163 | [`kray/cli/krayctl_main.py`](../kray/cli/krayctl_main.py) | 151 | krayctl 최상위 명령 디스패처(POSIX '--'·stderr 독립 ANSI 색상·help 토픽 검증) | `kray/__init__.py`, `help_docs.py`, `host_ops.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.krayctl_main'` |
| 164 | [`kray/cli/kray_main.py`](../kray/cli/kray_main.py) | 262 | 독립 설치형 대표 CLI `kray` 최상위 지연 디스패처(--host/--daemon·전 서브커맨드 통합) | `kray/__init__.py`, `kray_help.py`, `trace_args.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.kray_main'` |
| 165 | [`kray/__main__.py`](../kray/__main__.py) | 25 | `python3 -m kray` 모듈 실행 진입점 | `kray_main.py` | `python3 -B -m kray --version` |
| 166 | [`bin/kray`](../bin/kray) | 40 | sys.dont_write_bytecode=True를 설정해 kray.cli.kray_main을 호출하는 진입점 | `kray_main.py` | `python3 -B bin/kray --version` |

## Phase 5 · 스크립트·웹 자산·VHS 녹화·원전 동기화·지속적 통합 및 릴리스 (`scripts/` 11개 · `docs/` 웹 · `tapes/` · `ref/sync_ref.py` · `.github/workflows/`) (32파일 · 11,455줄)

학습서 9장 Stage 9 대응. 정적 웹 자산과 `tapes/_common.tape` -> `tapes/01..08*.tape`를 `scripts/build_site.py`보다 먼저 배치했으며, 실커널 9종 패킷 검증기 `verify_live_kernel_packets.py`, ADR-02 Phase 1 검증기 `verify_phase1_live_e2e.py`, DRAFT-4 스냅샷 검증기 `verify_draft4_snapshot.py`와 지속적 통합 워크플로 `.github/workflows/ci.yml`을 포함합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 167 | [`scripts/package_release.py`](../scripts/package_release.py) | 272 | GitHub Releases용 멀티 아키텍처 kray tar.gz 아카이브 및 SHA256SUMS 생성기 | `kray/__init__.py`, `completion.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/package_release.py').read_text(encoding='utf-8'))"` |
| 168 | [`scripts/verify_release_gate.py`](../scripts/verify_release_gate.py) | 1012 | B안 배포 전 다중 검증 게이트(ELF 하드닝·다중 배포판 설치·실커널 eBPF/Uprobe·macOS SSH 원격 추적) | 없음 (리프) | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_release_gate.py').read_text(encoding='utf-8'))"` |
| 169 | [`docs/.nojekyll`](../docs/.nojekyll) | 0 | GitHub Pages Jekyll 파서 비활성화 마커 파일 | 없음 (리프) | `test -e docs/.nojekyll` (이후 `build_site.py --check --strict --json`) |
| 170 | [`docs/favicon.svg`](../docs/favicon.svg) | 8 | 정적 웹 쇼케이스 브라우저 탭 SVG 파비콘 | 없음 (리프) | `test -e docs/favicon.svg` (이후 `build_site.py --check --strict --json`) |
| 171 | [`docs/styles.css`](../docs/styles.css) | 1333 | 정적 쇼케이스 라이트·다크 레이아웃 및 반응형 스타일시트 | 없음 (리프) | `test -e docs/styles.css` (이후 `build_site.py --check --strict --json`) |
| 172 | [`docs/index.html`](../docs/index.html) | 821 | GitHub Pages 인터랙티브 쇼케이스 정적 HTML 본문 | 없음 (리프) | `test -e docs/index.html` (이후 `build_site.py --check --strict --json`) |
| 173 | [`docs/app.js`](../docs/app.js) | 1040 | docs/data.json 기반 8종 시나리오·프로토콜·100랩·9장 학습서 렌더러 | 없음 (리프) | `test -e docs/app.js` (이후 `build_site.py --check --strict --json`) |
| 174 | [`tapes/_common.tape`](../tapes/_common.tape) | 12 | 실커널 VHS 터미널 녹화 공통 폰트·테마·창 크기 설정 조각 | 없음 (리프) | `test -s tapes/_common.tape` (공통 설정 조각) |
| 175 | [`tapes/01-doctor-and-version.tape`](../tapes/01-doctor-and-version.tape) | 27 | VHS 녹화 01: kray --version 및 원격 커널 사전 진단(kray doctor) | `_common.tape` | `test -s tapes/01-doctor-and-version.tape` (VHS 실행 시 `vhs tapes/01-doctor-and-version.tape`) |
| 176 | [`tapes/02-always-on-node-keepalive.tape`](../tapes/02-always-on-node-keepalive.tape) | 30 | VHS 녹화 02: 비모의 Node.js v24 Keep-Alive Always-On 상시 관측 실커널 추적 | `_common.tape` | `test -s tapes/02-always-on-node-keepalive.tape` (VHS 실행 시 `vhs tapes/02-always-on-node-keepalive.tape`) |
| 177 | [`tapes/03-jvm-runtime-always-on.tape`](../tapes/03-jvm-runtime-always-on.tape) | 30 | VHS 녹화 03: 비모의 OpenJDK 25 자바 가상 머신 Always-On 실커널 추적 | `_common.tape` | `test -s tapes/03-jvm-runtime-always-on.tape` (VHS 실행 시 `vhs tapes/03-jvm-runtime-always-on.tape`) |
| 178 | [`tapes/04-native-c-uprobe-json.tape`](../tapes/04-native-c-uprobe-json.tape) | 30 | VHS 녹화 04: 즉석 컴파일 네이티브 C L7 Uprobe JSONL On-CPU/Off-CPU 분리 | `_common.tape` | `test -s tapes/04-native-c-uprobe-json.tape` (VHS 실행 시 `vhs tapes/04-native-c-uprobe-json.tape`) |
| 179 | [`tapes/05-agent-live-diagnosis.tape`](../tapes/05-agent-live-diagnosis.tape) | 38 | VHS 녹화 05: 비모의 Python 3.9 agent --mode live 진단 번들 생성 | `_common.tape` | `test -s tapes/05-agent-live-diagnosis.tape` (VHS 실행 시 `vhs tapes/05-agent-live-diagnosis.tape`) |
| 180 | [`tapes/06-verify-live-100-and-always-on.tape`](../tapes/06-verify-live-100-and-always-on.tape) | 29 | VHS 녹화 06: 단일 VM 100개 시나리오 검증 배치 및 Always-On 실행 | `_common.tape` | `test -s tapes/06-verify-live-100-and-always-on.tape` (VHS 실행 시 `vhs tapes/06-verify-live-100-and-always-on.tape`) |
| 181 | [`tapes/07-selftest-and-proto-pipe.tape`](../tapes/07-selftest-and-proto-pipe.tape) | 29 | VHS 녹화 07: 네이티브 7/7 BPF 셀프테스트 및 오프라인 프로토콜 파이프 해부 | `_common.tape` | `test -s tapes/07-selftest-and-proto-pipe.tape` (VHS 실행 시 `vhs tapes/07-selftest-and-proto-pipe.tape`) |
| 182 | [`tapes/08-cli-guardrails-and-doctor-json.tape`](../tapes/08-cli-guardrails-and-doctor-json.tape) | 28 | VHS 녹화 08: EX_USAGE(64) 실패 닫힘 가드레일 및 doctor JSON 출력 | `_common.tape` | `test -s tapes/08-cli-guardrails-and-doctor-json.tape` (VHS 실행 시 `vhs tapes/08-cli-guardrails-and-doctor-json.tape`) |
| 183 | [`scripts/showcase_scenarios.py`](../scripts/showcase_scenarios.py) | 282 | kray GitHub Pages 쇼케이스의 8종 실사용 VHS 시나리오 · 7계층 커널 훅 지도 · 5대 기술 명세 기둥 정적 메타데이터 | 없음 (리프) | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/showcase_scenarios.py').read_text(encoding='utf-8'))"` |
| 184 | [`scripts/site_data.py`](../scripts/site_data.py) | 1062 | kray GitHub Pages 정적 쇼케이스 데이터 조립 · 경로 살균 · GIF89a 블록 검증 · OWASP ASVS 정적 보안 감사 순수 코어 | `showcase_scenarios.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/site_data.py').read_text(encoding='utf-8'))"` |
| 185 | [`scripts/verify_phase1_live_e2e.py`](../scripts/verify_phase1_live_e2e.py) | 617 | Rocky Linux 9.8 실커널 ADR-02 Phase 1 Tier 3/4 검증기(Python asyncio·Node.js v24·OpenJDK 25·컨테이너 NSpid·Keep-Alive·RST 혼돈) | `kray/runtime/capture_parser.py`, `kray/symbolicator/perf_map.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile scripts/verify_phase1_live_e2e.py` |
| 186 | [`scripts/verify_draft4_snapshot.py`](../scripts/verify_draft4_snapshot.py) | 248 | Rocky Linux 9.8 실커널 DRAFT-4 기준선 대 `tc netem` 손실·지연 주입(`R_net`·`R_tail`·`R_verdict`) 검증기 | `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile scripts/verify_draft4_snapshot.py` |
| 187 | [`scripts/build_site.py`](../scripts/build_site.py) | 383 | kray GitHub Pages 정적 쇼케이스(docs/data.json · data.js) 결정론적 생성·실측 샘플 캡처·엄격 검증 CLI | `site_data.py`, `kray/__init__.py`, `catalog_100.py`, `catalog.py` | `python3 -B scripts/build_site.py && python3 -B scripts/build_site.py --check --strict --json` |
| 188 | [`scripts/export_prompts_archive.py`](../scripts/export_prompts_archive.py) | 461 | 프로젝트 전체 세션의 사용자 입력 프롬프트·어시스턴트 출력 마크다운 정제 및 원본 JSONL 로컬 보존 도구 | 없음 (리프) | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/export_prompts_archive.py').read_text(encoding='utf-8'))"` |
| 189 | [`scripts/showcase_workload.py`](../scripts/showcase_workload.py) | 383 | 실커널 VHS 녹화 및 쇼케이스 실측 샘플 수집용 비모의(Non-Mock) 원격 워크로드(Node.js · JVM · Python · Native C) 제어기 | `kray/__init__.py`, `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/showcase_workload.py').read_text(encoding='utf-8'))"` |
| 190 | [`scripts/verify_real_usage_e2e.py`](../scripts/verify_real_usage_e2e.py) | 624 | 논목(Non-Mock) 실사용 eBPF 커널·CLI E2E 검증 및 VHS/script 터미널 녹화 게이트 | `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_real_usage_e2e.py').read_text(encoding='utf-8'))"` |
| 191 | [`scripts/verify_live_kernel_packets.py`](../scripts/verify_live_kernel_packets.py) | 680 | 실커널 9종 입출력 패킷(IPv4/IPv6 TCP·UDP, AF_UNIX, ICMPv4/v6, veth VLAN/ARP, tc netem 손실) 검증 및 디스플레이 스위트 | `packet_display.py`, `capture_parser.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_live_kernel_packets.py').read_text(encoding='utf-8'))"` |
| 192 | [`ref/sync_ref.py`](../ref/sync_ref.py) | 729 | 116건 외부 공식 원전(ref/sources.tsv) 오프라인 동기화·검색·점검 CLI | 없음 (리프) | `python3 -B ref/sync_ref.py status` |
| 193 | [`install.sh`](../install.sh) | 673 | 불변 태그 고정 SHA-256 검증 원격/로컬 설치·제거 부트스트랩 셸 스크립트 | 없음 (리프) | `sh -n install.sh` (Phase 7 `test_cli_installable.py`) |
| 194 | [`.github/workflows/release.yml`](../.github/workflows/release.yml) | 431 | Rocky Linux 9 glibc 멀티 아키텍처 빌드·배포판 매트릭스·SLSA 릴리스 워크플로 | 없음 (리프) | `test -s .github/workflows/release.yml` (Phase 7 `test_cli_installable.py`) |
| 195 | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | 82 | 오프라인 단위·변이·적합성(FF-01..10)·Ruff·ShellCheck·정적 쇼케이스 지속적 통합 워크플로 | 없음 (리프) | `test -s .github/workflows/ci.yml` |
| 196 | [`.source-header.json`](../.source-header.json) | 29 | 저장소 소스·문서 4절 주석 형식(source-header lint) 규칙 설정 | 없음 (리프) | `python3 -B -m json.tool .source-header.json >/dev/null` |
| 197 | [`.tool-versions`](../.tool-versions) | 4 | asdf/mise 런타임 버전 고정 설정 파일 | 없음 (리프) | `test -s .tool-versions` |
| 198 | [`tests/e2e_tapes/real_usage_ebpf.tape`](../tests/e2e_tapes/real_usage_ebpf.tape) | 28 | 비모의 6단계 실사용 종단 간 검증 VHS 녹화 선언 스크립트 | 없음 (리프) | `test -s tests/e2e_tapes/real_usage_ebpf.tape` (`verify_real_usage_e2e.py --record-vhs` 템플릿) |

## Phase 6 · 인터랙티브 플레이그라운드 (`playground/` 5파일) (5파일 · 2,308줄)

`catalog_1000.py` → `runner.py` → `web_ui.py` → `play.py` → `__init__.py` 순으로 위상 정렬해 전방 임포트 오류 0건을 보장합니다(PEP 420 암묵적 네임스페이스 패키지 적용).

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 199 | [`playground/catalog_1000.py`](../playground/catalog_1000.py) | 774 | 10개 계층·도메인 트랙 × 100개 = 1,000개 구조화 eBPF 장난감놀이 시나리오 생성·색인 엔진 | `catalog_100.py`, `catalog.py` | `python3 -B -W error -c 'import playground.catalog_1000'` |
| 200 | [`playground/runner.py`](../playground/runner.py) | 441 | 1,000시나리오 안전 실행기(프로토콜 해부·CLI·시뮬레이션 파이프라인·Always-On 검증·원격 실커널) | `catalog.py`, `detector.py`, `pipeline.py`, `catalog_1000.py` | `python3 -B -W error -c 'import playground.runner'` |
| 201 | [`playground/web_ui.py`](../playground/web_ui.py) | 861 | Zero-Dependency 인터랙티브 1,000시나리오 로컬 웹 플레이그라운드 HTTP 서버 및 UI 렌더러 | `catalog_1000.py`, `runner.py` | `python3 -B -W error -c 'import playground.web_ui'` |
| 202 | [`playground/play.py`](../playground/play.py) | 210 | 1,000시나리오 eBPF 장난감놀이 통합 진입점 CLI (ui / list / show / run / search / stats / verify-all) | `catalog_1000.py`, `runner.py`, `web_ui.py` | `python3 -B -W error -c 'import playground.play'` |
| 203 | [`playground/__init__.py`](../playground/__init__.py) | 22 | eBPF Wire-to-Code 1,000시나리오 인터랙티브 장난감놀이 패키지 초기화 | `catalog_1000.py` | `python3 -B -W error -c 'import playground'` |

## Phase 7 · 단위·보안·감사·통합·적합도 테스트 스위트 (`tests/*.py` 16파일) (16파일 · 19,843줄)

학습서 9장 Stage 9B 대응 (**2차 목표 핵심 검증 + 3차 목표 전체 게이트**). 각 기능 단계를 마칠 때마다 해당 단위 테스트를 연계 실행할 수 있으며, `test_live_packets.py` -> `test_verification_suite.py` -> `test_audit_remediations.py` -> `test_failure_conditions.py` -> `test_advanced_quality.py`(`FF-01..10`) 순서로 전방 임포트 `0`건을 유지합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 204 | [`tests/_agent_compat.py`](../tests/_agent_compat.py) | 79 | 테스트 전용 kray 에이전트·ABI·런타임 심볼 집계 헬퍼(루트 파사드 제거 후 테스트 간결성 유지) | `abi/__init__.py`, `agent_cli.py`, `correlator/__init__.py`, `gateway/__init__.py`, 외 4개 | `python3 -B -c 'import tests._agent_compat'` |
| 205 | [`tests/test_unit_abi_proto_symbolicator.py`](../tests/test_unit_abi_proto_symbolicator.py) | 2095 | ABI 이벤트·L7 데이터 디섹터·프로토콜 감지기·ELF 파서·심볼리케이터 변이 적정성(>=85%) 단위 테스트 | `abi/__init__.py`, `constants.py`, `events.py`, `metadata_decoder.py`, 외 16개 | `python3 -B -m unittest tests/test_unit_abi_proto_symbolicator.py` |
| 206 | [`tests/test_unit_runtime_gateway_correlator.py`](../tests/test_unit_runtime_gateway_correlator.py) | 1905 | 렌더러·비교기·게이트웨이·상관기·CLI 파서·런타임 파서 10개 모듈의 변이 적정성(>=85%) 단위 테스트 | `abi/__init__.py`, `constants.py`, `events.py`, `metadata_decoder.py`, 외 24개 | `python3 -B -m unittest tests/test_unit_runtime_gateway_correlator.py` |
| 207 | [`tests/test_unit_transport_and_sla.py`](../tests/test_unit_transport_and_sla.py) | 2205 | transport 5개 모듈 및 SLA 4개 모듈의 변이 테스트 적정성(>=85%) 보강 단위 테스트 | `sla/__init__.py`, `harness_runner.py`, `kernel_introspect.py`, `openloop_stats.py`, 외 9개 | `python3 -B -m unittest tests/test_unit_transport_and_sla.py` |
| 208 | [`tests/test_round5_security_regressions.py`](../tests/test_round5_security_regressions.py) | 1041 | Round 5 보안·신뢰성 감사 및 후속 결함 20건(F01~F20)에 대한 결정론적·격리 회귀 테스트 스위트 | `kray/__init__.py`, `host_ops.py`, `cli/__init__.py`, `agent_cli.py`, 외 41개 | `python3 -B -m unittest tests/test_round5_security_regressions.py` |
| 209 | [`tests/test_cli_installable.py`](../tests/test_cli_installable.py) | 1539 | 독립 설치형 kray CLI·PEP 517 오프라인 휠 설치·install.sh PREFIX 설치 및 저장소 외부 실행 검증 | `kray/__init__.py`, `cli/__init__.py`, `agent_cli.py`, `daemon_locator.py`, 외 17개 | `python3 -B -m unittest tests/test_cli_installable.py` |
| 210 | [`tests/test_showcase_site.py`](../tests/test_showcase_site.py) | 125 | 정적 쇼케이스(docs/ · build_site.py · site_data.py) 보안·무결성·정본 동기화 단위 테스트 | `build_site.py`, `site_data.py` | `python3 -B -m unittest tests/test_showcase_site.py` |
| 211 | [`tests/test_live_packets.py`](../tests/test_live_packets.py) | 818 | 23종 실제 소켓·프레임 송수신 및 프로토콜 해부 검증 스위트 | `proto/__init__.py`, `_agent_compat.py` | `python3 -B tests/test_live_packets.py` |
| 212 | [`tests/test_verification_suite.py`](../tests/test_verification_suite.py) | 2634 | 24-스위트 마스터 통합·아키텍처 검증 및 C 시뮬레이션 하네스 45개 불변식 테스트 | `_agent_compat.py`, `proto/__init__.py`, `test_live_packets.py` | `python3 -B tests/test_verification_suite.py` |
| 213 | [`tests/test_audit_remediations.py`](../tests/test_audit_remediations.py) | 661 | P0~P3 보안·정확성 감사 보완, 라이브 200B 패킷 캡처·디스플레이 마스킹·C 시뮬레이터 회귀 테스트 | `test_verification_suite.py`, `packet_display.py`, `capture_parser.py`, `rest_server.py`, 외 다수 | `python3 -B -m unittest tests/test_audit_remediations.py` |
| 214 | [`tests/test_failure_conditions.py`](../tests/test_failure_conditions.py) | 605 | 로컬 단위·사용자 공간 C 시뮬레이터 8종 실패 조건(FAIL-01~08) 및 반복 결정론 검증 | `abi/__init__.py`, `correlator/__init__.py`, `proto/__init__.py`, `text_exporters.py`, 외 4개 | `python3 -B tests/test_failure_conditions.py` |
| 215 | [`tests/test_property_and_regression.py`](../tests/test_property_and_regression.py) | 1420 | 프로토콜 디섹터·SLA 벤치마크·CLI 제어평면·C 시뮬레이터의 프로퍼티 기반 및 회귀·멱등성 테스트 | `proto/__init__.py`, `sla/__init__.py`, `kray/__init__.py`, `host_ops.py`, 외 3개 | `python3 -B -m unittest tests/test_property_and_regression.py` |
| 216 | [`tests/test_phase1_mn_and_stack.py`](../tests/test_phase1_mn_and_stack.py) | 638 | ADR-02 Phase 1 Tier 0(`T0-01..10`) · Tier 1 C 시뮬레이터(`T1-01..10`: 멀티 PID LRU·이중 링버퍼 격리·가변 전역 0건 계약 포함) | `libtracer_kernel_sim`, `kray/symbolicator/perf_map.py`, `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_phase1_mn_and_stack.py -v` |
| 217 | [`tests/test_advanced_quality.py`](../tests/test_advanced_quality.py) | 2925 | 고급 품질 검증 7종(AST 변이·Stateful·Metamorphic·Differential·Pairwise·Fault·Concurrency) 및 `FF-01..10`(CC + C 파일 길이 `<= 400`줄 게이트) | `proto/__init__.py`, `abi/__init__.py`, `trace_args.py`, `correlator/__init__.py`, 외 39개 | `python3 -B -m unittest tests/test_advanced_quality.py` |
| 218 | [`tests/test_cli_standards.py`](../tests/test_cli_standards.py) | 194 | Michael Kerrisk TLPI·POSIX CLI 규약 및 tracer_daemon 종료 코드(EX_OK/EX_USAGE/EX_NOPERM) 검증 | `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('tests/test_cli_standards.py').read_text(encoding='utf-8'))"` (원격 VM 시 unittest) |
| 219 | [`tests/test_all_command_scenarios.py`](../tests/test_all_command_scenarios.py) | 959 | krayctl 59개 단위 테스트·111개 CLI 시나리오 및 스트림 분리 불변식 검증 스위트 | `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('tests/test_all_command_scenarios.py').read_text(encoding='utf-8'))"` (원격 VM 시 unittest) |

---

**전체 합계**: `219`개 실행·빌드·테스트·웹·녹화·지속적 통합 파일 / `76,930`줄 (저장소 소스 대상 100% 커버, 누락 `0`건, 중복 `0`건, 전방 임포트 위반 `0`건).
