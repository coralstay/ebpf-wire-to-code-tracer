---
title: full-follow-along-blueprint
description: '저장소의 모든 실행·빌드·테스트·웹·녹화·지속적 통합 소스 파일(100% 커버리지)을 Modern C17 전방 선언 및 전방 의존성 충돌 없이 맨바닥부터 따라치기 위한 파일별 역할·선행 의존·확인 명령 청사진'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-23'
updated_date: '2026-12-24'
---

# 전체 코드 100% 따라치기 청사진 (총 210개 파일 · Modern C17 · AST·#include 위상 정렬)

이 문서는 저장소의 **실행·빌드·테스트·웹·VHS 녹화·지속적 통합 소스 파일 전체(210개, 100%)**를 패킷 물리 흐름(`L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress -> 링버퍼 -> 데몬 -> 제어 평면 -> 검증`)과 전방 의존성 위상 순서에 맞춰 빠짐없이 따라칠 수 있도록 동기화한 1:1 체크리스트입니다.

- **Modern C17 · 소형 고응집 모듈 원칙**: `progs/` 29개 C·헤더(`<= 399`줄)와 `daemon/` 21개 C·헤더(`<= 393`줄) 전체가 `ISO/IEC 9899:2018 (-std=gnu17)`, 전방 선언(Forward Declarations) 기반 탑다운 읽기 순서, `<= 400`줄 파일 상한(`FF-10`)을 충족합니다.
- **명시적 제외 범위 (비실행 문서·생성 산출물·보관 아카이브)**: 산문 문서(`README.md`, `LICENSE`, `docs/*.md`, `docs/learning/`, `docs/specifications/` 등), 자동 생성·증거 데이터 산출물(`docs/data.json`, `docs/data.js`, `docs/samples/`, `docs/assets/`, `docs/audit_and_verification/*.json`, `docs/docsync/*.json`, `docs/experiment_archives/prompts/sessions.tsv`), 근거 허브(`references/`), 외부 원전 스냅샷·매니페스트(`ref/` 중 `ref/sync_ref.py` 제외 전부), 백로그(`backlog/`), 배지(`badges/`), 메타 설정(`.gitignore`, `.docsync.json`).
- **학습서 연계**: 이론(`docs/learning/01~03`) -> 실습(`04~06`) -> 제작(`07`: Phase 1, `08`: Phase 2~3, `09`: Phase 4~7).
- **무캐시 확인 원칙**: 모든 Python 확인 명령은 `PYTHONDONTWRITEBYTECODE=1 python3 -B`로 실행해 바이트코드 캐시 오염을 차단합니다.

## Phase 1 · 커널 확장 버클리 패킷 필터 Modern C17 모듈 및 빌드 규칙 (`progs/` 29 C·헤더 + `progs/Makefile` + 루트 `Makefile`) (31파일 · 6,737줄)

학습서 7장 대응. 모든 C·헤더 파일을 `<= 400`줄, Modern C17(`-std=gnu17`), 전방 선언(Forward Declarations) 기반 탑다운 순서로 분해했습니다. 패킷 물리 경로(`L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress`)와 `#include` 의존성을 함께 만족하도록 공통 헤더 10종 -> L2~L7 헬퍼·마이크로 모듈 18종 -> 합본·`progs/Makefile`·루트 `Makefile` 순서로 작성합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 1 | [`progs/kray_bpf_core_compat.h`](../progs/kray_bpf_core_compat.h) | 188 | BPF CO-RE 매크로, SEC(.maps) 선언, 23종 트레이스포인트 인자 구조체 | 없음 (리프) | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 2 | [`progs/kray_abi_always_on.h`](../progs/kray_abi_always_on.h) | 112 | Always-On 커널 히스토그램(`32`버킷) · `req_exemplar_t` · 꼬리 지연 역추적 상수 ABI 헤더 | `kray_abi.h` (꼬리 포함) | `test -s progs/kray_abi_always_on.h` |
| 3 | [`progs/kray_abi.h`](../progs/kray_abi.h) | 379 | 64B `kray_event_t` · 200B `kray_pkt_sample_t` · 16B `kray_runtime_cfg_t` · `_Static_assert` ABI 정본 (`<= 400`줄) | `kray_bpf_core_compat.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 4 | [`progs/kray_pkt_sample.h`](../progs/kray_pkt_sample.h) | 263 | 200B 라이브 패킷 샘플(`kray_pkt_sample_t`) XDP/sk_buff 캡처 인라인 헬퍼(Modern C17 전방 선언) | `kray_maps.h` (`27`맵 선언 이후 포함) | `test -s progs/kray_pkt_sample.h` |
| 5 | [`progs/kray_sock_handoff.h`](../progs/kray_sock_handoff.h) | 319 | 소켓 4-튜플 추출(`populate_sock_flow_key`) 및 64슬롯 락프리 futex 핸드오프 링 헬퍼 | `kray_maps.h` (`27`맵 선언 이후 포함) | `test -s progs/kray_sock_handoff.h` |
| 6 | [`progs/kray_async_meta.h`](../progs/kray_async_meta.h) | 266 | ADR-02 Phase 1 `M:N` 소켓 동시성 추적(`tid_inflight_map`), 상호 `MULTIPLEXED_TID` 승격 및 꼬리 사용자 스택 캡처 헬퍼 | `kray_maps.h` (`27`맵 선언 이후 포함) | `test -s progs/kray_async_meta.h` |
| 7 | [`progs/kray_maps.h`](../progs/kray_maps.h) | 122 | 27개 BPF 맵 선언(`tid_inflight_map`·`req_async_meta_map`·`user_stack_map` 포함), 재진입 가드 및 통합 헤더 (`<= 400`줄) | `kray_abi.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 8 | [`progs/kray_always_on_backfill.h`](../progs/kray_always_on_backfill.h) | 254 | `log2(us)` 버킷 계산, 7슬롯 `req_exemplar_t` 누적 및 꼬리 지연 역추적 백필 방출 헬퍼 | `kray_maps.h` | `test -s progs/kray_always_on_backfill.h` |
| 9 | [`progs/kray_always_on.h`](../progs/kray_always_on.h) | 243 | 전역 약결합(`weak`) `kray_always_on_handle`, `emit_kray_event` 및 64B 정렬 링버퍼 방출 진입점 (`<= 400`줄) | `kray_maps.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 10 | [`progs/kray_common.h`](../progs/kray_common.h) | 35 | kray_abi.h · kray_maps.h · kray_always_on.h 통합 우산 헤더 | `kray_abi.h`, `kray_maps.h`, `kray_always_on.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 11 | [`progs/l2_flow_helpers.h`](../progs/l2_flow_helpers.h) | 220 | L2 수신 4-튜플 필터링·`req_id` 최초 발급(`record_l2_ingress_flow`) 및 포트 매칭 헬퍼 | `kray_common.h` | `test -s progs/l2_flow_helpers.h` |
| 12 | [`progs/l2_parse_helpers.h`](../progs/l2_parse_helpers.h) | 253 | XDP/sk_buff 2단 VLAN 언래핑 및 IPv4/IPv6/ARP/ICMP 헤더 경계 증명 파서 | `l2_flow_helpers.h` | `test -s progs/l2_parse_helpers.h` |
| 13 | [`progs/tracer_l2_xdp.bpf.c`](../progs/tracer_l2_xdp.bpf.c) | 210 | L2 XDP 수신·`netif_receive_skb`·`net_dev_queue`·`net_dev_xmit` 4훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 14 | [`progs/l3_helpers.h`](../progs/l3_helpers.h) | 288 | L3 IPv4/IPv6/ICMP/ARP 패킷 헤더 추출 및 `skb_egress_map` 송신 상관 인라인 헬퍼 | `kray_common.h` | `test -s progs/l3_helpers.h` |
| 15 | [`progs/tracer_l3_ip.bpf.c`](../progs/tracer_l3_ip.bpf.c) | 317 | L3 IPv4/IPv6/ICMP/ARP 수신·송신 6훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 16 | [`progs/l4_tcp_helpers.h`](../progs/l4_tcp_helpers.h) | 217 | L4 TCP 수신(`handle_tcp_rcv_common`)·상태 전이·재전송·송신 공통 인라인 헬퍼 | `kray_common.h` | `test -s progs/l4_tcp_helpers.h` |
| 17 | [`progs/l4_drop_helpers.h`](../progs/l4_drop_helpers.h) | 204 | `kfree_skb` 정상 종료(`QUEUE_PURGE` 등) CO-RE 필터 및 패킷 손실 4-튜플 복원 헬퍼 | `kray_common.h` | `test -s progs/l4_drop_helpers.h` |
| 18 | [`progs/l4_udp_unix_helpers.h`](../progs/l4_udp_unix_helpers.h) | 335 | UDP IPv4/IPv6 송수신 및 `AF_UNIX` `unix_sock->peer` 정규화 인라인 헬퍼 | `kray_common.h` | `test -s progs/l4_udp_unix_helpers.h` |
| 19 | [`progs/tracer_l4_tcp.bpf.c`](../progs/tracer_l4_tcp.bpf.c) | 357 | L4 TCP·UDP·`AF_UNIX`·`kfree_skb`·재전송 14훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 20 | [`progs/l5_recv_helpers.h`](../progs/l5_recv_helpers.h) | 212 | `tcp_recvmsg` 인그레스 소비(`consume_tcp_recvmsg_ingress`)·소켓 체류(`dwell_ns`)·`active_ctx_map` 인계 헬퍼 | `kray_common.h` | `test -s progs/l5_recv_helpers.h` |
| 21 | [`progs/l5_send_helpers.h`](../progs/l5_send_helpers.h) | 146 | `tcp_sendmsg` 송신 인계, `L7 App Processing Gap` 측정 및 분할 송신 회계 헬퍼 | `kray_common.h` | `test -s progs/l5_send_helpers.h` |
| 22 | [`progs/l5_udp_recv_helpers.h`](../progs/l5_udp_recv_helpers.h) | 198 | UDP IPv4/IPv6 `udp_recvmsg` 수신 소비 및 `active_ctx_map` 바인딩 헬퍼 | `l5_recv_helpers.h` | `test -s progs/l5_udp_recv_helpers.h` |
| 23 | [`progs/l5_io_epoll_helpers.h`](../progs/l5_io_epoll_helpers.h) | 155 | 공유 `epoll_wait`/`epoll_pwait` 핸들러, 페이지 폴트 및 블록 입출력(NVMe/BIO) 지연 헬퍼 | `l5_recv_helpers.h` | `test -s progs/l5_io_epoll_helpers.h` |
| 24 | [`progs/tracer_l5_syscall.bpf.c`](../progs/tracer_l5_syscall.bpf.c) | 399 | L5 `tcp_recvmsg`/`tcp_sendmsg`/`udp_recvmsg`/`epoll`/`mm_fault`/블록 입출력 21훅 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 25 | [`progs/l6_sched_helpers.h`](../progs/l6_sched_helpers.h) | 204 | L6 `futex` 64슬롯 핸드오프, `sched_waking` 자기 깨움 제외, `runqlat`/`acc_off_cpu_ns` 누적 헬퍼 | `kray_common.h` | `test -s progs/l6_sched_helpers.h` |
| 26 | [`progs/tracer_l6_sched.bpf.c`](../progs/tracer_l6_sched.bpf.c) | 179 | L6 `futex`/`sched_waking`/`sched_wakeup`/`sched_switch` 6훅 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 27 | [`progs/l7_uprobe_helpers.h`](../progs/l7_uprobe_helpers.h) | 270 | L7 Uprobe 16단계 그림자 스택 푸시·팝, `SP` 워터마크 가드 및 예외 축소(collapse) 헬퍼 | `kray_common.h` | `test -s progs/l7_uprobe_helpers.h` |
| 28 | [`progs/tracer_l7_uprobe.bpf.c`](../progs/tracer_l7_uprobe.bpf.c) | 78 | L7 Uprobe 진입·반환·ARM64 `RET` 3훅 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 29 | [`progs/tracer_kernel.c`](../progs/tracer_kernel.c) | 37 | 6개 계층 .bpf.c를 단일 번역 단위로 결합하는 합본 및 시뮬레이터 진입점 | `kray_common.h`, `kray_abi.h`, `kray_maps.h`, `kray_always_on.h`, 외 6개 | `make -C progs all` (Linux Phase 1 #13 완료 후) |
| 30 | [`progs/Makefile`](../progs/Makefile) | 66 | Modern C17(`-std=gnu17`) BPF 마이크로 모듈 컴파일·`bpftool` 링크·스켈레톤 자동 의존성 빌드 규칙 | 없음 (리프) | `make -n -C progs all` (규칙 구문 확인) |
| 31 | [`Makefile`](../Makefile) | 211 | BPF/glibc 데몬 빌드, 시뮬레이터·목업 빌드, test-offline/test-standalone·설치 자동화 | 없음 (리프) | `make -n test-offline` |

## Phase 2 · 사용자 공간 GNU C Library 데몬 Modern C17 모듈 (`daemon/` 21파일) (21파일 · 4,960줄)

학습서 8장 대응. 링버퍼 출구에서 64바이트 이벤트와 200바이트 패킷 샘플·비동기 메타·꼬리 사용자 스택을 소비하는 데몬을 모두 `<= 400`줄 Modern C17 전방 선언 모듈 21개로 분해했습니다. 히스토그램·공통 타입·CLI -> ELF/DWARF/AArch64 스캐너 -> 사전 진단·스위퍼·부착 -> 포매터·perf-map 8종 -> `main()` 최상단 `tracer_daemon.c` 순서로 작성합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 32 | [`daemon/daemon_hist.h`](../daemon/daemon_hist.h) | 200 | 32버킷 log2(us) 히스토그램 분위수 선형 보간 순수 C 헤더 | `kray_common.h` | Phase 2 `make tracer_daemon` / Phase 3 `make sim-lib` |
| 33 | [`daemon/daemon_types.h`](../daemon/daemon_types.h) | 173 | 데몬 설정 구조체, sig_atomic_t exiting, 버전·아키텍처·sysexits 상수 | `kray_common.h` | `make tracer_daemon` (Linux glibc, Phase 2 완료 후) |
| 34 | [`daemon/daemon_cli.h`](../daemon/daemon_cli.h) | 393 | Modern C17 `getopt_long` 명령줄 파서(`-P`/`--packets` 포함), 도움말 및 `EX_USAGE(64)` 검증기 | `daemon_types.h` | `test -s daemon/daemon_cli.h` |
| 35 | [`daemon/daemon_elf_symbols.h`](../daemon/daemon_elf_symbols.h) | 225 | `libelf` `.symtab`/`.dynsym` 심볼 해석 및 `PT_LOAD` 가상주소->파일 오프셋 변환기 | `daemon_types.h` | `test -s daemon/daemon_elf_symbols.h` |
| 36 | [`daemon/daemon_dwarf_decode.h`](../daemon/daemon_dwarf_decode.h) | 192 | DWARF `ULEB128`/`SLEB128` 및 `DW_EH_PE_*` 포인터 인코딩 디코더 | `daemon_types.h` | `test -s daemon/daemon_dwarf_decode.h` |
| 37 | [`daemon/daemon_dwarf_ehframe.h`](../daemon/daemon_dwarf_ehframe.h) | 282 | `.eh_frame` `CIE`/`FDE` 파서 및 함수 경계(`[lo, hi)`) 해석기 | `daemon_elf_symbols.h`, `daemon_dwarf_decode.h` | `test -s daemon/daemon_dwarf_ehframe.h` |
| 38 | [`daemon/daemon_aarch64_ret.h`](../daemon/daemon_aarch64_ret.h) | 346 | AArch64 예외 안전 `RET`/`RETAA`/`RETAB` 기계어 스캐너 및 리프 함수 오프셋 수집기 | `daemon_dwarf_ehframe.h` | `test -s daemon/daemon_aarch64_ret.h` |
| 39 | [`daemon/daemon_elf_ehframe.h`](../daemon/daemon_elf_ehframe.h) | 19 | `daemon_elf_symbols.h` · `daemon_dwarf_ehframe.h` · `daemon_aarch64_ret.h` 통합 우산 헤더 (`<= 400`줄) | `daemon_types.h` | `make tracer_daemon` (Linux glibc, Phase 2 완료 후) |
| 40 | [`daemon/daemon_preflight.h`](../daemon/daemon_preflight.h) | 274 | CAP_BPF/CAP_PERFMON/CAP_NET_ADMIN·BTF·cgroup v2 저메모리 사전 진단 | `daemon_types.h`, `daemon_elf_ehframe.h` | `make tracer_daemon` (Linux glibc, Phase 2 완료 후) |
| 41 | [`daemon/daemon_sweeper.h`](../daemon/daemon_sweeper.h) | 326 | 30초 TTL 고아 플로우 정리 및 tracefs r2048 kretprobe 등록·회수기 | `daemon_types.h` | `make tracer_daemon` (Linux glibc, Phase 2 완료 후) |
| 42 | [`daemon/daemon_uprobe.h`](../daemon/daemon_uprobe.h) | 263 | 사용자 공간 Uprobe 및 AArch64 `RET` Uprobe 부착·링크 관리기 | `daemon_types.h`, `daemon_elf_ehframe.h` | `test -s daemon/daemon_uprobe.h` |
| 43 | [`daemon/daemon_attach.h`](../daemon/daemon_attach.h) | 254 | 저메모리 맵 축소(`apply_bpf_map_sizing`), `autoload` 프루닝 및 전 계층 커널 훅 부착 오케스트레이터 | `daemon_types.h`, `daemon_preflight.h`, `daemon_sweeper.h`, `daemon_uprobe.h` | `test -s daemon/daemon_attach.h` |
| 44 | [`daemon/daemon_fmt_labels.h`](../daemon/daemon_fmt_labels.h) | 247 | 계층·색상(`NO_COLOR`)·주소·프로토콜·드롭 사유 포매팅 룩업 테이블 | `daemon_types.h` | `test -s daemon/daemon_fmt_labels.h` |
| 45 | [`daemon/daemon_fmt_packet.h`](../daemon/daemon_fmt_packet.h) | 134 | 200B 라이브 패킷 샘플(`KRAY_PKT_SAMPLE_MAGIC`) JSON Lines 및 16진수/ASCII 출력기 | `daemon_fmt_labels.h` | `test -s daemon/daemon_fmt_packet.h` |
| 46 | [`daemon/daemon_perfmap_parse.h`](../daemon/daemon_perfmap_parse.h) | 231 | 순수 C17 `/tmp/perf-<pid>.map` 줄·16진수·오버플로·ANSI(CWE-117) 정제 파서 | 표준 C17 헤더 전용 | `test -s daemon/daemon_perfmap_parse.h` |
| 47 | [`daemon/daemon_perfmap.h`](../daemon/daemon_perfmap.h) | 248 | `O_NOFOLLOW`(CWE-59)·`S_ISREG`·UID·`16 MiB` 상한·컨테이너 `NSpid`·핫리로드 perf-map 로더 | `daemon_perfmap_parse.h` | `test -s daemon/daemon_perfmap.h` |
| 48 | [`daemon/daemon_fmt_async.h`](../daemon/daemon_fmt_async.h) | 192 | `req_async_meta_map`·`user_stack_map` 조회, perf-map/maps 심볼 해석 및 가산 JSON/텍스트 출력기 | `daemon_fmt_labels.h`, `daemon_perfmap.h` | `test -s daemon/daemon_fmt_async.h` |
| 49 | [`daemon/daemon_fmt_event.h`](../daemon/daemon_fmt_event.h) | 361 | 링버퍼 콜백(`handle_event`), ARM64 `__ATOMIC_ACQUIRE` 배리어, 64B 이벤트 JSONL/표 출력기 | `daemon_fmt_packet.h`, `daemon_fmt_async.h` | `test -s daemon/daemon_fmt_event.h` |
| 50 | [`daemon/daemon_fmt_summary.h`](../daemon/daemon_fmt_summary.h) | 256 | 종료 시 7×32 커널 히스토그램 분위수 출력(`print_always_on_kernel_histogram`) 및 병목 판정(`[VERDICT]`) | `daemon_fmt_labels.h`, `daemon_hist.h` | `test -s daemon/daemon_fmt_summary.h` |
| 51 | [`daemon/daemon_formatter.h`](../daemon/daemon_formatter.h) | 21 | `daemon_fmt_labels.h` · `daemon_fmt_packet.h` · `daemon_fmt_event.h` · `daemon_fmt_summary.h` 통합 우산 헤더 (`<= 400`줄) | `daemon_types.h`, `daemon_hist.h` | `make tracer_daemon` (Linux glibc, Phase 2 완료 후) |
| 52 | [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c) | 323 | `main()` 최상단 배치, Modern C17 전방 선언, 링버퍼 폴링 루프 및 역순 자원 정리 진입점 (`<= 400`줄 · CC `<= 15`) | `daemon_types.h`, `daemon_preflight.h`, `daemon_sweeper.h`, `daemon_formatter.h` | `make tracer_daemon` (Linux glibc, Phase 2 완료 후) |

## Phase 3 · 네이티브 C 하네스·목업 및 컨테이너·패키징 설정 (`tests/native/` 5파일 · `Dockerfile` · `.dockerignore` · `pyproject.toml`) (8파일 · 3,498줄)

학습서 8장 말미 대응. `progs/`와 `daemon/` 완료 직후 작성해야 `make sim-lib mock-binaries test_progs`가 컴파일됩니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 53 | [`tests/native/mock_bpf_runtime.h`](../tests/native/mock_bpf_runtime.h) | 603 | KRAY_USER_SIM 사용자 공간 BPF 맵·링버퍼·시간 함수 모의 런타임 | 없음 (리프) | `make sim-lib mock-binaries` |
| 54 | [`tests/native/kernel_sim_harness.c`](../tests/native/kernel_sim_harness.c) | 1628 | progs/tracer_kernel.c를 ctypes 호출용 공유 라이브러리로 노출하는 C 시뮬레이터 | `tracer_kernel.c`, `daemon_hist.h` | `make sim-lib mock-binaries` |
| 55 | [`tests/native/libcrypto_mock.cpp`](../tests/native/libcrypto_mock.cpp) | 34 | strip -x로 .dynsym만 남긴 스트립 공유 라이브러리 테스트 대상 | 없음 (리프) | `make sim-lib mock-binaries` |
| 56 | [`tests/native/mock_server.cpp`](../tests/native/mock_server.cpp) | 496 | 10종 커널 워크로드 분기 및 워커 스레드 핸드오프를 구현한 C++ 테스트 서버 | 없음 (리프) | `make sim-lib mock-binaries` |
| 57 | [`tests/native/test_progs.c`](../tests/native/test_progs.c) | 632 | 6개 마이크로 모듈 및 합본 BPF 스켈레톤 커널 검증기 셀프테스트 | `kray_common.h` | `make test_progs && sudo ./test_progs all` (Linux) |
| 58 | [`Dockerfile`](../Dockerfile) | 43 | Rocky Linux 9 glibc 2.34 기반 kray CLI·데몬 컨테이너 빌드 명세 | 없음 (리프) | `test -s Dockerfile` |
| 59 | [`.dockerignore`](../.dockerignore) | 25 | Docker 빌드 컨텍스트에서 캐시·생성 산출물·보존 아카이브를 제외하는 규칙 | 없음 (리프) | `test -s .dockerignore` |
| 60 | [`pyproject.toml`](../pyproject.toml) | 37 | 외부 의존성 0개 PEP 517 패키징 및 Ruff/Pytest 정적 검사 설정 | 없음 (리프) | `test -s pyproject.toml` |

## Phase 4 · 무의존 Python 제어 평면 (`kray/` 96 `.py` + `bin/kray` = 97파일) (97파일 · 27,307줄)

학습서 9장 Stage 0~8 대응. 대용량 로직 모듈을 역할별 하위 모듈로 추가 분리해 추상 구문 트리(AST) 의존성 위상 정렬 순서대로 작성하면 순환 임포트 0건으로 매 파일 직후 임포트가 통과하며, 모든 함수가 `ruff C901 <= 10`, 확장 순환 복잡도 `<= 12`, 모듈 임포트 팬아웃 `<= 15`를 충족합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 61 | [`kray/__init__.py`](../kray/__init__.py) | 143 | eBPF Wire-to-Code Tracer 루트 패키지 상수·원격 환경 설정 SSOT 및 PEP 562 지연 색상 정책 | 없음 (리프) | `python3 -B -W error -c 'import kray'` |
| 62 | [`kray/abi/__init__.py`](../kray/abi/__init__.py) | 148 | eBPF 커널 ABI 상수·구조체·메타데이터 디코더 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.abi'` |
| 63 | [`kray/abi/constants.py`](../kray/abi/constants.py) | 118 | 64B KrayEvent 및 16B KrayRuntimeCfg 커널 ABI 상수·레이어 ID·분리된 IntFlag 정의 | 없음 (리프) | `python3 -B -W error -c 'import kray.abi.constants'` |
| 64 | [`kray/_pep517.py`](../kray/_pep517.py) | 216 | 외부 의존성 0개 순수 stdlib PEP 517/660 휠·편집모드·sdist 빌드 백엔드 | `constants.py` | `python3 -B -W error -c 'import kray._pep517'` |
| 65 | [`kray/abi/events.py`](../kray/abi/events.py) | 282 | 16B KrayRuntimeCfg·64B KrayEvent 바이너리 ABI 구조체와 순수 오프셋·이벤트 변환 유틸리티 | `constants.py` | `python3 -B -W error -c 'import kray.abi.events'` |
| 66 | [`kray/abi/metadata_decoder.py`](../kray/abi/metadata_decoder.py) | 176 | 64B KrayEvent의 (layer_type, call_depth) 및 비트 패킹 메타데이터 순수 디코더 | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.abi.metadata_decoder'` |
| 67 | [`kray/catalog_100.py`](../kray/catalog_100.py) | 970 | 100종 실전 단일-VM eBPF Wire-to-Code 랩 시나리오 카탈로그 데이터 테이블 | 없음 (리프) | `python3 -B -W error -c 'import kray.catalog_100'` |
| 68 | [`kray/transport/__init__.py`](../kray/transport/__init__.py) | 125 | L0 인프라 전송 어댑터(CLI 정책·안전 정규식·SSH·프로세스·범용 LRU 캐시) PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport'` |
| 69 | [`kray/transport/cache_store.py`](../kray/transport/cache_store.py) | 530 | 범용 상한 LRU 인메모리 캐시·공용 0o700 소유자 검증 디렉터리·원자적 디스크 I/O 어댑터 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.cache_store'` |
| 70 | [`kray/transport/cli_policy.py`](../kray/transport/cli_policy.py) | 215 | 횡단 CLI 표준 커널(NO_COLOR·TERM=dumb·독립 스트림 색상·XDG·SIGPIPE·POSIX '--') | `cache_store.py` | `python3 -B -W error -c 'import kray.transport.cli_policy'` |
| 71 | [`kray/transport/process_runner.py`](../kray/transport/process_runner.py) | 228 | PID 단위 안전한 자식 프로세스 수명 관리 컨텍스트 매니저 및 종료 유틸리티 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.process_runner'` |
| 72 | [`kray/transport/safe_regex.py`](../kray/transport/safe_regex.py) | 229 | ReDoS(중첩 수량자·길이 상한) 방어 정규식 검증 및 컴파일 유틸리티 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.safe_regex'` |
| 73 | [`kray/transport/ssh_transport.py`](../kray/transport/ssh_transport.py) | 293 | SSH ControlMaster·rsync 전송 옵션 단일 진실 원천(SSOT) 및 프로세스 캐시 ControlPath | `kray/__init__.py`, `constants.py`, `cache_store.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.transport.ssh_transport'` |
| 74 | [`kray/cli/daemon_locator.py`](../kray/cli/daemon_locator.py) | 217 | 설치 경로·PATH·환경변수 기반 kray-daemon/tracer_daemon 바이너리 탐색 SSOT | `kray/__init__.py` | `python3 -B -W error -c 'import kray.cli.daemon_locator'` |
| 75 | [`kray/cli/kray_help.py`](../kray/cli/kray_help.py) | 147 | 통합 메인 CLI(kray) 도움말·버전·서브커맨드 매뉴얼 렌더러 | `kray/__init__.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.cli.kray_help'` |
| 76 | [`kray/cli/trace_args.py`](../kray/cli/trace_args.py) | 425 | krayctl trace 및 remote_target.py 공통 CLI 인자 파서(Value Object·EC-29/30 검증) | 없음 (리프) | `python3 -B -W error -c 'import kray.cli.trace_args'` |
| 77 | [`kray/cli/completion.py`](../kray/cli/completion.py) | 175 | kray CLI용 zsh·bash·fish 셸 자동완성 스크립트 생성기 | `kray/__init__.py`, `trace_args.py` | `python3 -B -W error -c 'import kray.cli.completion'` |
| 78 | [`kray/cli/doctor.py`](../kray/cli/doctor.py) | 311 | kray doctor 커널 BTF·JIT·tracefs·권한·데몬 설치 사전 진단기(로컬/원격·JSON 출력) | `kray/__init__.py`, `daemon_locator.py`, `trace_args.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.doctor'` |
| 79 | [`kray/help_docs.py`](../kray/help_docs.py) | 328 | krayctl 도움말·매뉴얼·치트시트 렌더러(stdout 전용 --help·NO_COLOR 동적 팔레트) | `kray/__init__.py`, `trace_args.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.help_docs'` |
| 80 | [`kray/correlator/__init__.py`](../kray/correlator/__init__.py) | 52 | 64B KrayEvent 요청 상관기·스레드 토폴로지·시뮬레이터 상관 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.correlator'` |
| 81 | [`kray/correlator/request_correlator.py`](../kray/correlator/request_correlator.py) | 264 | 64B KrayEvent 요청별 상관기(CQS 분리·상한 버퍼·유한 샘플링률·불변 백필·LCOM4=1 응집) | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.correlator.request_correlator'` |
| 82 | [`kray/correlator/sim_correlator.py`](../kray/correlator/sim_correlator.py) | 395 | 64B KrayEvent 스트림의 단일 스레드 토폴로지 해석·요청 선택·메타데이터 디코딩 및 L7 심볼 상관기 | `constants.py`, `events.py`, `metadata_decoder.py`, `request_correlator.py` | `python3 -B -W error -c 'import kray.correlator.sim_correlator'` |
| 83 | [`kray/proto/__init__.py`](../kray/proto/__init__.py) | 163 | 30종 프로토콜 디섹터·감지기·레지스트리·포매터 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.proto'` |
| 84 | [`kray/proto/models.py`](../kray/proto/models.py) | 253 | 프로토콜 디섹터 핵심 값 객체(DissectedField, DissectedFrame, ProtocolSpec SSOT) 및 Hex 덤프 포매터 | 없음 (리프) | `python3 -B -W error -c 'import kray.proto.models'` |
| 85 | [`kray/proto/dissectors_l3_l4.py`](../kray/proto/dissectors_l3_l4.py) | 347 | L3/L4 전송 계층(TCP, UDP, SCTP, QUIC, ICMP/v6) 패킷 프레임 해부기 | `models.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.proto.dissectors_l3_l4'` |
| 86 | [`kray/proto/dissectors_l2_l4.py`](../kray/proto/dissectors_l2_l4.py) | 336 | OSI L2~L4 링크·네트워크·전송 프로토콜 디섹터(Ethernet/VLAN/QinQ/Wi-Fi/BT/ARP/ICMP/IPv4/IPv6/TCP/UDP/FullStack) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l2_l4'` |
| 87 | [`kray/proto/dissectors_l7_db_mq.py`](../kray/proto/dissectors_l7_db_mq.py) | 353 | L7 데이터베이스·메시지 브로커(MySQL, PostgreSQL, Redis, Kafka, AMQP, MQTT) 프레임 해부기 | `models.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.proto.dissectors_l7_db_mq'` |
| 88 | [`kray/proto/dissectors_l7_data.py`](../kray/proto/dissectors_l7_data.py) | 354 | 데이터·메시징·DNS L7 프로토콜 디섹터(DNS, Redis RESP2/3, MySQL, PostgreSQL, Kafka, MQTT) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_data'` |
| 89 | [`kray/proto/dissectors_l7_storage.py`](../kray/proto/dissectors_l7_storage.py) | 367 | 스토리지·파일·원격관리·캐시·IPC 프로토콜 디섹터(SSH, NTP, AF_UNIX, NFS, SMB2/3, FTP, iSCSI, Memcached) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_storage'` |
| 90 | [`kray/proto/dissectors_l7_web.py`](../kray/proto/dissectors_l7_web.py) | 635 | 웹·보안 L6/L7 프로토콜 디섹터(HTTP/1.1, HTTP/2+gRPC, TLS 1.2/1.3, WebSocket) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_web'` |
| 91 | [`kray/proto/sample_factories.py`](../kray/proto/sample_factories.py) | 321 | 30종 프로토콜 순수 와이어 샘플 바이트 팩토리 함수 집합(단일 진실 원천 등록용 리프 모듈) | 없음 (리프) | `python3 -B -W error -c 'import kray.proto.sample_factories'` |
| 92 | [`kray/proto/catalog.py`](../kray/proto/catalog.py) | 418 | 22종 핵심 + 8종 확장 프로토콜 단일 진실 원천(ProtocolRegistry) 및 파생 포트·카탈로그 테이블 | `dissectors_l2_l4.py`, `dissectors_l7_data.py`, `dissectors_l7_storage.py`, `dissectors_l7_web.py`, 외 2개 | `python3 -B -W error -c 'import kray.proto.catalog'` |
| 93 | [`kray/proto/detector.py`](../kray/proto/detector.py) | 345 | 위치 결합도 제거·SSOT 포트/강한 매직 우선 프로토콜 감지기 및 정규 ID 마스터 디섹터(EC-02) | `catalog.py`, `models.py` | `python3 -B -W error -c 'import kray.proto.detector'` |
| 94 | [`kray/proto/packet_display.py`](../kray/proto/packet_display.py) | 289 | 라이브 200B 커널 패킷 샘플(kray_pkt_sample_t) 16진수·ASCII·계층 해부 및 자격 증명 마스킹 디스플레이(compact/detail/hex/json) | `models.py`, `dissectors_l2_l4.py`, `detector.py` | `python3 -B -W error -c 'import kray.proto.packet_display'` |
| 95 | [`kray/proto/sample_builder.py`](../kray/proto/sample_builder.py) | 28 | ProtocolRegistry 단일 진실 원천에 위임하는 30종 프로토콜 샘플 와이어 프레임 생성 파사드 | `catalog.py` | `python3 -B -W error -c 'import kray.proto.sample_builder'` |
| 96 | [`kray/proto/formatter.py`](../kray/proto/formatter.py) | 487 | REGISTRY 파생 포트 분류·프로토콜 트리 포매터·IEEE 802 안내·22종 자동감지+디섹트 자가검증 CLI | `constants.py`, `catalog.py`, `detector.py`, `models.py`, 외 2개 | `python3 -B -W error -c 'import kray.proto.formatter'` |
| 97 | [`kray/sla/__init__.py`](../kray/sla/__init__.py) | 129 | SLA 벤치마크 순수 통계·C 템플릿·커널 어댑터·필러·렌더러 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla'` |
| 98 | [`kray/sla/c_templates.py`](../kray/sla/c_templates.py) | 779 | Open-Loop 벤치마크용 임베디드 C 서버(FAST_HTTP_SERVER_C) 및 부하생성기(OPENLOOP_GEN_C) 소스 템플릿 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla.c_templates'` |
| 99 | [`kray/sla/kernel_introspect.py`](../kray/sla/kernel_introspect.py) | 441 | Linux sysctl·bpftool·tracefs·/proc 조회 및 워커 스레드 안전 SysctlGuard 어댑터 | `constants.py`, `process_runner.py` | `python3 -B -W error -c 'import kray.sla.kernel_introspect'` |
| 100 | [`kray/sla/openloop_stats.py`](../kray/sla/openloop_stats.py) | 450 | Open-Loop 지연 퍼센타일·RFC 5481 PDV·RFC 3393/5481 IPDV·BPF 델타·ABABAB SLA 순수 통계 엔진 및 TypedDict 스키마 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla.openloop_stats'` |
| 101 | [`kray/sla/harness_runner.py`](../kray/sla/harness_runner.py) | 183 | SLA 벤치마크 C 하네스(fast_http_srv·openloop_gen) 컴파일·실행 및 준비 대기 어댑터 | `c_templates.py`, `kernel_introspect.py`, `openloop_stats.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.sla.harness_runner'` |
| 102 | [`kray/sla/bpf_introspect.py`](../kray/sla/bpf_introspect.py) | 118 | kernel_introspect·harness_runner 분리 후 하위 호환성을 유지하는 PEP 562 지연 파사드 | `harness_runner.py`, `kernel_introspect.py` | `python3 -B -W error -c 'import kray.sla.bpf_introspect'` |
| 103 | [`kray/sla/pillars.py`](../kray/sla/pillars.py) | 602 | SLA 벤치마크 3대 필러(ManagedSubprocess 수명관리·dropped_samples 전파·OpenLoopSlaConfig 직수용) | `constants.py`, `harness_runner.py`, `kernel_introspect.py`, `openloop_stats.py`, 외 1개 | `python3 -B -W error -c 'import kray.sla.pillars'` |
| 104 | [`kray/sla/scorecard_sections.py`](../kray/sla/scorecard_sections.py) | 364 | SLA 성적표 Pillar 1/2/3 마크다운 표 섹션 렌더러 및 이스케이프 헬퍼 | `openloop_stats.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.sla.scorecard_sections'` |
| 105 | [`kray/sla/scorecard_renderer.py`](../kray/sla/scorecard_renderer.py) | 401 | SLA 벤치마크 JSON 리포트를 순수 메모리 연산으로 결정론적 Markdown 성적표로 렌더링하는 모듈 | `constants.py`, `openloop_stats.py` | `python3 -B -W error -c 'import kray.sla.scorecard_renderer'` |
| 106 | [`kray/sla/runner.py`](../kray/sla/runner.py) | 329 | SLA 벤치마크 로컬/원격 실행 오케스트레이터·CLI 파서·SIGTERM 원복·RFC 8259 JSON 출력 | `kray/__init__.py`, `constants.py`, `harness_runner.py`, `kernel_introspect.py`, 외 4개 | `python3 -B -W error -c 'import kray.sla.runner'` |
| 107 | [`kray/symbolicator/perf_map.py`](../kray/symbolicator/perf_map.py) | 351 | Linux `/tmp/perf-<pid>.map` 보안 파서(`O_NOFOLLOW`·CWE-117)·컨테이너 `NSpid`·핫리로드 심볼리케이터 | Python 3.9+ 표준 라이브러리 전용 | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.symbolicator.perf_map'` |
| 108 | [`kray/symbolicator/__init__.py`](../kray/symbolicator/__init__.py) | 126 | 3-Tier ELF/DWARF/Stripped 심볼리케이터 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.symbolicator'` |
| 109 | [`kray/symbolicator/proc_maps.py`](../kray/symbolicator/proc_maps.py) | 61 | Linux /proc/<PID>/maps 실행 가능(r-xp) 메모리 세그먼트 순수 파서 | 없음 (리프) | `python3 -B -W error -c 'import kray.symbolicator.proc_maps'` |
| 110 | [`kray/symbolicator/toolchain.py`](../kray/symbolicator/toolchain.py) | 152 | ELF 매직 검증·네이티브 툴체인(readelf/nm/objdump/addr2line/dot) 조회 및 심볼리케이터 LRU 캐시 | `cache_store.py` | `python3 -B -W error -c 'import kray.symbolicator.toolchain'` |
| 111 | [`kray/symbolicator/elf_parser.py`](../kray/symbolicator/elf_parser.py) | 536 | ELF .text 섹션·.symtab/.dynsym(readelf/nm) 로컬 및 원격 SSH 배치 심볼 파서·오프셋 해석 SSOT | `toolchain.py`, `cache_store.py`, `ssh_transport.py` | `python3 -B -W error -c 'import kray.symbolicator.elf_parser'` |
| 112 | [`kray/symbolicator/disassembler.py`](../kray/symbolicator/disassembler.py) | 380 | Stripped 바이너리 objdump -d 역어셈블리·분기 타깃 탐색 및 도메인 Bounded LRU 캐시 | `events.py`, `elf_parser.py`, `toolchain.py`, `cache_store.py`, 외 1개 | `python3 -B -W error -c 'import kray.symbolicator.disassembler'` |
| 113 | [`kray/symbolicator/source_extractor.py`](../kray/symbolicator/source_extractor.py) | 258 | C/C++ DWARF(nm+addr2line) 및 소스 파일 스캔 기반 코드 증거 추출기 | `constants.py`, `toolchain.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.symbolicator.source_extractor'` |
| 114 | [`kray/symbolicator/symbolicator.py`](../kray/symbolicator/symbolicator.py) | 317 | 3-Tier ELF/DWARF/Stripped 심볼리케이터 파사드 클래스(BinarySymbolicator, LCOM4=1, 공개 경로 해석 API) | `constants.py`, `events.py`, `disassembler.py`, `elf_parser.py`, 외 5개 | `python3 -B -W error -c 'import kray.symbolicator.symbolicator'` |
| 115 | [`kray/render/__init__.py`](../kray/render/__init__.py) | 74 | L2 시각화 및 텍스트 내보내기 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.render'` |
| 116 | [`kray/render/dashboard_html.py`](../kray/render/dashboard_html.py) | 323 | 인터랙티브 7-Layer 웹 대시보드 HTML 생성기(EC-19 허구 비교 수치 제거·XSS 방어) | `cache_store.py` | `python3 -B -W error -c 'import kray.render.dashboard_html'` |
| 117 | [`kray/render/graphviz_renderer.py`](../kray/render/graphviz_renderer.py) | 429 | 4-Tier Graphviz DOT/SVG 토폴로지 렌더러(자체 SVG_CACHE·동기/비동기 캡슐화·라벨 이스케이프) | `constants.py`, `dashboard_html.py`, `toolchain.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.render.graphviz_renderer'` |
| 118 | [`kray/render/text_exporters.py`](../kray/render/text_exporters.py) | 134 | Mermaid 시퀀스·FlameGraph 접힌 스택·7-Layer 터미널 매트릭스 텍스트 렌더러 | `constants.py` | `python3 -B -W error -c 'import kray.render.text_exporters'` |
| 119 | [`kray/runtime/slo_snapshot.py`](../kray/runtime/slo_snapshot.py) | 427 | DRAFT-4 비침습 타겟 프로파일(`spring-postgres`) 및 `R_net`·`R_tail`·`R_verdict`·`L2..L7` 분위수 정적 JSON 스냅샷 코어 | `kray/abi/constants.py`, `kray/runtime/capture_parser.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.slo_snapshot'` |
| 120 | [`kray/runtime/__init__.py`](../kray/runtime/__init__.py) | 122 | L2 Wire-to-Code 실행 런타임 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.runtime'` |
| 121 | [`kray/runtime/bpf_map_ops.py`](../kray/runtime/bpf_map_ops.py) | 296 | Linux BPF 고정 맵(PINNED_RUNTIME_CONFIG_MAP)·/proc 스캔·루프백 프로브·uprobe 오프셋 해석 SSOT | `constants.py`, `events.py`, `process_runner.py` | `python3 -B -W error -c 'import kray.runtime.bpf_map_ops'` |
| 122 | [`kray/runtime/c_harness_bridge.py`](../kray/runtime/c_harness_bridge.py) | 168 | C 시뮬레이션 하네스(libtracer_kernel_sim) 원자적 컴파일 및 ctypes 브리지 | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.runtime.c_harness_bridge'` |
| 123 | [`kray/runtime/capture_parser.py`](../kray/runtime/capture_parser.py) | 274 | 라이브 JSONL 이벤트 파싱·와이어 네트워크 메타데이터 요약 및 프로토콜 필터 순수 도메인 모듈 | `constants.py`, `events.py`, `metadata_decoder.py` | `python3 -B -W error -c 'import kray.runtime.capture_parser'` |
| 124 | [`kray/runtime/comparison.py`](../kray/runtime/comparison.py) | 114 | 패치 전/후 ai_diagnosis.json 비교기(EC-13 허용 루트 경로 탈출 차단) | `cache_store.py` | `python3 -B -W error -c 'import kray.runtime.comparison'` |
| 125 | [`kray/runtime/layer_metrics.py`](../kray/runtime/layer_metrics.py) | 366 | Stage-2 7-Layer 이벤트 나노초 누적 집계(LayerMetrics) 및 불변 값 객체(DiagnosisContext·HopSpec) | `constants.py`, `events.py`, `metadata_decoder.py`, `sim_correlator.py` | `python3 -B -W error -c 'import kray.runtime.layer_metrics'` |
| 126 | [`kray/runtime/diagnostics_layers.py`](../kray/runtime/diagnostics_layers.py) | 454 | Stage-3 7-Layer 진단 딕셔너리(L2~L7)·네트워크 레이어 진단·병목 분류 순수 조립기 | `constants.py`, `layer_metrics.py` | `python3 -B -W error -c 'import kray.runtime.diagnostics_layers'` |
| 127 | [`kray/runtime/diagnostics_hops.py`](../kray/runtime/diagnostics_hops.py) | 274 | `HopSpec` 기반 L2~L7 홉 딕셔너리 조립 및 심볼·소스 메타데이터 부착기 | `kray/abi/`, `layer_metrics.py`, `diagnostics_layers.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.diagnostics_hops'` |
| 128 | [`kray/runtime/diagnostics_timeline.py`](../kray/runtime/diagnostics_timeline.py) | 328 | 7계층 `hop_timeline` 조립, 병목 홉 판별 및 개선 전/후 권고안 생성기 | `diagnostics_hops.py`, `diagnostics_layers.py`, `layer_metrics.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.diagnostics_timeline'` |
| 129 | [`kray/runtime/diagnostics_builder.py`](../kray/runtime/diagnostics_builder.py) | 298 | Stage-3 HopSpec 타임라인·7-Layer 진단 번들·병목 분류 순수 도메인 조립기 | `constants.py`, `events.py`, `diagnostics_layers.py`, `layer_metrics.py`, 외 2개 | `python3 -B -W error -c 'import kray.runtime.diagnostics_builder'` |
| 130 | [`kray/runtime/linux_daemon_runner.py`](../kray/runtime/linux_daemon_runner.py) | 335 | 로컬 Linux eBPF 데몬(tracer_daemon) 기동·/proc/maps 스냅샷·Uprobe 심볼 선택 어댑터 | `constants.py`, `events.py`, `daemon_locator.py`, `bpf_map_ops.py`, 외 4개 | `python3 -B -W error -c 'import kray.runtime.linux_daemon_runner'` |
| 131 | [`kray/runtime/port_discovery.py`](../kray/runtime/port_discovery.py) | 279 | 0..65535 포트 명세 파서 및 활성 OS 소켓·8종 프로토콜 인벤토리 탐색기 | `constants.py` | `python3 -B -W error -c 'import kray.runtime.port_discovery'` |
| 132 | [`kray/runtime/remote_vm_capture.py`](../kray/runtime/remote_vm_capture.py) | 153 | macOS 호스트에서 원격 Linux VM으로 라이브 eBPF 트레이스를 위임하는 SSH 브리지 어댑터 | `constants.py`, `events.py`, `bpf_map_ops.py`, `capture_parser.py`, 외 3개 | `python3 -B -W error -c 'import kray.runtime.remote_vm_capture'` |
| 133 | [`kray/runtime/sim_capture.py`](../kray/runtime/sim_capture.py) | 66 | C 시뮬레이션 하네스(libtracer_kernel_sim) Wire-to-Code 이벤트 캡처 어댑터 | `events.py`, `c_harness_bridge.py` | `python3 -B -W error -c 'import kray.runtime.sim_capture'` |
| 134 | [`kray/runtime/live_capture.py`](../kray/runtime/live_capture.py) | 232 | Wire-to-Code 캡처 오케스트레이터(CaptureConfig·엄격 계약 검증·FF-06 분해 파사드) | `sim_correlator.py`, `bpf_map_ops.py`, `capture_parser.py`, `linux_daemon_runner.py`, 외 3개 | `python3 -B -W error -c 'import kray.runtime.live_capture'` |
| 135 | [`kray/runtime/pipeline.py`](../kray/runtime/pipeline.py) | 209 | 4단계(Capture → Aggregate → Diagnose → Emit) Wire-to-Code 트레이스 파이프라인 실행기 | `graphviz_renderer.py`, `bpf_map_ops.py`, `diagnostics_builder.py`, `live_capture.py`, 외 2개 | `python3 -B -W error -c 'import kray.runtime.pipeline'` |
| 136 | [`kray/cli/__init__.py`](../kray/cli/__init__.py) | 84 | L3 CLI 인자 파싱 및 원격 게스트 실행 오퍼레이션 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.cli'` |
| 137 | [`kray/cli/remote_trace_ops.py`](../kray/cli/remote_trace_ops.py) | 390 | 원격 Rocky Linux 9.8 게스트 라이브 eBPF 트레이스 실행기(SSOT 위임·FF-03 준수) | `trace_args.py`, `proto/__init__.py`, `bpf_map_ops.py`, `elf_parser.py`, 외 2개 | `python3 -B -W error -c 'import kray.cli.remote_trace_ops'` |
| 138 | [`kray/cli/remote_claims.py`](../kray/cli/remote_claims.py) | 133 | 원격 리눅스 게스트 5대 실증 클레임(Claims 1–5) 검증 실행기 | `kray/cli/trace_args.py`, `kray/runtime/bpf_map_ops.py`, `kray/transport/process_runner.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.remote_claims'` |
| 139 | [`kray/cli/remote_batch_handlers.py`](../kray/cli/remote_batch_handlers.py) | 209 | 100시나리오 배치 검증 비-트레이스 전략 핸들러(`proto`/`selftest`/`agent`/`remote_action`) 및 슬로우 컨슈머 프로브 | `kray/cli/trace_args.py`, `kray/transport/process_runner.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.remote_batch_handlers'` |
| 140 | [`kray/cli/remote_verify_ops.py`](../kray/cli/remote_verify_ops.py) | 277 | 원격 게스트 5대 실증 클레임 검증 및 100개 시나리오 배치 실행기(FF-03·SSOT) | `trace_args.py`, `bpf_map_ops.py`, `elf_parser.py`, `process_runner.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.remote_verify_ops'` |
| 141 | [`kray/remote_target.py`](../kray/remote_target.py) | 421 | Rocky Linux 9.8 게스트 원격 실행 파사드 및 진입점(L3 kray.cli·L2 bpf_map_ops 위임) | `cli/__init__.py`, `remote_trace_ops.py`, `remote_verify_ops.py`, `trace_args.py`, 외 3개 | `python3 -B -W error -c 'import kray.remote_target'` |
| 142 | [`kray/gateway/__init__.py`](../kray/gateway/__init__.py) | 74 | L3 MCP·REST·TUI 게이트웨이 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.gateway'` |
| 143 | [`kray/gateway/state_store.py`](../kray/gateway/state_store.py) | 303 | MCP/REST 공유 런타임 상태 저장소(펜싱 토큰·락 순서 보장·엄격 입력 검증) | `bpf_map_ops.py`, `c_harness_bridge.py`, `cache_store.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.gateway.state_store'` |
| 144 | [`kray/gateway/mcp_server.py`](../kray/gateway/mcp_server.py) | 502 | JSON-RPC 2.0 MCP 게이트웨이 서버(6개 도구·스냅샷 캡슐화·엄격 파라미터 계약) | `constants.py`, `state_store.py`, `bpf_map_ops.py`, `c_harness_bridge.py`, 외 4개 | `python3 -B -W error -c 'import kray.gateway.mcp_server'` |
| 145 | [`kray/gateway/rest_server.py`](../kray/gateway/rest_server.py) | 490 | HTTP REST API 게이트웨이 및 순수 인프로세스 요청 프로세서(EC-14 바디 한도·단일 위임) | `constants.py`, `mcp_server.py`, `port_discovery.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.gateway.rest_server'` |
| 146 | [`kray/gateway/tui.py`](../kray/gateway/tui.py) | 166 | 인터랙티브 터미널 TUI 진단 메뉴 디스패처(디스패치 테이블 기반 FF-03 준수) | `dashboard_html.py`, `graphviz_renderer.py`, `text_exporters.py`, `comparison.py`, 외 1개 | `python3 -B -W error -c 'import kray.gateway.tui'` |
| 147 | [`kray/cli/agent_cli.py`](../kray/cli/agent_cli.py) | 273 | 패키지 내장 kray agent(AI 진단·SVG/HTML·MCP·REST·TUI) CLI 실행기 | `constants.py`, `gateway/__init__.py`, `render/__init__.py`, `runtime/__init__.py`, 외 3개 | `python3 -B -W error -c 'import kray.cli.agent_cli'` |
| 148 | [`kray/cli/snapshot_cli.py`](../kray/cli/snapshot_cli.py) | 131 | `kray snapshot` 명령줄 진입점(JSONL 입력 -> DRAFT-4 정적 JSON 스냅샷 출력) | `kray/__init__.py`, `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.snapshot_cli'` |
| 149 | [`kray/cli/kray_main.py`](../kray/cli/kray_main.py) | 262 | 독립 설치형 대표 CLI `kray` 최상위 지연 디스패처(--host/--daemon·전 서브커맨드 통합) | `kray/__init__.py`, `kray_help.py`, `trace_args.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.kray_main'` |
| 150 | [`kray/host_ops_install.py`](../kray/host_ops_install.py) | 147 | `kray install` / `kray uninstall` PATH 심링크 설치·제거기 | `kray/__init__.py`, `kray/cli/trace_args.py`, `kray/transport/cli_policy.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.host_ops_install'` |
| 151 | [`kray/host_ops_suites.py`](../kray/host_ops_suites.py) | 224 | `kray chaos` / `claims` / `run-all` / `test` 호스트 측 스위트 오케스트레이터(`HostOpsSuiteDeps`) | `kray/__init__.py`, `kray/cli/trace_args.py`, `kray/help_docs.py`, `kray/transport/ssh_transport.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.host_ops_suites'` |
| 152 | [`kray/host_ops.py`](../kray/host_ops.py) | 417 | 호스트 측 krayctl 서브커맨드 실행기(PEP 562 __dir__·FF-03·SSOT SSH·R1 심링크) | `kray/__init__.py`, `trace_args.py`, `help_docs.py`, `cli_policy.py`, 외 3개 | `python3 -B -W error -c 'import kray.host_ops'` |
| 153 | [`kray/cli/kray_trace.py`](../kray/cli/kray_trace.py) | 335 | 프로덕션 우선 독립 실행 `kray trace` 실행기(로컬 kray-daemon·원격 SSH 직접 스트리밍·--demo 분리) | `kray/__init__.py`, `daemon_locator.py`, `kray_help.py`, `trace_args.py`, 외 4개 | `python3 -B -W error -c 'import kray.cli.kray_trace'` |
| 154 | [`kray/verify_scenarios.py`](../kray/verify_scenarios.py) | 238 | 100개 실전 I/O·커널 장애 검증 랩 카탈로그 조회 및 실행기(EC-31 fail-fast·FF-03) | `kray/__init__.py`, `catalog_100.py`, `trace_args.py`, `help_docs.py`, 외 2개 | `python3 -B -W error -c 'import kray.verify_scenarios'` |
| 155 | [`kray/cli/krayctl_main.py`](../kray/cli/krayctl_main.py) | 151 | krayctl 최상위 명령 디스패처(POSIX '--'·stderr 독립 ANSI 색상·help 토픽 검증) | `kray/__init__.py`, `help_docs.py`, `host_ops.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.krayctl_main'` |
| 156 | [`kray/__main__.py`](../kray/__main__.py) | 25 | `python3 -m kray` 모듈 실행 진입점 | `kray_main.py` | `python3 -B -m kray --version` |
| 157 | [`bin/kray`](../bin/kray) | 40 | sys.dont_write_bytecode=True를 설정해 kray.cli.kray_main을 호출하는 진입점 | `kray_main.py` | `python3 -B bin/kray --version` |

## Phase 5 · 스크립트·웹 자산·VHS 녹화·원전 동기화·지속적 통합 및 릴리스 (`scripts/` 11개 · `docs/` 웹 · `tapes/` · `ref/sync_ref.py` · `.github/workflows/`) (32파일 · 11,368줄)

학습서 9장 Stage 9 대응. 정적 웹 자산과 `tapes/_common.tape` -> `tapes/01..08*.tape`를 `scripts/build_site.py`보다 먼저 배치했으며, 실커널 9종 패킷 검증기 `verify_live_kernel_packets.py`, ADR-02 Phase 1 검증기 `verify_phase1_live_e2e.py`, DRAFT-4 스냅샷 검증기 `verify_draft4_snapshot.py`와 지속적 통합 워크플로 `.github/workflows/ci.yml`을 포함합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 158 | [`scripts/package_release.py`](../scripts/package_release.py) | 272 | GitHub Releases용 멀티 아키텍처 kray tar.gz 아카이브 및 SHA256SUMS 생성기 | `kray/__init__.py`, `completion.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/package_release.py').read_text(encoding='utf-8'))"` |
| 159 | [`scripts/verify_release_gate.py`](../scripts/verify_release_gate.py) | 1012 | B안 배포 전 다중 검증 게이트(ELF 하드닝·다중 배포판 설치·실커널 eBPF/Uprobe·macOS SSH 원격 추적) | 없음 (리프) | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_release_gate.py').read_text(encoding='utf-8'))"` |
| 160 | [`docs/.nojekyll`](../docs/.nojekyll) | 0 | GitHub Pages Jekyll 파서 비활성화 마커 파일 | 없음 (리프) | `test -e docs/.nojekyll` (이후 `build_site.py --check --strict --json`) |
| 161 | [`docs/favicon.svg`](../docs/favicon.svg) | 8 | 정적 웹 쇼케이스 브라우저 탭 SVG 파비콘 | 없음 (리프) | `test -e docs/favicon.svg` (이후 `build_site.py --check --strict --json`) |
| 162 | [`docs/styles.css`](../docs/styles.css) | 1333 | 정적 쇼케이스 라이트·다크 레이아웃 및 반응형 스타일시트 | 없음 (리프) | `test -e docs/styles.css` (이후 `build_site.py --check --strict --json`) |
| 163 | [`docs/index.html`](../docs/index.html) | 810 | GitHub Pages 인터랙티브 쇼케이스 정적 HTML 본문 | 없음 (리프) | `test -e docs/index.html` (이후 `build_site.py --check --strict --json`) |
| 164 | [`docs/app.js`](../docs/app.js) | 1008 | docs/data.json 기반 8종 시나리오·프로토콜·100랩·9장 학습서 렌더러 | 없음 (리프) | `test -e docs/app.js` (이후 `build_site.py --check --strict --json`) |
| 165 | [`tapes/_common.tape`](../tapes/_common.tape) | 12 | 실커널 VHS 터미널 녹화 공통 폰트·테마·창 크기 설정 조각 | 없음 (리프) | `test -s tapes/_common.tape` (공통 설정 조각) |
| 166 | [`tapes/01-doctor-and-version.tape`](../tapes/01-doctor-and-version.tape) | 27 | VHS 녹화 01: kray --version 및 원격 커널 사전 진단(kray doctor) | `_common.tape` | `test -s tapes/01-doctor-and-version.tape` (VHS 실행 시 `vhs tapes/01-doctor-and-version.tape`) |
| 167 | [`tapes/02-always-on-node-keepalive.tape`](../tapes/02-always-on-node-keepalive.tape) | 30 | VHS 녹화 02: 비모의 Node.js v24 Keep-Alive Always-On 상시 관측 실커널 추적 | `_common.tape` | `test -s tapes/02-always-on-node-keepalive.tape` (VHS 실행 시 `vhs tapes/02-always-on-node-keepalive.tape`) |
| 168 | [`tapes/03-jvm-runtime-always-on.tape`](../tapes/03-jvm-runtime-always-on.tape) | 30 | VHS 녹화 03: 비모의 OpenJDK 25 자바 가상 머신 Always-On 실커널 추적 | `_common.tape` | `test -s tapes/03-jvm-runtime-always-on.tape` (VHS 실행 시 `vhs tapes/03-jvm-runtime-always-on.tape`) |
| 169 | [`tapes/04-native-c-uprobe-json.tape`](../tapes/04-native-c-uprobe-json.tape) | 30 | VHS 녹화 04: 즉석 컴파일 네이티브 C L7 Uprobe JSONL On-CPU/Off-CPU 분리 | `_common.tape` | `test -s tapes/04-native-c-uprobe-json.tape` (VHS 실행 시 `vhs tapes/04-native-c-uprobe-json.tape`) |
| 170 | [`tapes/05-agent-live-diagnosis.tape`](../tapes/05-agent-live-diagnosis.tape) | 38 | VHS 녹화 05: 비모의 Python 3.9 agent --mode live 진단 번들 생성 | `_common.tape` | `test -s tapes/05-agent-live-diagnosis.tape` (VHS 실행 시 `vhs tapes/05-agent-live-diagnosis.tape`) |
| 171 | [`tapes/06-verify-live-100-and-always-on.tape`](../tapes/06-verify-live-100-and-always-on.tape) | 29 | VHS 녹화 06: 단일 VM 100개 시나리오 검증 배치 및 Always-On 실행 | `_common.tape` | `test -s tapes/06-verify-live-100-and-always-on.tape` (VHS 실행 시 `vhs tapes/06-verify-live-100-and-always-on.tape`) |
| 172 | [`tapes/07-selftest-and-proto-pipe.tape`](../tapes/07-selftest-and-proto-pipe.tape) | 29 | VHS 녹화 07: 네이티브 7/7 BPF 셀프테스트 및 오프라인 프로토콜 파이프 해부 | `_common.tape` | `test -s tapes/07-selftest-and-proto-pipe.tape` (VHS 실행 시 `vhs tapes/07-selftest-and-proto-pipe.tape`) |
| 173 | [`tapes/08-cli-guardrails-and-doctor-json.tape`](../tapes/08-cli-guardrails-and-doctor-json.tape) | 28 | VHS 녹화 08: EX_USAGE(64) 실패 닫힘 가드레일 및 doctor JSON 출력 | `_common.tape` | `test -s tapes/08-cli-guardrails-and-doctor-json.tape` (VHS 실행 시 `vhs tapes/08-cli-guardrails-and-doctor-json.tape`) |
| 174 | [`scripts/showcase_scenarios.py`](../scripts/showcase_scenarios.py) | 265 | kray GitHub Pages 쇼케이스의 8종 실사용 VHS 시나리오 · 7계층 커널 훅 지도 · 5대 기술 명세 기둥 정적 메타데이터 | 없음 (리프) | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/showcase_scenarios.py').read_text(encoding='utf-8'))"` |
| 175 | [`scripts/site_data.py`](../scripts/site_data.py) | 1042 | kray GitHub Pages 정적 쇼케이스 데이터 조립 · 경로 살균 · GIF89a 블록 검증 · OWASP ASVS 정적 보안 감사 순수 코어 | `showcase_scenarios.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/site_data.py').read_text(encoding='utf-8'))"` |
| 176 | [`scripts/verify_phase1_live_e2e.py`](../scripts/verify_phase1_live_e2e.py) | 617 | Rocky Linux 9.8 실커널 ADR-02 Phase 1 Tier 3/4 검증기(Python asyncio·Node.js v24·OpenJDK 25·컨테이너 NSpid·Keep-Alive·RST 혼돈) | `kray/runtime/capture_parser.py`, `kray/symbolicator/perf_map.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile scripts/verify_phase1_live_e2e.py` |
| 177 | [`scripts/verify_draft4_snapshot.py`](../scripts/verify_draft4_snapshot.py) | 248 | Rocky Linux 9.8 실커널 DRAFT-4 기준선 대 `tc netem` 손실·지연 주입(`R_net`·`R_tail`·`R_verdict`) 검증기 | `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile scripts/verify_draft4_snapshot.py` |
| 178 | [`scripts/build_site.py`](../scripts/build_site.py) | 383 | kray GitHub Pages 정적 쇼케이스(docs/data.json · data.js) 결정론적 생성·실측 샘플 캡처·엄격 검증 CLI | `site_data.py`, `kray/__init__.py`, `catalog_100.py`, `catalog.py` | `python3 -B scripts/build_site.py && python3 -B scripts/build_site.py --check --strict --json` |
| 179 | [`scripts/export_prompts_archive.py`](../scripts/export_prompts_archive.py) | 461 | 프로젝트 전체 세션의 사용자 입력 프롬프트·어시스턴트 출력 마크다운 정제 및 원본 JSONL 로컬 보존 도구 | 없음 (리프) | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/export_prompts_archive.py').read_text(encoding='utf-8'))"` |
| 180 | [`scripts/showcase_workload.py`](../scripts/showcase_workload.py) | 383 | 실커널 VHS 녹화 및 쇼케이스 실측 샘플 수집용 비모의(Non-Mock) 원격 워크로드(Node.js · JVM · Python · Native C) 제어기 | `kray/__init__.py`, `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/showcase_workload.py').read_text(encoding='utf-8'))"` |
| 181 | [`scripts/verify_real_usage_e2e.py`](../scripts/verify_real_usage_e2e.py) | 624 | 논목(Non-Mock) 실사용 eBPF 커널·CLI E2E 검증 및 VHS/script 터미널 녹화 게이트 | `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_real_usage_e2e.py').read_text(encoding='utf-8'))"` |
| 182 | [`scripts/verify_live_kernel_packets.py`](../scripts/verify_live_kernel_packets.py) | 680 | 실커널 9종 입출력 패킷(IPv4/IPv6 TCP·UDP, AF_UNIX, ICMPv4/v6, veth VLAN/ARP, tc netem 손실) 검증 및 디스플레이 스위트 | `packet_display.py`, `capture_parser.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_live_kernel_packets.py').read_text(encoding='utf-8'))"` |
| 183 | [`ref/sync_ref.py`](../ref/sync_ref.py) | 729 | 116건 외부 공식 원전(ref/sources.tsv) 오프라인 동기화·검색·점검 CLI | 없음 (리프) | `python3 -B ref/sync_ref.py status` |
| 184 | [`install.sh`](../install.sh) | 673 | 불변 태그 고정 SHA-256 검증 원격/로컬 설치·제거 부트스트랩 셸 스크립트 | 없음 (리프) | `sh -n install.sh` (Phase 7 `test_cli_installable.py`) |
| 185 | [`.github/workflows/release.yml`](../.github/workflows/release.yml) | 431 | Rocky Linux 9 glibc 멀티 아키텍처 빌드·배포판 매트릭스·SLSA 릴리스 워크플로 | 없음 (리프) | `test -s .github/workflows/release.yml` (Phase 7 `test_cli_installable.py`) |
| 186 | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | 75 | 오프라인 단위·변이·적합성(FF-01..10)·Ruff·ShellCheck·정적 쇼케이스 지속적 통합 워크플로 | 없음 (리프) | `test -s .github/workflows/ci.yml` |
| 187 | [`.source-header.json`](../.source-header.json) | 29 | 저장소 소스·문서 4절 주석 형식(source-header lint) 규칙 설정 | 없음 (리프) | `python3 -B -m json.tool .source-header.json >/dev/null` |
| 188 | [`.tool-versions`](../.tool-versions) | 4 | asdf/mise 런타임 버전 고정 설정 파일 | 없음 (리프) | `test -s .tool-versions` |
| 189 | [`tests/e2e_tapes/real_usage_ebpf.tape`](../tests/e2e_tapes/real_usage_ebpf.tape) | 28 | 비모의 6단계 실사용 종단 간 검증 VHS 녹화 선언 스크립트 | 없음 (리프) | `test -s tests/e2e_tapes/real_usage_ebpf.tape` (`verify_real_usage_e2e.py --record-vhs` 템플릿) |

## Phase 6 · 인터랙티브 플레이그라운드 (`playground/` 5파일) (5파일 · 2,308줄)

`catalog_1000.py` → `runner.py` → `web_ui.py` → `play.py` → `__init__.py` 순으로 위상 정렬해 전방 임포트 오류 0건을 보장합니다(PEP 420 암묵적 네임스페이스 패키지 적용).

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 190 | [`playground/catalog_1000.py`](../playground/catalog_1000.py) | 774 | 10개 계층·도메인 트랙 × 100개 = 1,000개 구조화 eBPF 장난감놀이 시나리오 생성·색인 엔진 | `catalog_100.py`, `catalog.py` | `python3 -B -W error -c 'import playground.catalog_1000'` |
| 191 | [`playground/runner.py`](../playground/runner.py) | 441 | 1,000시나리오 안전 실행기(프로토콜 해부·CLI·시뮬레이션 파이프라인·Always-On 검증·원격 실커널) | `catalog.py`, `detector.py`, `pipeline.py`, `catalog_1000.py` | `python3 -B -W error -c 'import playground.runner'` |
| 192 | [`playground/web_ui.py`](../playground/web_ui.py) | 861 | Zero-Dependency 인터랙티브 1,000시나리오 로컬 웹 플레이그라운드 HTTP 서버 및 UI 렌더러 | `catalog_1000.py`, `runner.py` | `python3 -B -W error -c 'import playground.web_ui'` |
| 193 | [`playground/play.py`](../playground/play.py) | 210 | 1,000시나리오 eBPF 장난감놀이 통합 진입점 CLI (ui / list / show / run / search / stats / verify-all) | `catalog_1000.py`, `runner.py`, `web_ui.py` | `python3 -B -W error -c 'import playground.play'` |
| 194 | [`playground/__init__.py`](../playground/__init__.py) | 22 | eBPF Wire-to-Code 1,000시나리오 인터랙티브 장난감놀이 패키지 초기화 | `catalog_1000.py` | `python3 -B -W error -c 'import playground'` |

## Phase 7 · 단위·보안·감사·통합·적합도 테스트 스위트 (`tests/*.py` 16파일) (16파일 · 19,703줄)

학습서 9장 Stage 9 테스트 순서. `test_audit_remediations.py`와 `FF-10` 교차 언어 복잡도·C 파일 크기(`<= 400`줄) 게이트(`test_advanced_quality.py`)를 포함하며 `test_live_packets.py` -> `test_verification_suite.py` -> `test_failure_conditions.py` 위상 순서를 유지합니다.

| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 195 | [`tests/_agent_compat.py`](../tests/_agent_compat.py) | 79 | 테스트 전용 kray 에이전트·ABI·런타임 심볼 집계 헬퍼(루트 파사드 제거 후 테스트 간결성 유지) | `abi/__init__.py`, `agent_cli.py`, `correlator/__init__.py`, `gateway/__init__.py`, 외 4개 | `python3 -B -c 'import tests._agent_compat'` |
| 196 | [`tests/test_unit_abi_proto_symbolicator.py`](../tests/test_unit_abi_proto_symbolicator.py) | 2095 | ABI 이벤트·L7 데이터 디섹터·프로토콜 감지기·ELF 파서·심볼리케이터 변이 적정성(>=85%) 단위 테스트 | `abi/__init__.py`, `constants.py`, `events.py`, `metadata_decoder.py`, 외 16개 | `python3 -B -m unittest tests/test_unit_abi_proto_symbolicator.py` |
| 197 | [`tests/test_unit_runtime_gateway_correlator.py`](../tests/test_unit_runtime_gateway_correlator.py) | 1905 | 렌더러·비교기·게이트웨이·상관기·CLI 파서·런타임 파서 10개 모듈의 변이 적정성(>=85%) 단위 테스트 | `abi/__init__.py`, `constants.py`, `events.py`, `metadata_decoder.py`, 외 24개 | `python3 -B -m unittest tests/test_unit_runtime_gateway_correlator.py` |
| 198 | [`tests/test_unit_transport_and_sla.py`](../tests/test_unit_transport_and_sla.py) | 2205 | transport 5개 모듈 및 SLA 4개 모듈의 변이 테스트 적정성(>=85%) 보강 단위 테스트 | `sla/__init__.py`, `harness_runner.py`, `kernel_introspect.py`, `openloop_stats.py`, 외 9개 | `python3 -B -m unittest tests/test_unit_transport_and_sla.py` |
| 199 | [`tests/test_round5_security_regressions.py`](../tests/test_round5_security_regressions.py) | 1041 | Round 5 보안·신뢰성 감사 및 후속 결함 20건(F01~F20)에 대한 결정론적·격리 회귀 테스트 스위트 | `kray/__init__.py`, `host_ops.py`, `cli/__init__.py`, `agent_cli.py`, 외 41개 | `python3 -B -m unittest tests/test_round5_security_regressions.py` |
| 200 | [`tests/test_audit_remediations.py`](../tests/test_audit_remediations.py) | 661 | P0~P3 보안·정확성 감사 보완, 라이브 200B 패킷 캡처·디스플레이 마스킹·C 시뮬레이터 회귀 테스트 | `packet_display.py`, `capture_parser.py`, `rest_server.py`, 외 다수 | `python3 -B -m unittest tests/test_audit_remediations.py` |
| 201 | [`tests/test_cli_installable.py`](../tests/test_cli_installable.py) | 1539 | 독립 설치형 kray CLI·PEP 517 오프라인 휠 설치·install.sh PREFIX 설치 및 저장소 외부 실행 검증 | `kray/__init__.py`, `cli/__init__.py`, `agent_cli.py`, `daemon_locator.py`, 외 17개 | `python3 -B -m unittest tests/test_cli_installable.py` |
| 202 | [`tests/test_showcase_site.py`](../tests/test_showcase_site.py) | 125 | 정적 쇼케이스(docs/ · build_site.py · site_data.py) 보안·무결성·정본 동기화 단위 테스트 | `build_site.py`, `site_data.py` | `python3 -B -m unittest tests/test_showcase_site.py` |
| 203 | [`tests/test_live_packets.py`](../tests/test_live_packets.py) | 818 | 23종 실제 소켓·프레임 송수신 및 프로토콜 해부 검증 스위트 | `proto/__init__.py`, `_agent_compat.py` | `python3 -B tests/test_live_packets.py` |
| 204 | [`tests/test_verification_suite.py`](../tests/test_verification_suite.py) | 2609 | 24-스위트 마스터 통합·아키텍처 검증 및 C 시뮬레이션 하네스 45개 불변식 테스트 | `_agent_compat.py`, `proto/__init__.py`, `test_live_packets.py` | `python3 -B tests/test_verification_suite.py` |
| 205 | [`tests/test_failure_conditions.py`](../tests/test_failure_conditions.py) | 603 | 로컬 단위·사용자 공간 C 시뮬레이터 8종 실패 조건(FAIL-01~08) 및 반복 결정론 검증 | `abi/__init__.py`, `correlator/__init__.py`, `proto/__init__.py`, `text_exporters.py`, 외 4개 | `python3 -B tests/test_failure_conditions.py` |
| 206 | [`tests/test_property_and_regression.py`](../tests/test_property_and_regression.py) | 1420 | 프로토콜 디섹터·SLA 벤치마크·CLI 제어평면·C 시뮬레이터의 프로퍼티 기반 및 회귀·멱등성 테스트 | `proto/__init__.py`, `sla/__init__.py`, `kray/__init__.py`, `host_ops.py`, 외 3개 | `python3 -B -m unittest tests/test_property_and_regression.py` |
| 207 | [`tests/test_phase1_mn_and_stack.py`](../tests/test_phase1_mn_and_stack.py) | 525 | ADR-02 Phase 1 Tier 0(`T0-01..T0-10`) · Tier 1 C 시뮬레이터(`T1-01..T1-07`) 및 DRAFT-4 수식·CLI 오프라인 검증 스위트 | `libtracer_kernel_sim`, `kray/symbolicator/perf_map.py`, `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_phase1_mn_and_stack.py -v` |
| 208 | [`tests/test_advanced_quality.py`](../tests/test_advanced_quality.py) | 2925 | 고급 품질 검증 7종(AST 변이·Stateful·Metamorphic·Differential·Pairwise·Fault·Concurrency) 및 `FF-01..10`(CC + C 파일 길이 `<= 400`줄 게이트) | `proto/__init__.py`, `abi/__init__.py`, `trace_args.py`, `correlator/__init__.py`, 외 39개 | `python3 -B -m unittest tests/test_advanced_quality.py` |
| 209 | [`tests/test_cli_standards.py`](../tests/test_cli_standards.py) | 194 | Michael Kerrisk TLPI·POSIX CLI 규약 및 tracer_daemon 종료 코드(EX_OK/EX_USAGE/EX_NOPERM) 검증 | `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('tests/test_cli_standards.py').read_text(encoding='utf-8'))"` (원격 VM 시 unittest) |
| 210 | [`tests/test_all_command_scenarios.py`](../tests/test_all_command_scenarios.py) | 959 | krayctl 59개 단위 테스트·111개 CLI 시나리오 및 스트림 분리 불변식 검증 스위트 | `ssh_transport.py` | `python3 -B -c "import ast, pathlib; ast.parse(pathlib.Path('tests/test_all_command_scenarios.py').read_text(encoding='utf-8'))"` (원격 VM 시 unittest) |

---

**전체 합계**: `210`개 실행·빌드·테스트·웹·녹화·지속적 통합 파일 / `75,881`줄 (저장소 소스 대상 100% 커버, 누락 `0`건, 중복 `0`건).
