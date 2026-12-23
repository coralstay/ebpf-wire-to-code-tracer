---
title: external-standards-and-sources
description: '리눅스 커널 문서·헤더, IETF RFC, man7.org, 실전 포스트모템 및 오픈소스 원전과 코드 파일 1:1 근거 매핑'
authors: [coralstay, ai-antigravity]
license: GPL-2.0-only
status: active
created_date: '2026-12-23'
updated_date: '2026-12-23'
---

# 외부 공식 원전 · 표준 명세와 코드 1:1 근거 매핑

전체 `116`건 외부 원전 목록의 원본 매니페스트는 [`raw_evidence/external_sources.tsv`](raw_evidence/external_sources.tsv) (원본 동기화 허브: [`ref/README.md`](../ref/README.md), [`ref/sources.tsv`](../ref/sources.tsv), [`ref/sync_ref.py`](../ref/sync_ref.py))에 보관되어 있습니다. 아래 표의 모든 원전 식별자는 `ref/sources.tsv`의 `id` 열과 1:1로 일치합니다.

## 1. 커널 확장 버클리 패킷 필터 (`progs/`) 근거 매핑

| 코드 파일 | 핵심 구현 요소 | 근거 표준 · 커널 원전 (`ref/sources.tsv` ID) |
| :--- | :--- | :--- |
| [`progs/kray_abi.h`](../progs/kray_abi.h) | 64바이트 `kray_event_t`, 16바이트 `kray_runtime_cfg_t`, IPv4/IPv6/TCP/UDP 상수 | `kernel_bpf_verifier`, `kernel_bpf_btf`, `rfc791_ipv4`, `rfc8200_ipv6`, `rfc9293_tcp`, `rfc768_udp` |
| [`progs/kray_bpf_core_compat.h`](../progs/kray_bpf_core_compat.h) | `SEC(".maps")` 매크로, `CO-RE` 재배치 호환성, 23종 트레이스포인트 인자 타입 | `kernel_libbpf_overview`, `nakryiko_bpf_core`, `nakryiko_core_reference`, `ebpfio_core` |
| [`progs/kray_maps.h`](../progs/kray_maps.h) | `BPF_LRU_HASH` 12개, `BPF_PERCPU_ARRAY` 7개(320B 스택 회피 제로 템플릿), 4 MiB `BPF_MAP_TYPE_RINGBUF`, 64슬롯 핸드오프 링 | `kernel_bpf_ringbuf`, `kernel_bpf_map_hash`, `kernel_bpf_map_array`, `kernel_mem_barriers`, `linux_hdr_filter`, `linux_commit_ringbuf`, `man_bpf_2` |
| [`progs/kray_always_on.h`](../progs/kray_always_on.h) | 7계층×32버킷 `log2(us)` 커널 내 히스토그램, 임계치 초과·이상 플래그 시 7슬롯 인과 역추적 | `kernel_bpf_ringbuf`, `man_bpf_helpers_7`, `oss_bcc` |
| [`progs/tracer_l2_xdp.bpf.c`](../progs/tracer_l2_xdp.bpf.c) | `XDP` 패킷 경계 증명(`data_end`), `IEEE 802.1Q/802.1ad` VLAN, `netif_receive_skb`, `net_dev_queue`, `net_dev_xmit` | `oss_xdp_tutorial`, `ieee_8021q`, `kernel_af_xdp`, `kernel_net_scaling` |
| [`progs/tracer_l3_ip.bpf.c`](../progs/tracer_l3_ip.bpf.c) | `ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv`, `skb_egress_map` 연결 | `rfc791_ipv4`, `rfc8200_ipv6`, `kernel_kprobes` |
| [`progs/tracer_l4_tcp.bpf.c`](../progs/tracer_l4_tcp.bpf.c) | `tcp_v4_rcv`/`tcp_v6_rcv`, `inet_sock_set_state`, `tcp_retransmit_skb`, `kfree_skb` (`QUEUE_PURGE` CO-RE 열거형 · `rx_sk` Linux 6.11+ 백포트), `udp_*`, `unix_stream_*` | `rfc9293_tcp`, `linux_hdr_dropreason`, `linux_commit_dropreason`, `linux_commit_rx_sk`, `man_tcp_7`, `man_unix_7` |
| [`progs/tracer_l5_syscall.bpf.c`](../progs/tracer_l5_syscall.bpf.c) | `tcp_recvmsg`/`tcp_sendmsg` 소켓 버퍼 체류(`dwell_ns`), `skb_copy_datagram_iter`, `handle_mm_fault`, `epoll_pwait`, `block_rq_*` | `kernel_tracepoints`, `kernel_blk_mq`, `linux_commit_block_rq_completion`, `man_socket_7`, `man_epoll_7`, `oss_bcc` |
| [`progs/tracer_l6_sched.bpf.c`](../progs/tracer_l6_sched.bpf.c) | `sys_enter/exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` (`runqlat`, `Off-CPU`) | `kernel_sched_cfs`, `kernel_sched_eevdf`, `man_futex_2`, `oss_bcc` |
| [`progs/tracer_l7_uprobe.bpf.c`](../progs/tracer_l7_uprobe.bpf.c) | `uprobe`/`uretprobe`, 16슬롯 그림자 스택, `On-CPU`/`Off-CPU` 분리, 속도 제한기 | `kernel_uprobetracer`, `linux_hdr_arm64_brk`, `linux_commit_cookie`, `oss_libbpf_bootstrap` |

## 2. 사용자 공간 C 데몬 (`daemon/`) 및 빌드 근거 매핑

| 코드 파일 | 핵심 구현 요소 | 근거 표준 · 원전 (`ref/sources.tsv` ID) |
| :--- | :--- | :--- |
| [`daemon/daemon_types.h`](../daemon/daemon_types.h), [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c) | `getopt_long`, BSD `<sysexits.h>` 종료 코드, 스켈레톤 적재, `autoload` 프루닝, `SIGPIPE`/`SIGINT`/`SIGTERM` 정리 | `man_sysexits_3head`, `oss_libbpf_bootstrap`, `oss_libbpf`, `license_gpl2` |
| [`daemon/daemon_preflight.h`](../daemon/daemon_preflight.h) | `CAP_BPF`/`CAP_PERFMON`/`CAP_NET_ADMIN` 검사, `/sys/kernel/btf/vmlinux`, `cgroup v2` `memory.max` 저메모리 축소 | `man_capabilities_7`, `kernel_cgroup_v2`, `linux_src_sysfs_btf` |
| [`daemon/daemon_elf_ehframe.h`](../daemon/daemon_elf_ehframe.h) | `ELF64` `.symtab`/`.dynsym` 해석, `DWARF` `.eh_frame` CIE/FDE 파싱, ARM64 `RET`/꼬리 호출 스캔 | `man_elf_5`, `dwarf5_std`, `gnu_sframe_spec`, `polarsignals_dwarf_ebpf` |
| [`daemon/daemon_sweeper.h`](../daemon/daemon_sweeper.h) | `tracefs` `kprobe_events` `r2048:` `kretprobe` 인스턴스 풀 확장, `perf_event_open`, 30초 TTL 정리 | `kernel_kprobes`, `man_bpf_2` |
| [`daemon/daemon_formatter.h`](../daemon/daemon_formatter.h), [`daemon/daemon_hist.h`](../daemon/daemon_hist.h) | 링버퍼 소비, `AArch64` 메모리 순서, `log2` 분위수 선형 보간, JSONL/텍스트 포매팅 | `kernel_bpf_ringbuf`, `gcc_atomic_builtins`, `kernel_mem_barriers` |
| [`.github/workflows/release.yml`](../.github/workflows/release.yml), [`scripts/verify_release_gate.py`](../scripts/verify_release_gate.py) | `Rocky Linux 9` `glibc 2.34+` 기반 릴리스 빌드, `NX` (`GNU_STACK`), `RELRO`, `SHA-256`, `SLSA` 증명 | `binutils_strip`, `binutils_ld_options`, `slsa_overview`, `github_attestations`, `python_pep517`, `oss_attest_provenance` |

## 3. 파이썬 제어 평면 (`kray/`) 및 성능 벤치마크 근거 매핑

| 코드 영역 | 핵심 구현 요소 | 근거 표준 · 원전 |
| :--- | :--- | :--- |
| [`kray/proto/`](../kray/proto/) | 22종 핵심(30종 전체) 오프라인 프로토콜 바이트 해부기 | `rfc791_ipv4`, `rfc8200_ipv6`, `rfc9293_tcp`, `rfc9113_http2`, `rfc8446_tls13`, `ieee_8021q` |
| [`kray/sla/`](../kray/sla/) | `kernel.bpf_stats_enabled`, `bpftool -j`, 오픈 루프 Coordinated Omission 보정, `IETF RFC 5481` PDV · `IETF RFC 3393` IPDV | `man_bpf_2`, `oss_bpftool`, IETF RFC 5481 (PDV), IETF RFC 3393 (IPDV) |
| [`kray/transport/safe_regex.py`](../kray/transport/safe_regex.py), [`kray/gateway/rest_server.py`](../kray/gateway/rest_server.py), [`kray/transport/cache_store.py`](../kray/transport/cache_store.py) | ReDoS AST 예산 차단, 루프백 CSRF/Bearer 가드, `O_NOFOLLOW` 원자적 파일 저장 | OWASP ASVS v5.0, MITRE CWE-1333 / CWE-367 / CWE-78 |

## 4. 기존 `ref/` 심화 조사 문서 바로가기

- [`ref/EXCERPTS.md`](../ref/EXCERPTS.md) — 공식 원전 42선 원문 발췌 아카이브
- [`ref/FASTER_AND_BETTER_EBPF.md`](../ref/FASTER_AND_BETTER_EBPF.md) — 9대 시행착오 복기 및 고속 eBPF 개발 플레이북
- [`ref/PRODUCTION_EBPF_POSTMORTEMS.md`](../ref/PRODUCTION_EBPF_POSTMORTEMS.md) — Datadog·Polar Signals·Cilium·Grafana Beyla 실전 장애 사례
- [`ref/ASYNC_STACK_AND_ELF_RESEARCH.md`](../ref/ASYNC_STACK_AND_ELF_RESEARCH.md) — 향후 `M:N` 비동기 추적용 `OTEP 4719/4947`·`SFrame` 조사 자료(`v2.0.4` 미구현)
