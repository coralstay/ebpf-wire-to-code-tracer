---
id: TASK-1
title: BPF 훅 p95/p99 지연·CPU 오버헤드 분석 문서화 및 커널·데몬 최적화(K-Doc + K-Opt)
status: Done
assignee: []
created_date: '2027-01-01T16:33:00Z'
labels:
  - sla
  - benchmark
  - architecture
dependencies: []
ordinal: 1000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
29맵 기준 53훅 동시 부착 시 BPF CPU 급등(4.26% 피크) 및 서비스 p99(+191.3%)·p95 미계측 원인을 규명해 docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md로 문서화하고, BPF_F_NO_COMMON_LRU·BPF_RB_NO_WAKEUP/FORCE_WAKEUP 배치·record_meta_maps/record_sock_req/consume_tcp_recvmsg_ingress 최적화·배치 fflush(stdout)·--profile low-overhead·service_p95_ms를 구현해 Rocky Linux 9.8 29맵 SLA(8,000 RPS 무손실, 25.99 MiB, 9/9 PASS)로 U-01을 종결했다.
<!-- SECTION:DESCRIPTION:END -->
