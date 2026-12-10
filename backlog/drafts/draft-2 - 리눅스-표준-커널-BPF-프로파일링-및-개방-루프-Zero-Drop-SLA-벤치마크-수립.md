---
id: DRAFT-2
title: 리눅스 표준 커널 BPF 프로파일링 및 개방 루프 Zero-Drop SLA 벤치마크 수립
status: Draft
assignee: []
created_date: '2026-12-10T05:02:00Z'
labels:
  - benchmark
  - sla
  - verification
dependencies:
  - DRAFT-1
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
`decision-1`(트랙 C Agenda C-2)에 따라 48개 실부착 커널 훅(+ 6개 동적 XDP/Uprobe)의 정량적 운영 비용과 무손실 처리 한계를 리눅스 커널 업스트림 및 네트워크 벤치마킹 표준 지표로 자동 계측하고 SLA 성적표로 문서화한다.

## 핵심 해결 과제
1. 커널 BPF 런타임·메모리·Verifier 지표 자동 계측:
   - `sysctl kernel.bpf_stats_enabled=1` 구간 계측을 통해 훅별 실행 횟수(`Δrun_cnt`), 평균 실행 시간(`avg_run_ns = Δrun_time_ns / Δrun_cnt`), 전체 벽시계 대비 BPF CPU 점유율(`%`), `bpftool map show` 총 `bytes_memlock` + 데몬 RSS, 그리고 Verifier 명령어/JIT 크기를 산출한다.
2. 고동시성 블로킹 소켓 하 `kretprobe` 인스턴스 고갈(`nmissed`) 검증:
   - 다수 동시 블로킹 연결(`tcp_recvmsg` 대기) 부하를 주입한 뒤 `/sys/kernel/debug/kprobes/list` 또는 `kprobe_profile`의 `nmissed` 카운터를 대조해 조용한 반환 이벤트 유실 여부를 검증하고 필요 시 `maxactive` 또는 tracepoint 보완책을 마련한다.
3. 개방 루프(Open-Loop, Coordinated Omission 교정) 부하 하 Zero-Drop RPS 및 꼬리 지연 증폭(`Δp99.9`) 실측:
   - 폐쇄 루프 왜곡을 제거한 일정 도착률 부하 생성기로 트래픽 속도를 단계별로 높이며 ① RingBuf 드롭(`drop_count == 0`)이 유지되는 최대 무손실 RPS 임계치와 ② 트레이서 OFF vs ON(ABABAB 교차) 구간의 `p50 / p99 / p99.9` 지연 증폭률을 측정해 `references/` 리포트로 수록한다.

## 완료 판정 기준 (Acceptance Criteria)
- [ ] #1 `ebpf-vm` 실커널에서 훅별 `avg_run_ns`, 전체 CPU 점유율, 고정 커널 메모리(`bytes_memlock`), 데몬 RSS를 자동 추출해 JSON/Markdown SLA 성적표로 생성하는 재현 가능한 벤치마크 스크립트를 추가한다
- [ ] #2 동시 블로킹 연결 스트레스 시 `kretprobe` `nmissed` 실측치와 개방 루프 부하 기준 최대 무손실(Zero-Drop) RPS 및 `Δp99.9`를 실측·검증하고 실험 완료 후 `kernel.bpf_stats_enabled=0` 원복까지 자동 보장한다
- [ ] #3 생성된 SLA 리포트의 모든 파일·심볼 링크가 `test_scen_105` 무결성 게이트를 통과한다
<!-- SECTION:DESCRIPTION:END -->
