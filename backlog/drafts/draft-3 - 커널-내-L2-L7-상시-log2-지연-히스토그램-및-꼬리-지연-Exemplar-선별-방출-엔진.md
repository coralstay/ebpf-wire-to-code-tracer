---
id: DRAFT-3
title: 커널 내 L2-L7 상시 log2 지연 히스토그램 및 꼬리 지연 Exemplar 선별 방출 2단 엔진
status: Draft
assignee: []
created_date: '2026-12-10T05:02:00Z'
labels:
  - always-on
  - histogram
  - architecture
dependencies:
  - DRAFT-1
  - DRAFT-2
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
`decision-1`(트랙 C Agenda C-3)에 따라 모든 요청의 64B 이벤트를 커널 RingBuf로 전수 제출한 뒤 유저 공간(`daemon_formatter.h:233`)에서 `-m` 미달 개별 홉만 버리던 현행 구조를 개편하여, 평상시 커널 내 `O(1)` 히스토그램 집계와 꼬리 지연 스파이크 요청(Tail Exemplar) 선별 방출을 결합한 상시 운영(Always-On) 2단 아키텍처를 구현한다.

## 핵심 해결 과제
1. 커널 내 계층별(L2~L7) `BPF_PERCPU_ARRAY` `log2` 지연 히스토그램 상시 집계:
   - 각 계층(L2 XDP/TC, L3 IP, L4 TCP/UDP, L5 `sk_rcvbuf` 체류·복사, L6 Futex·런큐, L7 Uprobe On-CPU/Off-CPU) 지연 시간을 커널 `BPF_PERCPU_ARRAY` 히스토그램 버킷에 `O(1)`로 누적하여 정상 요청에 대한 링버퍼 예약·전송 비용을 `0 B`로 줄인다.
2. 꼬리 지연 스파이크 및 이상 징후 요청(Tail Exemplar) 인과 보존 방출:
   - 상시 히스토그램/Exemplar 모드(`--always-on` 또는 커널 게이팅 `-m`) 활성화 시, 구간 지연이 `min_latency_ns` 임계치를 초과하거나 이상 플래그(`kfree_skb` 드롭 `0x08`, TCP 재전송 `0x04`, RST `0x02`)가 켜진 `req_id`에 대해서만 요청 메타데이터와 핵심 7계층 병목 증거를 링버퍼로 방출해 유저 공간이 개별 홉 파편이 아닌 요청 단위 근본 원인(`[VERDICT]`)을 온전히 복원하게 한다.
3. 유저 공간 히스토그램 분위수(`p50 / p95 / p99 / p99.9`) 출력 및 회귀 방어:
   - `tracer_daemon` 종료/주기 요약 및 `krayctl trace` JSON/텍스트 출력에 커널 히스토그램 기반 계층별 분위수 분포표를 추가하고, 기존 전수 스트리밍 모드(`-m 0` 기본 동작)와의 하위 호환성 100%를 보장한다.

## 완료 판정 기준 (Acceptance Criteria)
- [ ] #1 커널 BPF 모듈이 `-Wframe-larger-than=320 -Wall -Werror` 및 Rocky 9.8(`5.14` aarch64) Verifier를 통과하면서 L2~L7 계층별 `BPF_PERCPU_ARRAY` `log2` 히스토그램을 정확히 집계함을 `test_progs` 및 라이브 테스트로 검증한다
- [ ] #2 지속 트래픽 + 간헐적 `50ms` 지연 주입 실험에서 전수 스트리밍 대비 상시 히스토그램+Exemplar 모드의 RingBuf 제출 이벤트 수가 `95%+` 감소하면서도 주입된 꼬리 지연 스파이크 요청이 `100%` 포착됨을 실측으로 입증한다
- [ ] #3 기존 100개 시나리오(`krayctl verify all-100 --live`) 및 7대 마스터 스위트가 회귀 없이 전량 통과한다
<!-- SECTION:DESCRIPTION:END -->
