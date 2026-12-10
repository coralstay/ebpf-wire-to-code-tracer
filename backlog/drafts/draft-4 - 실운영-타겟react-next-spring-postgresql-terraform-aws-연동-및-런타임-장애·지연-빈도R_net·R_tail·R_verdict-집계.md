---
id: DRAFT-4
title: >-
  실운영 타겟(react-next-spring-postgresql-terraform-aws) 연동 및 런타임 장애·지연
  빈도(R_net·R_tail·R_verdict) 집계
status: Draft
assignee: []
created_date: '2026-12-10T15:40:00Z'
labels:
  - integration
  - telemetry
  - production-target
dependencies:
  - DRAFT-1
  - DRAFT-2
  - DRAFT-3
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
## 배경 (Why · 2026-12-11 미연결 현황)
현재 `ebpf-wire-to-code-tracer`(`kray`)는 자체 Rocky Linux 9.8 VM 5대 검증 시나리오(`krayctl verify 1..5`)와 `mock_server`를 대상으로만 동작하며, **실제 운영 서비스가 될 `24 react-next-spring-postgresql-terraform-aws`(Spring Boot 4 · PostgreSQL 18 · Rocky VM `k3s`)와는 아직 연결되어 있지 않다.**

그 결과 워크스페이스 통합 Record(`github-gardenning/PROJECT_LIMITS_AND_IDEAS.md` §0.3 기둥 C)의 실서비스 런타임 장애·지연 빈도 3개 지표(`R_net`, `R_tail`, `R_verdict`)가 모두 `미연결(측정 불가)` 상태다. `DRAFT-1`(소형 cgroup RingBuf 동적 축소) · `DRAFT-2`(Zero-Drop SLA) · `DRAFT-3`(커널 내 L2~L7 히스토그램 + Tail Exemplar) 위에서 실제 타겟 워크로드에 비침습적으로 부착해 실서비스 장애 빈도를 정량 계측해야 한다.

## 핵심 해결 과제 (How)
1. **비침습 타겟 부착 프로파일 정의**:
   - `react-next-spring-postgresql-terraform-aws`의 Rocky VM / `k3s` 백엔드(Spring Boot HTTP 포트 · PostgreSQL 18 TCP 경계)를 대상으로 `krayctl`이 타겟 저장소 소스를 수정하지 않고 cgroup/포트 필터로 부착되는 실행 프로파일을 구성한다 *(타겟 저장소 담당은 `claude-other`이므로 코드 수정 없이 외부 커널 계측으로 경계 분리)*.
2. **런타임 장애·지연 3대 정량 지표 산출**:
   - **커널 드롭·재전송률**: `R_net = (N_kfree_skb(reason>2) + N_tcp_retransmit) / N_req * 100%`
   - **커널 지연 꼬리 초과율**: `R_tail = |{q in Q | dwell_ns(q) > tau_5 or runq_ns(q) > tau_6}| / |Q| * 100%`
   - **병목·장애 판정 빈도**: `R_verdict = N_(VERDICT != OK) / N_traced_req * 100%`
3. **정적 JSON 요약 스냅샷 출력**:
   - 상주 브로커 없이 `krayctl` 실행 종료 또는 주기 요약 시 위 3대 지표와 `L2~L7` 분위수(`p50/p95/p99`)를 단일 JSON 스냅샷으로 출력해 `github-gardenning/PROJECT_LIMITS_AND_IDEAS.md` §0.4 기둥 C 표에 직접 반영할 수 있게 한다.

## 완료 판정 기준 (Verify · Acceptance Criteria)
- [ ] #1 `react-next-spring-postgresql-terraform-aws`(Rocky VM 또는 `k3s` 환경) 백엔드·DB 트래픽에 타겟 앱 코드 수정 없이 `krayctl`이 부착되어 `L4 TCP` · `L5 sk_rcvbuf` · `L6 sched` 이벤트를 실제 수집함을 검증한다
- [ ] #2 수집 결과에서 `R_net`, `R_tail`, `R_verdict` 3개 지표가 계산식 그대로 JSON 요약 스냅샷으로 출력되며, 인위적 지연·패킷 드롭 주입 시 각 수치가 0% 초과로 재현됨을 실측 확인한다
- [ ] #3 부착 상태의 타겟 서비스 부하 테스트에서 애플리케이션 p99 지연 오버헤드 및 `kray` Zero-Drop SLA(`DRAFT-2`) 회귀가 없음을 확인한다

## 하지 않는 것 (Limit)
- 타겟 저장소(`react-next-spring-postgresql-terraform-aws`, `owner: claude-other`)의 애플리케이션 소스 코드를 직접 수정하는 일
- HTTP/2·gRPC 단일 소켓 멀티플렉싱 및 JVM Virtual Thread M:N 코루틴 추적(`decision-1` 명시적 비목표 유지)
- 별도 상주 시계열 DB·브로커 데몬 도입(로컬 JSON 스냅샷 경계 유지)

*(선행 의존: `DRAFT-1` · `DRAFT-2` · `DRAFT-3`)*
<!-- SECTION:DESCRIPTION:END -->
