---
id: DRAFT-1
title: 256MB 고정 RingBuf의 cgroup 저메모리 동적 축소 연동 및 --ringbuf-mb 옵션 추가
status: Draft
assignee: []
created_date: '2026-12-10T05:02:00Z'
labels:
  - memory
  - sla
  - container
dependencies: []
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
`decision-1`(트랙 C Agenda C-1)에 따라 `BPF_RINGBUF_OUTPUT(events, 1 << 16)`이 스왑 불가 커널 메모리 `256 MB`를 고정 할당하면서 `s_cgroup_low_headroom`(`< 64 MB`) 진입 시에도 축소되지 않아 소형 컨테이너(`128~256 MB`)에서 `tracer_kernel_bpf__load()`가 `ENOMEM`으로 실패하거나 OOM을 유발하는 문제를 해결한다.

## 핵심 해결 과제
1. 합리적 기본 RingBuf 크기 조정 및 CLI 제어(`--ringbuf-mb`):
   - 상용 eBPF 에이전트 표준(`256 KB ~ 16 MB`)에 맞춰 기본 링버퍼 페이지 수를 합리화하되, 초고속 버스트 캡처가 필요한 환경을 위해 `tracer_daemon` 및 `krayctl trace`에 `--ringbuf-mb <2의 거듭제곱 MB>`(페이지 단위 정렬 검증 포함) 플래그를 제공한다.
2. `s_cgroup_low_headroom` 가드와 `__bpf_rb_events` 동적 축소 연동:
   - `tracer_daemon.c`에서 `s_cgroup_low_headroom`이 참일 때 기존 7개 `BPF_LRU_HASH`(`2048` 엔트리)뿐 아니라 `skel->maps.__bpf_rb_events`에도 `bpf_map__set_max_entries()`(예: `1 MB` 또는 `2 MB`, `PAGE_SIZE` 배수 및 2의 거듭제곱 조건 충족)를 적용한다.
3. 호스트 시뮬레이션 하네스 및 문서 정합화:
   - `mock_bpf_runtime.h`, `help_docs.py`, `README.md`의 링버퍼 메모리 서술 및 CLI 도움말을 갱신하고 `test_scen_105` 무결성을 유지한다.

## 완료 판정 기준 (Acceptance Criteria)
- [x] #1 `s_cgroup_low_headroom` 활성화(또는 `64 MB ~ 128 MB` cgroup 메모리 한도 환경) 시 `skel->maps.__bpf_rb_events` 크기가 안전 범위(`<= 2 MB`)로 동적 축소되어 `ENOMEM` 없이 로드·추적됨을 실커널(`ebpf-vm`) 테스트로 입증한다
- [x] #2 `--ringbuf-mb` CLI 옵션에 유효값(2의 거듭제곱)과 비유효값(0, 음수, 비거듭제곱)을 넣었을 때 `bpftool map show` 실할당 크기 일치 및 `EX_USAGE(64)` 거부를 검증한다
- [x] #3 `make clean && make all` 0 경고 및 macOS·`ebpf-vm` 7대 스위트(`test_scen_105` 포함) 회귀 0건을 달성한다
<!-- SECTION:DESCRIPTION:END -->
