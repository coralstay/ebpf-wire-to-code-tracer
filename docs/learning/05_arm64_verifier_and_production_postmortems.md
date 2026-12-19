# 05. eBPF 검증기(Verifier), ARM64 하드닝 및 실커널 장애 포스트모템

> **학습 목표**: 리눅스 커널 eBPF Verifier 제약(512바이트 스택·경계 증명·유계 루프), AArch64 약한 메모리 순서 및 예외 안전 Uprobe, 그리고 실제 운영·실커널 테스트에서 적발해 수정한 8대 핵심 버그의 근본 원인과 재발 방지 설계를 익힙니다.
>
> **이전 장**: [04. 실무 프로덕션 CLI 매뉴얼과 비모의 검증](04_production_cli_and_live_workflow.md) · **다음 장**: [06. UTM Rocky Linux 9.8 실습 환경과 100대 랩](06_linux_lab_setup_and_100_scenarios.md)

---

## 1. eBPF Verifier 통과를 위한 4대 커널 코딩 규칙

`kray`의 모든 커널 C 소스는 `-Wframe-larger-than=320 -Wall -Werror` 0경고로 컴파일되며, Linux 5.14(`Rocky 9.8`) 및 Linux 7.0(`Ubuntu 24.04`) Verifier를 모두 통과해야 합니다.

1. **512바이트 스택 한도 회피 (`BPF_PERCPU_ARRAY` 0-초기화 템플릿)**:
   - 커널 BPF 스택 최대치는 `MAX_BPF_STACK = 512`바이트이며, `kray`는 인라인 함수 합성 여유를 위해 `320`바이트로 더 엄격히 제한합니다.
   - `struct tid_ctx_t`, `struct handoff_ring_t`, `struct kray_req_exemplar_t` 같은 대형 구조체는 스택에 지역 변수로 두지 않고 [`zero_ctx_map`](../../progs/kray_maps.h#L23), `zero_ring_map`, `zero_exemplar_map`의 Per-CPU 슬롯을 조회해 초기화합니다.
2. **직접 패킷 접근 경계 증명 (`data + offset > data_end`)**:
   - `XDP`에서 Ethernet/VLAN/IP/TCP 헤더를 읽을 때마다 포인터 연산 직후 `if ((void *)(hdr + 1) > data_end) return XDP_PASS;`로 경계를 증명해야 Verifier가 통과시킵니다.
3. **고정 상한 유계 루프와 커널 메모리 읽기**:
   - IPv6 확장 헤더 탐색과 64슬롯 핸드오프 링 스캔은 컴파일 타임 상수 상한을 가지며, 임의 커널 포인터 역참조 대신 `bpf_probe_read_kernel()`로 안전하게 읽습니다.
4. **재귀 진입 방지 (`kprobe_recursion_guard`)**:
   - 중첩 kprobe 호출에 의한 무한 재귀나 스택 고갈을 막기 위해 Per-CPU 깊이 카운터(`>= 4` 시 조기 반환)를 둡니다.

---

## 2. ARM64(`aarch64`) 및 RHEL 9.8 커널 전용 하드닝

| 하드닝 영역 | 문제 원인 | 구현 해법 및 근거 코드 |
| :--- | :--- | :--- |
| **AArch64 약한 메모리 순서** | `x86_64`와 달리 `ARM64`는 Load/Store 재배치가 허용되어 링버퍼 소비 측에서 메타데이터 순서가 어긋날 수 있음 | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L274)에 `__atomic_thread_fence(__ATOMIC_ACQUIRE)` (`dmb ishld` 기계어 생성) 배치 |
| **AArch64 예외 안전 리턴 Uprobe** | 일반 `uretprobe`는 Link Register 반환 주소를 트램펄린으로 바꿔 C++ 예외 언와인딩 시 `SIGABRT` 충돌 유발 가능 | [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)가 `.eh_frame` FDE에서 함수 경계를 복원하고 실제 `RET`/`RETAA`/`RETAB` 명령어 오프셋에 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260) 직접 부착 |
| **`kretprobe` 인스턴스 풀 고갈 (`nmissed`)** | 기본 `maxactive` 값이 작아 동시 블로킹 `tcp_recvmsg` 128개에서 `54`건 누락 발생 | [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159)에서 충분한 풀 여유를 확보해 실커널 `nmissed == 0` 달성 |
| **다중 프로브 `synchronize_rcu` 탈착 지연** | `54`개 프로브를 일괄 로드하면 불필요한 계층까지 Verifier·RCU 탈착 비용(8~15초) 발생 | 계층 격리(`-L`) 시 적재 전 [`bpf_program__set_autoload`](../../daemon/tracer_daemon.c#L514)로 불필요 훅의 로드·검증·탈착 자체를 생략 |

---

## 3. 실커널·실사용 테스트에서 적발해 수정한 8대 핵심 버그 포스트모템

아래 8건은 모의 테스트(`mock_server`)에서는 보이지 않았거나 축소 재현에서 적발되어 실커널 코드까지 교정한 실제 결함입니다.

| # | 증상 (실사용에서 관찰된 문제) | 근본 원인 | 적용한 수정 (정본 코드) |
| :-: | :--- | :--- | :--- |
| **1** | 정상 TCP 종료마다 `SKB Drops > 0` 거짓 패킷 드롭 보고 | 커널이 정상 종료 시 소켓 수신 큐를 비우며 `kfree_skb`에 `SKB_DROP_REASON_QUEUE_PURGE`(`97`)를 전달함 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L654): CO-RE enum 조회로 `QUEUE_PURGE`만 정밀 필터링 (`NETFILTER_DROP` 등 실제 드롭은 유지) |
| **2** | Uprobe 없이 느린 Node.js/Python 앱 추적 시 병목이 `L5 (Socket sk_rcvbuf)`로 오판됨 | `tcp_sendmsg` 진입 시 `recv→send` 처리 간격(`LAYER_USER_EXIT`)을 L5 통계 슬롯과 L4.5 히스토그램에 합산함 | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (`L7 (App Processing Gap: recv->send)`) 및 [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41) `L7_APP` 슬롯(`6U`)으로 분리 |
| **3** | Always-On 모드에서 Keep-Alive 분할 쓰기 응답의 4-튜플 방향이 뒤집히거나 인그레스 백필이 누락됨 | 송신(Egress) 이벤트가 `req_exemplar_map`의 인그레스 4-튜플·`stage_mask`를 덮어쓰고 첫 쓰기 종료 시 엔트리를 조기 삭제함 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152)에서 인그레스 4-튜플 보존·송신 스테이지 분리, [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180)에서 다음 Keep-Alive 요청 시 구 엔트리 정리 |
| **4** | `bpf_ringbuf_submit()`이 `kray-daemon`을 깨울 때 `sched_waking`이 애플리케이션 `req_id`를 데몬으로 오염시킴 | `comm` 앞 4바이트만 비교하고 `kray-daemon`/`tracer_daemon` 제외 가드가 누락됨 | [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L176)에서 16바이트 `comm` 전체 비교 및 데몬 자기 깨움 제외 |
| **5** | `-i <iface>` 없이 실행했는데 배너에 `Interface: auto/lo`라고 허위 표시됨 | 인터페이스 미지정 시 기본 문자열을 `auto/lo`로 하드코딩함 | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352): `Interface: none (tracepoint-only; pass -i <dev> for XDP)`로 사실대로 표시 |
| **6** | 프로덕션 `kray trace`에 `--proto`/`-u` 데모 플래그를 넘겨도 조용히 무시됨 | 프로덕션/데모 플래그 경계 검사가 없었음 | [`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195)가 `EX_USAGE (64)`로 실패 닫힘 차단 |
| **7** | `kray agent --mode live`가 원격 VM에서 잘못된 데몬 플래그와 없는 `mock_server` 경로를 전달함 | 라이브 모드가 데모 시뮬레이터용 인자 목록과 로컬 `/proc` 경로를 공유함 | [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py): 실커널 유효 인자(`-j -p -i -d`)만 전달하고 원격 `/proc/<pid>/maps`를 SSH로 수집 |
| **8** | 8슬롯 핸드오프 링이 20+ 동시 워커 버스트에서 75% 유실 및 헤드오브라인 교착 발생 | 만료 슬롯에서 `read_idx`를 전진시키지 않고 8슬롯이 소규모 버스트에 포화됨 | [`pending_handoff_map`](../../progs/kray_maps.h#L24) 64슬롯 확장 및 원자적 CAS `read_idx` 전진 적용 |

---

## 4. 심층 참조 문서

- [RHEL 9.8 `kfree_skb` 드롭 사유·소켓 역할·스트리밍 송신 규격](../kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md)
- [RHEL 9.8 `synchronize_rcu` 탈착 지연·Autoload 프루닝·64슬롯 핸드오프](../ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md)
- [AArch64 `.eh_frame` 예외 안전 Uprobe 명세](../runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md)
- [BPF CPU% · 메모리 · Zero-Drop SLA 벤치마크 성적표](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)
