# [이론 04] Verifier 안전 규칙, ARM64 하드닝 및 실커널 8대 결함 포스트모템

> **파트 구분**: **Part 1 · 이론적 토대 (4/4장 · 이론 완결)** — 리눅스 커널 검증기 제약, `AArch64` 아키텍처 특유 위험, 그리고 모의 서버가 아닌 실제 커널·실제 앱 추적 과정에서 적발해 코드로 해결한 8대 결함을 정리합니다. 다음 장부터는 복사해 그대로 실행하는 **Part 2 따라치기 실습**이 이어집니다.
>
> **이전 장**: [[이론 03] Always-On 히스토그램과 SLA](03_theory_always_on_and_sla.md) · **다음 장**: [[따라치기 05] 환경 준비 · 사전 진단 · 오프라인 해부](05_handson_setup_doctor_and_offline.md)

---

## 1. 커널 검증기(Verifier) 4대 안전 규칙 (`-Wframe-larger-than=320 -Wall -Werror`)

1. **512B(빌드 강제 `320`B) 스택 한도 회피**: 대형 상태 구조체는 스택에 두지 않고 [`zero_ctx_map`](../../progs/kray_maps.h#L23), `zero_ring_map`, `zero_exemplar_map` (`BPF_PERCPU_ARRAY`) 템플릿을 조회해 초기화합니다.
2. **직접 패킷 접근 경계 증명**: [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136)에서 Ethernet/VLAN/IP/TCP 헤더 접근마다 `(void *)(hdr + 1) > data_end`를 증명합니다.
3. **고정 상한 유계 루프 및 안전한 커널 읽기**: IPv6 확장 헤더 탐색과 64슬롯 링 스캔에 상수 상한을 두고 `bpf_probe_read_kernel()`로 임의 포인터를 안전하게 읽습니다.
4. **재귀 진입 방지 (`kprobe_recursion_guard`)**: Per-CPU 깊이 카운터(`>= 4` 시 조기 반환)로 중첩 kprobe 무한 재귀를 차단합니다.

---

## 2. ARM64(`aarch64`) 및 RHEL/Rocky 9.8 전용 하드닝 4선

| 영역 | 물리적 위험 | `kray` 실제 구현 해법 |
| :--- | :--- | :--- |
| **AArch64 약한 메모리 순서** | Load/Store 재배치로 링버퍼 소비 측 메타데이터 읽기 순서 역전 가능 | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L274)에 `__atomic_thread_fence(__ATOMIC_ACQUIRE)` (`dmb ishld`) 배치 |
| **AArch64 C++ 예외 언와인딩 충돌** | 일반 `uretprobe`가 Link Register(`X30`)를 `[uprobes]` 트램펄린으로 치환해 C++ 예외 시 `SIGABRT` 유발 | [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)가 `.eh_frame` FDE 경계에서 하드웨어 `RET`/`RETAA`/`RETAB` 오프셋을 스캔해 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260) 직접 부착 |
| **`kretprobe` 풀 고갈 (`nmissed`)** | 기본 `maxactive` 부족으로 동시 128 소켓에서 54건 누락 | [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159) 풀 여유 확보로 실커널 `nmissed == 0` 달성 |
| **다중 훅 `synchronize_rcu` 탈착 지연** | `54`개 프로브 일괄 로드 시 불필요한 계층까지 검증·탈착 지연(8~14초) 발생 | 계층 격리(`-L`) 시 적재 전 [`bpf_program__set_autoload`](../../daemon/tracer_daemon.c#L514)로 불필요 훅의 로드 자체를 생략 |

---

## 3. 실커널·실사용 테스트에서 적발해 수정한 8대 결함 포스트모템

모의 테스트(`mock_server`)만으로는 보이지 않았으나, 실제 Node.js · Python · 네이티브 C 서버를 Rocky Linux 9.8 실커널에 올려 적발·수정한 실제 결함 목록입니다.

| # | 실사용에서 관찰된 증상 | 근본 원인 | 적용한 수정 (정본 코드) |
| :-: | :--- | :--- | :--- |
| **1** | 정상 TCP 종료마다 `SKB Drops > 0` 거짓 드롭 보고 | 정상 소켓 종료 시 수신 큐 비움 경로가 `kfree_skb`에 `SKB_DROP_REASON_QUEUE_PURGE`(`97`)를 전달함 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L654): CO-RE enum 조회로 `QUEUE_PURGE`만 정밀 제외 (`NETFILTER_DROP` 등 실제 드롭은 유지) |
| **2** | Uprobe 없이 느린 앱 추적 시 `L5 (Socket sk_rcvbuf)`가 병목으로 오판됨 | `tcp_sendmsg` 진입의 `recv→send` 처리 간격을 L5 통계 슬롯과 L4.5 히스토그램에 합산함 | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (`L7 App Processing Gap`) 및 [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41) `L7_APP` 슬롯(`6U`)으로 분리 |
| **3** | Always-On에서 Keep-Alive 분할 쓰기 4-튜플 반전 및 백필 누락 | 송신 이벤트가 인그레스 4-튜플·`stage_mask`를 덮어쓰고 첫 쓰기 종료 시 엔트리를 조기 삭제함 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) 인그레스 방향 보존 + [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180) 다음 요청 시 구 엔트리 정리 |
| **4** | `bpf_ringbuf_submit()`이 `kray-daemon`을 깨울 때 `req_id`가 데몬으로 오염됨 | `sched_waking`이 `comm` 앞 4바이트만 비교하고 데몬 제외 가드가 없었음 | [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L176): 16바이트 `comm` 전체 비교 및 `kray-daemon`/`tracer_daemon` 제외 |
| **5** | `-i <iface>` 없이 실행했는데 배너에 `Interface: auto/lo` 허위 출력 | 미지정 시 기본 문자열을 `auto/lo`로 하드코딩함 | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352): `Interface: none (tracepoint-only; pass -i <dev> for XDP)`로 사실대로 표시 |
| **6** | 프로덕션 `kray trace`에 `--proto`/`-u` 데모 플래그를 넘겨도 무시됨 | 프로덕션 vs `--demo` 플래그 경계 검증 부재 | [`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195): `EX_USAGE (64)` 실패 닫힘 차단 |
| **7** | `kray agent --mode live`가 원격에서 데모 플래그·없는 `mock_server` 경로 전달 | 라이브 모드가 시뮬레이터용 인자와 로컬 `/proc` 경로를 공유함 | [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py): 실커널 유효 인자만 전달하고 원격 `/proc/<pid>/maps`를 SSH로 수집 |
| **8** | 8슬롯 핸드오프 링이 20+ 동시 워커 버스트에서 75% 유실·교착 | 만료 슬롯에서 `read_idx`를 전진시키지 않고 8슬롯이 즉시 포화됨 | [`pending_handoff_map`](../../progs/kray_maps.h#L24): 64슬롯 확장 및 원자적 CAS `read_idx` 전진 |

---

## 4. 심층 원전 문서 연결 (5대 기술 기둥)

- [Pillar 1 · 프로토콜 RFC · 64B ABI · ADR-01](../specifications/02_telemetry_contracts_and_w3c.md)
- [Pillar 2 · `sk_buff` · TCP 호출 그래프 · 실행 문맥 · RHEL 9.8 드롭 사유](../kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md)
- [Pillar 3 · Verifier · RingBuf 동시성 · RCU 탈착 프루닝](../ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md)
- [Pillar 4 · ELF/DWARF · AArch64 `.eh_frame` 예외 안전 Uprobe](../runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md)
- [Pillar 5 · 실커널 BPF CPU% · 잠금 메모리 · Zero-Drop SLA 성적표](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)
