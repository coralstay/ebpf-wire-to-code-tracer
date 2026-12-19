# 06. macOS + UTM Rocky Linux 9.8 실습 환경 구축과 100대 실무 검증 랩

> **학습 목표**: macOS 워크스테이션에서 UTM (`Apple Virtualization.framework`) 기반 Rocky Linux 9.8 `aarch64` 가상머신을 구성하고, 리눅스 커널 소스코드를 대조하며, 7계층 C 셀프테스트·`22`종 핵심(`30`종 카탈로그) 프로토콜 해부·`100`대 실무 검증 랩을 직접 실행합니다.
>
> **이전 장**: [05. ARM64 · Verifier · 실커널 장애 포스트모템](05_arm64_verifier_and_production_postmortems.md) · **전체 목차**: [문서 허브 (`docs/README.md`)](../README.md)

---

## 1. 타겟 리눅스 가상머신 환경 명세 (`ebpf-vm`)

macOS 커널은 리눅스 eBPF 바이트코드를 직접 실행할 수 없으므로, Apple Silicon Mac에서는 경량 리눅스 가상머신(`ebpf-vm`)을 실행하고 macOS 터미널의 `kray --host ebpf-vm ...` 명령으로 원격 제어합니다.

| 구성 요소 | 실측 검증 사양 | 비고 |
| :--- | :--- | :--- |
| **하이퍼바이저** | UTM (`Apple Virtualization.framework`) | `utmctl list` / `utmctl start`로 터미널 제어 가능 |
| **게스트 운영체제** | Rocky Linux 9.8 (`Rocky-9.8-aarch64-minimal.iso`) | `4 vCPU`, `4.54 GiB RAM`, 공유 네트워크 |
| **실측 리눅스 커널** | `5.14.0-687.10.1.el9_8.0.1.aarch64` | RHEL 9 백포트(`BTF`, `bpf_get_attach_cookie`, `kfree_skb reason/rx_sk`) 포함 |
| **커널 소스 패키지** | `kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm` | `net/ipv4/tcp_ipv4.c`, `kernel/sched/core.c` 등 실제 훅 함수 구현 대조용 |

### 환경 점검 및 `bpftool` 직접 관찰 치트시트
```bash
# 1) macOS에서 원격 가상머신 커널 준비 상태(BTF · JIT · tracefs · kray-daemon) 확인
kray doctor --host ebpf-vm

# 2) 가상머신 내부에서 로드된 eBPF 프로그램·JIT 기계어·맵 실시간 관찰
ssh ebpf-vm 'sudo bpftool prog show | head -n 20'
ssh ebpf-vm 'sudo bpftool map show | head -n 20'
```

---

## 2. 5대 핵심 가설 검증 시나리오 (`kray verify 1..5`)

단순 기능 확인을 넘어 *"애플리케이션 로그는 못 보지만 커널은 증명할 수 있는 5가지 질문"* 을 단계별로 실습합니다.

| # | 핵심 검증 질문 | 커널 계측 지표 | 실행 명령어 |
| :-: | :--- | :--- | :--- |
| **1** | 코드가 느린가, 아니면 가비지 컬렉션/이벤트 루프 포화로 `sk_rcvbuf`에 패킷이 방치됐는가? | `tcp_recvmsg` − `tcp_v4_rcv` = `dwell_ns` (`L5:SOCKET_RECV`) | `kray verify 1` / `kray verify 1 --live` |
| **2** | 이벤트 루프(`epoll`)에서 워커 스레드 풀로 넘길 때 `futex`와 런큐 대기 비용은 얼마인가? | `pending_handoff_map`(64슬롯) + `futex` + `runqlat` + 코어 이주 (`L6`) | `kray verify 2` / `kray verify 2 --live` |
| **3** | 함수 벽시계 시간 30ms 중 순수 `On-CPU` 연산과 스케줄러 선점(`Off-CPU`) 비율은? | 16-슬롯 Shadow Stack `wall_ns − delta_off_cpu_ns` (`L7 Uprobe`) | `kray verify 3` / `kray verify 3 --live` |
| **4** | 대용량 입출력 지연의 원인이 메모리 복사, 페이지 폴트, 디스크 블록 I/O 중 무엇인가? | `skb_copy_datagram_iter` + `handle_mm_fault` + `block_rq_complete` (`L5`) | `kray verify 4` / `kray verify 4 --live` |
| **5** | `send()`는 0.1ms에 끝났는데 타임아웃이 날 때, 어느 요청이 어느 사유로 드롭·재전송됐는가? | `skb_egress_map` + `kfree_skb(reason)` + `tcp_retransmit_skb` (`L4`) | `kray verify 5` / `kray verify 5 --live` |

---

## 3. 100대 실무 핸즈온 랩 · 7계층 C 셀프테스트 · 22/30 프로토콜 실습

100대 검증 랩 카탈로그는 [`kray/catalog_100.py`](../../kray/catalog_100.py)와 [`kray/verify_scenarios.py`](../../kray/verify_scenarios.py)에, 원격 배치 실행기는 [`kray/cli/remote_verify_ops.py`](../../kray/cli/remote_verify_ops.py)에 구현되어 있습니다.

```bash
# 1) 100대 실무 핸즈온 랩 목록 조회 (11대 핵심 활용 + 실무 장애 20선 inc1..inc20 + 심화 69선)
kray verify list
kray verify incidents
kray verify 11 --live          # 원격 VM 라이브 커널 시나리오 검증

# 2) 리눅스 호스트 네이티브 C BPF 검증기·맵 공유 7계층 셀프테스트
ssh ebpf-vm 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'

# 3) 오프라인 22종 핵심(30종 카탈로그) 통신 프로토콜 와이어 프레임 해부
kray proto list
kray proto ports
kray proto ieee
kray proto inspect http2
kray proto test
```

---

## 4. 백엔드 프레임워크별 실무 해석 가이드 (Java Spring · Python FastAPI · Node.js)

| `kray` 관측 계층 | 커널 물리 사건 | Java Spring (`Tomcat` / `Netty`) | Python FastAPI (`Uvicorn`) · Node.js |
| :--- | :--- | :--- | :--- |
| **`L2 ~ L4`** | NIC 수신 · IP/TCP 드롭·재전송 | JVM 도달 전 병목: `accept-count` 백로그 포화, 넷필터 드롭, MTU 단편화 | `--backlog` 포화, 방화벽 드롭(`NETFILTER_DROP`), TCP 재전송 |
| **`L4.5` 소켓 큐** | `sk_rcvbuf` 체류 (`dwell_ns`) | JVM Stop-the-World 가비지 컬렉션 멈춤, 워커 스레드 풀 고갈 | 이벤트 루프 내 동기 블로킹 함수 호출로 `read()` 지연 |
| **`L5` 시스콜·메모리·I/O** | 복사 · 페이지 폴트 · 블록 I/O | 대용량 JSON 직렬화 페이지 폴트, 동기 `fsync` 로그 파일 스톨 | 대용량 페이로드 메모리 폴트, 동기 디스크 쓰기 |
| **`L6` 스케줄러·락** | `futex` 대기 · `runqlat` · 이주 | 커넥션 풀 대기, `ReentrantLock` 경합, `cgroup v2 cpu.max` 스로틀링 | Python 전역 인터프리터 락(`GIL`) 경합(`futex`), 워커 풀 핸드오프 지연 |
| **`L7` 앱 구간 / Uprobe** | `recv→send` 처리 간격 / 네이티브 함수 `On-CPU` | JNI/네이티브(`.so`) 연산 또는 `-b/-s` 미지정 시 `L7 App Processing Gap` | C 확장(`.so`) 연산 분리 또는 순수 애플리케이션 로직 지연 구간 확인 |

> 상세 UTM 설치 명령과 10권 원전 아카이브는 [통합 10권 레퍼런스 아카이브 (`docs/COMPLETE_LEARNING_REFERENCE.md`)](../COMPLETE_LEARNING_REFERENCE.md)의 `[Book II]` 및 `[Book V]`~`[Book X]`에서 확인할 수 있습니다.
