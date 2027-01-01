"use strict";
window.KRAY_SHOWCASE_DATA = {
  "schema_version": 1,
  "tool_version": "2.0.4",
  "license": "GPL-2.0-only",
  "repo_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer",
  "pages_url": "https://coralstay.github.io/ebpf-wire-to-code-tracer/",
  "counts": {
    "bpf_modules": 6,
    "bpf_programs": 54,
    "bpf_maps": 28,
    "ref_sources": 116,
    "core_protocols": 22,
    "catalog_protocols": 30,
    "labs_total": 100,
    "labs_passed": 100,
    "scenarios": 8,
    "learning_chapters": 9
  },
  "metrics": {
    "local_vm": "ebpf-wire-to-code-tracer (Rocky Linux 9.8 · 5.14.0-687.10.1.el9_8.0.1.aarch64)",
    "verified_runtimes": [
      "Node.js v24.22.1",
      "OpenJDK 25.0.5 LTS (JVM)",
      "Python 3.9.25",
      "Native C (gcc 11.5.0)"
    ],
    "unverified_environments": [
      "Ubuntu 22.04/24.04 · Debian 12 · AL2023 실커널 부팅 교차 검증 (로컬 VM 미보유 · T2-03)",
      "오프라인 멀티 BTF CO-RE 재배치 매트릭스 (bpftool gen min_core_btf · T2-00)",
      "Python 3.12+ -X perf 실커널 스택 심볼 (T3-04 · Rocky 9.8 Python 3.9.25로 건너뜀)",
      "Java perf-map-agent 실커널 JIT 심볼 추출 (T3-06 심볼 · 호스트 미설치)",
      "외부 k3s 멀티티어 서비스(DRAFT-4) 직접 부착 및 물리 NIC XDP_DRV 다중 코어 부하",
      "macOS 로컬 커널 직접 적재 (원격 SSH 제어와 오프라인 해부만 지원)"
    ],
    "bpf_cpu_1000rps_pct": 1.435,
    "service_p95_overhead_pct": 16.11,
    "service_p999_overhead_pct": -22.01,
    "memlock_mib": 25.99,
    "memlock_baseline_maps": 29,
    "kretprobe_nmissed": 0,
    "always_on_suppression_pct": 95.49,
    "always_on_condition": "250 fast + 5 slow(50ms), -m 25000 (net RingBuf -95.18%)",
    "ringbuf_default_mib": 4,
    "non_mock_e2e_gates": "6/6 PASS (mini loopback servers)"
  },
  "verify_100_summary": {
    "host": "ebpf-wire-to-code-tracer",
    "os": "Rocky Linux 9.8 (Blue Onyx)",
    "kernel": "5.14.0-687.10.1.el9_8.0.1.aarch64",
    "total": 100,
    "passed": 100,
    "breakdown": {
      "live_ebpf_trace": 59,
      "live_bpf_selftest": 7,
      "live_agent": 5,
      "live_host_checks": 6,
      "offline_proto": 23
    }
  },
  "scenarios": [
    {
      "id": "01-doctor-and-version",
      "order": 1,
      "category": "preflight",
      "category_label": "사전 진단",
      "title": "원격 리눅스 가상 머신 사전 진단 (BTF · BPF JIT · tracefs · kray-daemon)",
      "summary": "macOS 제어 단말에서 원격 Rocky Linux 9.8 가상 머신(ebpf-wire-to-code-tracer)의 커널 BTF, BPF JIT 컴파일러, tracefs, 권한 및 glibc 기반 kray-daemon 준비 상태를 1회 명령으로 점검합니다.",
      "tools": [
        "kray --version",
        "kray doctor",
        "SSH ControlMaster"
      ],
      "command": "kray --version && kray doctor --host ebpf-wire-to-code-tracer",
      "followup_command": "kray doctor --host ebpf-wire-to-code-tracer --json | jq '{ready, checks: (.checks | length)}'",
      "gif_path": "assets/gifs/01-doctor-and-version.gif",
      "tape_path": "tapes/01-doctor-and-version.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/01-doctor-and-version.tape",
      "sample_output": "kray 2.0.4 (eBPF Wire-to-Code Tracer)\nLicense: GPL-2.0-only (BPF kernel programs: GPL-2.0)\nRuntime: Python 3.9+ stdlib CLI + CO-RE eBPF Always-On Engine (24 BPF maps)\n\nkray doctor v2.0.4 (remote-linux) -> ebpf-wire-to-code-tracer\n  [OK] ssh_connect      ebpf-wire-to-code-tracer (5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64)\n  [OK] kernel_btf       /sys/kernel/btf/vmlinux\n  [OK] bpf_jit          bpf_jit_enable=1\n  [OK] tracefs          /sys/kernel/tracing\n  [OK] privileges       root or passwordless sudo\n  [OK] kray_daemon      ~/.local/bin/kray-daemon\nStatus: READY"
    },
    {
      "id": "02-always-on-node-keepalive",
      "order": 2,
      "category": "kernel-live",
      "category_label": "실커널 · 비모의",
      "title": "실제 Node.js (v24) 순차 Keep-Alive 분할 쓰기 Always-On 히스토그램 및 7슬롯 역추적",
      "summary": "모의 서버 없이 실제 Node.js 순차 HTTP/1.1 Keep-Alive 분할 쓰기 미니 서버(정상 /fast + 35ms /slow)를 추적해 SKB Drops 0건, L7 App Processing Gap 귀속, 7계층 log2 히스토그램 억제(커널 억제 91.5% · 링버퍼 순감소 84.6%)를 확인합니다. (동시 M:N libuv 소켓 0교차오염은 Phase 1 검증 완료 · 비소켓 Phase 2 보류)",
      "tools": [
        "kray trace --always-on",
        "Node.js v24",
        "Tail Exemplar"
      ],
      "setup_command": "python3 scripts/showcase_workload.py start-node --host ebpf-wire-to-code-tracer --port 18201",
      "command": "kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4",
      "followup_command": "python3 scripts/showcase_workload.py stop-node --host ebpf-wire-to-code-tracer --port 18201",
      "gif_path": "assets/gifs/02-always-on-node-keepalive.gif",
      "tape_path": "tapes/02-always-on-node-keepalive.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/02-always-on-node-keepalive.tape",
      "sample_output": "[*] Streaming production trace from Linux host 'ebpf-wire-to-code-tracer' (pass --demo for mock_server lab)...\n================================================================================\n [tracer_daemon] Starting 7-Layer Wire-to-Code eBPF Telemetry Collector\n Target Port: 18201 | Target PID: 0 | Layer Filter: All 7 Layers | Interface: none (tracepoint-only; pass -i <dev> for XDP)\n Always-On Mode: ENABLED (In-Kernel log2 Histogram + Exemplar >= 10000 us / DROP|RETRANS|RST)\n================================================================================\n[+] Attached 48 kernel tracepoints/kprobes. Listening for requests...\n--------------------------------------------------------------------------------\n[07:22:35] L3:KERNEL_IP     req:0x0000c738ede7edb9 tid:654004 | dur:   24.04us | 127.0.0.1:47786 -> 127.0.0.1:18201\n[07:22:35] L4:KERNEL_TCP    req:0x0000c738ede7edb9 tid:654004 | dur:    6.46us | 127.0.0.1:47786 -> 127.0.0.1:18201\n[07:22:35] L5:SOCKET_RECV   req:0x0000c738ede7edb9 tid:654004 | dur:  838.51us | 127.0.0.1:47786 -> 127.0.0.1:18201\n[07:22:35] L5:SYSCALL_MEM   req:0x0000c738ede7edb9 tid:654004 | dur:    0.96us | 127.0.0.1:47786 -> 127.0.0.1:18201 [copied:0B pf:0]\n[07:22:35] L5:SOCKET_SEND   req:0x0000c738ede7edb9 tid:654004 | dur:36968.89us | 127.0.0.1:18201 -> 127.0.0.1:47786 [TCP 146 B]\n[07:22:35] L4:TCP_TRANSMIT  req:0x0000c738ede7edb9 tid:654004 | dur:  134.09us | 127.0.0.1:18201 -> 127.0.0.1:47786 [ACK] [PSH] [TCP 146 B]\n[07:22:35] L3:IP_OUTPUT     req:0x0000c738ede7edb9 tid:654004 | dur:   41.54us | 127.0.0.1:18201 -> 127.0.0.1:47786 [ACK] [PSH] [TCP 198 B]\n[07:22:35] L2:NIC_EGRESS    req:0x0000c738ede7edb9 tid:654004 | dur:   11.46us | 127.0.0.1:18201 -> 127.0.0.1:47786 [ACK] [PSH] [TCP 198 B]\n[07:22:35] L2:NIC_EGRESS    req:0x0000c738ede7edb9 tid:654004 | dur:    9.75us | 127.0.0.1:18201 -> 127.0.0.1:47786 [ACK] [PSH] [TCP 212 B]\n[07:22:35] L3:KERNEL_IP     req:0x0000e417abd1ec79 tid:654004 | dur:   29.00us | 127.0.0.1:47798 -> 127.0.0.1:18201\n[07:22:35] L4:KERNEL_TCP    req:0x0000e417abd1ec79 tid:654004 | dur:   10.50us | 127.0.0.1:47798 -> 127.0.0.1:18201\n[07:22:35] L5:SOCKET_RECV   req:0x0000e417abd1ec79 tid:654004 | dur: 1132.98us | 127.0.0.1:47798 -> 127.0.0.1:18201\n[07:22:35] L5:SYSCALL_MEM   req:0x0000e417abd1ec79 tid:654004 | dur:    2.25us | 127.0.0.1:47798 -> 127.0.0.1:18201 [copied:0B pf:0]\n[07:22:35] L5:SOCKET_SEND   req:0x0000e417abd1ec79 tid:654004 | dur:37156.15us | 127.0.0.1:18201 -> 127.0.0.1:47798 [TCP 146 B]\n[07:22:35] L4:TCP_TRANSMIT  req:0x0000e417abd1ec79 tid:654004 | dur:  212.50us | 127.0.0.1:18201 -> 127.0.0.1:47798 [ACK] [PSH] [TCP 146 B]\n[07:22:35] L3:IP_OUTPUT     req:0x0000e417abd1ec79 tid:654004 | dur:   18.63us | 127.0.0.1:18201 -> 127.0.0.1:47798 [ACK] [PSH] [TCP 198 B]\n[07:22:35] L2:NIC_EGRESS    req:0x0000e417abd1ec79 tid:654004 | dur:   13.88us | 127.0.0.1:18201 -> 127.0.0.1:47798 [ACK] [PSH] [TCP 198 B]\n[07:22:35] L2:NIC_EGRESS    req:0x0000e417abd1ec79 tid:654004 | dur:   10.00us | 127.0.0.1:18201 -> 127.0.0.1:47798 [ACK] [PSH] [TCP 212 B]\n================================================================================\n [PRODUCTION DIAGNOSTIC SUMMARY & BOTTLENECK VERDICT]\n Total Captured Events: 18 | SKB Drops: 0 | TCP Retransmits: 0 | RingBuf Drops: 0\n--------------------------------------------------------------------------------\n OSI Layer Stage                      |   Events |     Avg (us) |     Max (us)\n--------------------------------------------------------------------------------\n L2 (NIC XDP / Driver / Qdisc)        |        4 |        11.27 |        13.88\n L3 (Kernel IP Routing / Netfilter)   |        4 |        28.30 |        41.54\n L4 (Kernel TCP/UDP State Machine)    |        4 |        90.89 |       212.50\n L5 (Socket sk_rcvbuf Dwell & Copy)   |        4 |       493.68 |      1132.98\n L7 (App Processing Gap: recv->send)  |        2 |     37062.52 |     37156.15\n--------------------------------------------------------------------------------\n [VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)\n           Peak Spike: 37156.15 us (req_id: 0x0000e417abd1ec79)\n================================================================================\n================================================================================\n [KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]\n Threshold: >= 10000 us | Observed: 117 | Suppressed: 107 (91.5%) | Exemplars Emitted: 18 | Anomaly Emitted: 0\n--------------------------------------------------------------------------------\n Layer          |    Count |   p50 (us) |   p95 (us) |   p99 (us) | p99.9 (us) |   Max (us)\n--------------------------------------------------------------------------------\n L2_DATALINK    |       20 |       8.00 |      16.00 |      57.46 |      57.46 |      57.46\n L3_IP          |       15 |      20.00 |      90.17 |      90.17 |      90.17 |      90.17\n L4_TRANSPORT   |       15 |      13.60 |     208.00 |     212.50 |     212.50 |     212.50\n L4.5_SOCKET    |       15 |     192.00 |    5120.00 |    6158.40 |    6158.40 |    6158.40\n L5_SYSCALL     |        5 |       2.50 |       5.92 |       5.92 |       5.92 |       5.92\n L6_SCHED       |        3 |       3.00 |       3.21 |       3.21 |       3.21 |       3.21\n L7_APP         |       10 |    2867.20 |   37156.15 |   37156.15 |   37156.15 |   37156.15\n================================================================================\n\n[+] Detaching hooks and stopping tracer_daemon...\n[+] All BPF programs safely detached and destroyed. Done."
    },
    {
      "id": "03-jvm-runtime-always-on",
      "order": 3,
      "category": "kernel-live",
      "category_label": "실커널 · 비모의",
      "title": "실제 자바 가상 머신 (OpenJDK 25.0.5 LTS) 1:1 HttpServer 스레드 풀 Always-On 관측",
      "summary": "자바 에이전트(-javaagent)나 코드 수정 없이 실제 OpenJDK 25.0.5 HttpServer 미니 서버(1:1 OS 플랫폼 스레드 풀 4개, 35ms /slow)를 커널에서 직접 추적해 SKB Drops 0건과 L7 App Processing Gap · 7계층 히스토그램(커널 억제 84.4% · 링버퍼 순감소 69.8%)을 확인합니다. (NIO M:N L2–L5 0교차오염은 Phase 1 검증 완료 · 비소켓 Phase 2 및 perf-map-agent 심볼은 보류·미검증)",
      "tools": [
        "kray trace --always-on",
        "OpenJDK 25.0.5 JVM",
        "FixedThreadPool(4)"
      ],
      "setup_command": "python3 scripts/showcase_workload.py start-jvm --host ebpf-wire-to-code-tracer --port 18204",
      "command": "kray --host ebpf-wire-to-code-tracer trace --always-on -p 18204 -m 10000 -d 4",
      "followup_command": "python3 scripts/showcase_workload.py stop-jvm --host ebpf-wire-to-code-tracer --port 18204",
      "gif_path": "assets/gifs/03-jvm-runtime-always-on.gif",
      "tape_path": "tapes/03-jvm-runtime-always-on.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/03-jvm-runtime-always-on.tape",
      "sample_output": "[*] Streaming production trace from Linux host 'ebpf-wire-to-code-tracer' (pass --demo for mock_server lab)...\n================================================================================\n [tracer_daemon] Starting 7-Layer Wire-to-Code eBPF Telemetry Collector\n Target Port: 18204 | Target PID: 0 | Layer Filter: All 7 Layers | Interface: none (tracepoint-only; pass -i <dev> for XDP)\n Always-On Mode: ENABLED (In-Kernel log2 Histogram + Exemplar >= 10000 us / DROP|RETRANS|RST)\n================================================================================\n[+] Attached 48 kernel tracepoints/kprobes. Listening for requests...\n--------------------------------------------------------------------------------\n[07:22:51] L3:KERNEL_IP     req:0x000098f9f362f1dc tid:654299 | dur:   58.66us | 127.0.0.1:39788 -> 127.0.0.1:18204\n[07:22:51] L4:KERNEL_TCP    req:0x000098f9f362f1dc tid:654299 | dur:   11.83us | 127.0.0.1:39788 -> 127.0.0.1:18204\n[07:22:51] L5:SOCKET_RECV   req:0x000098f9f362f1dc tid:654299 | dur: 8090.77us | 127.0.0.1:39788 -> 127.0.0.1:18204\n[07:22:51] L5:SYSCALL_MEM   req:0x000098f9f362f1dc tid:654299 | dur:    2.71us | 127.0.0.1:39788 -> 127.0.0.1:18204 [copied:0B pf:0]\n[07:22:51] L5:SOCKET_SEND   req:0x000098f9f362f1dc tid:654299 | dur: 5126.20us | 127.0.0.1:18204 -> 127.0.0.1:39788 [TCP 114 B]\n[07:22:51] L4:TCP_TRANSMIT  req:0x000098f9f362f1dc tid:654299 | dur:  129.04us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 114 B]\n[07:22:51] L3:IP_OUTPUT     req:0x000098f9f362f1dc tid:654299 | dur:   42.96us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 166 B]\n[07:22:51] L2:NIC_EGRESS    req:0x000098f9f362f1dc tid:654299 | dur:    9.25us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 166 B]\n[07:22:51] L2:NIC_EGRESS    req:0x000098f9f362f1dc tid:654299 | dur:    8.08us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 180 B]\n[07:22:51] L3:KERNEL_IP     req:0x00009a154a9cf1dc tid:654236 | dur:   25.42us | 127.0.0.1:39788 -> 127.0.0.1:18204\n[07:22:51] L4:KERNEL_TCP    req:0x00009a154a9cf1dc tid:654236 | dur:    3.92us | 127.0.0.1:39788 -> 127.0.0.1:18204\n[07:22:51] L5:SOCKET_RECV   req:0x00009a154a9cf1dc tid:654236 | dur:  589.66us | 127.0.0.1:39788 -> 127.0.0.1:18204\n[07:22:51] L5:SYSCALL_MEM   req:0x00009a154a9cf1dc tid:654236 | dur:    7.17us | 127.0.0.1:39788 -> 127.0.0.1:18204 [copied:0B pf:0]\n[07:22:51] L6:PRE_COMPUTE   req:0x00009a154a9cf1dc tid:654236 | dur:    7.88us | 127.0.0.1:39788 -> 127.0.0.1:18204 [futex:0.0us cpu:0->0]\n[07:22:51] L5:SOCKET_SEND   req:0x00009a154a9cf1dc tid:654236 | dur:38419.11us | 127.0.0.1:18204 -> 127.0.0.1:39788 [TCP 114 B]\n[07:22:51] L4:TCP_TRANSMIT  req:0x00009a154a9cf1dc tid:654236 | dur:   68.00us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 114 B]\n[07:22:51] L3:IP_OUTPUT     req:0x00009a154a9cf1dc tid:654236 | dur:   32.12us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 166 B]\n[07:22:51] L2:NIC_EGRESS    req:0x00009a154a9cf1dc tid:654236 | dur:    9.58us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 166 B]\n[07:22:51] L2:NIC_EGRESS    req:0x00009a154a9cf1dc tid:654236 | dur:    6.42us | 127.0.0.1:18204 -> 127.0.0.1:39788 [ACK] [PSH] [TCP 180 B]\n[07:22:52] L3:KERNEL_IP     req:0x0000b5f0b58ff07c tid:654300 | dur:   53.79us | 127.0.0.1:39798 -> 127.0.0.1:18204\n[07:22:52] L4:KERNEL_TCP    req:0x0000b5f0b58ff07c tid:654300 | dur:    2.67us | 127.0.0.1:39798 -> 127.0.0.1:18204\n[07:22:52] L5:SOCKET_RECV   req:0x0000b5f0b58ff07c tid:654300 | dur:  210.79us | 127.0.0.1:39798 -> 127.0.0.1:18204\n[07:22:52] L5:SYSCALL_MEM   req:0x0000b5f0b58ff07c tid:654300 | dur:    0.75us | 127.0.0.1:39798 -> 127.0.0.1:18204 [copied:0B pf:0]\n[07:22:52] L6:PRE_COMPUTE   req:0x0000b5f0b58ff07c tid:654300 | dur:    6.04us | 127.0.0.1:39798 -> 127.0.0.1:18204 [futex:0.0us cpu:0->0]\n[07:22:52] L5:SOCKET_SEND   req:0x0000b5f0b58ff07c tid:654300 | dur:37703.20us | 127.0.0.1:18204 -> 127.0.0.1:39798 [TCP 114 B]\n[07:22:52] L4:TCP_TRANSMIT  req:0x0000b5f0b58ff07c tid:654300 | dur:  309.99us | 127.0.0.1:18204 -> 127.0.0.1:39798 [ACK] [PSH] [TCP 114 B]\n[07:22:52] L3:IP_OUTPUT     req:0x0000b5f0b58ff07c tid:654300 | dur:   93.50us | 127.0.0.1:18204 -> 127.0.0.1:39798 [ACK] [PSH] [TCP 166 B]\n[07:22:52] L2:NIC_EGRESS    req:0x0000b5f0b58ff07c tid:654300 | dur:   13.00us | 127.0.0.1:18204 -> 127.0.0.1:39798 [ACK] [PSH] [TCP 166 B]\n[07:22:52] L2:NIC_EGRESS    req:0x0000b5f0b58ff07c tid:654300 | dur:    8.79us | 127.0.0.1:18204 -> 127.0.0.1:39798 [ACK] [PSH] [TCP 180 B]\n================================================================================\n [PRODUCTION DIAGNOSTIC SUMMARY & BOTTLENECK VERDICT]\n Total Captured Events: 29 | SKB Drops: 0 | TCP Retransmits: 0 | RingBuf Drops: 0\n--------------------------------------------------------------------------------\n OSI Layer Stage                      |   Events |     Avg (us) |     Max (us)\n--------------------------------------------------------------------------------\n L2 (NIC XDP / Driver / Qdisc)        |        6 |         9.19 |        13.00\n L3 (Kernel IP Routing / Netfilter)   |        6 |        51.08 |        93.50\n L4 (Kernel TCP/UDP State Machine)    |        6 |        87.57 |       309.99\n L5 (Socket sk_rcvbuf Dwell & Copy)   |        6 |      1483.64 |      8090.77\n L6 (Scheduler runqlat & Handoff)     |        2 |         6.96 |         7.88\n L7 (App Processing Gap: recv->send)  |        3 |     27082.84 |     38419.11\n--------------------------------------------------------------------------------\n [VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)\n           Peak Spike: 38419.11 us (req_id: 0x00009a154a9cf1dc)\n================================================================================\n================================================================================\n [KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]\n Threshold: >= 10000 us | Observed: 96 | Suppressed: 81 (84.4%) | Exemplars Emitted: 29 | Anomaly Emitted: 0\n--------------------------------------------------------------------------------\n Layer          |    Count |   p50 (us) |   p95 (us) |   p99 (us) | p99.9 (us) |   Max (us)\n--------------------------------------------------------------------------------\n L2_DATALINK    |       10 |       9.60 |      16.33 |      16.33 |      16.33 |      16.33\n L3_IP          |       10 |      53.33 |     192.00 |     199.79 |     199.79 |     199.79\n L4_TRANSPORT   |       10 |      16.00 |     309.99 |     309.99 |     309.99 |     309.99\n L4.5_SOCKET    |       10 |     512.00 |    6144.00 |    7782.40 |    8090.77 |    8090.77\n L5_SYSCALL     |        5 |       2.50 |       7.00 |       7.17 |       7.17 |       7.17\n L6_SCHED       |       15 |       3.67 |      32.88 |      32.88 |      32.88 |      32.88\n L7_APP         |        5 |    7168.00 |   38419.11 |   38419.11 |   38419.11 |   38419.11\n================================================================================\n\n[+] Detaching hooks and stopping tracer_daemon...\n[+] All BPF programs safely detached and destroyed. Done."
    },
    {
      "id": "04-native-c-uprobe-json",
      "order": 4,
      "category": "kernel-live",
      "category_label": "실커널 · 비모의",
      "title": "즉석 컴파일 네이티브 C 바이너리 L7 Uprobe On-CPU vs L6 Off-CPU 단일 req_id 분리",
      "summary": "가상 머신에서 직접 gcc로 컴파일한 C 서버의 real_app_compute 함수에 ELF 심볼 자동 해석 Uprobe를 부착해 순수 On-CPU 연산과 Off-CPU 수면을 동일 req_id JSON Lines로 분리합니다.",
      "tools": [
        "kray trace -b -s",
        "L7 Uprobe",
        "jq JSONL"
      ],
      "setup_command": "python3 scripts/showcase_workload.py start-c --host ebpf-wire-to-code-tracer --port 18202",
      "command": "kray --host ebpf-wire-to-code-tracer trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'",
      "followup_command": "python3 scripts/showcase_workload.py stop-c --host ebpf-wire-to-code-tracer --port 18202",
      "gif_path": "assets/gifs/04-native-c-uprobe-json.gif",
      "tape_path": "tapes/04-native-c-uprobe-json.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/04-native-c-uprobe-json.tape",
      "sample_output": "{\"req_id\":\"0x3aa7c89793a\",\"osi\":7,\"is_ret\":0,\"ms\":0}\n{\"req_id\":\"0x3aa7c89793a\",\"osi\":6,\"is_ret\":0,\"ms\":15.05}\n{\"req_id\":\"0x3aa7c89793a\",\"osi\":7,\"is_ret\":1,\"ms\":0.68}\n{\"req_id\":\"0x23f226c379da\",\"osi\":7,\"is_ret\":0,\"ms\":0}\n{\"req_id\":\"0x23f226c379da\",\"osi\":6,\"is_ret\":0,\"ms\":15.29}\n{\"req_id\":\"0x23f226c379da\",\"osi\":7,\"is_ret\":1,\"ms\":0.62}"
    },
    {
      "id": "05-agent-live-diagnosis",
      "order": 5,
      "category": "ai-diagnosis",
      "category_label": "진단 · 대시보드",
      "title": "실제 Python 3 순차 HTTP 서버 대상 kray agent --mode live 진단 JSON 및 대시보드",
      "summary": "실커널 텔레메트리와 원격 /proc/<pid>/maps를 수집해 25ms 지연의 주원인을 L7_APP_PROCESSING_GAP으로 판정하는 진단 JSON(ai.json)과 계층 필터 SVG가 포함된 HTML 대시보드를 자동 생성합니다. (Python asyncio L2–L5 0교차오염은 Phase 1 검증 완료 · 비소켓 Phase 2 보류)",
      "tools": [
        "kray agent --mode live",
        "Python 3 http.server",
        "HTML Dashboard"
      ],
      "setup_command": "mkdir -p /tmp/kray_vhs_agent && python3 scripts/showcase_workload.py start-py --host ebpf-wire-to-code-tracer --port 18203",
      "command": "KRAY_HOST=ebpf-wire-to-code-tracer kray agent --mode live --port 18203 --iface lo --out /tmp/kray_vhs_agent/trace --ai-report /tmp/kray_vhs_agent/ai.json --html-out /tmp/kray_vhs_agent/dash.html",
      "followup_command": "jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_vhs_agent/ai.json && python3 scripts/showcase_workload.py stop-py --host ebpf-wire-to-code-tracer --port 18203 && rm -rf /tmp/kray_vhs_agent",
      "gif_path": "assets/gifs/05-agent-live-diagnosis.gif",
      "tape_path": "tapes/05-agent-live-diagnosis.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/05-agent-live-diagnosis.tape",
      "sample_output": "{\n  \"req_id\": \"0x673f3ea9267b\",\n  \"total_rtt_ms\": 27.42,\n  \"drop_count\": 0,\n  \"hops\": 11,\n  \"bottleneck\": {\n    \"primary_suspect\": \"app_processing_gap(recv->send)\",\n    \"layer\": \"L7_APP_PROCESSING_GAP\",\n    \"symbol_or_offset\": \"app_processing_gap(recv->send)\",\n    \"duration_ms\": 26.592,\n    \"pct_of_rtt\": 96.98,\n    \"category\": \"USER_SPACE_CPU_OR_IO_BOTTLENECK\",\n    \"root_cause\": \"Primary latency concentration in app_processing_gap(recv->send) (L7_APP_PROCESSING_GAP, 26.592 ms)\",\n    \"recommended_fix\": \"Optimize hot function app_processing_gap(recv->send) (26.592 ms, 97.0% of RTT) by reducing CPU ALU work or blocking calls.\"\n  }\n}"
    },
    {
      "id": "06-verify-live-100-and-always-on",
      "order": 6,
      "category": "verify-100",
      "category_label": "100/100 전수 검증",
      "title": "100대 단일 가상 머신 랩 실커널 검증 (Lab #59 Always-On 라이브 실행 + 100/100 증빙)",
      "summary": "단일 가상 머신 100개 시나리오(mock_server 추적 59 · 오프라인 프로토콜 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5) 중 Always-On 랩(#59)을 실시간 실행하고 계층별 분류 증빙 JSON을 확인합니다.",
      "tools": [
        "kray verify 59 --live",
        "kray verify all-100 --live",
        "100/100 PASS"
      ],
      "command": "NO_COLOR=1 kray --host ebpf-wire-to-code-tracer verify 59 --live",
      "followup_command": "jq '{host, kernel, total, passed, breakdown}' docs/assets/verify_100_live_report.json",
      "gif_path": "assets/gifs/06-verify-live-100-and-always-on.gif",
      "tape_path": "tapes/06-verify-live-100-and-always-on.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/06-verify-live-100-and-always-on.tape",
      "sample_output": "================================================================================\n             kray — eBPF-WireToCode-Tracer Command-Line Control\n  Target: Rocky Linux 9.8 aarch64 (ebpf-wire-to-code-tracer -> ebpf-wire-to-code-tracer)\n================================================================================\n\n[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)\n[PASS #059/100] [Always-On ] Always-On In-Kernel 7-Layer log2 Histogram & Tail Exemplar Backfill -> (events=238, rc=0)\n\n[+] TARGET VM LIVE VERIFICATION COMPLETE: 1/1 SCENARIOS PASSED (breakdown: live_ebpf_trace=1, live_bpf_selftest=0, live_agent=0, live_host_checks=0, offline_proto=0).\n[HANDS-ON LAB #059/100] [Always-On] Always-On In-Kernel 7-Layer log2 Histogram & Tail Exemplar Backfill\n  * Domain       : Domain 6: L6 Scheduler & L7 Native Uprobes\n  * Prod Symptom : Aggregate 7-layer latency distributions in-kernel with zero normal-path RingBuf traffic and emit full ingress backfill only on tail spikes.\n  * Kernel/Probe : kray_always_on.h layer_hist_map (7x32 log2) + req_exemplar_map backfill (--always-on -m 5000)\n  * Step 1 (Info): kray verify 59\n  * Step 2 (Live): kray verify 59 --live\n  * Step 3 (Raw) : kray trace --demo --always-on -m 5000 -u /compute?input=rcvbuf_stall -d 3\n\n{\n  \"host\": \"ebpf-wire-to-code-tracer\",\n  \"kernel\": \"5.14.0-687.10.1.el9_8.0.1.aarch64\",\n  \"total\": 100,\n  \"passed\": 100,\n  \"breakdown\": {\n    \"live_ebpf_trace\": 59,\n    \"live_bpf_selftest\": 7,\n    \"live_agent\": 5,\n    \"live_host_checks\": 6,\n    \"offline_proto\": 23\n  }\n}"
    },
    {
      "id": "07-selftest-and-proto-pipe",
      "order": 7,
      "category": "proto-cli",
      "category_label": "셀프테스트 · 프로토콜",
      "title": "네이티브 C 7계층 BPF 검증기 셀프테스트 (7/7 PASS) 및 오프라인 프로토콜 해부",
      "summary": "Rocky Linux 9.8 커널에서 54개 BPF 프로그램과 28개 맵의 실제 검증기·맵 공유를 점검하는 test_progs all(7/7)과, 커널 없이 동작하는 22종 핵심(30종 카탈로그) 프로토콜 JSON 파이프를 함께 실증합니다.",
      "tools": [
        "sudo ./test_progs all",
        "kray proto list --json",
        "kray proto inspect http2"
      ],
      "command": "ssh -o LogLevel=ERROR ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all' | tail -n 14",
      "followup_command": "kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:3][] | {id, name, osi}]}' && kray proto inspect http2 | head -n 10",
      "gif_path": "assets/gifs/07-selftest-and-proto-pipe.gif",
      "tape_path": "tapes/07-selftest-and-proto-pipe.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/07-selftest-and-proto-pipe.tape",
      "sample_output": "[test_progs] Linux Upstream Selftest Harness for eBPF-WireToCode-Tracer\n================================================================================\n#1/7 l2_xdp: OK ([PASS] L2 NIC)\n#2/7 l3_ip: OK ([PASS] L3 IP)\n#3/7 l4_tcp: OK ([PASS] L4 TCP)\n#4/7 l5_syscall: OK ([PASS] L5 Syscall)\n#5/7 l6_sched: OK ([PASS] L6 Sched)\n#6/7 l7_uprobe: OK ([PASS] L7 Uprobe)\n#7/7 unified_composite:     [Attached: 48 hooks, Deferred: 6 dynamic hooks]\nOK ([PASS] Unified Composite)\n================================================================================\n[test_progs] Summary: 7/7 PASSED, 0/7 FAILED (100% VERIFIED)\n[test_progs] ALL KERNEL BPF SELFTESTS PASSED\n================================================================================\n\n{\n  \"tool\": \"kray\",\n  \"verdict\": \"PASS\",\n  \"total\": 22,\n  \"sample\": [\n    {\n      \"id\": \"http1\",\n      \"name\": \"HTTP/1.1\",\n      \"osi\": \"L7 (Application)\"\n    },\n    {\n      \"id\": \"http2\",\n      \"name\": \"HTTP/2 & gRPC\",\n      \"osi\": \"L7 (Application)\"\n    },\n    {\n      \"id\": \"tls\",\n      \"name\": \"HTTPS / TLS Record Layer\",\n      \"osi\": \"L6/L7 (Presentation/Session)\"\n    }\n  ]\n}\n\n┌─ [HTTP/2 & gRPC] gRPC / HTTP/2 DATA: Stream=1, gRPC MsgLen=10B (Compressed=0)\n│  OSI Layer: L7 (Application) | Total Size: 65 bytes\n├─────────────────────────────────────────────────────────────────────────────\n│  • Connection Preface   : PRI * HTTP/2.0 (505249202a20485454502f322e300d0a0d0a534d0d0a0d0a)  — Client Connection Preface (24 bytes)\n│  • Payload Length       : 8 (000008)  — 8 bytes\n│  • Frame Type           : HEADERS (0x01) (01) \n│  • Flags                : 0x04 [END_HEADERS] (04) \n│  • Stream ID            : 1 (00000001)  — 31-bit stream identifier\n│  • Frame Payload        : 828684418a089d5c  — 8 bytes\n│  • gRPC DATA Frame      : Stream=1, Len=15B (00000f000100000001)"
    },
    {
      "id": "08-cli-guardrails-and-doctor-json",
      "order": 8,
      "category": "proto-cli",
      "category_label": "계약 · 가드레일",
      "title": "프로덕션 실패 닫힘 가드레일 (EX_USAGE 64) · doctor JSON · 랩 브리핑",
      "summary": "프로덕션 trace 모드에 데모 전용 플래그(--proto 등)를 전달하면 EX_USAGE(64)로 즉시 차단하고, kray doctor --json(ready 키) 및 100대 랩 카탈로그의 canonical kray 명령을 확인합니다.",
      "tools": [
        "EX_USAGE (64)",
        "kray doctor --json",
        "kray verify 1"
      ],
      "command": "kray trace -p 8080 --proto tcp; printf 'exit_code=%s\\n' \"$?\"",
      "followup_command": "kray doctor --host ebpf-wire-to-code-tracer --json | jq '{ready, checks: (.checks | length)}' && kray verify 1 | head -n 14",
      "gif_path": "assets/gifs/08-cli-guardrails-and-doctor-json.gif",
      "tape_path": "tapes/08-cli-guardrails-and-doctor-json.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/08-cli-guardrails-and-doctor-json.tape",
      "sample_output": "Error: Option '--proto tcp' is not supported by kray-daemon in direct trace mode. Pass '--demo' for the built-in lab workflow, or filter protocols via 'kray agent --proto ...'.\nexit_code=64\n\n{\n  \"ready\": true,\n  \"checks\": 6\n}\n\n\n================================================================================\n             kray — eBPF-WireToCode-Tracer Command-Line Control\n  Target: Rocky Linux 9.8 aarch64 (ebpf-wire-to-code-tracer -> ebpf-wire-to-code-tracer)\n================================================================================\n\n[VERIFICATION SCENARIO 1] [L4.5 Sock] Socket Receive Buffer (sk_rcvbuf) Dwell vs App Delay\n  * Domain       : Domain 1: Core Architecture & SRE\n  * Prod Symptom : Example phantom-latency scenario: client sees ~100ms total wait, while Java/Node.js/Python server logs ~2ms processing.\n  * Kernel/Probe : dwell_ns = kprobe:tcp_recvmsg(now) - kprobe:tcp_v4_rcv(tcp_rcv_ts) in ingress_flow_map\n  * Step 1 (Info): kray verify 1\n  * Step 2 (Live): kray verify 1 --live\n  * Step 3 (Raw) : kray trace --demo -L 5 -u /compute?input=rcvbuf_stall -c 4 -d 3"
    }
  ],
  "kernel_layers": [
    {
      "layer": "L2",
      "name": "데이터링크 · 네트워크 인터페이스 카드 수신·송신 (XDP · Netif · Qdisc)",
      "source_path": "progs/tracer_l2_xdp.bpf.c",
      "hooks": [
        "xdp_ingress_filter",
        "tp/net/netif_receive_skb",
        "tp/net/net_dev_queue",
        "tp/net/net_dev_xmit"
      ],
      "maps": [
        "ingress_flow_map",
        "skb_egress_map"
      ],
      "metrics": "802.1Q/802.1ad VLAN 언래핑, 64비트 req_id 최초 채번, Qdisc 송신 큐 지연",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 2 -i lo -p 8080 -d 5",
      "limit": "-i 미지정 시 트레이스포인트 전용(Interface: none); 가상 NIC는 XDP_SKB 자동 폴백",
      "program_count": 4,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/tracer_l2_xdp.bpf.c"
    },
    {
      "layer": "L3",
      "name": "네트워크 계층 (IPv4 / IPv6 라우팅 · 넷필터 · ICMP · ARP)",
      "source_path": "progs/tracer_l3_ip.bpf.c",
      "hooks": [
        "kprobe/ip_rcv",
        "kprobe/ipv6_rcv",
        "kprobe/ip_output",
        "kprobe/ip6_output",
        "kprobe/icmp_rcv",
        "kprobe/arp_rcv"
      ],
      "maps": [
        "ingress_flow_map",
        "ipv6_addr_map",
        "skb_egress_map"
      ],
      "metrics": "L2->L3 라우팅·넷필터 지연, RFC 8200 IPv6 확장 헤더 고정 언롤링, 단편화 감지",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 3 -p 8080 -d 5",
      "limit": "검증기 루프 제약을 지키기 위해 IPv6 확장 헤더 탐색 깊이를 고정 상한으로 제한(IPv6 키는 32비트 XOR 폴딩)",
      "program_count": 6,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/tracer_l3_ip.bpf.c"
    },
    {
      "layer": "L4",
      "name": "전송 계층 (TCP / UDP / AF_UNIX · 드롭 사유 · 재전송)",
      "source_path": "progs/tracer_l4_tcp.bpf.c",
      "hooks": [
        "tcp_v4_rcv",
        "tcp_v6_rcv",
        "__tcp_transmit_skb",
        "tp/skb/kfree_skb",
        "tp/tcp/tcp_retransmit_skb",
        "tp/sock/inet_sock_set_state"
      ],
      "maps": [
        "ingress_flow_map",
        "egress_flow_map",
        "sock_role_map"
      ],
      "metrics": "요청별 패킷 드롭 사유(CO-RE QUEUE_PURGE 정상 종료 제외), 재전송, TCP 상태 전이",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 4 -p 8080 -d 5",
      "limit": "ADR-02 Step 0 CO-RE 가드(rx_sk·reason·tcp_recvmsg PARM4/PARM5)를 적용했으나 실부팅 검증은 RHEL/Rocky 9.8(5.14 백포트) 단일 VM 기준(Ubuntu/Debian/AL2023 실부팅 미검증); 라이브 기본 64B 모드는 80/8080 포트 휴리스틱 표기, -P 옵션 시 전용 pkt_events 링버퍼로 최대 160B 입출력 해부",
      "program_count": 14,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/tracer_l4_tcp.bpf.c"
    },
    {
      "layer": "L4.5 / L5",
      "name": "소켓 수신 큐(sk_rcvbuf) · 시스템 콜 · 메모리 복사 · 블록 입출력",
      "source_path": "progs/tracer_l5_syscall.bpf.c",
      "hooks": [
        "tcp_recvmsg",
        "tcp_sendmsg",
        "skb_copy_datagram_iovec/iter",
        "handle_mm_fault",
        "epoll_pwait",
        "block_rq_issue/complete"
      ],
      "maps": [
        "active_ctx_map",
        "sock_req_map",
        "tid_inflight_map",
        "req_async_meta_map",
        "user_stack_map",
        "inflight_bio_map"
      ],
      "metrics": "sk_rcvbuf 체류 시간(dwell_ns), M:N 소켓 귀속(60초 TTL · MULTIPLEXED_TID), 꼬리 사용자 스택, 복사 바이트, 페이지 폴트, 블록 입출력",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 5 -p 8080 -d 5",
      "limit": "HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리는 보류(1-sock:1-req, 60초 TTL); tcp_recvmsg PARM4/PARM5와 block_rq_complete는 CO-RE Step 0 가드 적용",
      "program_count": 21,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/tracer_l5_syscall.bpf.c"
    },
    {
      "layer": "L6",
      "name": "스케줄러 · futex 락 대기 · 64슬롯 무잠금 스레드 핸드오프",
      "source_path": "progs/tracer_l6_sched.bpf.c",
      "hooks": [
        "sys_enter_futex",
        "sys_exit_futex",
        "sched_process_fork",
        "sched_waking",
        "sched_wakeup",
        "sched_switch"
      ],
      "maps": [
        "pending_handoff_map",
        "zero_ring_map",
        "active_ctx_map"
      ],
      "metrics": "futex 대기, 64슬롯 선입선출 핸드오프, 런큐 대기(runqlat), 코어 이주, 누적 Off-CPU",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 6 -p 8080 -d 5",
      "limit": "sched_waking에서 8B comm 접두사('kray-dae'/'tracer_d')로 데몬 제외 + 16B same_comm 매칭; M:N 동시 부하 시 L2–L5 소켓은 Phase 1 0교차오염 검증 완료이나 L6 비소켓 훅 정밀 코루틴 귀속은 MULTIPLEXED_TID 강등 표기(Phase 2 OTEP 4947 · Go/Tokio 보류)",
      "program_count": 6,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/tracer_l6_sched.bpf.c"
    },
    {
      "layer": "L7",
      "name": "사용자 공간 함수(Uprobe) · 앱 처리 구간(recv->send) 분리",
      "source_path": "progs/tracer_l7_uprobe.bpf.c",
      "hooks": [
        "trace_uprobe_entry",
        "trace_uprobe_ret_insn (AArch64)",
        "trace_uprobe_return"
      ],
      "maps": [
        "active_ctx_map",
        "uprobe_rate_limit_map"
      ],
      "metrics": "16단계 Shadow Stack On-CPU/Off-CPU 분리, -b/-s 미지정 시 L7 App Processing Gap(슬롯 8) 집계",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 7 -p 8080 -b /tmp/app -s handle_req -d 5",
      "limit": "네이티브 ELF 실행 파일·.so 전용(Java JIT · V8 · Python 함수 직접 부착 불가); 초당 10,000회 초과 시 1초 적응형 속도 제한 적용",
      "program_count": 3,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/tracer_l7_uprobe.bpf.c"
    },
    {
      "layer": "Always-On",
      "name": "커널 내 7계층×32버킷 log2 히스토그램 + Tail Exemplar 역추적",
      "source_path": "progs/kray_always_on.h",
      "hooks": [
        "emit_kray_event",
        "kray_always_on_handle",
        "kray_emit_backfill_stage"
      ],
      "maps": [
        "always_on_cfg_map",
        "always_on_stats_map",
        "layer_hist_map",
        "req_exemplar_map",
        "zero_exemplar_map",
        "always_on_scratch_map",
        "events (RingBuf 4 MiB)",
        "pkt_events (RingBuf 1 MiB, -P)"
      ],
      "metrics": "정상 고속 요청 100% 억제(0 B; 통제 250+5·-m 25000 실험 95.49% / 링버퍼 순감소 95.18%), 임계치 초과·DROP·RETRANS·RST 시 7슬롯 인과 역추적 방출 + 전용 pkt_events 링버퍼 격리",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace --always-on -p 8080 -m 10000 -d 10",
      "limit": "log2 버킷 선형 보간 근사 및 req_exemplar_map 8,192(저메모리 2,048) LRU 상한; 전용 pkt_events 링버퍼는 -P 미사용 시에도 기본 +1 MiB(저메모리 256 KiB) 예약",
      "program_count": 0,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/kray_always_on.h"
    }
  ],
  "protocols": [
    {
      "id": "http1",
      "name": "HTTP/1.1",
      "osi": "L7 (Application)",
      "ports": [
        80,
        8080,
        8000,
        3000
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "Hypertext Transfer Protocol (RFC 9110 / RFC 9112, obsoletes RFC 7230) text request/response framing",
      "inspect_cmd": "kray proto inspect http1"
    },
    {
      "id": "http2",
      "name": "HTTP/2 & gRPC",
      "osi": "L7 (Application)",
      "ports": [
        443,
        50051,
        8443
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "Binary Framing Layer (RFC 9113) with length, type, flags, stream_id and multiplexing",
      "inspect_cmd": "kray proto inspect http2"
    },
    {
      "id": "tls",
      "name": "HTTPS / TLS Record Layer",
      "osi": "L6/L7 (Presentation/Session)",
      "ports": [
        443,
        8443
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "Transport Layer Security (RFC 5246/8446) Record Layer and Handshake ClientHello",
      "inspect_cmd": "kray proto inspect tls"
    },
    {
      "id": "websocket",
      "name": "WebSocket",
      "osi": "L7 (Application)",
      "ports": [
        80,
        443,
        8080,
        3000
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "WebSocket Protocol (RFC 6455) frame header with FIN, opcode, mask key and payload",
      "inspect_cmd": "kray proto inspect websocket"
    },
    {
      "id": "dns",
      "name": "DNS (Domain Name System)",
      "osi": "L7 (Application)",
      "ports": [
        53
      ],
      "transport": "UDP / TCP",
      "tier": "core",
      "summary": "DNS Protocol (RFC 1035) header with transaction ID, flags, queries and answers",
      "inspect_cmd": "kray proto inspect dns"
    },
    {
      "id": "redis",
      "name": "Redis (RESP 2/3)",
      "osi": "L7 (Application)",
      "ports": [
        6379,
        6380,
        26379
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "REdis Serialization Protocol with Simple Strings, Bulk Strings, Arrays and Integers",
      "inspect_cmd": "kray proto inspect redis"
    },
    {
      "id": "mysql",
      "name": "MySQL / MariaDB",
      "osi": "L7 (Application)",
      "ports": [
        3306,
        33060
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "MySQL Client/Server Wire Protocol with 3-byte length, sequence ID and COM_QUERY",
      "inspect_cmd": "kray proto inspect mysql"
    },
    {
      "id": "postgres",
      "name": "PostgreSQL",
      "osi": "L7 (Application)",
      "ports": [
        5432,
        5433,
        6432
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "PostgreSQL Frontend/Backend Protocol 3.0 with message type char and int32 length",
      "inspect_cmd": "kray proto inspect postgres"
    },
    {
      "id": "kafka",
      "name": "Apache Kafka",
      "osi": "L7 (Application)",
      "ports": [
        9092,
        9093,
        9094
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "Kafka Binary Protocol with message size, API key, API version and correlation ID",
      "inspect_cmd": "kray proto inspect kafka"
    },
    {
      "id": "mqtt",
      "name": "MQTT",
      "osi": "L7 (Application)",
      "ports": [
        1883,
        8883
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "Message Queuing Telemetry Transport (v3.1.1/5.0) fixed header, packet types & topics",
      "inspect_cmd": "kray proto inspect mqtt"
    },
    {
      "id": "ssh",
      "name": "SSH-2.0",
      "osi": "L7 (Application)",
      "ports": [
        22,
        2222
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "Secure Shell Protocol (RFC 4253) version banner and binary packet protocol header",
      "inspect_cmd": "kray proto inspect ssh"
    },
    {
      "id": "ntp",
      "name": "NTP (Network Time Protocol)",
      "osi": "L7 (Application)",
      "ports": [
        123,
        323
      ],
      "transport": "UDP",
      "tier": "core",
      "summary": "NTP Protocol (RFC 5905) 48-byte frame with LI, VN, mode, stratum, poll and timestamps",
      "inspect_cmd": "kray proto inspect ntp"
    },
    {
      "id": "icmp",
      "name": "ICMP (Internet Control Message Protocol)",
      "osi": "L3/L4 (Network Control)",
      "ports": [
        0
      ],
      "transport": "IPPROTO_ICMP (1)",
      "tier": "core",
      "summary": "ICMPv4/v6 Protocol (RFC 792) with type, code, checksum, identifier and sequence",
      "inspect_cmd": "kray proto inspect icmp"
    },
    {
      "id": "arp",
      "name": "ARP (Address Resolution Protocol)",
      "osi": "L2/L3 (Link/Network)",
      "ports": [
        0
      ],
      "transport": "EtherType 0x0806",
      "tier": "core",
      "summary": "ARP Protocol (RFC 826) 28-byte frame with hardware/proto types, opcode and MAC/IP mapping",
      "inspect_cmd": "kray proto inspect arp"
    },
    {
      "id": "unix",
      "name": "AF_UNIX (Local IPC Socket)",
      "osi": "L4/L5 (Local IPC)",
      "ports": [
        0
      ],
      "transport": "PF_LOCAL / AF_UNIX",
      "tier": "core",
      "summary": "Linux UNIX Domain Socket message framing with length header and SCM_CREDENTIALS",
      "inspect_cmd": "kray proto inspect unix"
    },
    {
      "id": "wifi",
      "name": "Wi-Fi (IEEE 802.11 a/b/g/n/ac/ax/be)",
      "osi": "L2 (Data Link / MAC)",
      "ports": [
        0
      ],
      "transport": "IEEE 802.11 Wireless Frame",
      "tier": "core",
      "summary": "Wireless Local Area Network MAC frame with Frame Control, BSSID, Receiver/Transmitter MACs",
      "inspect_cmd": "kray proto inspect wifi"
    },
    {
      "id": "bluetooth",
      "name": "Bluetooth & BLE (IEEE 802.15.1)",
      "osi": "L2/L4 (HCI / L2CAP)",
      "ports": [
        0
      ],
      "transport": "AF_BLUETOOTH / HCI / L2CAP",
      "tier": "core",
      "summary": "Short-range wireless personal area network frame with HCI packet type, handle, and L2CAP channel",
      "inspect_cmd": "kray proto inspect bluetooth"
    },
    {
      "id": "nfs",
      "name": "NFS (Network File System v3/v4)",
      "osi": "L7 (File Sharing / Storage)",
      "ports": [
        2049,
        111
      ],
      "transport": "TCP / UDP",
      "tier": "core",
      "summary": "Sun RPC / XDR protocol with Transaction ID, Program 100003, and LOOKUP/READ/WRITE procedures",
      "inspect_cmd": "kray proto inspect nfs"
    },
    {
      "id": "smb",
      "name": "SMB2 / SMB3 (Server Message Block)",
      "osi": "L7 (File Sharing / Storage)",
      "ports": [
        445,
        139
      ],
      "transport": "TCP (Direct-hosted NetBIOS-less)",
      "tier": "core",
      "summary": "Microsoft Windows / Samba file sharing wire protocol with 0xFE 'SMB' magic, command and status",
      "inspect_cmd": "kray proto inspect smb"
    },
    {
      "id": "ftp",
      "name": "FTP (File Transfer Protocol)",
      "osi": "L7 (File Transfer)",
      "ports": [
        21,
        20
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "File Transfer Protocol (RFC 959) control connection with USER, PASS, PASV, RETR commands",
      "inspect_cmd": "kray proto inspect ftp"
    },
    {
      "id": "iscsi",
      "name": "iSCSI (IP SAN Block Storage)",
      "osi": "L5/L7 (Storage Area Network)",
      "ports": [
        3260
      ],
      "transport": "TCP",
      "tier": "core",
      "summary": "Internet Small Computer Systems Interface (RFC 7143, obsoletes RFC 3720) 48-byte Basic Header Segment (BHS) and SCSI CDB",
      "inspect_cmd": "kray proto inspect iscsi"
    },
    {
      "id": "vlan",
      "name": "VLAN (IEEE 802.1Q)",
      "osi": "L2 (Data Link Tagging)",
      "ports": [
        0
      ],
      "transport": "EtherType 0x8100",
      "tier": "core",
      "summary": "Virtual LAN tagging standard with 3-bit Priority Code Point (PCP), Drop Eligible (DEI), and 12-bit VLAN ID",
      "inspect_cmd": "kray proto inspect vlan"
    },
    {
      "id": "memcached",
      "name": "Memcached Binary Protocol",
      "osi": "L7 (Application Cache)",
      "ports": [
        11211
      ],
      "transport": "TCP",
      "tier": "extended",
      "summary": "Memcached 24-byte binary request/response protocol",
      "inspect_cmd": "kray proto inspect memcached"
    },
    {
      "id": "802.3",
      "name": "IEEE 802.3 Ethernet II MAC",
      "osi": "L2 (Data Link Layer)",
      "ports": [
        0
      ],
      "transport": "Ethernet II",
      "tier": "extended",
      "summary": "IEEE 802.3 Ethernet II header and CRC-32 FCS",
      "inspect_cmd": "kray proto inspect 802.3"
    },
    {
      "id": "802.1ad",
      "name": "IEEE 802.1ad QinQ Provider Bridge",
      "osi": "L2 (Double VLAN Tagging)",
      "ports": [
        0
      ],
      "transport": "EtherType 0x88A8",
      "tier": "extended",
      "summary": "IEEE 802.1ad double-tagged QinQ frame",
      "inspect_cmd": "kray proto inspect 802.1ad"
    },
    {
      "id": "ipv4",
      "name": "IPv4 (RFC 791 Network Layer)",
      "osi": "L3 (Network Layer)",
      "ports": [
        0
      ],
      "transport": "IPv4",
      "tier": "extended",
      "summary": "RFC 791 IPv4 packet header",
      "inspect_cmd": "kray proto inspect ipv4"
    },
    {
      "id": "ipv6",
      "name": "IPv6 (RFC 8200 Network Layer)",
      "osi": "L3 (Network Layer)",
      "ports": [
        0
      ],
      "transport": "IPv6",
      "tier": "extended",
      "summary": "RFC 8200 IPv6 packet header",
      "inspect_cmd": "kray proto inspect ipv6"
    },
    {
      "id": "tcp",
      "name": "TCP (RFC 9293 Transport Segment)",
      "osi": "L4 (Transport Layer)",
      "ports": [
        0
      ],
      "transport": "TCP",
      "tier": "extended",
      "summary": "RFC 9293 (obsoletes RFC 793) TCP segment header and options",
      "inspect_cmd": "kray proto inspect tcp"
    },
    {
      "id": "udp",
      "name": "UDP (RFC 768 User Datagram)",
      "osi": "L4 (Transport Layer)",
      "ports": [
        0
      ],
      "transport": "UDP",
      "tier": "extended",
      "summary": "RFC 768 UDP datagram header",
      "inspect_cmd": "kray proto inspect udp"
    },
    {
      "id": "stack",
      "name": "Full L2->L3->L4->L7 Encapsulation",
      "osi": "L2/L3/L4/L7 (End-to-End Wire Frame)",
      "ports": [
        0
      ],
      "transport": "Ethernet/IPv4/TCP/HTTP",
      "tier": "extended",
      "summary": "Full end-to-end L2-L7 encapsulated wire frame",
      "inspect_cmd": "kray proto inspect stack"
    }
  ],
  "labs": [
    {
      "id": 1,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L4.5 Sock",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Socket Receive Buffer (sk_rcvbuf) Dwell vs App Delay",
      "symptom": "Example phantom-latency scenario: client sees ~100ms total wait, while Java/Node.js/Python server logs ~2ms processing.",
      "command": "kray verify 1",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 1 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 2,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L6 Sched",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Reactor/Epoll -> Worker Pool Futex & Runqueue Handoff Tax",
      "symptom": "Passing a request from EventLoop to Worker Pool adds hidden multi-ms queueing latency.",
      "command": "kray verify 2",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 2 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 3,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L7 Code",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Pure On-CPU ALU Compute vs Off-CPU Preemption Separation",
      "symptom": "A business method takes 30ms wall-clock time; developers blame slow algorithm.",
      "command": "kray verify 3",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 3 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 4,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L5 Mem/IO",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Kernel-to-User Memory Copy, Page Faults & Block I/O Attribution",
      "symptom": "Large payload read() stalls sporadically without obvious GC or CPU spikes.",
      "command": "kray verify 4",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 4 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 5,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L4 TCP",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Egress Blindness, Per-Request kfree_skb Drop Reason & Retransmits",
      "symptom": "writeAndFlush() / send() returns in 0.1ms, yet client experiences timeouts.",
      "command": "kray verify 5",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 5 --live",
      "live_status": "PASS",
      "live_evidence": "events=10, rc=0"
    },
    {
      "id": 6,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L7 .so",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Stripped Shared Library (.so .dynsym) Zero-Code Blackbox Audit",
      "symptom": "Third-party stripped .so library (no .symtab) causes native crypto/AI inference latency.",
      "command": "kray verify 6",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 6 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 7,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L2-L7 All",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Cloud FinOps ROI Verdict (Scale-Out vs Kernel/Lock Tuning)",
      "symptom": "Team wants to double cloud VM instances, unsure if bottleneck is CPU ALU or lock/socket wait.",
      "command": "kray verify 7",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 7 --live",
      "live_status": "PASS",
      "live_evidence": "events=18, rc=0"
    },
    {
      "id": 8,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L7 Sec",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Security Forensics (External 4-Tuple IP:Port -> Internal Function Offset)",
      "symptom": "Need to prove which remote IP:Port packet triggered a sensitive native library function.",
      "command": "kray verify 8",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 8 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 9,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L5/L7 DB",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Database & Cache (Redis/PostgreSQL/MySQL/Kafka) Wire + Kernel I/O Lab",
      "symptom": "Disambiguate Redis/PostgreSQL wire query latency from kernel page fault & block I/O stalls.",
      "command": "kray verify 9",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 9 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 10,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "CI/CD JSON",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "CI/CD Performance Regression Gate (Pure JSON Stream + Event Cap)",
      "symptom": "Prevent deploying code with hidden kernel page faults or spike regressions into production.",
      "command": "kray verify 10",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 10 --live",
      "live_status": "PASS",
      "live_evidence": "events=5, rc=0"
    },
    {
      "id": 11,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "AIOps L2-7",
      "tier": "live_agent",
      "tier_label": "실커널 Agent 라이브",
      "title": "AIOps / LLM Deterministic Kernel Ground-Truth Slice Diagnosis",
      "symptom": "LLMs hallucinate on text logs; need nanosecond kernel ground-truth slices for remediation.",
      "command": "kray verify 11",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 11 --live",
      "live_status": "PASS",
      "live_evidence": "ai_agent_live_ok, rc=0"
    },
    {
      "id": 12,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4 TCP",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "SYN Backlog / Accept Queue Burst & Connection State Transition",
      "symptom": "Intermittent Connect Timeout under burst load while server CPU appears idle.",
      "command": "kray verify 12",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 12 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 13,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4 TCP",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Ephemeral Port Exhaustion & TIME_WAIT Socket Accumulation",
      "symptom": "Cannot assign requested address (EADDRNOTAVAIL) on rapid short-lived HTTP calls.",
      "command": "kray verify 13",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 13 --live",
      "live_status": "PASS",
      "live_evidence": "events=10, rc=0"
    },
    {
      "id": 14,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4 TCP",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Nagle's Algorithm (TCP_NODELAY Off) vs Delayed ACK 40ms Stall",
      "symptom": "Small REST/gRPC/Redis payloads suffer mysterious 40ms step-function latency spikes.",
      "command": "kray verify 14",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 14 --live",
      "live_status": "PASS",
      "live_evidence": "events=10, rc=0"
    },
    {
      "id": 15,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L3/L4 IP",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Large Payload MTU Mismatch, IP Fragmentation & Silent Drop",
      "symptom": "Small health-check pings succeed 100%, but large JSON/payload queries stall.",
      "command": "kray verify 15",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 15 --live",
      "live_status": "PASS",
      "live_evidence": "events=3, rc=0"
    },
    {
      "id": 16,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L2/L4 NIC",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "SoftIRQ (NET_RX_SOFTIRQ) Saturation & TCP Retransmit Storm",
      "symptom": "Single-core si% spikes causing packet drops and cascading TCP retransmissions.",
      "command": "kray verify 16",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 16 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 17,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4.5 Sock",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Stop-the-World GC / EventLoop Freeze Masking as Network Delay (sk_rcvbuf)",
      "symptom": "Client sees 200ms timeout, but server application log prints 0.8ms handler time.",
      "command": "kray verify 17",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 17 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 18,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4.5 Sock",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Slow Consumer Egress Backpressure (sk_sndbuf Stall on write/sendmsg)",
      "symptom": "Slow client window stalls server worker threads during socket response flush.",
      "command": "kray verify 18",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 18 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 19,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L5 Memory",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Demand-Paging / Minor & Major Page Fault Spike (handle_mm_fault)",
      "symptom": "Newly allocated heap/mmap buffers trigger mid-request kernel page faults.",
      "command": "kray verify 19",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 19 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 20,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L5 Block",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Synchronous Disk Logging (fsync/O_SYNC) & Journal Flush I/O Stall",
      "symptom": "Worker threads freeze for milliseconds when WAL/audit logs flush to disk.",
      "command": "kray verify 20",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 20 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 21,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L5 Copy",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Excessive Kernel-to-Userspace Buffer Copy Tax (skb_copy_datagram_iter)",
      "symptom": "High %sys kernel CPU usage copying socket buffers without zero-copy splice.",
      "command": "kray verify 21",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 21 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 22,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Futex",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Global Mutex / DB Connection Pool Lock Convoy (futex Contention)",
      "symptom": "Throughput collapses under concurrency while total CPU utilization drops.",
      "command": "kray verify 22",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 22 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 23,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Sched",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Kubernetes Container CPU CFS Quota Throttling & Runqueue Delay (runqlat)",
      "symptom": "Woken thread waits in OS runqueue due to container cpu.max CFS throttling.",
      "command": "kray verify 23",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 23 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 24,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Core",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Cross-Core Thread Migration (Core A -> Core B) & L1/L2 Cache Thrashing",
      "symptom": "Unpinned worker threads bounce across vCPUs, invalidating L1/L2 caches.",
      "command": "kray verify 24",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 24 --live",
      "live_status": "PASS",
      "live_evidence": "events=6, rc=0"
    },
    {
      "id": 25,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Pool",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Reactor (epoll Listener) -> Worker Pool Handoff Ring Saturation",
      "symptom": "EventLoop reads socket immediately, but worker pool queue adds queueing delay.",
      "command": "kray verify 25",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 25 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 26,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6/L7 CPU",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "False-Positive 'Slow Function' Caused by Mid-Function OS Preemption",
      "symptom": "Wall-clock profiler blames C++ function, but thread was preempted off-CPU.",
      "command": "kray verify 26",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 26 --live",
      "live_status": "PASS",
      "live_evidence": "events=3, rc=0"
    },
    {
      "id": 27,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 C++",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Pathological Regex Backtracking (ReDoS) / Tight Loop Pure ALU Spike",
      "symptom": "Single request pegs vCPU at 100% inside business logic function.",
      "command": "kray verify 27",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 27 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 28,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 .so",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Stripped Third-Party Crypto/JNI Shared Library (.dynsym) Bottleneck",
      "symptom": "Stripped vendor .so library (no .symtab) stalls inside token verification.",
      "command": "kray verify 28",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 28 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 29,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 Spike",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Microsecond p99.9 Tail Spike Buried in 99.9% Fast Traffic (-m Filter)",
      "symptom": "Normal traffic floods logs while 99Hz sampling profilers miss rare >500us spikes.",
      "command": "kray verify 29",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 29 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 30,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 Guard",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Observer Effect & High-Frequency Scheduler Tracepoint Overload Triage",
      "symptom": "Full-kernel tracing on overloaded node risks extra CPU tax from sched_switch.",
      "command": "kray verify 30",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 30 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 31,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L2-L7 All",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "War-Room Cross-Team Blame Game (Network vs OS Kernel vs App Code)",
      "symptom": "Network, Infra, and App teams blame each other during a mystery outage.",
      "command": "kray verify 31",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 31 --live",
      "live_status": "PASS",
      "live_evidence": "events=18, rc=0"
    },
    {
      "id": 32,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L2 XDP",
      "tier": "live_bpf_selftest",
      "tier_label": "실커널 BPF 셀프테스트 (test_progs)",
      "title": "XDP Generic Ingress Fast-Path Packet Inspection & Latency Baseline",
      "symptom": "Verify sub-microsecond L2 XDP ingress hook attachment on loopback interface.",
      "command": "kray verify 32",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 32 --live",
      "live_status": "PASS",
      "live_evidence": "kernel_selftest=l2, rc=0"
    },
    {
      "id": 33,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L2 Qdisc",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Linux Traffic Control (tc qdisc) Egress Queueing Delay Audit",
      "symptom": "Packets queued in dev_queue_xmit experience egress qdisc contention before NIC DMA.",
      "command": "kray verify 33",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 33 --live",
      "live_status": "PASS",
      "live_evidence": "events=8, rc=0"
    },
    {
      "id": 34,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 IPv4",
      "tier": "live_bpf_selftest",
      "tier_label": "실커널 BPF 셀프테스트 (test_progs)",
      "title": "IPv4 Routing Table Lookup & Netfilter (iptables/nftables) Hook Tax",
      "symptom": "Thousands of kube-proxy iptables rules slow down L3 ip_rcv -> ip_local_deliver.",
      "command": "kray verify 34",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 34 --live",
      "live_status": "PASS",
      "live_evidence": "kernel_selftest=l3, rc=0"
    },
    {
      "id": 35,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 Egress",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "L3 IP Output to L2 NIC Device Transmission Correlation",
      "symptom": "Verify per-request sk_buff pointer tracking from L3 ip_output down to L2 net_dev_xmit.",
      "command": "kray verify 35",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 35 --live",
      "live_status": "PASS",
      "live_evidence": "events=6, rc=0"
    },
    {
      "id": 36,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L4 Selftest",
      "tier": "live_bpf_selftest",
      "tier_label": "실커널 BPF 셀프테스트 (test_progs)",
      "title": "L4 TCP State Machine & kfree_skb Drop Reason Kernel Selftest",
      "symptom": "Verify L4 BPF kprobes/tracepoints attach and track TCP state transitions cleanly.",
      "command": "kray verify 36",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 36 --live",
      "live_status": "PASS",
      "live_evidence": "kernel_selftest=l4, rc=0"
    },
    {
      "id": 37,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 ARP",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "ARP Neighbor Cache Miss & Broadcast Resolution Frame Audit",
      "symptom": "First packet to a peer IP stalls for milliseconds waiting for ARP Who-Has / Is-At reply.",
      "command": "kray verify 37",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 37 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1053B, rc=0"
    },
    {
      "id": 38,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 ICMP",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "ICMP Destination Unreachable / Fragmentation Needed Diagnostic Audit",
      "symptom": "Path MTU blackhole or firewall reject emits ICMP control packets on the wire.",
      "command": "kray verify 38",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 38 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=759B, rc=0"
    },
    {
      "id": 39,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L4 KeepAlive",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "HTTP Connection Close vs Keep-Alive FIN/ACK Teardown Overhead",
      "symptom": "Non-pooled clients trigger full TCP FIN-ACK teardown on every single HTTP request.",
      "command": "kray verify 39",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 39 --live",
      "live_status": "PASS",
      "live_evidence": "events=10, rc=0"
    },
    {
      "id": 40,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L2-L4 Verbose",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Verbose Kernel Hook Attachment & RingBuffer Diagnostic Stream (-v)",
      "symptom": "Operators need detailed hook attachment diagnostics alongside live packet telemetry.",
      "command": "kray verify 40",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 40 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 41,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Selftest",
      "tier": "live_bpf_selftest",
      "tier_label": "실커널 BPF 셀프테스트 (test_progs)",
      "title": "L5 Socket Queue, VFS Syscall, Page Fault & Block I/O Kernel Selftest",
      "symptom": "Verify all 21 BPF programs in progs/tracer_l5_syscall.bpf.c attach and pass verification.",
      "command": "kray verify 41",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 41 --live",
      "live_status": "PASS",
      "live_evidence": "kernel_selftest=l5, rc=0"
    },
    {
      "id": 42,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Read",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Userspace sys_enter_read & tcp_recvmsg Syscall Duration Audit",
      "symptom": "Determine exact time spent inside read()/recvfrom() syscall when draining HTTP request.",
      "command": "kray verify 42",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 42 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 43,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Write",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Userspace sys_enter_write / sys_exit_write Response Flush Audit",
      "symptom": "Measure kernel socket buffer copy cost during HTTP 200 OK JSON response write().",
      "command": "kray verify 43",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 43 --live",
      "live_status": "PASS",
      "live_evidence": "events=6, rc=0"
    },
    {
      "id": 44,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Epoll",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Reactor Epoll Wait Multiplexer Wakeup Latency (tcp_v4_rcv -> tcp_recvmsg)",
      "symptom": "Measure delay between NIC/TCP ingress and epoll thread invoking tcp_recvmsg.",
      "command": "kray verify 44",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 44 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 45,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Iovec",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Scatter-Gather I/O (skb_copy_datagram_iter) Byte Accounting",
      "symptom": "Verify exact payload byte count copied from kernel sk_buff to userspace iovec.",
      "command": "kray verify 45",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 45 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 46,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 JSON",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Pure JSON Telemetry Streaming of L5 Socket & Memory Events (-L 5 -j)",
      "symptom": "Export structured L5 socket dwell and syscall telemetry to Elasticsearch/ClickHouse.",
      "command": "kray verify 46",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 46 --live",
      "live_status": "PASS",
      "live_evidence": "events=3, rc=0"
    },
    {
      "id": 47,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Spike",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Filtering Sub-Microsecond Noise on L5 Socket Queue (-L 5 -m 5)",
      "symptom": "Suppress fast syscall noise and only display L5 events taking >= 5 microseconds.",
      "command": "kray verify 47",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 47 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 48,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 IPC",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "Linux AF_UNIX Local Domain Socket IPC Frame & Syscall Dissection",
      "symptom": "Inspect local sidecar/Envoy/Docker daemon communication over AF_UNIX sockets.",
      "command": "kray verify 48",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 48 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=952B, rc=0"
    },
    {
      "id": 49,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Storage",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Storage Query Endpoint (/compute?input=storage_io_sync) Kernel Trace",
      "symptom": "Trace storage query handler path from socket read through L7 storage function.",
      "command": "kray verify 49",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 49 --live",
      "live_status": "PASS",
      "live_evidence": "events=22, rc=0"
    },
    {
      "id": 50,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Verdict",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "L5 Socket Bottleneck Verdict Isolation Test",
      "symptom": "Generate an automated bottleneck summary focused exclusively on Layer 5.",
      "command": "kray verify 50",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 50 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 51,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L6 Selftest",
      "tier": "live_bpf_selftest",
      "tier_label": "실커널 BPF 셀프테스트 (test_progs)",
      "title": "L6 Scheduler Runqueue, Futex & 64-Slot Handoff Ring Kernel Selftest",
      "symptom": "Verify all L6 scheduler and futex tracepoints attach and pass in-kernel selftest.",
      "command": "kray verify 51",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 51 --live",
      "live_status": "PASS",
      "live_evidence": "kernel_selftest=l6, rc=0"
    },
    {
      "id": 52,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 Selftest",
      "tier": "live_bpf_selftest",
      "tier_label": "실커널 BPF 셀프테스트 (test_progs)",
      "title": "L7 Userspace Uprobe/Uretprobe & 16-Slot Shadow Stack Kernel Selftest",
      "symptom": "Verify L7 Uprobe/Uretprobe skeleton loading and rate-limiter map integrity.",
      "command": "kray verify 52",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 52 --live",
      "live_status": "PASS",
      "live_evidence": "kernel_selftest=l7, rc=0"
    },
    {
      "id": 53,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L2-7 Selftest",
      "tier": "live_bpf_selftest",
      "tier_label": "실커널 BPF 셀프테스트 (test_progs)",
      "title": "Full 48-Attached-Hook (54 BPF Programs) 7-Layer Kernel eBPF Skeleton Integration Selftest",
      "symptom": "Verify simultaneous attachment and detachment of all 48 statically attached kernel hooks (+ dynamic XDP/Uprobe, 54 BPF programs total) across L2-L7.",
      "command": "kray verify 53",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 53 --live",
      "live_status": "PASS",
      "live_evidence": "kernel_selftest=all, rc=0"
    },
    {
      "id": 54,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 Offset",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Direct Hex Offset (-o 0x3200) Uprobe Attachment to C++ Binary",
      "symptom": "Attach Uprobe using explicit hexadecimal file offset when pre-calculated by readelf.",
      "command": "kray verify 54",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 54 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 55,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 .so Offset",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Direct Hex Offset (-o 0x6e4) Uprobe Attachment to Stripped .so",
      "symptom": "Attach Uprobe to stripped libcrypto_mock.so via explicit .dynsym offset 0x6e4.",
      "command": "kray verify 55",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 55 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 56,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 JSON",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Pure JSON Streaming of L7 Stripped .so Function Latency (-L 7 -j)",
      "symptom": "Export nanosecond Uprobe entry/exit telemetry as JSON Lines for automated profiling.",
      "command": "kray verify 56",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 56 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 57,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L6 JSON",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Pure JSON Streaming of L6 Scheduler & Futex Events (-L 6 -j)",
      "symptom": "Stream OS scheduler wakeup, switch, and futex telemetry as machine-parsable JSON.",
      "command": "kray verify 57",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 57 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 58,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 Crypto",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Token Authentication Spike Filter (-b ./libcrypto_mock.so -m 400)",
      "symptom": "Capture only crypto token verification calls exceeding 400 microseconds.",
      "command": "kray verify 58",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 58 --live",
      "live_status": "PASS",
      "live_evidence": "events=1, rc=0"
    },
    {
      "id": 59,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "Always-On",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Always-On In-Kernel 7-Layer log2 Histogram & Tail Exemplar Backfill",
      "symptom": "Aggregate 7-layer latency distributions in-kernel with zero normal-path RingBuf traffic and emit full ingress backfill only on tail spikes.",
      "command": "kray verify 59",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 59 --live",
      "live_status": "PASS",
      "live_evidence": "events=245, rc=0"
    },
    {
      "id": 60,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L6/L7 Chain",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "End-to-End Correlation from L2 Ingress to L7 Stripped Crypto .so",
      "symptom": "Trace a single HTTP request from L2 packet arrival into stripped libcrypto_mock.so.",
      "command": "kray verify 60",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 60 --live",
      "live_status": "PASS",
      "live_evidence": "events=12, rc=0"
    },
    {
      "id": 61,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 HTTP/1.1",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "HTTP/1.1 Request Wire Header & Hex Payload Dissection",
      "symptom": "Inspect raw HTTP/1.1 GET method, URI, Host header, and CRLF frame layout.",
      "command": "kray verify 61",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 61 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1279B, rc=0"
    },
    {
      "id": 62,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 HTTP/2",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "HTTP/2 Binary Frame & Multiplexed Stream ID Dissection",
      "symptom": "Inspect HTTP/2 9-byte frame header (Length, Type, Flags, 31-bit Stream Identifier).",
      "command": "kray verify 62",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 62 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1457B, rc=0"
    },
    {
      "id": 63,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 gRPC",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "gRPC over HTTP/2 Length-Prefixed Protobuf Message Dissection",
      "symptom": "Audit gRPC Compressed-Flag (1B), Message-Length (4B), and Protobuf wire tags.",
      "command": "kray verify 63",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 63 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1457B, rc=0"
    },
    {
      "id": 64,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Redis",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "Redis RESP2/RESP3 In-Memory Cache Command Frame Dissection",
      "symptom": "Inspect Redis array (*3\\r\\n$3\\r\\nSET...) wire command structure and byte offsets.",
      "command": "kray verify 64",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 64 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=703B, rc=0"
    },
    {
      "id": 65,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Postgres",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "PostgreSQL v3.0 Frontend/Backend Simple Query ('Q') Wire Dissection",
      "symptom": "Inspect PostgreSQL 1-byte tag ('Q'), 4-byte Int32 length, and SQL string payload.",
      "command": "kray verify 65",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 65 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=648B, rc=0"
    },
    {
      "id": 66,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 MySQL",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "MySQL Client/Server Protocol COM_QUERY (0x03) Packet Dissection",
      "symptom": "Inspect MySQL 3-byte payload length, 1-byte sequence ID, and command byte (0x03).",
      "command": "kray verify 66",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 66 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=790B, rc=0"
    },
    {
      "id": 67,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Kafka",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "Apache Kafka Produce/Fetch RPC Request Header Wire Dissection",
      "symptom": "Inspect Kafka ApiKey, ApiVersion, CorrelationId, and ClientId wire fields.",
      "command": "kray verify 67",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 67 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=720B, rc=0"
    },
    {
      "id": 68,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 DNS",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "DNS Query/Response Transaction ID, Flags & Question Section Audit",
      "symptom": "Diagnose Kubernetes CoreDNS lookup latency by inspecting raw 12-byte DNS header.",
      "command": "kray verify 68",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 68 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=987B, rc=0"
    },
    {
      "id": 69,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Memcached",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "Memcached Binary/ASCII Key-Value Cache Protocol Dissection",
      "symptom": "Inspect Memcached request magic byte (0x80), opcode, key length, and CAS field.",
      "command": "kray verify 69",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 69 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1062B, rc=0"
    },
    {
      "id": 70,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L6 TLS 1.3",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "TLS 1.3 Record Layer & ClientHello Handshake Wire Dissection",
      "symptom": "Inspect TLS ContentType (0x16), Legacy Version (0x0303), and SNI extension.",
      "command": "kray verify 70",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 70 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1593B, rc=0"
    },
    {
      "id": 71,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.3",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "IEEE 802.3 Standard Ethernet II Frame Bit-by-Bit Dissection",
      "symptom": "Audit Destination MAC (48b), Source MAC (48b), and EtherType (16b) bit layout.",
      "command": "kray verify 71",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 71 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1080B, rc=0"
    },
    {
      "id": 72,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.1Q",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "IEEE 802.1Q VLAN Tagged Ethernet Frame (TPID 0x8100, PCP, DEI, VID)",
      "symptom": "Verify VLAN ID (12-bit VID) and QoS Priority Code Point (3-bit PCP) on trunk port.",
      "command": "kray verify 72",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 72 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=801B, rc=0"
    },
    {
      "id": 73,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.1ad",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "IEEE 802.1ad QinQ Double-VLAN (S-TAG 0x88A8 + C-TAG 0x8100) Audit",
      "symptom": "Inspect carrier/cloud provider outer S-VLAN tag and customer inner C-VLAN tag.",
      "command": "kray verify 73",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 73 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=871B, rc=0"
    },
    {
      "id": 74,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.11",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "IEEE 802.11 Wi-Fi Wireless MAC Header (4-Address WDS & QoS Control)",
      "symptom": "Inspect 802.11 Frame Control (16b), Duration/ID, Addr1-4 MACs, and Sequence Control.",
      "command": "kray verify 74",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 74 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1378B, rc=0"
    },
    {
      "id": 75,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L2-L7 Stack",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "Full 7-Layer Encapsulation Walkthrough (L2 Ethernet -> L3 IP -> L4 TCP -> L7 HTTP)",
      "symptom": "Visualize how a single packet's bytes are sliced across L2, L3, L4, and L7 headers.",
      "command": "kray verify 75",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 75 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1643B, rc=0"
    },
    {
      "id": 76,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L3 IPv4 Bit",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "IPv4 20-Byte Header Bit Audit (Version, IHL, DSCP, ECN, DF/MF Flags, TTL)",
      "symptom": "Inspect IPv4 Don't Fragment (DF) bit and Differentiated Services (DSCP) QoS bits.",
      "command": "kray verify 76",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 76 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1052B, rc=0"
    },
    {
      "id": 77,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L3 IPv6 Bit",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "IPv6 40-Byte Header Bit Audit (Traffic Class, 20-Bit Flow Label, Next Header)",
      "symptom": "Inspect IPv6 128-bit source/destination addresses and Flow Label routing hash.",
      "command": "kray verify 77",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 77 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1176B, rc=0"
    },
    {
      "id": 78,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L4 TCP Bit",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "TCP 20-Byte Header & Control Flags (CWR, ECE, URG, ACK, PSH, RST, SYN, FIN)",
      "symptom": "Audit TCP Sequence/Ack numbers, Data Offset, Window Size, and 8 control flag bits.",
      "command": "kray verify 78",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 78 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=1148B, rc=0"
    },
    {
      "id": 79,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L4 UDP Bit",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "UDP 8-Byte Low-Overhead Datagram Header Bit Audit",
      "symptom": "Inspect UDP Source Port, Destination Port, Length, and Checksum fields.",
      "command": "kray verify 79",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 79 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=932B, rc=0"
    },
    {
      "id": 80,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L2-L7 Catalog",
      "tier": "offline_proto",
      "tier_label": "오프라인 와이어 해부",
      "title": "Complete 22-Protocol Wire Dissector Matrix Verification",
      "symptom": "Verify all 22 L2-L7 protocol schemas and bit dissectors registered in kray.",
      "command": "kray verify 80",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 80 --live",
      "live_status": "PASS",
      "live_evidence": "dissected=4675B, rc=0"
    },
    {
      "id": 81,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Sec SQLi",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "SQL Injection Probe (?input=select_sleep_probe) to Storage Function Trace",
      "symptom": "Track a suspicious SQL-like query parameter from TCP socket into execute_storage_query.",
      "command": "kray verify 81",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 81 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 82,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Sec Token",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Forged Auth Token Probe (?input=forged_jwt_token) into Stripped Crypto .so",
      "symptom": "Prove that a malformed token payload reached verify_request_token inside libcrypto_mock.so.",
      "command": "kray verify 82",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 82 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 83,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -c 1",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Single-Shot Surgical Capture (-c 1) with Immediate Auto-Detach",
      "symptom": "Capture exactly 1 matching kernel event on a live production server and detach in <1ms.",
      "command": "kray verify 83",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 83 --live",
      "live_status": "PASS",
      "live_evidence": "events=1, rc=0"
    },
    {
      "id": 84,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -d 1",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "1-Second Time-Boxed Emergency Production Sampling Window (-d 1)",
      "symptom": "Guarantee tracer_daemon detaches all kprobes/uprobes after exactly 1 second.",
      "command": "kray verify 84",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 84 --live",
      "live_status": "PASS",
      "live_evidence": "events=56, rc=0"
    },
    {
      "id": 85,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -m 100",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "100-Microsecond Spike Threshold Filter (-m 100) on Full Stack",
      "symptom": "Filter out sub-100us L2/L3/L4 fast events so only slow L6/L7 stages appear.",
      "command": "kray verify 85",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 85 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 86,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -m 800",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "800-Microsecond Extreme Outlier Filter (-m 800) on Native Code",
      "symptom": "Isolate only the heaviest L7 native execution spikes exceeding 800us.",
      "command": "kray verify 86",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 86 --live",
      "live_status": "PASS",
      "live_evidence": "events=1, rc=0"
    },
    {
      "id": 87,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "FinOps L2",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "FinOps Network Interface Tax Assessment (-L 2 Verdict)",
      "symptom": "Prove L2 NIC driver processing takes <50us so upgrading NIC bandwidth is unnecessary.",
      "command": "kray verify 87",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 87 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 88,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "FinOps L3",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "FinOps IP Routing & Firewall Tax Assessment (-L 3 Verdict)",
      "symptom": "Quantify L3 IP routing latency in microseconds via automated exit summary.",
      "command": "kray verify 88",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 88 --live",
      "live_status": "PASS",
      "live_evidence": "events=4, rc=0"
    },
    {
      "id": 89,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "FinOps L6",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "FinOps Thread Pool & Lock Contention Tax Assessment (-L 6 Verdict)",
      "symptom": "Quantify OS scheduling and futex overhead before buying larger multi-core VMs.",
      "command": "kray verify 89",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 89 --live",
      "live_status": "PASS",
      "live_evidence": "events=2, rc=0"
    },
    {
      "id": 90,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "VM Status",
      "tier": "live_host_checks",
      "tier_label": "실커널 호스트·실증 점검",
      "title": "Target VM Pre-Flight Kernel BTF, Clang/LLVM & bpftool Readiness Audit",
      "symptom": "Verify target VM kernel release, /sys/kernel/btf/vmlinux, /sys/fs/bpf, BPF JIT, Clang, bpftool, and Cgroups v2 before triage.",
      "command": "kray verify 90",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 90 --live",
      "live_status": "PASS",
      "live_evidence": "empirical_action=status, rc=0"
    },
    {
      "id": 91,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Chaos Drop",
      "tier": "live_agent",
      "tier_label": "실커널 Agent 라이브",
      "title": "Chaos Engineering: Synthetic RingBuf Drop Counter (--simulate-drops 5) + Live Telemetry Diagnosis",
      "symptom": "Stress-test the diagnostic drop-accounting verdict path by injecting --simulate-drops 5 atop live kernel telemetry.",
      "command": "kray verify 91",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 91 --live",
      "live_status": "PASS",
      "live_evidence": "ai_agent_live_ok, rc=0"
    },
    {
      "id": 92,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "AIOps Diff",
      "tier": "live_agent",
      "tier_label": "실커널 Agent 라이브",
      "title": "Before vs After Live Kernel Differential Comparison (--mode live --compare)",
      "symptom": "Compare live futex-contended baseline telemetry against live fast-path telemetry to prove latency reduction.",
      "command": "kray verify 92",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 92 --live",
      "live_status": "PASS",
      "live_evidence": "ai_agent_live_ok, rc=0"
    },
    {
      "id": 93,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Port Scan",
      "tier": "live_host_checks",
      "tier_label": "실커널 호스트·실증 점검",
      "title": "Live Kernel Listening Socket Discovery (--discover-ports)",
      "symptom": "Automatically discover active TCP listening ports before attaching eBPF probes.",
      "command": "kray verify 93",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 93 --live",
      "live_status": "PASS",
      "live_evidence": "port_scan_ok, rc=0"
    },
    {
      "id": 94,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "L4 Filter",
      "tier": "live_agent",
      "tier_label": "실커널 Agent 라이브",
      "title": "Agent Layer-Scoped TCP Transport Analysis (--net-layer l4 --proto tcp)",
      "symptom": "Run kray agent scoped specifically to L4 TCP transport events.",
      "command": "kray verify 94",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 94 --live",
      "live_status": "PASS",
      "live_evidence": "ai_agent_live_ok, rc=0"
    },
    {
      "id": 95,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "L7 Filter",
      "tier": "live_agent",
      "tier_label": "실커널 Agent 라이브",
      "title": "Agent Layer-Scoped L7 Compute ALU Analysis (--net-layer l7)",
      "symptom": "Run kray agent scoped to L7 userspace compute and off-CPU preemption.",
      "command": "kray verify 95",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 95 --live",
      "live_status": "PASS",
      "live_evidence": "ai_agent_live_ok, rc=0"
    },
    {
      "id": 96,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "ARM64 Barrier",
      "tier": "live_host_checks",
      "tier_label": "실커널 호스트·실증 점검",
      "title": "Empirical Proof: ARM64 Weak Memory Ordering Defense (dmb ishld) & BTF Maps",
      "symptom": "Verify ARM64 hardware barrier instructions and defensive BPF maps on Rocky Linux 9.8.",
      "command": "kray verify 96",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 96 --live",
      "live_status": "PASS",
      "live_evidence": "empirical_action=claims, rc=0"
    },
    {
      "id": 97,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "ELF Audit",
      "tier": "live_host_checks",
      "tier_label": "실커널 호스트·실증 점검",
      "title": "Empirical Proof: ELF .symtab & .dynsym Symbol Resolution & EX_DATAERR Guard",
      "symptom": "Verify libelf auto-resolution of C++ mangled and stripped .so symbols on Target VM.",
      "command": "kray verify 97",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 97 --live",
      "live_status": "PASS",
      "live_evidence": "empirical_action=test-symbol-resolve, rc=0"
    },
    {
      "id": 98,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Hook Guard",
      "tier": "live_host_checks",
      "tier_label": "실커널 호스트·실증 점검",
      "title": "Empirical Proof: Selective Layer Hook Isolation (-L 4 bypasses 6 L6 Sched/Futex hooks out of 48 attached / 54 BPF programs)",
      "symptom": "Verify that -L 4 skips attaching the 6 high-frequency L6 scheduler/futex hooks.",
      "command": "kray verify 98",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 98 --live",
      "live_status": "PASS",
      "live_evidence": "empirical_action=test-selective-layer, rc=0"
    },
    {
      "id": 99,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Verdict Cap",
      "tier": "live_host_checks",
      "tier_label": "실커널 호스트·실증 점검",
      "title": "Empirical Proof: Exact Event Cap (-c 3) & Post-Capture Bottleneck Verdict",
      "symptom": "Verify that -c 3 emits exactly 3 stdout lines and prints the [VERDICT] summary on stderr.",
      "command": "kray verify 99",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 99 --live",
      "live_status": "PASS",
      "live_evidence": "empirical_action=test-verdict-and-max-events, rc=0"
    },
    {
      "id": 100,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Full Cert",
      "tier": "live_ebpf_trace",
      "tier_label": "실커널 eBPF 추적 (mock_server)",
      "title": "Master 7-Layer Wire-to-Code End-to-End Production Certification Trace",
      "symptom": "Final end-to-end verification across L2 XDP/TC, L3 IP, L4 TCP, L5 Socket/Mem, L6 Sched, and L7 Uprobe.",
      "command": "kray verify 100",
      "live_command": "kray --host ebpf-wire-to-code-tracer verify 100 --live",
      "live_status": "PASS",
      "live_evidence": "events=18, rc=0"
    }
  ],
  "learning_docs": [
    {
      "id": "01_theory_ebpf_and_phantom_latency",
      "order": 1,
      "part": "theory",
      "part_label": "Stage 1 · 이론",
      "title": "[이론 01] 패킷 한 장의 일생으로 보는 유령 지연과 219개 파일 전체 지도",
      "summary": "학습 단계: Stage 1 · 이론 (1/3장 · 전체 1/9장) · 반증 기반 코드베이스 해부 (Falsification-Driven Program Comprehension) — 이미 안다고 가정한 동작도 가설로 두고 원본 코드·검증기·1줄 의도적 파괴 실험으로 직접 반증하며, 패킷 물리 흐름 순서대로 유령 지연의 원인, 저장소 219개 파일의 실제 뼈대, Modern C17 모듈화 원칙, 적용 한계를 정리합니다.",
      "headings": [
        "1. 패킷의 도착과 애플리케이션 시계의 어긋남",
        "2. 패킷 흐름대로 따라가는 8구간 계측 여정",
        "3. 219개 실행·테스트 파일의 5개 계층 지도",
        "4. 확장 버클리 패킷 필터 검증기와 이원화 구조",
        "5. 4대 적용 한계",
        "6. 패킷 흐름 기준 코드베이스 해부 9장 순서와 3개 완주 목표"
      ],
      "path": "docs/learning/01_theory_ebpf_and_phantom_latency.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/01_theory_ebpf_and_phantom_latency.md",
      "markdown": "# [이론 01] 패킷 한 장의 일생으로 보는 유령 지연과 219개 파일 전체 지도\n\n> 학습 단계: Stage 1 · 이론 (1/3장 · 전체 1/9장) · 반증 기반 코드베이스 해부 (Falsification-Driven Program Comprehension) — 이미 안다고 가정한 동작도 가설로 두고 원본 코드·검증기·1줄 의도적 파괴 실험으로 직접 반증하며, 패킷 물리 흐름 순서대로 유령 지연의 원인, 저장소 219개 파일의 실제 뼈대, Modern C17 모듈화 원칙, 적용 한계를 정리합니다.\n\n**이전 장**: [문서 허브 (`docs/README.md`)](../README.md) · **다음 장**: [[이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격](02_theory_l2_to_l7_and_64b_abi.md)\n\n---\n\n## 1. 패킷의 도착과 애플리케이션 시계의 어긋남\n\n웹 서버 로그와 상용 애플리케이션 성능 모니터링 도구는 서버 스레드가 `read()`나 `recvmsg()`로 커널 소켓 버퍼에서 바이트를 꺼낸 뒤 `write()`나 `send()`를 반환할 때까지의 시간만 기록합니다. 그러나 클라이언트가 체감하는 지연은 패킷이 네트워크 카드에 닿는 순간부터 시작되며, 그사이 리눅스 커널 안의 방화벽 검사, 재전송, 소켓 수신 버퍼 방치, 스레드 락 경합, 페이지 폴트, 송신 큐 역압은 애플리케이션 시계에 잡히지 않습니다. 이렇게 클라이언트 지연과 서버 로그 사이에 벌어지는 보이지 않는 구간을 유령 지연이라 부르며, 이 저장소는 패킷이 지나가는 커널 물리 경로 전체에 동일한 64비트 요청 번호(`req_id`)를 붙여 나노초 단위로 구간별 원인을 분리합니다.\n\n---\n\n## 2. 패킷 흐름대로 따라가는 8구간 계측 여정\n\n이 교안은 코드를 알파벳이나 디렉터리 순으로 흩어 보지 않고 패킷 한 장이 실제로 통과하는 물리 경로 순서대로 학습하도록 구성했습니다. 패킷은 먼저 네트워크 카드 수신 입구(`L2`)에서 최초 요청 번호를 부여받고, 네트워크 계층(`L3`)과 전송 계층(`L4`)을 거쳐 커널 소켓 수신 버퍼(`L4.5`)에서 서버 스레드를 기다립니다. 이어 서버 스레드가 시스템 콜(`L5`)로 데이터를 꺼낸 뒤 스케줄러와 락(`L6`)을 거쳐 애플리케이션 함수(`L7`)를 실행하고, 응답 패킷이 송신 경로(`Egress`)로 빠져나간 다음 링버퍼를 통해 사용자 공간 C 데몬과 Python 제어 평면 화면까지 전달되는 일직선 흐름을 매 장에서 그대로 따라갑니다.\n\n```text\n[입구] L2 NIC/XDP -> L3 IP -> L4 TCP/UDP -> L4.5 소켓 체류 -> L5 시스콜/메모리/디스크\n  -> L6 락/스케줄러/워커 인계 -> L7 앱/Uprobe -> [출구] Egress 송신 완료\n  -> 링버퍼(64B 이벤트 · 200B 패킷) -> glibc C 데몬 -> Python 제어 평면·디스플레이\n```\n\n---\n\n## 3. 219개 실행·테스트 파일의 5개 계층 지도\n\n저장소를 처음 열면 규모가 커 보이지만, 실제 의존성 역추적·복원 대상인 실행·빌드·테스트·웹·녹화·지속적 통합 파일은 총 `219`개(`76,930`줄)이며 핵심 커널·데몬 계측 원리는 모두 `400`줄 이하로 잘게 나눈 `59`개 Modern C17 파일(`12,136`줄 · 전체의 `15.8%`)에 모여 있습니다. 아래 표처럼 커널 계측 평면(`progs/`), 사용자 공간 GNU C Library (`glibc`) 멀티 번역 단위 데몬(`daemon/`), 무의존 Python 제어 평면(`kray/`와 `bin/kray`), 그리고 검증·도구 계층으로 경계를 나누고 3개 목표(`1차 목표 -> 2차 목표 -> 3차 목표`)로 끊어 가야 지치지 않고 완주할 수 있습니다.\n\n| 계층 | 경로 | 실제 규모 | 핵심 역할 | 목표 · 학습 순서 |\n| :--- | :--- | :---: | :--- | :---: |\n| **1. 커널 계측 평면** | [`progs/`](../../progs/) | 29 C17 파일 · 6,487줄 (최대 379줄, + `progs/Makefile` 66줄) | 리눅스 커널 `54`개 훅 · `28`개 맵 (이중 링버퍼 `events`+`pkt_events` · `M:N` · 꼬리 스택), 전방 선언 탑다운 | **1차 목표 핵심 뼈대 (7장)** |\n| **2. 사용자 공간 C 데몬** | [`daemon/`](../../daemon/) | 30 C17 파일 (11 `.h` + 19 `.c`) · 5,649줄 (최대 386줄) | 명시적 `kray_daemon_ctx`, 16슬롯 LRU perf-map, `ring_buffer__add` 이중 링버퍼, `glibc 2.34+` 실행 파일 | **1차 목표 핵심 뼈대 (8장)** |\n| **3. Python 제어 평면** | [`kray/`](../../kray/) · [`bin/kray`](../../bin/kray) | 97파일 · 27,323줄 | 외부 패키지 `0`개 CLI, 원격 SSH, 30종 해부기, `perf_map`, `DRAFT-4` `snapshot` | **2차 목표 제어 평면 (9장)** |\n| **4. 빌드·테스트·도구·웹** | [`tests/`](../../tests/), [`scripts/`](../../scripts/), [`playground/`](../../playground/) 외 | 62파일 · 37,405줄 | 네이티브 하네스 5개, Python 테스트 16개, 스크립트 11개, 플레이그라운드·웹·녹화·지속적 통합 | **1차 하네스 + 2·3차 목표 (8~9장)** |\n| **5. 근거·문서 허브** | [`references/`](../../references/), [`docs/`](../../docs/), [`ref/`](../../ref/) | 근거·해부서 | 과대포장·트레이드오프·미검증 감사, 결함 추적, `glibc` 전환 결정, 219파일 의존성 역추적 해부도, 116건 원전 | **상시 참고** |\n\n---\n\n## 4. 확장 버클리 패킷 필터 검증기와 이원화 구조\n\n리눅스 커널 소스를 직접 고치지 않고 Extended Berkeley Packet Filter (확장 버클리 패킷 필터)를 사용하는 이유는 적재 시점에 커널 검증기가 모든 실행 경로를 정적으로 검사해 무한 루프, 널 포인터 역참조, 범위 밖 패킷 접근, `512`바이트 스택 초과를 원천 차단하기 때문입니다. 본 프로그램은 `clang -target bpf`로 컴파일한 커널 오브젝트를 `GNU C Library (glibc 2.34+)` 기반 C 데몬(`kray-daemon`)이 적재해 고속 링버퍼를 소비하는 데이터 평면과, 외부 패키지 없이 `Python 3.9+` 표준 라이브러리만으로 원격 SSH 스트리밍·프로토콜 해부·진단을 담당하는 제어 평면으로 역할을 분리했습니다.\n\n---\n\n## 5. 4대 적용 한계\n\n도구를 학습하기 전에 현재 버전이 할 수 없는 영역과 실측 대가를 먼저 짚고 넘어가야 수치와 결과를 정확히 해석할 수 있습니다([`references/01_claim_and_metric_audit.md`](../../references/01_claim_and_metric_audit.md)). 첫째, `ADR-02 Phase 1`으로 `M:N` 런타임의 `L2–L5` 소켓 교차 오염을 차단하고 `MULTIPLEXED_TID` 표기와 꼬리 사용자 스택을 구현했으나, 비소켓 훅 정밀 귀속(`Phase 2`), 프레임 포인터 없는 언와인딩(`Phase 3`), Go/Tokio, `HTTP/2` 단일 소켓 다중 스트림과 실시간 `TLS` 복호화는 보류입니다. 둘째, `Step 0` CO-RE 가드(`C-01..C-05`)는 반영했으나 로컬 실커널 검증은 Rocky Linux 9.8 단일 가상 머신 기준이며, 셋째, 전 훅 상시 부착 시 `p99.9` 지연 오버헤드가 커지므로 실전에서는 `-L` 격리와 `--always-on` 모드가 필수입니다.\n\n---\n\n## 6. 패킷 흐름 기준 코드베이스 해부 9장 순서와 3개 완주 목표\n\n전체 교안은 Stage 1 이론(`01`~`03`장)과 Stage 2 사용하기(`04`~`06`장)로 개념과 실측 출력을 먼저 익힌 뒤, Stage 3 제작하기(`07`~`09`장)에서 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md) 체크리스트를 따라 `219`개 전체를 작성합니다. 특히 Stage 3는 `1차 목표 핵심 뼈대`(커널 `progs/` 29 + 데몬 `daemon/` 30 + 네이티브 하네스 5 + 빌드 2 = `66`파일)로 실커널 추적과 `test_progs 7/7`을 먼저 마친 뒤, `2차 목표 제어 평면·검증`, `3차 목표 확장·웹·배포` 순서로 확장하도록 설계했습니다.\n\n- **1장 자가 점검 질문**: (1) 서버 앱 로그의 `2 ms`와 클라이언트 체감 `100 ms` 사이에 숨는 커널 구간 4곳은 어디인가? (2) 전체 `219`개 파일 중 실제 커널·데몬 핵심 비중은 몇 파일인가? (3) 현행 코드에서 `M:N` 1단계가 해결한 범위와 2단계로 보류한 범위의 경계는 무엇인가?\n\n다음 [[이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격](02_theory_l2_to_l7_and_64b_abi.md)에서는 패킷 한 장이 `L2`에서 `Egress`까지 이동하며 어떻게 `req_id`를 넘기고 64바이트·200바이트 레코드를 채우는지 살펴봅니다."
    },
    {
      "id": "02_theory_l2_to_l7_and_64b_abi",
      "order": 2,
      "part": "theory",
      "part_label": "Stage 1 · 이론",
      "title": "[이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격",
      "summary": "학습 단계: Stage 1 · 이론 (2/3장 · 전체 2/9장) — 패킷 한 장이 네트워크 카드 수신(L2)부터 커널 스택(L3~L6), 사용자 공간(L7), 송신(Egress)까지 통과할 때 6개 모듈(54개 훅)과 28개 맵(이중 링버퍼 events + pkt_events 포함)이 어떻게 문맥을 인계하고 64바이트 이벤트와 200바이트 패킷 샘플·비동기 메타를 기록하는지 정리합니다.",
      "headings": [
        "1. 1단계 — 네트워크 카드(L2) 수신과 요청 번호 최초 발급",
        "2. 2단계 — 네트워크(L3)와 전송(L4) 구간의 소프트웨어 인터럽트 추적",
        "3. 3단계 — 소켓 수신 경계(L4.5)와 시스템 콜·메모리·디스크(L5) 전환",
        "4. 4단계 — 락·스케줄러·워커 인계(L6)와 함수 그림자 스택(L7)",
        "5. 5단계 — 응답 송신(Egress) 완결과 L7 앱 처리 구간 분리 판정",
        "6. 64바이트 이벤트와 200바이트 패킷 샘플 이중 링버퍼 정본 규격",
        "7. 단일 요청 번호 추적의 3가지 예외와 한계"
      ],
      "path": "docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "markdown": "# [이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격\n\n> 학습 단계: Stage 1 · 이론 (2/3장 · 전체 2/9장) — 패킷 한 장이 네트워크 카드 수신(L2)부터 커널 스택(L3~L6), 사용자 공간(L7), 송신(Egress)까지 통과할 때 6개 모듈(54개 훅)과 28개 맵(이중 링버퍼 events + pkt_events 포함)이 어떻게 문맥을 인계하고 64바이트 이벤트와 200바이트 패킷 샘플·비동기 메타를 기록하는지 정리합니다.\n\n**이전 장**: [[이론 01] 패킷 한 장의 일생으로 보는 유령 지연과 219개 파일 전체 지도](01_theory_ebpf_and_phantom_latency.md) · **다음 장**: [[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)\n\n---\n\n## 1. 1단계 — 네트워크 카드(L2) 수신과 요청 번호 최초 발급\n\n패킷이 네트워크 인터페이스 카드에 도착하면 가장 먼저 [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c)의 Express Data Path (고속 패킷 처리 경로, `xdp_ingress_filter`) 또는 `netif_receive_skb` 훅이 실행됩니다. 이 단계는 소프트웨어 인터럽트(`SoftIRQ`) 문맥이므로 어느 서버 프로세스가 이 패킷을 읽을지 알 수 없고, 오직 패킷 헤더의 출발지·목적지 주소와 포트, 프로토콜, 주소 체계를 묶은 16바이트 `flow_key_t`만이 유일한 식별자입니다. 훅은 이더넷과 최대 2단 가상 근거리 통신망(`VLAN`) 태그를 경계 검증하며 벗겨낸 뒤 페이로드가 있는 요청 패킷에 64비트 `req_id`를 최초 발급하고, 수신 시각(`xdp_ts`)을 `ingress_flow_map`에 저장합니다.\n\n```text\n[SoftIRQ 수신 L2~L4]  flow_key_t(4-튜플) -> ingress_flow_map (req_id 발급, xdp_ts/ip_rcv_ts/tcp_rcv_ts)\n         │\n[프로세스 경계 L4.5]  tcp_recvmsg() -> dwell_ns = now - tcp_rcv_ts\n         ├──> active_ctx_map[tid]    (현재 스레드 문맥 + 16단계 Uprobe 그림자 스택)\n         └──> sock_req_map[(u64)sk]  (소켓 포인터 -> req_id, 60초 TTL · tid_inflight_map 동시성 추적)\n         │\n[워커 풀 인계 L6]     futex / sched_waking -> pending_handoff_map[tgid] (64슬롯 FIFO 링)\n         └──> 워커 스레드 active_ctx_map[worker_tid]로 req_id 인계\n         │\n[송신 완결 Egress]    tcp_sendmsg() -> egress_flow_map[4-튜플] -> ip_output() -> skb_egress_map[skb] -> net_dev_xmit()\n```\n\n---\n\n## 2. 2단계 — 네트워크(L3)와 전송(L4) 구간의 소프트웨어 인터럽트 추적\n\n`L2`를 통과한 패킷이 커널 네트워크 스택으로 올라오면 [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c)의 `ip_rcv`·`ipv6_rcv`와 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c)의 `tcp_v4_rcv`·`tcp_v6_rcv`·`udp_rcv`가 같은 `flow_key_t`로 `ingress_flow_map`을 조회해 `L2->L3` 라우팅·넷필터 지연과 `L3->L4` 전송 계층 진입 시각(`tcp_rcv_ts`)을 순서대로 누적합니다. 동시에 `L4` 모듈은 TCP 연결 상태 전이(`inet_sock_set_state`), 재전송(`tcp_retransmit_skb`), 커널 패킷 폐기(`kfree_skb`)까지 추적해 네트워크 손실과 이상 징후를 동일 `req_id`에 귀속시킵니다.\n\n| 모듈 파일 | 훅 수 | 핵심 부착 지점 | 패킷 흐름상 담당 구간 |\n| :--- | :-: | :--- | :--- |\n| [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | 4 | `xdp`, `netif_receive_skb`, `net_dev_queue`, `net_dev_xmit` | L2 수신 입구, VLAN 언래핑, Egress 물리 송신 완료 |\n| [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | 6 | `ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | L3 라우팅·넷필터 지연, 송신 `skb` 바인딩 |\n| [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | 14 | `tcp_v4_rcv`, `tcp_v6_rcv`, `tcp_retransmit_skb`, `kfree_skb`, UDP/UNIX | L4 전송 상태·재전송·드롭 사유 필터링 |\n| [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | 21 | `tcp_recvmsg/ret`, `tcp_sendmsg/ret`, `handle_mm_fault`, `epoll_*`, `block_rq_*` | L4.5 소켓 체류(`dwell_ns`), L5 시스콜·메모리·디스크, L7 App Gap |\n| [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | 6 | `sys_enter/exit_futex`, `sched_process_fork`, `sched_waking`, `sched_switch` | L6 락 대기, 64슬롯 워커 인계, `runqlat` 및 `Off-CPU` |\n| [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | 3 | `uprobe` (`entry`, ARM64 `ret_insn`), `uretprobe` | L7 함수 16단계 그림자 스택 및 `On-CPU`/`Off-CPU` 분리 |\n\n---\n\n## 3. 3단계 — 소켓 수신 경계(L4.5)와 시스템 콜·메모리·디스크(L5) 전환\n\n패킷이 소프트웨어 인터럽트 문맥을 떠나 실제 서버 스레드로 넘어가는 핵심 경계가 [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c)의 `tcp_recvmsg`입니다. 서버 스레드가 소켓 읽기를 호출하면 훅은 소켓 구조체(`struct sock *`)에서 4-튜플을 복원해 `ingress_flow_map`의 `req_id`를 인수받고, `now - tcp_rcv_ts`로 소켓 수신 버퍼 방치 시간(`dwell_ns`)을 계산합니다. 인수가 끝나면 같은 `req_id`를 현재 스레드 키(`active_ctx_map[tid]`)와 소켓 포인터 키(`sock_req_map[(u64)sk]`) 양쪽에 기록해, 이후 발생하는 버퍼 복사(`skb_copy_datagram_iter`), 페이지 폴트(`handle_mm_fault`), 디스크 입출력(`block_rq_complete`)까지 끊김 없이 연결합니다.\n\n---\n\n## 4. 4단계 — 락·스케줄러·워커 인계(L6)와 함수 그림자 스택(L7)\n\n서버 스레드가 요청을 처리하는 동안 다른 워커 스레드에 작업을 넘기거나 락 대기에 들어가면 [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c)가 흐름을 이어받습니다. `sys_enter_futex`와 `sched_waking`은 프로세스 단위 64슬롯 선입선출 링(`pending_handoff_map[tgid]`)에 `req_id`를 게시해 깨어난 워커 스레드의 `active_ctx_map[worker_tid]`로 문맥을 인계하고, `sched_switch`는 중앙 처리 장치 실행 대기 시간(`runqlat`)과 누적 비실행 시간(`acc_off_cpu_ns`)을 기록합니다. 네이티브 실행 파일에 `-b -s`를 지정하면 [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c)가 최대 16단계 그림자 스택에 진입 시각과 누적 `Off-CPU`를 저장해 복귀 시 순수 `On-CPU` 연산 시간을 분리합니다.\n\n---\n\n## 5. 5단계 — 응답 송신(Egress) 완결과 `L7 앱 처리 구간` 분리 판정\n\n애플리케이션 처리가 끝나 서버가 응답을 보내기 위해 `tcp_sendmsg`를 호출하면, `L5` 모듈은 `sock_req_map[(u64)sk]`에서 원래 요청의 `req_id`를 찾아내고 `tcp_recvmsg` 완료 시점부터 `tcp_sendmsg` 진입 시점까지의 간격을 `L7 앱 처리 구간`(`App Processing Gap`)으로 계산합니다. [`progs/kray_always_on.h`](../../progs/kray_always_on.h#L41-L46)와 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h)는 이 간격을 소켓(`L5`)이 아니라 `L7_APP` 슬롯으로 분리 집계하므로 Uprobe가 없는 Node.js·Java·Python 서버에서도 비즈니스 로직 지연을 소켓 체류와 구분할 수 있습니다. 이후 응답 패킷은 `egress_flow_map`과 `ip_output`의 `skb_egress_map[(u64)skb]`를 거쳐 `L2` `net_dev_xmit`에서 물리 송신 완료로 닫힙니다.\n\n---\n\n## 6. 64바이트 이벤트와 200바이트 패킷 샘플 이중 링버퍼 정본 규격\n\n커널 28개 맵([`progs/kray_maps.h`](../../progs/kray_maps.h))은 64바이트 텔레메트리 전용 `events`(`4 MiB`)와 `-P`/`--packets` 선택 시에만 쓰이는 200바이트 패킷 샘플 전용 `pkt_events`(`1 MiB`) 두 개의 독립 링버퍼로 분리되며, 데몬은 `ring_buffer__new()`와 `ring_buffer__add()`로 단일 `epoll` 루프에서 크기 분기 없이 각 콜백을 실행합니다([`progs/kray_abi.h`](../../progs/kray_abi.h), [`kray/abi/events.py`](../../kray/abi/events.py)). `ADR-02 Phase 1`의 동시성 메타(`req_async_meta_map`)와 꼬리 사용자 스택(`user_stack_map`)도 사이드카 맵으로 분리해 64바이트 자연 정렬 정본 규격을 보존합니다.\n\n| 구조체 | 크기 | 방출 조건 | 핵심 필드 구성 |\n| :--- | :-: | :--- | :--- |\n| `struct kray_runtime_cfg_t` | `16 B` | 설정 맵(`runtime_config_map`) | `target_pid`, `target_port`, `capture_enabled`, `filter_flags`, `config_epoch` |\n| `struct kray_event_t` | `64 B` | 상시 또는 꼬리 지연·이상 시 | `req_id`, `ip`, `timestamp`, `duration_ns`, `pid/tid/parent_tid`, 4-튜플, `layer/depth/flags`, `drop_count` |\n| `struct kray_pkt_sample_t` | `200 B` | `-P` / `--packets` 선택 활성화 시 | `magic(0x4B525054)`, `orig_len/cap_len`, `req_id`, `timestamp`, 4-튜플, `direction/encap/family/proto`, `data[160]` |\n\n---\n\n## 7. 단일 요청 번호 추적의 3가지 예외와 한계\n\n패킷 추적기를 정확히 이해하려면 `req_id` 연결이 의도적으로 끊기거나 제한되는 세 가지 경계를 알아야 합니다. 첫째, 페이로드가 `0`바이트인 `SYN`, `FIN`, 순수 `ACK` 제어 패킷은 응용 요청이 아니라 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다. 둘째, [`progs/l5_send_helpers.h`](../../progs/l5_send_helpers.h)의 `sock_req_map` 수명은 `60`초(`KRAY_SOCK_REQ_TTL_NS`)로 확장되었으나 60초를 넘는 초장기 작업은 송신 시 만료됩니다. 셋째, `M:N` 동시 요청에서 `L2–L5` 소켓 귀속은 정확하지만 비소켓 커널 훅은 `MULTIPLEXED_TID`로 표기하며, IPv6 32비트 XOR 폴딩 충돌과 HTTP/2 단일 소켓 다중 스트림 경계가 남아 있습니다.\n\n- **2장 자가 점검 질문**: (1) `L2` `SoftIRQ` 단계에서 `bpf_get_current_pid_tgid()` 대신 4-튜플 맵(`ingress_flow_map`)을 써야 하는 이유는 무엇인가? (2) `events`(`64 B`)와 `pkt_events`(`200 B`)를 별도 링버퍼로 분리한 이점과 메모리 대가는 무엇인가? (3) `req_id = 0x0`이 부여되는 패킷과 `sock_req_map` `60초` 만료 조건은 무엇인가?\n\n다음 [[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)에서는 패킷 이벤트가 링버퍼와 사용자 공간 데몬으로 넘어갈 때의 비용 절감 엔진, `glibc` 채택 근거, ARM64 안전 장치와 실전 결함 교훈을 정리합니다."
    },
    {
      "id": "03_theory_always_on_arm64_and_postmortems",
      "order": 3,
      "part": "theory",
      "part_label": "Stage 1 · 이론",
      "title": "[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈",
      "summary": "학습 단계: Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장) — 패킷 이벤트가 커널 링버퍼를 통과해 사용자 공간으로 넘어갈 때 발생하는 관측자 효과를 줄이는 상시 관측 2단 엔진, Linux 5.14 검증기 대응 구조, GNU C Library (glibc) 채택 근거, ARM64 안전성 하드닝, 실전 결함 교훈을 정리합니다.",
      "headings": [
        "1. 전수 스트리밍의 관측자 효과와 K-Opt 핫패스 최적화 원리",
        "2. 상시 관측 2단 엔진 — 무잠금 log2 히스토그램과 꼬리 역추적",
        "3. Linux 5.14 커널 검증기 돌파 — 전역 서브프로그램과 정렬 쓰기",
        "4. musl 대신 GNU C Library (glibc 2.34+)를 선택한 근거와 경계",
        "5. kretprobe r2048, ARM64 .eh_frame, cgroup v2 저메모리 보호",
        "6. 실전 커널과 무맥락 감사에서 확인된 5대 결함 교훈"
      ],
      "path": "docs/learning/03_theory_always_on_arm64_and_postmortems.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/03_theory_always_on_arm64_and_postmortems.md",
      "markdown": "# [이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈\n\n> 학습 단계: Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장) — 패킷 이벤트가 커널 링버퍼를 통과해 사용자 공간으로 넘어갈 때 발생하는 관측자 효과를 줄이는 상시 관측 2단 엔진, Linux 5.14 검증기 대응 구조, GNU C Library (glibc) 채택 근거, ARM64 안전성 하드닝, 실전 결함 교훈을 정리합니다.\n\n**이전 장**: [[이론 02] 패킷 입구(L2)부터 출구(Egress)까지의 문맥 인계와 바이너리 정본 규격](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부](04_use_setup_doctor_and_offline.md)\n\n---\n\n## 1. 전수 스트리밍의 관측자 효과와 `K-Opt` 핫패스 최적화 원리\n\n패킷마다 `64`바이트 이벤트를 링버퍼로 올리고 `flags=0`으로 매번 `irq_work` 자가 인터럽트를 유발하거나 사용자 공간 데몬이 건별 `fflush(stdout)`을 호출하면, 추적기 자체가 중앙 처리 장치를 소모하고 대상 서버의 꼬리 지연을 끌어올립니다. 이를 줄이기 위해 `K-Opt`에서는 `13`개 LRU 맵의 `BPF_F_NO_COMMON_LRU` 코어별 프리리스트 분할, 중간 홉 `BPF_RB_NO_WAKEUP` + 요청 완료/이상 홉 `BPF_RB_FORCE_WAKEUP` + 데몬 `10 ms` `ring_buffer__consume()` 배치 깨우기, 배치 `fflush(stdout)`, 그리고 호스트 전역 `L6`/시스콜 훅을 적재 전 제거하는 `--profile low-overhead`를 도입했습니다. `29`맵 전후 실측 수치와 4모드 비교 정본은 [`03_bpf_profiling_and_zero_drop_sla_benchmark.md`](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)와 [`04_p95_hook_overhead_analysis_and_reproduction.md`](../audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)에서 확인합니다.\n\n---\n\n## 2. 상시 관측 2단 엔진 — 무잠금 `log2` 히스토그램과 꼬리 역추적\n\n[`progs/kray_always_on.h`](../../progs/kray_always_on.h#L68-L160)는 전수 스트리밍의 링버퍼 병목을 줄이기 위해 커널 안에서 2단 여과를 수행합니다. 1단에서는 모든 이벤트의 지연을 `kray_log2_u64`로 변환해 코어별 배열(`layer_hist_map`, `7계층 x 32버킷`)에 잠금 없이 누적합니다. 2단에서는 임계치(`-m`, 기본 `10,000 us`) 미만이면서 드롭·재전송·`RST`가 없는 정상 요청을 링버퍼에 `0`바이트도 쓰지 않고 억제하며, 임계치 초과나 이상 플래그가 발생한 순간에만 `req_exemplar_map`에 보관한 앞선 `L2~L7` 홉을 역추적 방출합니다. 통제된 `250` 고속 + `5` 저속(`50 ms`) 실험(`-m 25000`)에서 커널 억제율은 `95.49%`, 백필 포함 링버퍼 순감소율은 `95.18%`(`310 / 6,433`)였습니다.\n\n---\n\n## 3. Linux 5.14 커널 검증기 돌파 — 전역 서브프로그램과 정렬 쓰기\n\n함수를 읽기 쉽게 나누고 상시 관측 역추적 7단계를 커널에 넣을 때 부딪히는 가장 큰 벽은 Linux 5.14 커널 검증기의 `1,000,000` 명령어 예산과 `320 B` 스택 프레임 제한입니다. 정적(`static`) 서브프로그램은 호출자 경로마다 매번 처음부터 재검증되고, `__attribute__((packed))` 구조체 포인터에 필드를 쓰면 64비트 1개당 16개 바이트 시프트 명령이 생성되어 `xdp_ingress_filter`가 검증기 한도를 넘기게 됩니다. 이를 해결하기 위해 [`progs/kray_always_on.h`](../../progs/kray_always_on.h#L105-L215)는 `kray_always_on_handle`을 전역 약결합(`__attribute__((weak))`) 비인라인 서브프로그램으로 격리해 검증기가 1회만 검증하도록 만들고, 64바이트 자연 정렬 뷰(`kray_event_aligned_t`) 쓰기를 적용해 `.text` 크기를 `64%`(`0x4088 -> 0x1750`) 줄였습니다.\n\n---\n\n## 4. `musl` 대신 `GNU C Library (glibc 2.34+)`를 선택한 근거와 경계\n\n과거 릴리스 파이프라인은 `Alpine Linux`의 `musl -static`을 사용했지만 로컬 [`Makefile`](../../Makefile), [`Dockerfile`](../../Dockerfile), 그리고 모든 실커널 테스트는 이미 `glibc` 기반이어서 이중 C 런타임 괴리가 존재했습니다([`references/03_glibc_migration_decision.md`](../../references/03_glibc_migration_decision.md)). `musl` 정적 빌드에서는 `libelf.a` 링크를 위해 `libargp.a`·`libfts.a`·`libobstack.a` 같은 비표준 호환 아카이브를 끼워 넣어야 했습니다. 현재는 `Rocky Linux 9` (`glibc 2.34`) 단일 기준으로 통일해 `libbpf.a`·`libelf.a`·`libz.a`·`libzstd.a`를 정적 내장하고 `libc.so.6`만 동적 링크하며, 대신 `glibc 2.33` 이하와 순정 `Alpine (musl)`에서는 로컬 소스 빌드나 원격 SSH 제어를 사용하도록 경계를 명확히 했습니다.\n\n---\n\n## 5. `kretprobe` `r2048`, ARM64 `.eh_frame`, `cgroup v2` 저메모리 보호\n\n실전 리눅스 커널에서 누락과 크래시를 막기 위해 사용자 공간 데몬은 세 가지 안전 장치를 적재 단계에 강제합니다. 첫째, 리눅스 `5.14` 기본 `kretprobe` 인스턴스 풀(`4`코어 기준 `10`개)은 동시 블로킹 소켓에서 반환 훅을 무음 누락시키므로 [`daemon/daemon_sweeper.c`](../../daemon/daemon_sweeper.c#L264-L285)가 `tracefs`에 `r2048:`을 명시 등록합니다. 둘째, `AArch64` C++ 예외 스택 풀기 중 `uretprobe` 트램펄린 크래시를 막기 위해 [`daemon/daemon_aarch64_ret.c`](../../daemon/daemon_aarch64_ret.c#L244-L278)가 `.eh_frame`으로 함수 범위를 찾고 `RET` 명령 오프셋에 일반 `uprobe`를 부착합니다. 셋째, [`daemon/daemon_preflight.c`](../../daemon/daemon_preflight.c#L121-L201)와 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L179-L240)는 컨테이너 여유 메모리가 `64 MiB` 미만이거나 상한이 `128 MiB` 이하일 때 링버퍼와 LRU 맵을 자동 축소해 `ENOMEM` 실패를 예방합니다.\n\n---\n\n## 6. 실전 커널과 무맥락 감사에서 확인된 5대 결함 교훈\n\nStage 3에서 직접 코드를 작성할 때 반복적으로 확인해야 할 5가지 실전 함정은 실제 커널 실행과 무맥락 코드 감사([`references/02_code_implementation_audit.md`](../../references/02_code_implementation_audit.md))에서 모두 실증된 항목입니다. 정상 TCP 종료 시 발생하는 `SKB_DROP_REASON_QUEUE_PURGE`를 [`progs/l4_drop_helpers.h`](../../progs/l4_drop_helpers.h#L16-L48)의 CO-RE 열거형 가드로 제외해야 하고, `0x02` 비트를 공유하는 `FLAG_TCP_RST`와 `FLAG_STRIPPED_SYMBOL`을 계층 마스크로 분리해야 하며, 모든 `now - old_ts` 뺄셈 앞에는 멀티 코어 시계 역전 방지 가드를 둬야 합니다. 또한 데몬이 파이프 조기 종료(`SIGPIPE`)를 무시하고 정상 정리 루프를 타야 커널 핀 고정 맵과 `r2048` 이벤트 누수가 없으며, macOS 로컬 시뮬레이터는 검증기를 대체하지 못하므로 최종 판정은 반드시 실커널에서 확인해야 합니다.\n\n- **3장 자가 점검 질문**: (1) `kray_always_on_handle`을 `static` 대신 `__attribute__((weak))` 전역 서브프로그램으로 분리하면 리눅스 `5.14` 검증기 비용이 왜 줄어드는가? (2) 기본 `kretprobe` 풀이 동시 소켓에서 누락을 일으킬 때 `r2048:` 등록이 문제를 어떻게 막는가? (3) `0x02` 플래그 비트를 공유하는 두 플래그를 계층 마스크로 나누지 않으면 어떤 오탐이 생기는가?\n\n다음 [[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부](04_use_setup_doctor_and_offline.md)부터 실제로 빌드하고 명령을 실행하며 패킷과 커널 출력을 직접 확인합니다."
    },
    {
      "id": "04_use_setup_doctor_and_offline",
      "order": 4,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부",
      "summary": "학습 단계: Stage 2 · 사용하기 (1/3장 · 전체 4/9장) — 패킷을 실제로 흘려보내기 전에 리눅스 직접 실행(Track A)과 macOS 원격 제어(Track B) 환경을 나누고, GNU C Library (glibc) 빌드·설치, 커널 진단(kray doctor), 오프라인 30종 프로토콜 해부기(kray proto), 실패 닫힘 가드레일을 순서대로 실습합니다.",
      "headings": [
        "1. 실행 경로 선택 — 리눅스 직접 실행과 macOS 원격 제어",
        "2. 리눅스 호스트 필수 도구 설치와 커널 타입 정보 준비",
        "3. GNU C Library (glibc 2.34+) 로컬 빌드·설치와 하드닝 확인",
        "4. kray doctor 커널 사전 진단과 경고 항목 해석 주의점",
        "5. 커널 진입 전 오프라인 30종 프로토콜 해부기로 패킷 바이트 익히기",
        "6. 프로덕션 실패 닫힘 가드레일(EX_USAGE = 64) 확인"
      ],
      "path": "docs/learning/04_use_setup_doctor_and_offline.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/04_use_setup_doctor_and_offline.md",
      "markdown": "# [사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부\n\n> 학습 단계: Stage 2 · 사용하기 (1/3장 · 전체 4/9장) — 패킷을 실제로 흘려보내기 전에 리눅스 직접 실행(Track A)과 macOS 원격 제어(Track B) 환경을 나누고, GNU C Library (glibc) 빌드·설치, 커널 진단(kray doctor), 오프라인 30종 프로토콜 해부기(kray proto), 실패 닫힘 가드레일을 순서대로 실습합니다.\n\n**이전 장**: [[이론 03] 링버퍼 이후의 상시 관측, glibc 데몬, ARM64 하드닝과 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md) · **다음 장**: [[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기](05_use_live_runtimes_node_jvm_py_c.md)\n\n---\n\n## 1. 실행 경로 선택 — 리눅스 직접 실행과 macOS 원격 제어\n\n확장 버클리 패킷 필터 프로그램은 리눅스 커널 내부에서만 적재되므로 작업 컴퓨터의 운영체제에 따라 실습 경로를 먼저 나눠야 합니다. BTF(BPF Type Format)가 켜진 `Rocky Linux 9.5–9.8` 호스트를 쓰는 Track A에서는 커널 오브젝트 컴파일, `GNU C Library (glibc 2.34+)` 데몬 실행, 실커널 패킷 검증을 모두 로컬에서 수행합니다. 반면 macOS 노트북을 쓰는 Track B에서는 오프라인 프로토콜 해부와 사용자 공간 C 시뮬레이터 단위 테스트를 로컬에서 돌리고, 실커널 추적과 검증은 `--host ebpf-wire-to-code-tracer` 원격 SSH 경로로 위임합니다.\n\n| 경로 | 실행 환경 | 수행 가능한 작업 |\n| :--- | :--- | :--- |\n| **Track A · 리눅스 직접 실행** | `Rocky Linux 9.5–9.8` (`5.14` 백포트, `glibc 2.34`, `CONFIG_DEBUG_INFO_BTF=y`) | `.bpf.c` 컴파일, `kray-daemon` `glibc` 빌드·실행, `test_progs`, 실커널 추적 |\n| **Track B · macOS 제어 단말** | `macOS` (`arm64` · `x86_64`, `Python 3.9+`) + 원격 리눅스 가상 머신 | 오프라인 30종 프로토콜 해부, 로컬 C 시뮬레이터 테스트, 원격 SSH 실시간 추적 |\n\n---\n\n## 2. 리눅스 호스트 필수 도구 설치와 커널 타입 정보 준비\n\nTrack A 리눅스 호스트에서 커널 바이트코드 컴파일과 사용자 공간 데몬 빌드를 시작하려면 `clang`, `llvm`, `bpftool`, `libbpf-devel`, `elfutils-libelf-devel`, `zlib-devel` 패키지가 먼저 준비되어야 합니다. 또한 커널이 실행 중인 구조체 오프셋을 CO-RE(Compile Once - Run Everywhere)로 재배치할 수 있도록 `/sys/kernel/btf/vmlinux` 읽기 권한과 `/sys/fs/bpf` 파일시스템 마운트 여부를 확인해야 합니다. 아래 명령으로 패키지를 설치하고 BTF 준비 상태를 점검하면 7장의 커널 코드 빌드와 5장의 4대 런타임 추적을 막힘없이 진행할 수 있습니다.\n\n```bash\nsudo dnf install -y dnf-plugins-core\nsudo dnf config-manager --set-enabled crb\nsudo dnf install -y \\\n  clang llvm gcc gcc-c++ make binutils bpftool \\\n  elfutils-libelf-devel libbpf-devel zlib-devel \\\n  python3 iproute jq curl\nmountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf\ntest -r /sys/kernel/btf/vmlinux && echo \"BTF READY\"\n```\n\n---\n\n## 3. `GNU C Library (glibc 2.34+)` 로컬 빌드·설치와 하드닝 확인\n\n반증 기반 코드베이스 해부 과정에서는 서명 릴리스 태그(`v2.0.4`)로 원격 설치할 수도 있지만, 저장소를 클론해 직접 빌드해야 수정한 커널 훅과 데몬을 즉시 시험할 수 있습니다. Track A 리눅스에서는 `make clean && make all`로 6개 커널 모듈·통합 스켈레톤·`tracer_daemon`을 한 번에 빌드한 뒤 `readelf -d ./tracer_daemon`으로 `libc.so.6` 링크와 `musl` 부재를 확인하고, `verify_release_gate.py elf`로 비실행 스택(`GNU_STACK`)과 전체 재배치 보호(`RELRO`)를 점검합니다. Track B macOS에서는 `make sim-lib mock-binaries`와 `./install.sh --user --no-daemon`으로 제어 평면과 시뮬레이터만 설치합니다.\n\n```bash\n# Track A (리눅스 호스트): 커널 BPF 오브젝트 + 스켈레톤 + glibc 데몬 빌드 및 검증\nmake clean && make all\n./tracer_daemon --version\nreadelf -d ./tracer_daemon | grep NEEDED\npython3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs\n./install.sh --user && export PATH=\"$HOME/.local/bin:$PATH\"\n\n# Track B (macOS 호스트): 제어 평면 CLI 및 로컬 C 시뮬레이터 설치\nmake sim-lib mock-binaries\n./install.sh --user --no-daemon && export PATH=\"$HOME/.local/bin:$PATH\"\n```\n\n---\n\n## 4. `kray doctor` 커널 사전 진단과 경고 항목 해석 주의점\n\n빌드와 설치가 끝나면 실제 패킷을 추적하기 전에 `kray doctor`(원격 환경에서는 `--host ebpf-wire-to-code-tracer` 추가)로 커널 준비 상태를 점검합니다. 여기서 반드시 알아야 할 구현 세부 사항은 [`kray/cli/doctor.py`](../../kray/cli/doctor.py)가 `kernel_btf`와 `kray_daemon` 두 항목만 필수 통과 기준으로 판정하고 `privileges`, `tracefs`, `bpf_jit`는 경고 항목으로 표시한다는 점입니다. 따라서 최종 줄에 `Status: READY`가 나오더라도 `kray trace`를 실행하기 전에 권한과 `tracefs` 항목이 모두 `[OK]`인지 출력 본문을 직접 확인해야 합니다.\n\n```bash\nkray doctor\nkray doctor --host ebpf-wire-to-code-tracer --json\n```\n\n---\n\n## 5. 커널 진입 전 오프라인 30종 프로토콜 해부기로 패킷 바이트 익히기\n\n실제 커널 훅을 올리기 전에 패킷이 네트워크 선 위에서 어떤 바이트 구조로 흐르는지 감을 잡으려면 [`kray/proto/`](../../kray/proto/)의 오프라인 프로토콜 해부기(`kray proto`)를 먼저 실행해 보는 것이 효과적입니다. 이 모듈은 커널 권한 없이 macOS와 리눅스 어디서나 동작하며, 핵심 22종과 확장 8종을 합친 30종 프로토콜의 헤더 비트·매직 바이트·프레이밍 구조를 합성 프레임으로 즉시 해부합니다. 단 `kray proto inspect`는 순수 오프라인 학습·진단 도구이며, 실제 커널 링버퍼의 실시간 입출력 패킷 바이트 표시는 5장에서 다루는 `-P`/`--packets`([`kray/proto/packet_display.py`](../../kray/proto/packet_display.py))가 담당합니다.\n\n```bash\nkray proto list --json | python3 -m json.tool | head -n 30\nkray proto inspect http2\nkray proto inspect tls\nkray proto inspect redis\nkray proto test\n```\n\n---\n\n## 6. 프로덕션 실패 닫힘 가드레일(`EX_USAGE = 64`) 확인\n\n운영 서버에 커널 추적기를 붙일 때는 잘못된 옵션이나 데모 전용 플래그를 조용히 무시하고 엉뚱한 훅을 거는 동작이 가장 위험합니다. 이를 막기 위해 프로덕션 진입점 [`kray/cli/kray_trace.py`](../../kray/cli/kray_trace.py)는 데모 전용 옵션(`--proto`, `-u`, `--no-autostart`)이나 범위 밖 포트·계층 값이 들어오면 즉시 표준 오류에 원인을 출력하고 BSD `<sysexits.h>` 규격의 `EX_USAGE (64)`로 실패 닫힘 종료합니다. 아래 명령으로 종료 코드 `64`를 미리 확인해 두면 이후 원격 추적 명령을 조합할 때 옵션 오류를 안전하게 걸러낼 수 있습니다.\n\n```bash\nkray trace -p 8080 --proto tcp\necho \"exit_code=$?\"\n```\n\n- **4장 자가 점검 질문**: (1) `kray doctor`가 `Status: READY`를 출력해도 본문에서 별도로 확인해야 하는 경고 항목 3가지는 무엇인가? (2) `kray proto inspect`와 `kray trace -P`의 실행 대상 차이는 무엇인가? (3) `kray trace -p 8080 --proto tcp`가 종료 코드 `64`(`EX_USAGE`)로 즉시 종료되어야 하는 이유는 무엇인가?\n\n다음 [[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기](05_use_live_runtimes_node_jvm_py_c.md)에서는 모의 서버 없이 직접 띄운 4개 언어 서버에 패킷을 흘려보내고 커널 지연과 입출력 와이어 바이트를 직접 읽습니다."
    },
    {
      "id": "05_use_live_runtimes_node_jvm_py_c",
      "order": 5,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기",
      "summary": "학습 단계: Stage 2 · 사용하기 (2/3장 · 전체 5/9장) — 미리 만든 모의 서버에 기대지 않고 Node.js · OpenJDK 25 · 네이티브 C · Python 미니 서버를 직접 띄워 패킷을 흘려보낸 뒤, L2~L7 지연 숫자와 -P/--packets 입출력 패킷 디스플레이를 한 줄씩 실측·해석합니다.",
      "headings": [
        "1. 비모의 미니 서버 실습의 목적과 1:1 및 M:N 1단계 경계",
        "2. 패킷 입구부터 응답까지 — Node.js 순차 Keep-Alive와 L7 앱 처리 구간",
        "3. 스레드 풀 경계 추적 — OpenJDK 25 플랫폼 스레드 서버의 무계측 계측",
        "4. 함수 내부 진입 — 네이티브 C 서버와 L7 Uprobe의 On-CPU/Off-CPU 분리",
        "5. 입출력 와이어 바이트 실시간 확인 — -P/--packets 패킷 디스플레이",
        "6. 전체 진단 번들 생성 — Python ThreadingHTTPServer와 kray agent --mode live",
        "7. M:N 비동기 Python asyncio 동시 요청(MULTIPLEXED_TID)과 꼬리 스택 실측"
      ],
      "path": "docs/learning/05_use_live_runtimes_node_jvm_py_c.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/05_use_live_runtimes_node_jvm_py_c.md",
      "markdown": "# [사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기\n\n> 학습 단계: Stage 2 · 사용하기 (2/3장 · 전체 5/9장) — 미리 만든 모의 서버에 기대지 않고 Node.js · OpenJDK 25 · 네이티브 C · Python 미니 서버를 직접 띄워 패킷을 흘려보낸 뒤, L2~L7 지연 숫자와 -P/--packets 입출력 패킷 디스플레이를 한 줄씩 실측·해석합니다.\n\n**이전 장**: [[사용하기 04] 실행 환경 준비, glibc 빌드, 커널 진단과 오프라인 패킷 바이트 해부](04_use_setup_doctor_and_offline.md) · **다음 장**: [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md)\n\n---\n\n## 1. 비모의 미니 서버 실습의 목적과 1:1 및 `M:N` 1단계 경계\n\n추적기가 출력하는 숫자가 꾸며낸 값이 아니라 실제 커널 측정치인지 확인하는 가장 확실한 방법은 내부 지연을 정확히 아는 미니 서버(예: `35 ms` 수면)를 직접 띄워 패킷을 보내는 것입니다. 패킷이 `L2` 입구로 들어가 소켓 수신 버퍼(`L4.5`)를 거쳐 서버의 수면 구간(`L7`)을 지나 응답 송신(`Egress`)으로 돌아올 때 각 구간 수치가 주입한 지연과 일치하는지 즉시 대조할 수 있습니다. 아래 2~6절은 1:1 운영체제 스레드·순차 요청 기준이며, 7절에서는 `ADR-02 Phase 1`으로 구현한 `M:N` `Python asyncio` 동시 요청(`L2–L5` 교차 오염 `0`건 · `MULTIPLEXED_TID`)과 꼬리 사용자 스택까지 실측합니다.\n\n---\n\n## 2. 패킷 입구부터 응답까지 — Node.js 순차 Keep-Alive와 `L7 앱 처리 구간`\n\n첫 번째 실습에서는 Keep-Alive 연결 위에서 빠른 응답(`/fast`)과 `35 ms` 분할 쓰기 응답(`/slow`)을 순차 전송하는 Node.js 미니 서버를 띄워 상시 관측 모드(`--always-on -m 10000`)의 동작을 확인합니다. `/fast` 3건은 `10 ms` 임계치 미만이므로 커널 `log2` 히스토그램에만 집계되고 링버퍼에 올라오지 않으며, `/slow` 2건만 앞선 `L3~L5` 홉이 역추적 방출되면서 `L7 (App Processing Gap: recv->send)`가 약 `35~38 ms`로 판정됩니다. 출력 하단에서 정상 연결 종료가 `SKB Drops: 0`으로 유지되는지와 커널 억제율 대비 역추적 포함 방출 건수 차이를 함께 확인합니다.\n\n```bash\n# 터미널 1: Node.js 순차 Keep-Alive 서버 실행\nnode -e \"\nconst http = require('http');\nconst srv = http.createServer((req, res) => {\n  res.writeHead(200, {'Content-Type': 'text/plain', 'Connection': 'keep-alive'});\n  if (req.url.includes('slow')) {\n    res.write('chunk1-');\n    setTimeout(() => res.end('chunk2\\n'), 35);\n  } else { res.end('fast\\n'); }\n});\nsrv.listen(18201, '127.0.0.1', () => console.log('node ready on 18201'));\n\"\n# 터미널 2: Always-On 추적 / 터미널 3: 빠른 3회 + 느린 2회 요청\nkray trace --always-on -p 18201 -m 10000 -d 6\ncurl -s http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast \\\n        http://127.0.0.1:18201/slow http://127.0.0.1:18201/slow >/dev/null\n```\n\n---\n\n## 3. 스레드 풀 경계 추적 — OpenJDK 25 플랫폼 스레드 서버의 무계측 계측\n\n두 번째 실습은 자바 가상 머신(`OpenJDK 25`)의 고정 크기 플랫폼 스레드 풀(`Executors.newFixedThreadPool(4)`)을 사용해 `-javaagent`나 바이트코드 수정 없이 커널 레벨에서 지연을 분리하는 과정을 확인합니다. 요청 패킷이 커널 소켓 버퍼에 도착한 뒤 워커 스레드가 꺼내기까지의 소켓 체류(`L5:SOCKET_RECV`)와, 워커 스레드가 `Thread.sleep(35)`을 수행한 뒤 응답을 쓰기까지의 `L7 앱 처리 구간`이 같은 `req_id` 아래에서 분리 집계됩니다. 바이트코드 런타임 내부 함수를 직접 Uprobe하지 못하더라도 커널 소켓 경계만으로 네트워크·버퍼·앱 처리 중 어느 구간이 병목인지 판별할 수 있습니다.\n\n```bash\ncat <<'EOF' > /tmp/KrayDemoJvm.java\nimport com.sun.net.httpserver.HttpServer;\nimport java.io.OutputStream;\nimport java.net.InetSocketAddress;\nimport java.nio.charset.StandardCharsets;\nimport java.util.concurrent.Executors;\npublic class KrayDemoJvm {\n    public static void main(String[] args) throws Exception {\n        HttpServer srv = HttpServer.create(new InetSocketAddress(\"127.0.0.1\", 18204), 32);\n        srv.createContext(\"/\", ex -> {\n            if (ex.getRequestURI().getPath().contains(\"slow\")) {\n                try { Thread.sleep(35); } catch (InterruptedException ignored) {}\n            }\n            byte[] body = \"jvm-ok\\n\".getBytes(StandardCharsets.UTF_8);\n            ex.sendResponseHeaders(200, body.length);\n            try (OutputStream os = ex.getResponseBody()) { os.write(body); }\n        });\n        srv.setExecutor(Executors.newFixedThreadPool(4));\n        srv.start();\n    }\n}\nEOF\njavac /tmp/KrayDemoJvm.java && java -cp /tmp KrayDemoJvm\n# 다른 터미널: kray trace --always-on -p 18204 -m 10000 -d 6 && curl -s http://127.0.0.1:18204/fast http://127.0.0.1:18204/slow >/dev/null\n```\n\n---\n\n## 4. 함수 내부 진입 — 네이티브 C 서버와 `L7 Uprobe`의 `On-CPU`/`Off-CPU` 분리\n\n세 번째 실습에서는 즉석 컴파일한 네이티브 C 서버의 `real_app_compute` 함수에 `-b /tmp/kray_demo_c -s real_app_compute`로 `L7 Uprobe`를 부착해 함수 실행 시간을 중앙 처리 장치 점유(`On-CPU`)와 비실행 대기(`Off-CPU`)로 쪼개 봅니다. 함수 안에서 `usleep(12000)`으로 `12 ms` 수면한 뒤 정수 연산 루프를 돌리면, `L6` `sched_switch` 훅이 누적 `Off-CPU`를 기록하고 `L7` 복귀 훅이 전체 경과 시간에서 수면 시간을 뺀 순수 연산 시간을 계산합니다. JSON Lines 출력에서 같은 `req_id` 아래 `osi: 6`(`12~15 ms`)과 `osi: 7, is_ret: 1`(`1 ms` 미만)이 분리되어 찍히는 것을 직접 확인할 수 있습니다.\n\n```bash\ncat <<'EOF' > /tmp/kray_demo_c.c\n#include <arpa/inet.h>\n#include <netinet/in.h>\n#include <string.h>\n#include <sys/socket.h>\n#include <unistd.h>\n__attribute__((noinline)) int real_app_compute(int req_num) {\n    usleep(12000);\n    volatile int acc = req_num;\n    for (int i = 0; i < 200000; i++) acc = (acc * 31) ^ i;\n    return acc;\n}\nint main(void) {\n    int srv = socket(AF_INET, SOCK_STREAM, 0), opt = 1;\n    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));\n    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(18202) };\n    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);\n    bind(srv, (struct sockaddr *)&addr, sizeof(addr));\n    listen(srv, 16);\n    const char *resp = \"HTTP/1.1 200 OK\\r\\nContent-Length: 4\\r\\nConnection: close\\r\\n\\r\\nc-ok\";\n    char buf[512];\n    for (int i = 0; i < 6; i++) {\n        int cfd = accept(srv, NULL, NULL);\n        if (cfd < 0) break;\n        if (recv(cfd, buf, sizeof(buf) - 1, 0) > 0) {\n            (void)real_app_compute(i + 1);\n            (void)send(cfd, resp, strlen(resp), 0);\n        }\n        close(cfd);\n    }\n    return 0;\n}\nEOF\ngcc -O0 -g -fno-inline /tmp/kray_demo_c.c -o /tmp/kray_demo_c && /tmp/kray_demo_c\n# 다른 터미널:\nkray trace -p 18202 -b /tmp/kray_demo_c -s real_app_compute -j -d 6 \\\n  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'\n```\n\n---\n\n## 5. 입출력 와이어 바이트 실시간 확인 — `-P`/`--packets` 패킷 디스플레이\n\n지연 시간뿐 아니라 실제로 어떤 요청과 응답 바이트가 커널 입구(`IN`)와 출구(`OUT`)를 오갔는지 눈으로 검증하려면 `-P`(`--packets`)와 `--packet-format`(`compact`, `detail`, `hex`, `json`)을 함께 사용합니다. 이 옵션을 켜면 커널이 최대 `160`바이트의 실제 프레임·페이로드를 전용 `pkt_events`(`1 MiB`) 링버퍼로 `200`바이트 `kray_pkt_sample_t` 레코드에 담아 올리고, [`daemon/daemon_fmt_packet.c`](../../daemon/daemon_fmt_packet.c)와 [`kray/proto/packet_display.py`](../../kray/proto/packet_display.py)가 동일한 `req_id` 옆에 프로토콜 요약과 16진수·ASCII 덤프를 표시합니다. 이때 `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` 같은 민감 헤더는 기본값으로 자동 마스킹(`***REDACTED***`)되어 터미널 노출을 차단합니다.\n\n```bash\n# 실시간 입출력 패킷 요약(compact) 또는 16진수 덤프(hex) 표시\nkray trace -p 18201 --packets --packet-format compact -d 6\nkray trace -p 18201 --packets --packet-format hex -d 6\n# JSON Lines 스트림에서 실제 입출력 패킷 레코드만 필터링\nsudo kray-daemon -p 18201 -P -j -d 6 | jq --unbuffered -c 'select(.type == \"packet\") | {req_id, dir, proto, cap_len, hex}'\n```\n\n---\n\n## 6. 전체 진단 번들 생성 — Python `ThreadingHTTPServer`와 `kray agent --mode live`\n\n네 번째 실습은 Python `ThreadingHTTPServer`에 `25 ms` 지연을 넣고 `kray agent --mode live`로 패킷 수집부터 `L2~L7` 집계, 병목 판정 JSON(`ai.json`, 권한 `0600`), 인터랙티브 HTML 대시보드(`dash.html`) 생성까지 전 과정을 한 번에 연결합니다. `kray agent`는 내부적으로 `kray-daemon`만 `sudo`로 실행하므로 생성되는 리포트 파일은 현재 사용자 소유로 안전하게 남습니다. 또한 `-i` 지정 시 [`daemon/daemon_sweeper.c`](../../daemon/daemon_sweeper.c#L35-L43)는 `kray_is_owned_xdp_prog()`로 `kray` 소유 XDP만 회수하고 타사 XDP를 덮어쓰지 않으며, 운영 네트워크 카드에서는 `-i`를 생략해 트레이스포인트 전용으로 부착하는 방식이 기본입니다.\n\n```bash\npython3 -c \"\nimport http.server, time\nclass H(http.server.BaseHTTPRequestHandler):\n    def do_GET(self):\n        time.sleep(0.025)\n        self.send_response(200); self.send_header('Content-Length', '5'); self.end_headers()\n        self.wfile.write(b'py-ok')\n    def log_message(self, *a): pass\nhttp.server.ThreadingHTTPServer(('127.0.0.1', 18203), H).serve_forever()\n\"\nmkdir -p /tmp/kray_py_diag\nkray agent --mode live --port 18203 --iface lo --out /tmp/kray_py_diag/trace --ai-report /tmp/kray_py_diag/ai.json --html-out /tmp/kray_py_diag/dash.html\njq '{req_id, total_rtt_ms, drop_count, bottleneck: .bottleneck_summary}' /tmp/kray_py_diag/ai.json\n```\n\n---\n\n## 7. `M:N` 비동기 `Python asyncio` 동시 요청(`MULTIPLEXED_TID`)과 꼬리 스택 실측\n\n다섯 번째 실습에서는 단일 운영체제 스레드에서 10개 이상의 요청을 동시에 겹쳐 처리하는 `Python asyncio` 서버를 띄워 `ADR-02 Phase 1`의 소켓 우선 귀속과 꼬리 스택 수집을 확인합니다. 커널은 각 요청을 `sock_req_map[(u64)sk]`로 분리해 `L2–L5` 송수신 `src_port` 교차 오염을 `0`건으로 유지하는 동시에, 동일 `TID`에 동시 소켓 2개 이상이 겹쳤음을 `attribution_mode: \"MULTIPLEXED_TID\"`와 `inflight_socks` 필드로 표기합니다. `--always-on -m 10000 --capture-stack`을 함께 주면 느린 요청에서만 `user_stack` 배열이 채워지고 `/tmp/perf-<pid>.map` 심볼이 해석됩니다.\n\n```bash\n# 터미널 1: 단일 스레드 Python asyncio 동시 서버 (요청별 30ms 비동기 대기)\npython3 -c \"\nimport asyncio\nasync def handle(reader, writer):\n    await reader.read(256)\n    await asyncio.sleep(0.03)\n    writer.write(b'HTTP/1.1 200 OK\\r\\nContent-Length: 5\\r\\nConnection: close\\r\\n\\r\\nasync')\n    await writer.drain(); writer.close(); await writer.wait_closed()\nasync def main():\n    srv = await asyncio.start_server(handle, '127.0.0.1', 18205)\n    async with srv: await srv.serve_forever()\nasyncio.run(main())\n\"\n# 터미널 2: M:N + 꼬리 스택 JSONL 수집 / 터미널 3: 10건 동시 요청\nsudo kray-daemon -p 18205 --always-on -m 10000 --capture-stack -j -d 6 | jq --unbuffered -c 'select(.attribution_mode != null) | {req_id, attribution_mode, inflight_socks, stack_frames: (.user_stack // [] | length)}'\nseq 1 10 | xargs -P 10 -I{} curl -s http://127.0.0.1:18205/ >/dev/null\n```\n\n- **5장 자가 점검 질문**: (1) Node.js `/fast` 3건이 링버퍼에 나타나지 않고 `/slow` 2건만 역추적 방출되는 조건은 무엇인가? (2) 네이티브 C `real_app_compute`에서 `osi: 6`과 `osi: 7, is_ret: 1` 지연 합이 전체 함수 경과 시간과 어떻게 관계되는가? (3) `Python asyncio` 동시 요청에서 `L2–L5`는 0교차오염이지만 비소켓 훅에 `MULTIPLEXED_TID`가 붙는 이유는 무엇인가?\n\n다음 [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md)에서는 저장소에 포함된 7대 자동 검증 스위트가 실제로 무엇을 어디까지 검증하는지 해부합니다."
    },
    {
      "id": "06_use_verify_100_selftest_and_e2e",
      "order": 6,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부",
      "summary": "학습 단계: Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장) — 저장소에 포함된 7대 자동 검증 체계(네이티브 BPF 셀프테스트, 실커널 9종 입출력 패킷, ADR-02 Phase 1 M:N, DRAFT-4 스냅샷, 비모의 6단계 E2E, 100시나리오, 로컬 실패 조건과 SLA 벤치마크)의 실제 실행 대상과 미검증 경계를 분해합니다.",
      "headings": [
        "1. 7대 검증 체계의 실제 실행 대상과 범위 구분",
        "2. 실커널 9종 입출력 패킷 검증과 프로토콜별 확인 항목",
        "3. mock_server.cpp의 실제 10종 커널 워크로드 분기와 100시나리오 구성",
        "4. 커널 서비스 수준 협약(SLA) 벤치마크 실행과 p95/p99 오버헤드 해석",
        "5. 로컬 실패 조건(FAIL-01~08)과 tests/native/ 5개 하네스의 역할과 작성 시점"
      ],
      "path": "docs/learning/06_use_verify_100_selftest_and_e2e.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/06_use_verify_100_selftest_and_e2e.md",
      "markdown": "# [사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부\n\n> 학습 단계: Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장) — 저장소에 포함된 7대 자동 검증 체계(네이티브 BPF 셀프테스트, 실커널 9종 입출력 패킷, ADR-02 Phase 1 M:N, DRAFT-4 스냅샷, 비모의 6단계 E2E, 100시나리오, 로컬 실패 조건과 SLA 벤치마크)의 실제 실행 대상과 미검증 경계를 분해합니다.\n\n**이전 장**: [[사용하기 05] 패킷을 4대 실제 런타임에 흘려보내고 L2~L7과 입출력 페이로드 실측하기](05_use_live_runtimes_node_jvm_py_c.md) · **다음 장**: [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부](07_build_kernel_bpf_probe_and_maps.md)\n\n---\n\n## 1. 7대 검증 체계의 실제 실행 대상과 범위 구분\n\n테스트 통과 숫자만 보고 범위를 과대 해석하지 않으려면 저장소의 7대 검증 체계가 각각 실커널을 타는지, 사용자 공간 시뮬레이터를 타는지 먼저 분리해야 합니다. 실제 리눅스 커널 검증기와 훅을 검증하는 축은 네이티브 `test_progs`(`7/7`, `28`맵), 실커널 입출력 패킷(`9/9`), `Phase 1 M:N`(`8/8`), `DRAFT-4` 스냅샷(`tc netem`), 비모의 6단계 종단 간 게이트(`6/6`), 릴리스 게이트(`kernel-live 5/5`)입니다. 반면 `verify all-100`은 모의 서버 실커널 `59`건과 오프라인·호스트 `41`건의 혼합이며, `FAIL-01~08`과 `T0/T1`은 로컬 단위·C 시뮬레이터 검사입니다.\n\n| 검증 체계 | 실행 명령 | 실제 실행 대상 | 범위와 경계 |\n| :--- | :--- | :--- | :--- |\n| **1. 네이티브 BPF 셀프테스트 (`7/7`)** | `sudo ./test_progs all` | 6개 `.bpf.o` + 합본을 실커널 검증기에 적재 | 실제 커널 검증기·`28`맵 공유·이중 링버퍼·`STACK_TRACE` 검증 |\n| **2. 실커널 9종 패킷 검증 (`9/9`)** | `sudo python3 -B scripts/verify_live_kernel_packets.py` | 실제 루프백·`veth`·`tc netem` 커널 트래픽 | 전용 `pkt_events` 링버퍼 기반 IPv4/v6 TCP·UDP, `AF_UNIX`, `ICMP`, `VLAN/ARP`, 재전송 실측 |\n| **3. `ADR-02 Phase 1` 실커널 (`8/8`)** | `sudo python3 -B scripts/verify_phase1_live_e2e.py` | Python `asyncio`, Node.js `libuv`, OpenJDK 25 NIO, 컨테이너 `NSpid=1` | `L2–L5` 0교차오염·꼬리 스택·RST 누수 `0`건 (`T3-04` Python 3.12+·`T3-06` `perf-map-agent` 심볼은 미검증) |\n| **4. `DRAFT-4` 스냅샷 (`PASS`)** | `sudo python3 -B scripts/verify_draft4_snapshot.py` | 루프백·`tc netem` 장애 주입 + `kray snapshot` | `R_net`·`R_tail`·`R_verdict` 실커널 집계 (외부 `k3s` 실서비스 부착은 미검증) |\n| **5. 비모의 6단계 E2E (`6/6`)** | `python3 -B scripts/verify_real_usage_e2e.py --host <vm>` | Node.js · OpenJDK · Python · 즉석 C 서버 | 실제 런타임 프로세스 실커널 추적 + 누수 `0건` (루프백 미니 서버 기준) |\n| **6. 100개 시나리오 (`all-100`)** | `kray --host <vm> verify all-100 --live` | [`kray/catalog_100.py`](../../kray/catalog_100.py) + `mock_server` | 모의서버 실커널 `59`건(실제 분기 10종) + 오프라인 파서 `23` + `test_progs` `7` + 호스트 `6` + 에이전트 `5` |\n| **7. 로컬 실패 조건·Tier 0/1** | `make test-offline` | [`test_failure_conditions.py`](../../tests/test_failure_conditions.py), [`test_phase1_mn_and_stack.py`](../../tests/test_phase1_mn_and_stack.py) | 실커널 장애 주입 아님. 오프라인 단위·사용자 공간 C 시뮬레이터 `210`건 결정론 검증 |\n\n---\n\n## 2. 실커널 9종 입출력 패킷 검증과 프로토콜별 확인 항목\n\n[`scripts/verify_live_kernel_packets.py`](../../scripts/verify_live_kernel_packets.py)는 패킷이 커널 입구(`IN`)에서 들어와 응답 출구(`OUT`)로 빠져나갈 때 모든 프로토콜과 캡슐화가 실제 바이트 수준에서 상관되는지 `9`개 시나리오로 실측합니다. 루프백 구간에서는 `IPv4 TCP HTTP`(민감 헤더 마스킹 검증 포함), `IPv6 TCP HTTP`(128비트 주소 복원), `IPv4/IPv6 UDP 에코`, `AF_UNIX` 로컬 소켓, `ICMPv4/v6` 에코 요청·응답을 확인합니다. 격리된 `veth` 가상 네트워크 네임스페이스에서는 실제 IEEE 802.1Q `VLAN 100` 태그와 `ARP` 프레임을 주입하고, `tc netem` 패킷 손실 주입 하에서 TCP 재전송 이벤트 포착까지 검증합니다.\n\n```bash\n# Rocky Linux 9.8 가상 머신에서 실커널 패킷(9/9), Phase 1 M:N(8/8), DRAFT-4 스냅샷 순차 실행\nsudo python3 -B scripts/verify_live_kernel_packets.py\nsudo python3 -B scripts/verify_phase1_live_e2e.py\nsudo python3 -B scripts/verify_draft4_snapshot.py\npython3 -B bin/kray snapshot --list-profiles\n```\n\n---\n\n## 3. `mock_server.cpp`의 실제 10종 커널 워크로드 분기와 100시나리오 구성\n\n`kray/catalog_100.py`에는 100개의 시나리오가 등록되어 있지만, 그중 실커널 추적 `59`건이 호출하는 [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp)가 URL 쿼리 문자열에 따라 실제 커널 시스템 콜과 동작 경로를 바꾸는 분기는 10종입니다. 구체적으로 `rcvbuf_stall`(`read` 전 `20 ms` 수면), `page_fault`(미할당 `mmap` 읽기), `fsync`(`O_DIRECT|O_SYNC` 쓰기), `mid_fn_preempt`(함수 중 `12 ms` 수면·양보), `core_migrat`(코어 친화도 이동), `cork`(`TCP_CORK` `12 ms`), `slow_consumer`(`SO_SNDBUF=4096` 역압), `futex`(`pthread_mutex` `8 ms` 경합), `large_mtu`(`32 KB` 복사), `normal/pure_alu`(결정론적 연산 루프)이며, 나머지 쿼리 이름은 기본 연산 경로로 실행됩니다.\n\n---\n\n## 4. 커널 서비스 수준 협약(`SLA`) 벤치마크 실행과 `p95`/`p99` 오버헤드 해석\n\n`kray bench --remote`로 실행하는 벤치마크([`03_bpf_profiling_and_zero_drop_sla_benchmark.md`](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [`bpf_sla_benchmark_report.json`](../audit_and_verification/bpf_sla_benchmark_report.json))는 `28`+1=`29`맵 기준 커널 프로브 CPU·잠금 메모리(`25.99 MiB`), `kretprobe` `nmissed == 0`, 개방 루프 무손실 상한(`8,000 RPS`), 그리고 `Service Latency p50/p95/p99/p99.9` 교차 지연을 계측합니다. 지터 근거는 `IETF RFC 3393`과 `RFC 5481`이며, 53훅 전후 7대 병목 분석·`--profile low-overhead` 4모드 비교·반증 시험(`F-01..F-04`)·재현 명령 정본은 [`04_p95_hook_overhead_analysis_and_reproduction.md`](../audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)에서 확인합니다.\n\n```bash\nkray bench --remote\nsudo kray trace --profile low-overhead --always-on -i lo -p 8080 -m 10000 -d 10\n```\n\n---\n\n## 5. 로컬 실패 조건(`FAIL-01~08`)과 `tests/native/` 5개 하네스의 역할과 작성 시점\n\n커널 훅을 수정할 때마다 리눅스 가상 머신에 올리기 전에 로컬에서 즉시 회귀를 잡으려면 `tests/native/`의 5개 C/C++ 하네스와 오프라인 스위트(`make test-offline`)를 활용합니다. [`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h)와 [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c)는 커널 코드를 사용자 공간 공유 라이브러리(`libtracer_kernel_sim`)로 감싸 `FAIL-01~08`과 패킷 시뮬레이션 불변식을 빠르게 점검하고, [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp)·[`mock_server.cpp`](../../tests/native/mock_server.cpp)·[`test_progs.c`](../../tests/native/test_progs.c)는 스트립 심볼·워커 핸드오프·커널 검증기 시험을 맡습니다. 단 이 5개 파일은 `progs/`와 `daemon/` 헤더를 포함하므로 백지에서 역추적·복원할 때는 반드시 7~8장 완료 직후에 작성해야 합니다.\n\n```bash\nmake clean && make sim-lib mock-binaries\nmake test-offline\nmake test-standalone\n```\n\n- **6장 자가 점검 질문**: (1) `verify all-100 --live`의 `100`건 중 실제 커널 추적을 타는 건수와 오프라인·호스트 건수는 각각 몇 건인가? (2) `BPF_RB_NO_WAKEUP` 뒤에 최종 홉에서 적응형 `flags=0` 대신 `BPF_RB_FORCE_WAKEUP`을 써야 하는 이유는 무엇인가? (3) `verify_phase1_live_e2e.py`가 `8/8` 통과해도 `T3-04`와 `T3-06` 심볼이 미검증으로 남는 이유는 무엇인가?\n\n다음 [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부](07_build_kernel_bpf_probe_and_maps.md)부터는 패킷이 커널에 들어오는 순서와 의존성 위상 순서에 맞춰 저장소의 모든 소스 코드를 직접 복원·검증합니다."
    },
    {
      "id": "07_build_kernel_bpf_probe_and_maps",
      "order": 7,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부",
      "summary": "학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장 · 1차 목표 핵심 뼈대) — 0단계 최소 실행 1훅 파이프부터 시작해 progs/Makefile을 먼저 세운 뒤, 패킷의 커널 물리 경로(L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress)와 #include 의존성 순서에 맞춰 progs/ Modern C17 29개 파일(6,714줄 · 54훅 · 28맵)을 계층별 즉시 컴파일과 1줄 파괴 실험으로 역추적·복원 검증합니다.",
      "headings": [
        "1. Modern C17 전방 선언과 29개 소형 고응집 모듈의 설계 원칙",
        "2. 0단계 워밍업 — 40줄짜리 표준 libbpf 1훅과 링버퍼 컴파일",
        "3. 빌드 규칙과 공통 기반 헤더 10개 (Step 1 ~ Step 11)",
        "4. 수신 입구와 네트워크 경로 — L2 XDP 3파일과 L3 IP 2파일 (Step 12 ~ Step 16)",
        "5. 전송 계층과 프로세스 전환 심장 — L4 4파일과 L5 5파일 (Step 17 ~ Step 25)",
        "6. 스레드 인계, 함수 스택, 합본 빌드 — L6, L7, 합본 (Step 26 ~ Step 30)",
        "7. 1줄 의도적 파괴 실험 4종과 자가 점검"
      ],
      "path": "docs/learning/07_build_kernel_bpf_probe_and_maps.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/07_build_kernel_bpf_probe_and_maps.md",
      "markdown": "# [제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부\n\n> 학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장 · 1차 목표 핵심 뼈대) — 0단계 최소 실행 1훅 파이프부터 시작해 progs/Makefile을 먼저 세운 뒤, 패킷의 커널 물리 경로(L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress)와 #include 의존성 순서에 맞춰 progs/ Modern C17 29개 파일(6,714줄 · 54훅 · 28맵)을 계층별 즉시 컴파일과 1줄 파괴 실험으로 역추적·복원 검증합니다.\n\n**이전 장**: [[사용하기 06] 실커널 입출력 패킷 검증, 셀프테스트, 100시나리오, 실패 조건과 SLA 벤치마크 해부](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부](08_build_static_daemon_and_uprobe.md)\n\n---\n\n## 1. Modern C17 전방 선언과 29개 소형 고응집 모듈의 설계 원칙\n\n`progs/`의 모든 커널 소스는 `ISO/IEC 9899:2018 (-std=gnu17)` 기준으로 파일당 `400`줄 이하(`최대 379줄`), 함수당 확장 순환 복잡도 `<= 18` 상한(`FF-10`)을 지키는 29개 소형 모듈(`6,714`줄)로 분해되어 있습니다. 각 파일은 맨 위에 `static` 전방 선언(Forward Declarations)을 모으고 핵심 훅 진입점(`SEC(\"xdp\")`, `kprobe__*`, `TRACEPOINT_PROBE`)을 먼저 배치한 뒤 세부 `static __always_inline` 헬퍼를 아래에 두는 탑다운 읽기 순서를 따릅니다. `progs/Makefile`을 맨 앞(`Step 1`)에 두고 공통 바닥 헤더 10개를 쌓은 뒤 `L2 -> L7` 각 모듈을 마칠 때마다 즉시 개별 `.bpf.o` 컴파일로 오타와 검증기 경고를 잡습니다.\n\n---\n\n## 2. 0단계 워밍업 — 40줄짜리 표준 `libbpf` 1훅과 링버퍼 컴파일\n\n`kray` 전용 호환 매크로를 열기 전에 표준 `libbpf` 문법만으로 실행 중인 커널의 BTF 헤더(`vmlinux.h`)를 뽑고 링버퍼 1개와 트레이스포인트 1개를 컴파일한 뒤 `bpftool gen skeleton`으로 C 스켈레톤 헤더까지 생성해 기본 파이프 구조를 체득합니다. 아래 40줄 예제를 컴파일한 뒤 일부러 함수 내부에 `char big[600];`을 넣어 `-Wframe-larger-than=320` 오류가 어떻게 차단하는지 확인하면, 본 코드가 왜 수백 바이트 구조체를 스택이 아닌 코어별 배열(`zero_ctx_map`, `zero_ring_map`)에서 빌려 초기화하는지 바로 이해됩니다.\n\n```bash\nbpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/min_vmlinux.h\n```\n\n```c\n/* /tmp/min_read_probe.bpf.c — 표준 libbpf CO-RE 최소 1훅 + 링버퍼 */\n#include \"min_vmlinux.h\"\n#include <bpf/bpf_helpers.h>\n\nstruct min_event_t { __u64 timestamp; __u32 pid; __u32 tid; };\nstruct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 256 * 1024); } min_events SEC(\".maps\");\n\nSEC(\"tp/syscalls/sys_enter_read\")\nint handle_enter_read(void *ctx) {\n    struct min_event_t *ev = bpf_ringbuf_reserve(&min_events, sizeof(*ev), 0);\n    if (!ev) return 0;\n    __u64 pid_tgid = bpf_get_current_pid_tgid();\n    ev->timestamp = bpf_ktime_get_ns();\n    ev->pid = (__u32)(pid_tgid >> 32);\n    ev->tid = (__u32)pid_tgid;\n    bpf_ringbuf_submit(ev, 0);\n    return 0;\n}\nchar LICENSE[] SEC(\"license\") = \"GPL\";\n```\n\n```bash\nclang -target bpf -mcpu=v3 -std=gnu17 -O2 -g -I/tmp -Wframe-larger-than=320 -Wall -Werror -c /tmp/min_read_probe.bpf.c -o /tmp/min_read_probe.bpf.o\nbpftool gen skeleton /tmp/min_read_probe.bpf.o > /tmp/min_read_probe.skel.h\nrm -f /tmp/min_vmlinux.h /tmp/min_read_probe.bpf.c /tmp/min_read_probe.bpf.o /tmp/min_read_probe.skel.h\n```\n\n---\n\n## 3. 빌드 규칙과 공통 기반 헤더 10개 (`Step 1` ~ `Step 11`)\n\n가장 먼저 [`progs/Makefile`](../../progs/Makefile)(`66`줄)을 작성해야 이후 `L2`~`L7` 모듈을 하나 완성할 때마다 `make -C progs tracer_l2_xdp.bpf.o`처럼 개별 즉시 컴파일로 피드백을 받을 수 있습니다. 이어지는 바닥 헤더 10개는 꼬리 포함(tail-included) 구조를 정확히 이해해야 합니다. `kray_abi_always_on.h`는 `kray_abi.h` 말미에서 포함되고, `kray_pkt_sample.h`·`kray_sock_handoff.h`·`kray_async_meta.h`는 `kray_maps.h` 말미에서 `28`개 맵 선언 직후에 포함되므로, 자식 조각 파일을 먼저 써 둔 뒤 부모 헤더를 완성하면 전방 누락 없이 `Step 11`(`kray_common.h`)에서 바닥이 닫힙니다.\n\n| 순서 | 파일 | 줄 수 | 핵심 심볼과 역추적·복원 시 확인할 불변식 |\n| :-: | :--- | :-: | :--- |\n| **Step 1** | [`progs/Makefile`](../../progs/Makefile) | 66 | `-std=gnu17 -Wframe-larger-than=320 -Wall -Werror`, 개별 `%.bpf.o`·`%.skel.h` 빌드 규칙 |\n| **Step 2** | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) | 192 | `TRACEPOINT_PROBE`, `BPF_LRU_HASH`(`BPF_F_NO_COMMON_LRU`), `BPF_STACK_TRACE`, `block_rq_completion/complete` CO-RE 분기 |\n| **Step 3** | [`progs/kray_abi_always_on.h`](../../progs/kray_abi_always_on.h) | 112 | Always-On `32`버킷 히스토그램, `tid_inflight_t`(32B), `kray_async_meta_t`(32B), `KRAY_SOCK_REQ_TTL_NS`(60초) *(꼬리 포함)* |\n| **Step 4** | [`progs/kray_abi.h`](../../progs/kray_abi.h) | 379 | [`kray_runtime_cfg_t`](../../progs/kray_abi.h#L173), [`kray_event_t`](../../progs/kray_abi.h#L182)(64B), [`kray_pkt_sample_t`](../../progs/kray_abi.h#L202)(200B), [`sock_req_state_t`](../../progs/kray_abi.h#L323)(`inflight_counted`) |\n| **Step 5** | [`progs/kray_pkt_sample.h`](../../progs/kray_pkt_sample.h) | 264 | [`emit_kray_pkt_sample_xdp`](../../progs/kray_pkt_sample.h#L17), [`emit_kray_pkt_sample_skb`](../../progs/kray_pkt_sample.h#L20) 전용 `pkt_events` 캡처 *(kray_maps.h 말미 꼬리 포함)* |\n| **Step 6** | [`progs/kray_sock_handoff.h`](../../progs/kray_sock_handoff.h) | 354 | [`populate_sock_flow_key`](../../progs/kray_sock_handoff.h#L27), [`record_sock_req`](../../progs/kray_sock_handoff.h#L29)(제자리 갱신), [`publish_handoff_slot_ex`](../../progs/kray_sock_handoff.h#L32), `record_meta_maps` 빠른 경로 *(꼬리 포함)* |\n| **Step 7** | [`progs/kray_async_meta.h`](../../progs/kray_async_meta.h) | 266 | [`kray_async_track_recv`](../../progs/kray_async_meta.h#L19), [`kray_async_track_send_complete`](../../progs/kray_async_meta.h#L20), [`kray_maybe_capture_user_stack`](../../progs/kray_async_meta.h#L23) *(꼬리 포함)* |\n| **Step 8** | [`progs/kray_maps.h`](../../progs/kray_maps.h) | 123 | `28`개 BPF 맵 선언(`events` 4MiB + `pkt_events` 1MiB · `M:N`/스택 3맵), [`kprobe_enter_guard`](../../progs/kray_maps.h#L61), Step 5~7 꼬리 포함 |\n| **Step 9** | [`progs/kray_always_on_backfill.h`](../../progs/kray_always_on_backfill.h) | 264 | [`kray_log2_u64`](../../progs/kray_always_on_backfill.h#L65), [`kray_latency_bucket`](../../progs/kray_always_on_backfill.h#L64), [`kray_emit_backfill_stage`](../../progs/kray_always_on_backfill.h#L61)(`BPF_RB_NO_WAKEUP`/`FORCE_WAKEUP`) *(꼬리 포함)* |\n| **Step 10** | [`progs/kray_always_on.h`](../../progs/kray_always_on.h) | 267 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L21)(`weak`), [`kray_ringbuf_submit_flags`](../../progs/kray_always_on.h#L42), [`emit_kray_event`](../../progs/kray_always_on.h#L68) |\n| **Step 11** | [`progs/kray_common.h`](../../progs/kray_common.h) | 35 | Step 4·8·10을 묶는 우산 헤더. 완료 직후부터 `L2`~`L7` 모듈별 독립 컴파일 가능 |\n\n---\n\n## 4. 수신 입구와 네트워크 경로 — `L2 XDP` 3파일과 `L3 IP` 2파일 (`Step 12` ~ `Step 16`)\n\n공통 헤더가 준비되면 패킷이 네트워크 카드에 처음 닿는 순서 그대로 `L2` 3파일과 `L3` 2파일을 역추적·복원합니다. `L2`는 흐름 필터링과 `req_id` 발급([`record_l2_ingress_flow`](../../progs/l2_flow_helpers.h#L41))을 담은 [`progs/l2_flow_helpers.h`](../../progs/l2_flow_helpers.h)(`220`줄), 2단 VLAN 언래핑과 경계 증명 파서 [`progs/l2_parse_helpers.h`](../../progs/l2_parse_helpers.h)(`305`줄, `40 B` `v4_tcp` 단일 읽기·지연 `vlan_tci`), 그리고 4개 훅 진입점([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L21), [`net_dev_xmit`](../../progs/tracer_l2_xdp.bpf.c#L163))을 최상단에 배치한 [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c)(`200`줄)로 나뉩니다. `Step 14` 직후 `make -C progs tracer_l2_xdp.bpf.o`로 첫 컴파일을 통과시킨 뒤 `L3` 2파일(`l3_helpers.h` `288`줄 -> `tracer_l3_ip.bpf.c` `328`줄)을 마치고 `make -C progs tracer_l3_ip.bpf.o`를 즉시 확인합니다.\n\n---\n\n## 5. 전송 계층과 프로세스 전환 심장 — `L4` 4파일과 `L5` 5파일 (`Step 17` ~ `Step 25`)\n\n네트워크 계층 다음은 소켓과 서버 스레드 전환을 다루는 `L4` 4파일과 `L5` 5파일입니다. `L4`는 `l4_tcp_helpers.h`(`217`줄), [`is_benign_skb_drop_reason`](../../progs/l4_drop_helpers.h#L32)의 `l4_drop_helpers.h`(`204`줄), `AF_UNIX` `peer` 정규화의 `l4_udp_unix_helpers.h`(`335`줄), 14훅 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c)(`357`줄)을 완성하고 즉시 `make -C progs tracer_l4_tcp.bpf.o`로 검증합니다. 이어 `L5`는 `l5_recv`/`send`/`udp_recv`/`io_epoll` 4헬퍼와 21훅 [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c)(`342`줄)을 마친 뒤 `make -C progs tracer_l5_syscall.bpf.o`로 `320 B` 스택 한도를 점검합니다.\n\n---\n\n## 6. 스레드 인계, 함수 스택, 합본 빌드 — `L6`, `L7`, 합본 (`Step 26` ~ `Step 30`)\n\n마지막 커널 단계는 워커 스레드 인계의 `L6` 2파일([`progs/l6_sched_helpers.h`](../../progs/l6_sched_helpers.h) `204`줄 -> [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) `179`줄 · `6`훅)과 그림자 스택의 `L7` 2파일([`progs/l7_uprobe_helpers.h`](../../progs/l7_uprobe_helpers.h) `270`줄 -> [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) `78`줄 · `3`훅)입니다. 각 모듈 직후 `make -C progs tracer_l6_sched.bpf.o`와 `tracer_l7_uprobe.bpf.o`를 통과시킨 뒤 합본 [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c)(`37`줄)을 작성하고 `make -C progs all`로 6모듈 링크와 C 스켈레톤 생성을 완결합니다.\n\n```bash\n# 계층 완성 직후 개별 컴파일(즉시 피드백) -> 전체 링크 및 스켈레톤 생성\nmake -C progs tracer_l2_xdp.bpf.o && make -C progs tracer_l3_ip.bpf.o\nmake -C progs tracer_l4_tcp.bpf.o && make -C progs tracer_l5_syscall.bpf.o\nmake -C progs tracer_l6_sched.bpf.o && make -C progs tracer_l7_uprobe.bpf.o\nmake -C progs all && ls -lh progs/*.bpf.o progs/tracer_modular_combined.bpf.o progs/*.skel.h\n```\n\n---\n\n## 7. 1줄 의도적 파괴 실험 4종과 자가 점검\n\n코드를 다 친 뒤 원리를 체화하려면 핵심 안전 가드를 의도적으로 1줄씩 빼 보고 컴파일러, 리눅스 커널 검증기, 단위 테스트가 정확히 어느 지점에서 실패를 잡아내는지 직접 관찰한 다음 원복해야 합니다. 아래 4가지 실험은 `progs/`에서 가장 자주 실수하는 패킷 경계 증명, `320 B` 스택 한도, 정상 종료 드롭 필터, `M:N` 분할 송신 카운터 불변식을 손끝으로 검증하게 해 줍니다. 실험을 마친 뒤에는 반드시 변경한 1줄을 되돌리고 `make -C progs all`과 `sudo ./test_progs all`, `tests/test_phase1_mn_and_stack.py` 통과를 다시 확인합니다.\n\n| 실험 | 임시 파괴 위치 (1줄) | 기대되는 실패 신호 | 확인하는 커널 불변식 |\n| :-: | :--- | :--- | :--- |\n| **B7-1** | `progs/l2_parse_helpers.h`에서 `if (data + nh_off > data_end)` 경계 검사 1줄 주석 처리 | 실커널 `sudo ./test_progs all` 적재 시 BPF 검증기 `invalid access to packet` 거부 | XDP 직접 패킷 접근은 매 오프셋 전진마다 `data_end` 증명 필수 |\n| **B7-2** | `progs/l5_send_helpers.h` `record_tcp_sendmsg_egress()` 내부 중괄호 스코프 제거 | `make -C progs tracer_l5_syscall.bpf.o` 또는 `ADV-TEST-03` `320 B` 스택 초과 경고 | BPF 스택 `512 B`(프로젝트 가드 `320 B`)와 지역 변수 수명 분리 |\n| **B7-3** | `progs/l4_drop_helpers.h`에서 `SKB_DROP_REASON_QUEUE_PURGE` 분기 제거 | 정상 HTTP 연결 종료 시 `SKB Drops > 0` 오탐 발생 | 정상 TCP 소켓 정리 드롭을 네트워크 손실로 오판하지 않기 |\n| **B7-4** | `progs/kray_async_meta.h`에서 `sreq->inflight_counted` 중복 차감 가드 제거 | `tests/test_phase1_mn_and_stack.py` `T1-06`(2-chunk 분할 `send()`) 실패 | 다중 청크 응답에서 `tid_inflight_map` 카운터 언더플로 차단 |\n\n- **7장 자가 점검 질문**: (1) `kray_pkt_sample.h`가 `#include \"kray_maps.h\"`를 상단에 쓰지 않고 `kray_maps.h` 말미에서 꼬리 포함되는 이유는 무엇인가? (2) `kprobe__tcp_recvmsg`에서 Linux `5.14`와 `5.19+`의 `flags` 인자 레지스터가 어떻게 달라지는가? (3) `kray_always_on_handle`에서 64B 정렬 뷰(`kray_event_aligned_t`)가 필요한 이유는 무엇인가?\n\n다음 [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부](08_build_static_daemon_and_uprobe.md)에서는 생성한 `tracer_kernel.skel.h`를 커널에 올리고 이중 링버퍼를 소비하는 `daemon/` 30개 Modern C17 파일과 `tests/native/` 5개 파일을 역추적·복원 검증합니다."
    },
    {
      "id": "08_build_static_daemon_and_uprobe",
      "order": 8,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부",
      "summary": "학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장 · 1차 목표 핵심 뼈대 완료) — 7장에서 생성한 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 이중 링버퍼(64B events + 200B pkt_events)와 16슬롯 멀티 PID LRU perf-map 캐시를 명시적 kray_daemon_ctx로 구동하는 daemon/ 30개 Modern C17 파일(5,712줄)과 tests/native/ 5개 하네스를 파일별 즉시 .o 컴파일과 파괴 실험으로 역추적·복원하고 1차 목표를 완료합니다.",
      "headings": [
        "1. 사용자 공간 C17 멀티 번역 단위 구조와 가변 정적 전역 0개 원칙",
        "2. 히스토그램·16슬롯 멀티 PID LRU perf-map·컨텍스트·CLI·ELF 스캐너 (Step 1 ~ Step 6)",
        "3. 커널 사전 점검, 고아 플로우 정리, Uprobe 및 훅 부착 (Step 7 ~ Step 10)",
        "4. 이중 링버퍼 포매터 5개 .c와 main() 최상단 수명 주기 (Step 11 ~ Step 12)",
        "5. GNU C Library (glibc 2.34+) 파일별 .o 빌드와 1차 목표 완료 판정",
        "6. 1줄 의도적 파괴 실험 4종과 자가 점검"
      ],
      "path": "docs/learning/08_build_static_daemon_and_uprobe.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/08_build_static_daemon_and_uprobe.md",
      "markdown": "# [제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부\n\n> 학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장 · 1차 목표 핵심 뼈대 완료) — 7장에서 생성한 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 이중 링버퍼(64B events + 200B pkt_events)와 16슬롯 멀티 PID LRU perf-map 캐시를 명시적 kray_daemon_ctx로 구동하는 daemon/ 30개 Modern C17 파일(5,712줄)과 tests/native/ 5개 하네스를 파일별 즉시 .o 컴파일과 파괴 실험으로 역추적·복원하고 1차 목표를 완료합니다.\n\n**이전 장**: [[제작하기 07] 패킷의 커널 경로대로 progs/ Modern C17 29개 파일 의존성 역추적·복원 해부](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부](09_build_python_cli_and_verification_gates.md)\n\n---\n\n## 1. 사용자 공간 C17 멀티 번역 단위 구조와 가변 정적 전역 `0`개 원칙\n\n커널 이중 링버퍼 출구에서 초당 수만 건의 이벤트를 손실 없이 읽고, `cgroup v2` 저메모리 맵 축소·`autoload` 프루닝·`r2048:` `kretprobe` 등록·`ELF` `.eh_frame` 파싱·16슬롯 멀티 PID LRU perf-map 해석을 수행하는 일은 저오버헤드 C 바이너리가 맡습니다. `daemon/`은 가변 정적 전역 변수를 완전히 없애고(`POSIX` 시그널 전용 `g_kray_exiting` 1개만 유지) 명시적 `struct kray_daemon_ctx *`를 주고받는 `11`개 공개 헤더와 `19`개 독립 `.c` 번역 단위로 컴파일되어 `glibc` 실행 파일 `tracer_daemon`으로 링크되며, 모든 파일이 `<= 392`줄(`FF-10 <= 400`줄), 모든 함수가 순환 복잡도 `<= 15`를 지킵니다.\n\n| 순서 | 파일 | 줄 수 | 선행 의존 | 핵심 역할 |\n| :-: | :--- | :-: | :--- | :--- |\n| **Step 1** | [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | 200 | `progs/kray_common.h` | `32`버킷 `log2(us)` 히스토그램 ([`kray_hist_layer_label`](../../daemon/daemon_hist.h#L31), [`kray_hist_quantile_us`](../../daemon/daemon_hist.h#L88)) |\n| **Step 2** | [`daemon/daemon_perfmap_parse.h`](../../daemon/daemon_perfmap_parse.h) · [`daemon_perfmap_parse.c`](../../daemon/daemon_perfmap_parse.c) | 45 · 214 | 표준 C17 | 순수 `/tmp/perf-<pid>.map` 줄·16진수·오버플로·ANSI(CWE-117) 정제 파서 |\n| **Step 3** | [`daemon/daemon_perfmap.h`](../../daemon/daemon_perfmap.h) · [`daemon_perfmap.c`](../../daemon/daemon_perfmap.c) · [`daemon_perfmap_lru.c`](../../daemon/daemon_perfmap_lru.c) | 78 · 275 · 140 | `daemon_perfmap_parse.h` | `O_NOFOLLOW`(CWE-59)·`NSpid`·핫리로드 로더 + 16슬롯 멀티 PID LRU 캐시 |\n| **Step 4** | [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 176 | `kray_common.h`, `.skel.h`, `perfmap.h` | 명시적 `struct kray_daemon_ctx`, `KRAY_PROFILE_FULL`/`LOW_OVERHEAD`, `extern volatile sig_atomic_t g_kray_exiting`, `<sysexits.h>` |\n| **Step 5** | [`daemon/daemon_cli.h`](../../daemon/daemon_cli.h) · [`daemon_cli.c`](../../daemon/daemon_cli.c) · [`daemon_cli_usage.c`](../../daemon/daemon_cli_usage.c) | 30 · 374 · 93 | `daemon_types.h` | `getopt_long` 파서([`parse_cli_args`](../../daemon/daemon_cli.c#L36)), `-P`·`--capture-stack`·`--profile`, 도움말·배너 |\n| **Step 6** | [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) · [`daemon_elf_symbols.c`](../../daemon/daemon_elf_symbols.c) · [`daemon_dwarf_decode.c`](../../daemon/daemon_dwarf_decode.c) · [`daemon_dwarf_ehframe.c`](../../daemon/daemon_dwarf_ehframe.c) · [`daemon_aarch64_ret.c`](../../daemon/daemon_aarch64_ret.c) | 71 · 219 · 163 · 283 · 343 | `daemon_types.h` | `libelf` 심볼([`resolve_elf_symbol_offset`](../../daemon/daemon_elf_symbols.c#L62)), DWARF `.eh_frame`, ARM64 `RET` 스캔([`scan_aarch64_ret_offsets`](../../daemon/daemon_aarch64_ret.c#L238)) |\n| **Step 7** | [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) · [`daemon_preflight.c`](../../daemon/daemon_preflight.c) | 19 · 271 | `daemon_types.h` | 권한([`has_ebpf_capabilities`](../../daemon/daemon_preflight.c#L72)), `cgroup v2`, 사전 진단([`check_system_prerequisites`](../../daemon/daemon_preflight.c#L28)) |\n| **Step 8** | [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) · [`daemon_sweeper.c`](../../daemon/daemon_sweeper.c) | 39 · 322 | `daemon_types.h` | 30초 TTL 정리([`sweep_stale_flows`](../../daemon/daemon_sweeper.c#L46)), `r2048:` 부착·회수([`kray_attach_kernel_program`](../../daemon/daemon_sweeper.c#L104), [`kray_cleanup_kretprobe_registry`](../../daemon/daemon_sweeper.c#L126)) |\n| **Step 9** | [`daemon/daemon_uprobe.h`](../../daemon/daemon_uprobe.h) · [`daemon_uprobe.c`](../../daemon/daemon_uprobe.c) | 39 · 293 | `daemon_types.h`, `elf_ehframe.h` | 사용자 공간 Uprobe 및 AArch64 `RET` Uprobe 부착·링크 관리 |\n| **Step 10** | [`daemon/daemon_attach.h`](../../daemon/daemon_attach.h) · [`daemon_attach.c`](../../daemon/daemon_attach.c) | 52 · 265 | `sweeper.h`, `uprobe.h` | [`apply_bpf_autoload_filters`](../../daemon/daemon_attach.c#L20)(`--profile low-overhead` 프루닝 포함), [`attach_kernel_programs`](../../daemon/daemon_attach.c#L104), [`cleanup_daemon_state`](../../daemon/daemon_attach.c#L198) |\n| **Step 11** | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) · [`daemon_fmt_labels.c`](../../daemon/daemon_fmt_labels.c) · [`daemon_fmt_packet.c`](../../daemon/daemon_fmt_packet.c) · [`daemon_fmt_async.c`](../../daemon/daemon_fmt_async.c) · [`daemon_fmt_event.c`](../../daemon/daemon_fmt_event.c) · [`daemon_fmt_summary.c`](../../daemon/daemon_fmt_summary.c) | 67 · 313 · 146 · 198 · 332 · 260 | `daemon_types.h`, `daemon_hist.h` | 이중 링버퍼 콜백([`handle_telemetry_event`](../../daemon/daemon_fmt_event.c#L50), [`handle_packet_sample_event`](../../daemon/daemon_fmt_packet.c#L28)), LRU 스택 해석, [`print_always_on_kernel_histogram`](../../daemon/daemon_fmt_summary.c#L74) |\n| **Step 12** | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 392 | 공개 헤더 6종 | [`main`](../../daemon/tracer_daemon.c#L82) 최상단, `kray_daemon_ctx`, [`apply_bpf_map_sizing`](../../daemon/tracer_daemon.c#L268), `ring_buffer__poll(..., 10)` + `ring_buffer__consume()` + 배치 `fflush(stdout)` |\n\n---\n\n## 2. 히스토그램·16슬롯 멀티 PID LRU perf-map·컨텍스트·CLI·ELF 스캐너 (`Step 1` ~ `Step 6`)\n\n데몬 의존성 역추적·복원은 `libbpf` 의존성이 없는 리프 모듈인 [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h)(`200`줄)와 3종 perf-map 번역 단위(`daemon_perfmap_parse.c`, `daemon_perfmap.c`, `daemon_perfmap_lru.c`)에서 출발하며, 이 4개 파일은 macOS와 Linux 시뮬레이터 공유 라이브러리(`libtracer_kernel_sim`)에도 그대로 컴파일되어 멀티 PID 캐시 스래싱 차단을 단위 테스트로 직접 증명합니다. 이어 [`daemon/daemon_types.h`](../../daemon/daemon_types.h)에서 모든 상태를 `struct kray_daemon_ctx`에 담고, 명령줄 파서(`daemon_cli.c`·`daemon_cli_usage.c`)와 ELF/DWARF/ARM64 `RET` 4개 `.c` 번역 단위를 차례대로 작성합니다.\n\n---\n\n## 3. 커널 사전 점검, 고아 플로우 정리, Uprobe 및 훅 부착 (`Step 7` ~ `Step 10`)\n\n일곱 번째부터 열 번째 모듈 쌍은 커널 적재 전의 안전성 검증, 실행 중 맵 위생, 그리고 전 계층 훅 부착과 역순 회수를 명시적 `daemon_ctx`로 수행합니다. [`daemon/daemon_preflight.c`](../../daemon/daemon_preflight.c)(`271`줄)는 `CAP_BPF`·`CAP_PERFMON`·`CAP_NET_ADMIN` 권한과 `/sys/kernel/btf/vmlinux`를 점검하고 `cgroup v2` 여유 메모리 `< 64 MiB` 시 `daemon_ctx->cgroup_low_headroom`을 켭니다. 이어 [`daemon/daemon_sweeper.c`](../../daemon/daemon_sweeper.c)(`322`줄)가 30초 TTL 정리와 `r2048:` 부착·회수를, [`daemon/daemon_uprobe.c`](../../daemon/daemon_uprobe.c)(`293`줄)와 [`daemon/daemon_attach.c`](../../daemon/daemon_attach.c)(`244`줄)가 `autoload` 프루닝·부착·정리를 분담합니다.\n\n---\n\n## 4. 이중 링버퍼 포매터 5개 `.c`와 `main()` 최상단 수명 주기 (`Step 11` ~ `Step 12`)\n\n포매터 계층은 라벨·태그(`daemon_fmt_labels.c`), 전용 `pkt_events` 200B 콜백(`daemon_fmt_packet.c`), 16슬롯 멀티 PID LRU 스택 포매터(`daemon_fmt_async.c`), 전용 `events` 64B 콜백과 ARM64 `__ATOMIC_ACQUIRE` 배리어(`daemon_fmt_event.c`), 종료 요약·Prometheus 출력(`daemon_fmt_summary.c`) 5개 `.c` 번역 단위로 나눕니다. 마지막 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c)(`392`줄)는 `main()`에서 `kray_daemon_ctx`를 초기화한 뒤 `ring_buffer__new()`와 `ring_buffer__add()`로 두 링버퍼를 단일 `10 ms` `epoll` + `ring_buffer__consume()` 배치 `fflush(stdout)` 루프에 등록해 크기 분기 없이 7단계 수명 주기를 완결합니다.\n\n```text\n1. kray_daemon_ctx_init()      -- tracer_daemon.c: 설정·맵 FD·카운터·16슬롯 LRU 캐시 명시 초기화\n2. parse_cli_args()            -- daemon_cli.c: -P/--packets · --capture-stack 포함 getopt_long, EX_USAGE(64)\n3. check_system_prerequisites  -- daemon_preflight.c: 권한(EX_NOPERM=77), BTF, cgroup v2 저메모리 판정\n4. apply_bpf_map_sizing()      -- tracer_daemon.c: 저메모리 시 events(1MiB)·pkt_events(256KiB)·LRU 10맵 축소\n   apply_bpf_autoload_filters  -- daemon_attach.c: -L/-i/-b 미사용 프로브 적재 전 set_autoload(false) 프루닝\n5. tracer_kernel_bpf__load()   -- tracer_daemon.c: 커널 검증기 통과 및 28개 맵 생성\n6. attach_kernel_programs()    -- daemon_attach.c + daemon_uprobe.c: kretprobe r2048:, XDP, Uprobe(.eh_frame RET)\n7. ring_buffer__new + __add    -- tracer_daemon.c: events(64B) + pkt_events(200B) 단일 epoll 폴링 후 역순 정리\n```\n\n---\n\n## 5. `GNU C Library (glibc 2.34+)` 파일별 `.o` 빌드와 `1차 목표` 완료 판정\n\n루트 [`Makefile`](../../Makefile)(`220`줄)에는 `daemon/%.o: daemon/%.c` 규칙이 정의되어 있으므로 `daemon/`의 19개 `.c` 번역 단위는 전체를 기다리지 말고 한 파일을 칠 때마다 즉시 `make daemon/<이름>.o`로 `-std=gnu17 -Wall -Werror` 컴파일을 통과시켜야 합니다. 19개 `.o`를 링크해 `tracer_daemon`과 `verify_release_gate.py elf`를 확인한 뒤 Phase 3의 `tests/native/` 5개 파일([`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) -> [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) -> [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) -> [`mock_server.cpp`](../../tests/native/mock_server.cpp) -> [`test_progs.c`](../../tests/native/test_progs.c))까지 마치면 `1차 목표 핵심 뼈대`(`66`파일)가 완료됩니다.\n\n```bash\n# 번역 단위 1개 완성 직후 즉시 컴파일 예시 -> 전체 링크 및 1차 목표 핵심 뼈대 통과 확인\nmake daemon/daemon_cli.o && make daemon/daemon_fmt_packet.o && make tracer_daemon\nls -1 daemon/*.o | wc -l\npython3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs\nmake sim-lib mock-binaries test_progs && sudo ./test_progs all\n```\n\n---\n\n## 6. 1줄 의도적 파괴 실험 4종과 자가 점검\n\n`daemon/`의 30개 파일이 왜 멀티 번역 단위, 명시적 컨텍스트, 보안 `perf-map` 로더, 이중 링버퍼 구조로 나뉘었는지 손끝으로 체감하려면 아래 4가지 1줄 의도적 파괴 실험을 실행한 뒤 원복합니다. 각 실험은 심볼릭 링크 공격 차단(`CWE-59`), 다중 프로세스 `perf-map` 캐시 스래싱 방지, 가변 정적 전역 `0`건 계약, 그리고 `-P` 패킷 전용 링버퍼 다중화 불변식이 실제로 깨지는 장면을 즉시 보여 줍니다. 실험을 마친 뒤에는 반드시 1줄을 원복하고 `make tracer_daemon`과 `tests/test_phase1_mn_and_stack.py`(`19/19`) 통과를 다시 확인합니다.\n\n| 실험 | 임시 파괴 위치 (1줄) | 기대되는 실패 신호 | 확인하는 데몬 불변식 |\n| :-: | :--- | :--- | :--- |\n| **B8-1** | `daemon/daemon_perfmap.c` `open()`에서 `O_NOFOLLOW` 플래그 제거 | `tests/test_phase1_mn_and_stack.py` `T0-05` / `T1-03` 심볼릭 링크 거부 테스트 실패 | `/tmp/perf-<pid>.map` 심볼릭 링크 탈출(`CWE-59`) 차단 |\n| **B8-2** | `daemon/daemon_perfmap.h`에서 `KRAY_PERFMAP_LRU_SLOTS`를 `16U` -> `1U`로 임시 축소 | `tests/test_phase1_mn_and_stack.py` `T1-08` 16-PID 적중/축출 테스트 실패 | `-t 0` 다중 PID 환경에서 `perf-map` 재파싱 스래싱 방지 |\n| **B8-3** | `daemon/daemon_fmt_event.c` 상단에 `static int dummy_state = 0;` 추가 | `tests/test_phase1_mn_and_stack.py` `T1-10` 가변 정적 전역 `0`건 계약 실패 | `g_kray_exiting` 외 모든 상태는 `struct kray_daemon_ctx *` 경유 |\n| **B8-4** | `daemon/tracer_daemon.c`에서 `ring_buffer__add(rb, pkt_fd, ...)` 호출 주석 처리 | 실커널 `verify_live_kernel_packets.py` `-P` 패킷 레코드 `0`건으로 실패 | 단일 `epoll` 루프에서 `events`(64B)와 `pkt_events`(200B) 병행 소비 |\n\n- **8장 자가 점검 질문**: (1) `daemon/daemon_perfmap*.c` 3개 번역 단위가 리눅스 전용 `libbpf` 없이 macOS 시뮬레이터 공유 라이브러리에도 링크되는 이유는 무엇인가? (2) `ring_buffer__new` + `ring_buffer__add`가 단일 링버퍼 크기 분기(`sz == 200`)보다 안전한 이유는 무엇인가? (3) `g_kray_exiting`만 유일한 전역 변수(`volatile sig_atomic_t`)로 남겨 둔 POSIX 규격 이유는 무엇인가?\n\n다음 [[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부](09_build_python_cli_and_verification_gates.md)에서는 데몬 출력을 해석·시각화·검증하는 Python 제어 평면과 스크립트·테스트 전체를 역추적·복원 검증합니다."
    },
    {
      "id": "09_build_python_cli_and_verification_gates",
      "order": 9,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부",
      "summary": "학습 단계: Stage 3 · 제작하기 (3/3장 · 전체 9/9장 · 2차 목표 제어 평면·검증 -> 3차 목표 확장·웹·배포) — 데몬 출력을 해석·표시·진단·검증하는 무의존 Python 3.9+ 제어 평면(kray/ 96 + bin/kray = 97파일 · 27,323줄), 스크립트(11개), 플레이그라운드(5개), 테스트 스위트(16개)를 순환 임포트 0건 순서와 단계별 즉시 테스트 매핑으로 역추적·복원 검증합니다.",
      "headings": [
        "1. 순환 임포트 0건의 9단계 위상 순서와 목표별 즉시 테스트 전략",
        "2. 바이트 계약과 전송 어댑터 — Stage 0 ~ Stage 2 (abi, transport, 초기 cli)",
        "3. 상관 분석, 프로토콜·패킷 디스플레이, 심볼·SLA·렌더링 — Stage 3 ~ Stage 4",
        "4. 실행 파이프라인, 원격 게스트, 게이트웨이, 진입점 — Stage 5 ~ Stage 8",
        "5. 릴리스·실커널 검증·쇼케이스 스크립트와 플레이그라운드 (Stage 9A)",
        "6. 16개 테스트 스위트 연계 실행, FF-10 게이트 및 1줄 파괴 실험 (Stage 9B)"
      ],
      "path": "docs/learning/09_build_python_cli_and_verification_gates.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/09_build_python_cli_and_verification_gates.md",
      "markdown": "# [제작하기 09] 무의존 Python 제어 평면 97개 파일과 전체 게이트(총 219개 파일) 의존성 역추적·복원 해부\n\n> 학습 단계: Stage 3 · 제작하기 (3/3장 · 전체 9/9장 · 2차 목표 제어 평면·검증 -> 3차 목표 확장·웹·배포) — 데몬 출력을 해석·표시·진단·검증하는 무의존 Python 3.9+ 제어 평면(kray/ 96 + bin/kray = 97파일 · 27,323줄), 스크립트(11개), 플레이그라운드(5개), 테스트 스위트(16개)를 순환 임포트 0건 순서와 단계별 즉시 테스트 매핑으로 역추적·복원 검증합니다.\n\n**이전 장**: [[제작하기 08] 링버퍼 출구에서 이벤트·패킷을 소비하는 glibc Modern C17 멀티 번역 단위 데몬 30개 파일과 하네스 역추적·복원 해부](08_build_static_daemon_and_uprobe.md) · **219파일 의존성 역추적 해부도**: [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)\n\n---\n\n## 1. 순환 임포트 0건의 9단계 위상 순서와 목표별 즉시 테스트 전략\n\n`kray/` 아래 96개 `.py` 모듈과 `bin/kray`를 추상 구문 트리(`AST`)로 검증하면 전방·순환 임포트는 `0`건입니다. 다만 `kray/cli/` 안에 리프 헬퍼와 최상위 진입점이 섞여 있으므로 아래 9단계 위상 순서와 패키지 말미 `__init__.py` 규칙을 지켜야 매 파일 직후 `python3 -B -W error -c \"import <모듈>\"`이 통과합니다. 특히 테스트를 맨 끝까지 미루지 말고 `Stage 0~3C -> abi/proto/perf_map 단위 테스트`, `Stage 4~7 -> runtime/gateway/sla 단위 테스트`, `Stage 8 -> CLI 테스트`로 묶어 `2차 목표 제어 평면·검증`을 먼저 마친 뒤 `3차 목표 확장·웹·배포`로 확장합니다.\n\n---\n\n## 2. 바이트 계약과 전송 어댑터 — Stage 0 ~ Stage 2 (`abi`, `transport`, 초기 `cli`)\n\n제어 평면 의존성 역추적·복원의 출발점은 커널 데몬의 출력을 받아들이는 순수 바이너리 계약(`Stage 0`), 안전 입출력 어댑터(`Stage 1`), 그리고 하위 계층이 공통으로 참조하는 초기 명령줄 리프 모듈(`Stage 2`)입니다. Python 3 PEP 420 암묵적 네임스페이스 패키지 규칙을 활용하므로 각 하위 패키지의 `__init__.py`는 해당 단계의 마지막에 작성해야 전방 임포트 충돌이 생기지 않습니다. 특히 `kray/abi/events.py`는 C의 `64`바이트 `kray_event_t`와 `16`바이트 `kray_runtime_cfg_t`를 자연 정렬된 `ctypes.LittleEndianStructure`로 1:1 매핑해 Python `3.9`~`3.15+`에서 경고 없이 동작합니다.\n\n| 단계 | 디렉터리 · 파일 순서 (왼쪽 -> 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시) |\n| :-: | :--- | :--- | :--- |\n| **Stage 0** | `kray/__init__.py` -> `kray/abi/constants.py` -> `events.py` -> `metadata_decoder.py` -> `abi/__init__.py` -> `kray/catalog_100.py` -> `kray/_pep517.py` | 16B/64B 바이너리 ABI 구조체, 계층·플래그 상수, 100시나리오 정적 테이블, 무의존 PEP 517 백엔드 | `python3 -B -W error -c \"import kray.abi, kray.catalog_100\"` |\n| **Stage 1** | `kray/transport/`: `cache_store.py`, `process_runner.py`, `safe_regex.py` -> `cli_policy.py` -> `ssh_transport.py` -> `__init__.py` | `O_NOFOLLOW` 캐시, `ManagedSubprocess`, ReDoS 방어 정규식, `NO_COLOR`/`SIGPIPE`, SSH ControlMaster | `python3 -B -W error -c \"import kray.transport\"` |\n| **Stage 2** | `kray/cli/daemon_locator.py`, `trace_args.py` -> `completion.py`, `kray_help.py`, `kray/help_docs.py`, `kray/cli/doctor.py` | 데몬 탐색기, `-P/--packets`·`--packet-format` 인자 검증기, 셸 자동완성, 도움말, `doctor` 사전 진단 | `python3 -B -W error -c \"import kray.cli.daemon_locator, kray.cli.trace_args, kray.cli.doctor\"` |\n\n---\n\n## 3. 상관 분석, 프로토콜·패킷 디스플레이, 심볼·SLA·렌더링 — Stage 3 ~ Stage 4\n\n기반 계층 위에는 데몬이 흘려보낸 이벤트와 패킷 샘플을 의미 있는 진단 정보로 바꾸는 5개 도메인 패키지를 올립니다. `correlator`가 `64`바이트 이벤트를 `req_id`별로 묶고, `proto`가 오프라인 30종 해부기와 실시간 200바이트 패킷 디스플레이([`kray/proto/packet_display.py`](../../kray/proto/packet_display.py), 민감 헤더 자동 마스킹 포함)를 제공합니다. 이어 `symbolicator`가 `/proc/<pid>/maps`와 `ELF` 오프셋을 역매핑하고, `sla`가 개방 루프 벤치마크 통계를 계산하며, `render`가 이스케이프 강제 HTML 대시보드와 Graphviz·Mermaid 출력을 생성합니다.\n\n| 단계 | 디렉터리 · 파일 순서 (왼쪽 -> 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시) |\n| :-: | :--- | :--- | :--- |\n| **Stage 3A** | `kray/correlator/`: `request_correlator.py` -> `sim_correlator.py` -> `__init__.py` | `req_id`별 이벤트 상관, TTL 만료, 드롭 수·스레드 토폴로지 해석 | `python3 -B -W error -c \"import kray.correlator\"` |\n| **Stage 3B** | `kray/proto/`: `models.py`, `sample_factories.py` -> `dissectors_l3_l4.py`, `dissectors_l2_l4.py`, `dissectors_l7_db_mq.py`, `dissectors_l7_data.py`, `l7_storage.py`, `l7_web.py` -> `catalog.py` -> `detector.py`, `packet_display.py`, `sample_builder.py` -> `formatter.py` -> `__init__.py` | 30종 오프라인 프로토콜 해부기(L3/L4·DB/MQ 분리) + 실시간 200B 패킷 16진수·ASCII·마스킹 디스플레이(`packet_display.py`) | `python3 -B -W error -c \"import kray.proto, kray.proto.packet_display\"` |\n| **Stage 3C** | `kray/symbolicator/`: `proc_maps.py`, `toolchain.py`, `perf_map.py` -> `source_extractor.py`, `elf_parser.py` -> `disassembler.py` -> `symbolicator.py` -> `__init__.py` | PIE/ASLR 역매핑, `.symtab`/`.dynsym`, 보안 `/tmp/perf-<pid>.map`(`O_NOFOLLOW`·`NSpid`·핫리로드) | `python3 -B -W error -c \"import kray.symbolicator\"` |\n| **Stage 3D** | `kray/sla/`: `c_templates.py`, `openloop_stats.py` -> `kernel_introspect.py`, `scorecard_sections.py`, `scorecard_renderer.py` -> `harness_runner.py` -> `bpf_introspect.py`, `pillars.py` -> `runner.py` -> `__init__.py` | 임베디드 C 부하 생성기, `bpftool -j` 조회, `RFC 3393/5481` 지터, `ABABAB` 성적표 섹션 렌더러 | `python3 -B -W error -c \"import kray.sla\"` |\n| **Stage 4** | `kray/render/`: `dashboard_html.py`, `text_exporters.py` -> `graphviz_renderer.py` -> `__init__.py` | XSS 방어 HTML 대시보드, 7계층 텍스트 매트릭스, DOT/SVG 그래프 | `python3 -B -W error -c \"import kray.render\"` |\n\n---\n\n## 4. 실행 파이프라인, 원격 게스트, 게이트웨이, 진입점 — Stage 5 ~ Stage 8\n\n도메인 모듈이 모두 완성되면 실제 캡처 실행과 외부 연동 인터페이스를 조립하는 `Stage 5`~`Stage 8`을 역추적·복원합니다. `runtime`은 로컬 데몬·원격 SSH·C 시뮬레이터에서 들어오는 JSON Lines 이벤트·패킷·비동기 메타를 파싱해 7계층 진단 번들과 `DRAFT-4` 정적 스냅샷(`slo_snapshot.py`)을 조립하고, `remote_target`은 원격 리눅스 게스트 안의 배치 검증을 담당합니다. 이어 `gateway`에서 루프백 전용 `REST`·`MCP`·`TUI` 서버를 올린 뒤, `Stage 8`에서 `snapshot_cli.py`, `kray trace`, `kray_main.py`, `bin/kray`까지 연결하면 제어 평면 `97`개 파일이 완성됩니다.\n\n| 단계 | 디렉터리 · 파일 순서 (왼쪽 -> 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시) |\n| :-: | :--- | :--- | :--- |\n| **Stage 5** | `kray/runtime/`: `comparison.py`, `port_discovery.py`, `bpf_map_ops.py`, `c_harness_bridge.py` -> `capture_parser.py`, `slo_snapshot.py`, `sim_capture.py`, `layer_metrics.py` -> `diagnostics_layers.py` -> `diagnostics_timeline.py` -> `diagnostics_hops.py` -> `diagnostics_builder.py`, `linux_daemon_runner.py` -> `remote_vm_capture.py` -> `live_capture.py` -> `pipeline.py` -> `__init__.py` | 로컬/원격/시뮬레이터 캡처 오케스트레이션, `DRAFT-4` `R_net`/`R_tail`/`R_verdict` 스냅샷, 7계층 진단 빌더 | `python3 -B -W error -c \"import kray.runtime, kray.runtime.slo_snapshot\"` |\n| **Stage 6** | `kray/cli/remote_trace_ops.py`, `remote_claims.py`, `remote_batch_handlers.py` -> `remote_verify_ops.py` -> `kray/cli/__init__.py` -> `kray/remote_target.py` | 원격 리눅스 게스트 5대 클레임·100시나리오 전략 핸들러 배치 실행기 | `python3 -B -W error -c \"import kray.remote_target\"` |\n| **Stage 7** | `kray/gateway/`: `state_store.py` -> `mcp_server.py`, `tui.py` -> `rest_server.py` -> `__init__.py` | 루프백 CSRF/Bearer 가드 REST(`_RestRequestHandlerBase`), JSON-RPC 2.0 MCP, TUI | `python3 -B -W error -c \"import kray.gateway\"` |\n| **Stage 8** | `kray/cli/agent_cli.py`, `snapshot_cli.py`, `kray/host_ops_install.py`, `kray/host_ops_suites.py` -> `kray/host_ops.py` -> `kray/cli/kray_trace.py`, `kray/verify_scenarios.py` -> `kray/cli/krayctl_main.py` -> `kray/cli/kray_main.py` -> `kray/__main__.py` -> `bin/kray` | 최상위 서브커맨드(`trace`·`snapshot` 포함) 통합 라우팅, `EX_USAGE(64)` 가드, `bin/kray` 래퍼 | `python3 -B bin/kray --version && python3 -B bin/kray snapshot --list-profiles` |\n\n---\n\n## 5. 릴리스·실커널 검증·쇼케이스 스크립트와 플레이그라운드 (`Stage 9A`)\n\n제어 평면을 마친 뒤에는 패키징·릴리스·실커널 패킷·Phase 1·DRAFT-4 검증·쇼케이스 생성 스크립트 `11`개(`scripts/*.py`), 정적 웹 자산(`docs/index.html`, `styles.css`, `app.js`), `tapes/` 녹화 스크립트 `9`개, `ref/sync_ref.py`, `install.sh`, 지속적 통합·릴리스 워크플로(`.github/workflows/ci.yml`, `release.yml`), 그리고 `playground/` `5`개 파일을 작성합니다. 특히 실커널 검증기 [`scripts/verify_live_kernel_packets.py`](../../scripts/verify_live_kernel_packets.py)·[`scripts/verify_phase1_live_e2e.py`](../../scripts/verify_phase1_live_e2e.py)·[`scripts/verify_draft4_snapshot.py`](../../scripts/verify_draft4_snapshot.py)와 [`playground/`](../../playground/)를 테스트 스위트보다 먼저 작성해야 합니다.\n\n---\n\n## 6. 16개 테스트 스위트 연계 실행, `FF-10` 게이트 및 1줄 파괴 실험 (`Stage 9B`)\n\n테스트 스위트 `16`개(`tests/*.py`)는 맨 마지막에 한꺼번에 돌리기보다 각 기능 단계를 끝낼 때마다 해당 테스트를 먼저 작성·실행해 피드백을 좁히는 편이 효과적입니다. 예를 들어 `Stage 3` 완료 시 `test_unit_abi_proto_symbolicator.py`와 `test_phase1_mn_and_stack.py`로 바이트 계약·디섹터·`perf_map`을 검증하고, `Stage 7~8` 완료 시 `test_unit_runtime_gateway_correlator.py`·`test_unit_transport_and_sla.py`·`test_cli_installable.py`를 통과시킨 뒤, `test_verification_suite.py` -> `test_audit_remediations.py` -> `test_advanced_quality.py`(`FF-01..10`) 순서로 전체 `219`개 파일 검증을 완결합니다.\n\n| 실험 | 임시 파괴 위치 (1줄) | 기대되는 실패 신호 | 확인하는 제어 평면 불변식 |\n| :-: | :--- | :--- | :--- |\n| **B9-1** | `kray/abi/events.py` `KrayEvent`에 임의 `c_uint8` 필드 1개 추가 | `tests/test_phase1_mn_and_stack.py` `T0-01` (`64 B` ABI 불변식) 즉시 실패 | 커널 C `kray_event_t`와 Python `ctypes` 구조체의 `64 B` 정합성 |\n| **B9-2** | `kray/cli/kray_trace.py`에서 데모 전용 `--proto` 차단 분기 제거 | `tests/test_cli_installable.py` `EX_USAGE (64)` 실패 닫힘 테스트 실패 | 운영 진입점에서 모호한 옵션 무시 금지 |\n| **B9-3** | `kray/proto/packet_display.py`에서 `Authorization` 헤더 마스킹 정규식 비활성화 | `tests/test_audit_remediations.py` 자격증명 마스킹 회귀 테스트 실패 | 실시간 `-P` 패킷 출력 시 자격증명 유출 차단 |\n\n```bash\nfind . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true\nruff check --no-cache kray scripts playground tests\nruff check --no-cache --select C901 --config \"lint.mccabe.max-complexity=10\" kray scripts playground tests\nmake clean && make sim-lib mock-binaries\nmake test-offline\nPYTHONDONTWRITEBYTECODE=1 python3 -B scripts/build_site.py --check --strict --json\n```\n\n- **9장 자가 점검 질문**: (1) `kray/runtime/diagnostics_timeline.py`를 `diagnostics_hops.py`보다 먼저 작성해야 하는 이유는 무엇인가? (2) 왜 `kray/cli/` 모듈들을 한 번에 작성하지 않고 `Stage 2`, `Stage 6`, `Stage 8`로 나누어 배치했는가? (3) `FF-10` 적합도 게이트가 강제하는 C 파일 줄 수와 언어별 순환 복잡도 상한은 얼마인가?\n\n> 참고: 전체 `219`개 파일의 1:1 체크리스트와 `1차`·`2차`·`3차 목표` 판정 기준은 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)에서, 40회 무맥락·무캐시 감사 이력은 [`references/audit_rounds/40_rounds_audit_log.md`](../../references/audit_rounds/40_rounds_audit_log.md)에서 확인할 수 있습니다."
    }
  ],
  "reference_pillars": [
    {
      "id": "blueprint-219",
      "badge": "반증 기반 코드베이스 해부 · 219파일 100%",
      "title": "219파일 의존성 역추적 해부도 (1차 목표 → 2차 목표 → 3차 목표 · AST 전방 임포트 0건)",
      "path": "references/05_full_follow_along_blueprint.md",
      "summary": "progs/Makefile 선행 배치, 계층별 즉시 .bpf.o · 번역 단위별 make daemon/<name>.o 컴파일 명령, 1차 목표(66파일)→2차 목표(120파일)→3차 목표(33파일) 의존성 역추적·복원 검증 체크리스트.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/references/05_full_follow_along_blueprint.md",
      "markdown": "# 반증 기반 코드베이스 해부 · 219파일 의존성 역추적 해부도 (Modern C17 멀티 번역 단위 · AST·#include 위상 정렬)\n\n이 문서는 **반증 기반 코드베이스 해부 (Falsification-Driven Program Comprehension)** 방식(이미 안다고 가정한 동작도 가설로 두고 원본 코드·검증기·1줄 파괴 실험으로 직접 반증하며 확인)에 맞춰, 저장소의 **실행·빌드·테스트·웹·VHS 녹화·지속적 통합 소스 파일 전체(219개, 100%)**를 패킷 물리 흐름(`L2 -> L3 -> L4 -> L5 -> L6 -> L7 -> Egress -> 이중 링버퍼 -> 멀티 번역 단위 데몬 -> 제어 평면 -> 검증`)과 전방 의존성 위상 순서에 맞춰 누락 없이 역추적·복원 검증할 수 있도록 동기화한 1:1 해부도입니다.\n\n- **Modern C17 · 멀티 번역 단위 원칙**: `progs/` 29개 C·헤더(`<= 379`줄 · 28 BPF 맵)와 `daemon/` 30개 C·헤더(`11` 공개 헤더 + `19` `.c` 번역 단위 · `<= 386`줄 · 가변 정적 전역 `0`개) 전체가 `ISO/IEC 9899:2018 (-std=gnu17)`, 전방 선언 기반 탑다운 읽기 순서, `<= 400`줄 파일 상한(`FF-10`)을 충족합니다.\n- **명시적 제외 범위 (비실행 문서·생성 산출물·보관 아카이브)**: 산문 문서(`README.md`, `LICENSE`, `docs/*.md`, `docs/learning/`, `docs/specifications/` 등), 자동 생성·증거 데이터 산출물(`docs/data.json`, `docs/data.js`, `docs/samples/`, `docs/assets/`, `docs/audit_and_verification/*.json`, `docs/docsync/*.json`, `docs/experiment_archives/prompts/sessions.tsv`), 근거 허브(`references/`), 외부 원전 스냅샷·매니페스트(`ref/` 중 `ref/sync_ref.py` 제외 전부), 백로그(`backlog/`), 배지(`badges/`), 메타 설정(`.gitignore`, `.docsync.json`).\n- **학습서 연계**: 이론(`docs/learning/01~03`) -> 실습(`04~06`) -> 제작(`07`: Phase 1, `08`: Phase 2~3, `09`: Phase 4~7).\n- **무캐시 확인 원칙**: 모든 Python 확인 명령은 `PYTHONDONTWRITEBYTECODE=1 python3 -B`로 실행해 바이트코드 캐시 오염을 차단합니다.\n## 학습 완주를 위한 3개 목표 (`1차 목표 -> 2차 목표 -> 3차 목표`)\n\n전체 `219`개 파일(`76,930`줄)을 한 번에 평면 진행하기보다 아래 3개 목표로 끊어 검증하면 핵심 커널·데몬 계측 원리를 먼저 완주할 수 있습니다.\n\n| 목표 | 대상 범위 | 파일 / 줄 수 | 통과 판정 기준 |\n| :---: | :--- | :---: | :--- |\n| **1차 목표 · 핵심 뼈대** | Phase 1(`progs/` 29 + `progs/Makefile` + `Makefile`) + Phase 2(`daemon/` 30) + Phase 3(`tests/native/` 5) | `66`파일 · `15,896`줄 (`20.7%`) | `make all` · `verify_release_gate.py elf` · `sudo ./test_progs all`(`7/7`, `28`맵) · `tracer_daemon` 단독 실커널 추적 |\n| **2차 목표 · 제어 평면·검증** | Phase 3 패키징 3 + Phase 4(`kray/` + `bin/kray` 97) + Phase 5 실커널 검증기(`verify_*.py` 4) + Phase 7(`tests/*.py` 16) | `120`파일 · `49,440`줄 (`64.3%`) | `make test-offline`(`210/210`) · `test_live_packets`(`23/23`) · `test_verification_suite`(`24/24`) · `verify_phase1_live_e2e`(`8/8`) · `verify_live_kernel_packets`(`9/9`) |\n| **3차 목표 · 확장·웹·배포** | Phase 5 잔여(웹 자산·VHS 테이프·릴리스/CI·`install.sh` 28) + Phase 6(`playground/` 5) | `33`파일 · `11,594`줄 (`15.1%`) | `build_site.py --check --strict --json` (`PASS`) · `test_scen_105` · `playground` 실행 · `sh -n install.sh` |\n\n## Phase 1 · 커널 확장 버클리 패킷 필터 Modern C17 모듈 및 빌드 규칙 (`progs/` 29 C·헤더 + `progs/Makefile` + 루트 `Makefile`) (31파일 · 6,773줄)\n\n학습서 7장 대응 (**1차 목표 · 핵심 뼈대**). [`progs/Makefile`](../progs/Makefile)을 `#1`에 먼저 배치해 `L2`~`L7` 모듈을 하나 완성할 때마다 `make -C progs <모듈>.bpf.o`로 즉시 컴파일 피드백을 받도록 정렬했습니다. 모든 C·헤더 파일을 `<= 380`줄(`FF-10 <= 400`줄), Modern C17(`-std=gnu17`), 전방 선언 기반 탑다운 순서로 분해했으며, 이중 링버퍼(`events` 4MiB + `pkt_events` 1MiB) 포함 `28`개 맵과 꼬리 포함 헤더 의존성을 준수합니다.\n\n| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |\n| :-: | :--- | :-: | :--- | :--- | :--- |\n| 1 | [`progs/Makefile`](../progs/Makefile) | 66 | Modern C17(`-std=gnu17`) BPF 마이크로 모듈 컴파일·`bpftool` 링크·스켈레톤 자동 의존성 빌드 규칙 | 없음 (리프) | `make -n -C progs all` (규칙 구문 확인) |\n| 2 | [`progs/kray_bpf_core_compat.h`](../progs/kray_bpf_core_compat.h) | 188 | BPF CO-RE 매크로, SEC(.maps) 선언, 23종 트레이스포인트 인자 구조체 | 없음 (리프) | `test -s progs/kray_bpf_core_compat.h` (`#14` 완료 시 `make -C progs tracer_l2_xdp.bpf.o` 검증) |\n| 3 | [`progs/kray_abi_always_on.h`](../progs/kray_abi_always_on.h) | 112 | Always-On 커널 히스토그램(`32`버킷) · `req_exemplar_t` · 꼬리 지연 역추적 상수 ABI 헤더 | `kray_abi.h` 말미에서 꼬리 포함(선작성) | `test -s progs/kray_abi_always_on.h` |\n| 4 | [`progs/kray_abi.h`](../progs/kray_abi.h) | 379 | 64B `kray_event_t` · 200B `kray_pkt_sample_t` · 16B `kray_runtime_cfg_t` · `_Static_assert` ABI 정본 (`<= 400`줄) | `kray_bpf_core_compat.h`, `kray_abi_always_on.h`(꼬리 포함) | `test -s progs/kray_abi.h` (`#14` 완료 시 `_Static_assert` 64B/200B 컴파일 검증) |\n| 5 | [`progs/kray_pkt_sample.h`](../progs/kray_pkt_sample.h) | 264 | 전용 `pkt_events` 링버퍼로 200B 라이브 패킷 샘플(`kray_pkt_sample_t`)을 방출하는 XDP/`sk_buff`/유저 캡처 헬퍼 | `kray_maps.h` 말미에서 `28`맵 선언 직후 꼬리 포함(선작성) | `test -s progs/kray_pkt_sample.h` |\n| 6 | [`progs/kray_sock_handoff.h`](../progs/kray_sock_handoff.h) | 319 | 소켓 4-튜플 추출(`populate_sock_flow_key`) 및 64슬롯 락프리 futex 핸드오프 링 헬퍼 | `kray_maps.h` 말미에서 `28`맵 선언 직후 꼬리 포함(선작성) | `test -s progs/kray_sock_handoff.h` |\n| 7 | [`progs/kray_async_meta.h`](../progs/kray_async_meta.h) | 266 | ADR-02 Phase 1 `M:N` 소켓 동시성 추적(`tid_inflight_map`), 상호 `MULTIPLEXED_TID` 승격 및 꼬리 사용자 스택 캡처 헬퍼 | `kray_maps.h` 말미에서 `28`맵 선언 직후 꼬리 포함(선작성) | `test -s progs/kray_async_meta.h` |\n| 8 | [`progs/kray_maps.h`](../progs/kray_maps.h) | 123 | 28개 BPF 맵 선언(`events` 4MiB + 전용 `pkt_events` 1MiB 이중 링버퍼·`tid_inflight_map`·`req_async_meta_map`·`user_stack_map` 포함) | `kray_abi.h`, 위 꼬리 포함 3헤더(`#5`~`#7`) | `test -s progs/kray_maps.h` (`#14` 완료 시 `28`맵 컴파일 검증) |\n| 9 | [`progs/kray_always_on_backfill.h`](../progs/kray_always_on_backfill.h) | 254 | `log2(us)` 버킷 계산, 7슬롯 `req_exemplar_t` 누적 및 꼬리 지연 역추적 백필 방출 헬퍼 | `kray_always_on.h` 말미에서 꼬리 포함(선작성) | `test -s progs/kray_always_on_backfill.h` |\n| 10 | [`progs/kray_always_on.h`](../progs/kray_always_on.h) | 243 | 전역 약결합(`weak`) `kray_always_on_handle`, `emit_kray_event` 및 64B 정렬 링버퍼 방출 진입점 (`<= 400`줄) | `kray_maps.h`, `kray_always_on_backfill.h`(꼬리 포함) | `test -s progs/kray_always_on.h` (`#14` 완료 시 `weak` 서브프로그램 컴파일 검증) |\n| 11 | [`progs/kray_common.h`](../progs/kray_common.h) | 35 | kray_abi.h · kray_maps.h · kray_always_on.h 통합 우산 헤더 | `kray_abi.h`, `kray_maps.h`, `kray_always_on.h` | `test -s progs/kray_common.h` (`#14`부터 계층별 `.bpf.o` 단독 컴파일 가능) |\n| 12 | [`progs/l2_flow_helpers.h`](../progs/l2_flow_helpers.h) | 220 | L2 수신 4-튜플 필터링·`req_id` 최초 발급(`record_l2_ingress_flow`) 및 포트 매칭 헬퍼 | `kray_common.h` | `test -s progs/l2_flow_helpers.h` |\n| 13 | [`progs/l2_parse_helpers.h`](../progs/l2_parse_helpers.h) | 253 | XDP/sk_buff 2단 VLAN 언래핑 및 IPv4/IPv6/ARP/ICMP 헤더 경계 증명 파서 | `l2_flow_helpers.h` | `test -s progs/l2_parse_helpers.h` |\n| 14 | [`progs/tracer_l2_xdp.bpf.c`](../progs/tracer_l2_xdp.bpf.c) | 210 | L2 XDP 수신·`netif_receive_skb`·`net_dev_queue`·`net_dev_xmit` 4훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l2_xdp.bpf.o` (모듈 단독 즉시 컴파일) |\n| 15 | [`progs/l3_helpers.h`](../progs/l3_helpers.h) | 288 | L3 IPv4/IPv6/ICMP/ARP 패킷 헤더 추출 및 `skb_egress_map` 송신 상관 인라인 헬퍼 | `kray_common.h` | `test -s progs/l3_helpers.h` |\n| 16 | [`progs/tracer_l3_ip.bpf.c`](../progs/tracer_l3_ip.bpf.c) | 317 | L3 IPv4/IPv6/ICMP/ARP 수신·송신 6훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l3_ip.bpf.o` (모듈 단독 즉시 컴파일) |\n| 17 | [`progs/l4_tcp_helpers.h`](../progs/l4_tcp_helpers.h) | 217 | L4 TCP 수신(`handle_tcp_rcv_common`)·상태 전이·재전송·송신 공통 인라인 헬퍼 | `kray_common.h` | `test -s progs/l4_tcp_helpers.h` |\n| 18 | [`progs/l4_drop_helpers.h`](../progs/l4_drop_helpers.h) | 204 | `kfree_skb` 정상 종료(`QUEUE_PURGE` 등) CO-RE 필터 및 패킷 손실 4-튜플 복원 헬퍼 | `kray_common.h` | `test -s progs/l4_drop_helpers.h` |\n| 19 | [`progs/l4_udp_unix_helpers.h`](../progs/l4_udp_unix_helpers.h) | 335 | UDP IPv4/IPv6 송수신 및 `AF_UNIX` `unix_sock->peer` 정규화 인라인 헬퍼 | `kray_common.h` | `test -s progs/l4_udp_unix_helpers.h` |\n| 20 | [`progs/tracer_l4_tcp.bpf.c`](../progs/tracer_l4_tcp.bpf.c) | 357 | L4 TCP·UDP·`AF_UNIX`·`kfree_skb`·재전송 14훅 전방 선언 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l4_tcp.bpf.o` (모듈 단독 즉시 컴파일) |\n| 21 | [`progs/l5_recv_helpers.h`](../progs/l5_recv_helpers.h) | 212 | `tcp_recvmsg` 인그레스 소비(`consume_tcp_recvmsg_ingress`)·소켓 체류(`dwell_ns`)·`active_ctx_map` 인계 헬퍼 | `kray_common.h` | `test -s progs/l5_recv_helpers.h` |\n| 22 | [`progs/l5_send_helpers.h`](../progs/l5_send_helpers.h) | 228 | `tcp_sendmsg` 송신 인계·기록(`record_tcp_sendmsg_egress`)·완료 이벤트 방출·분할 송신 회계 헬퍼 | `kray_common.h` | `test -s progs/l5_send_helpers.h` |\n| 23 | [`progs/l5_udp_recv_helpers.h`](../progs/l5_udp_recv_helpers.h) | 198 | UDP IPv4/IPv6 `udp_recvmsg` 수신 소비 및 `active_ctx_map` 바인딩 헬퍼 | `l5_recv_helpers.h` | `test -s progs/l5_udp_recv_helpers.h` |\n| 24 | [`progs/l5_io_epoll_helpers.h`](../progs/l5_io_epoll_helpers.h) | 155 | 공유 `epoll_wait`/`epoll_pwait` 핸들러, 페이지 폴트 및 블록 입출력(NVMe/BIO) 지연 헬퍼 | `l5_recv_helpers.h` | `test -s progs/l5_io_epoll_helpers.h` |\n| 25 | [`progs/tracer_l5_syscall.bpf.c`](../progs/tracer_l5_syscall.bpf.c) | 342 | L5 `tcp_recvmsg`/`tcp_sendmsg`/`udp_recvmsg`/`epoll`/`mm_fault`/블록 입출력 21훅 탑다운 모듈 (`<= 350`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l5_syscall.bpf.o` (모듈 단독 즉시 컴파일) |\n| 26 | [`progs/l6_sched_helpers.h`](../progs/l6_sched_helpers.h) | 204 | L6 `futex` 64슬롯 핸드오프, `sched_waking` 자기 깨움 제외, `runqlat`/`acc_off_cpu_ns` 누적 헬퍼 | `kray_common.h` | `test -s progs/l6_sched_helpers.h` |\n| 27 | [`progs/tracer_l6_sched.bpf.c`](../progs/tracer_l6_sched.bpf.c) | 179 | L6 `futex`/`sched_waking`/`sched_wakeup`/`sched_switch` 6훅 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l6_sched.bpf.o` (모듈 단독 즉시 컴파일) |\n| 28 | [`progs/l7_uprobe_helpers.h`](../progs/l7_uprobe_helpers.h) | 270 | L7 Uprobe 16단계 그림자 스택 푸시·팝, `SP` 워터마크 가드 및 예외 축소(collapse) 헬퍼 | `kray_common.h` | `test -s progs/l7_uprobe_helpers.h` |\n| 29 | [`progs/tracer_l7_uprobe.bpf.c`](../progs/tracer_l7_uprobe.bpf.c) | 78 | L7 Uprobe 진입·반환·ARM64 `RET` 3훅 탑다운 모듈 (`<= 400`줄 · CC `<= 18`) | `kray_common.h` | `make -C progs tracer_l7_uprobe.bpf.o` (모듈 단독 즉시 컴파일) |\n| 30 | [`progs/tracer_kernel.c`](../progs/tracer_kernel.c) | 37 | 6개 계층 .bpf.c를 단일 번역 단위로 결합하는 합본 및 시뮬레이터 진입점 | `kray_common.h`, `kray_abi.h`, `kray_maps.h`, `kray_always_on.h`, 외 6개 | `make -C progs all` (6모듈 합본 링크 + 스켈레톤 생성) |\n| 31 | [`Makefile`](../Makefile) | 220 | Modern C17(`-std=gnu17`) 19개 `.c -> .o` 멀티 번역 단위 데몬·BPF·시뮬레이터(`daemon_perfmap*.c` 포함) 통합 빌드 | 없음 (리프) | `make -n test-offline` |\n\n## Phase 2 · 사용자 공간 GNU C Library 데몬 Modern C17 멀티 번역 단위 (`daemon/` 11 헤더 + 19 `.c` = 30파일) (30파일 · 5,649줄)\n\n학습서 8장 대응 (**1차 목표 · 핵심 뼈대**). 가변 정적 전역 변수를 제거(`g_kray_exiting` 1개만 유지)하고 명시적 `struct kray_daemon_ctx *`, 16슬롯 멀티 PID LRU perf-map 캐시, `ring_buffer__new` + `ring_buffer__add` 이중 링버퍼 소비를 30개 Modern C17 파일(`11` 공개 헤더 + `19` `.c` 번역 단위, 최대 `386`줄)로 분해했습니다. 각 `.c` 파일 직후 `make daemon/<이름>.o`로 즉시 컴파일을 확인합니다.\n\n| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |\n| :-: | :--- | :-: | :--- | :--- | :--- |\n| 32 | [`daemon/daemon_hist.h`](../daemon/daemon_hist.h) | 200 | 순수 C17 `32`버킷 `log2(us)` 커널 히스토그램 집계·분위수 보간·JSON 직렬화 공용 인라인 헤더 | `progs/kray_common.h` | `test -s daemon/daemon_hist.h` |\n| 33 | [`daemon/daemon_perfmap_parse.h`](../daemon/daemon_perfmap_parse.h) | 45 | 순수 C17 perf-map 엔트리/캐시 구조체 및 파서 공개 인터페이스 (OS I/O·libbpf 무의존) | 표준 C17 헤더 전용 | `test -s daemon/daemon_perfmap_parse.h` |\n| 34 | [`daemon/daemon_perfmap_parse.c`](../daemon/daemon_perfmap_parse.c) | 214 | 순수 C17 `/tmp/perf-<pid>.map` 줄·16진수·오버플로·ANSI(CWE-117) 정제 파서 번역 단위 | `daemon_perfmap_parse.h` | `cc -std=gnu17 -Wall -Wextra -Werror -I. -c daemon/daemon_perfmap_parse.c -o /tmp/kray_p1.o && rm -f /tmp/kray_p1.o` |\n| 35 | [`daemon/daemon_perfmap.h`](../daemon/daemon_perfmap.h) | 78 | 보안 perf-map 로더 및 16슬롯 멀티 PID LRU 캐시(`kray_perfmap_lru_t`) 공개 인터페이스 | `daemon_perfmap_parse.h` | `test -s daemon/daemon_perfmap.h` |\n| 36 | [`daemon/daemon_perfmap.c`](../daemon/daemon_perfmap.c) | 275 | `O_NOFOLLOW`(CWE-59)·`S_ISREG`·UID·`16 MiB` 상한·컨테이너 `NSpid`·핫리로드 단일 파일 로더 | `daemon_perfmap.h` | `cc -std=gnu17 -Wall -Wextra -Werror -I. -c daemon/daemon_perfmap.c -o /tmp/kray_p2.o && rm -f /tmp/kray_p2.o` |\n| 37 | [`daemon/daemon_perfmap_lru.c`](../daemon/daemon_perfmap_lru.c) | 140 | `-t 0` 다중 PID 스래싱을 차단하는 16슬롯 유계 멀티 PID LRU 캐시(`reload`/`hit`/`eviction` 계측) | `daemon_perfmap.h` | `cc -std=gnu17 -Wall -Wextra -Werror -I. -c daemon/daemon_perfmap_lru.c -o /tmp/kray_p3.o && rm -f /tmp/kray_p3.o` |\n| 38 | [`daemon/daemon_types.h`](../daemon/daemon_types.h) | 173 | 명시적 컨텍스트 `struct kray_daemon_ctx`, 설정·맵 FD·카운터·`extern volatile sig_atomic_t g_kray_exiting` 선언(가변 정적 전역 0개) | `progs/kray_common.h`, `tracer_kernel.skel.h`, `daemon_perfmap.h` | `test -s daemon/daemon_types.h` |\n| 39 | [`daemon/daemon_cli.h`](../daemon/daemon_cli.h) | 29 | POSIX/TLPI `getopt_long` 명령줄 파서 및 도움말/배너 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_cli.h` |\n| 40 | [`daemon/daemon_cli.c`](../daemon/daemon_cli.c) | 349 | `struct kray_daemon_cfg`를 명시적으로 채우는 `getopt_long` 옵션 검증기(`-P`/`--capture-stack`/`--ringbuf-mb`) | `daemon_cli.h` | `make daemon/daemon_cli.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 41 | [`daemon/daemon_cli_usage.c`](../daemon/daemon_cli_usage.c) | 86 | `EX_USAGE(64)` 오류 보고, `--help` 도움말 및 기동 배너 출력 번역 단위 | `daemon_cli.h` | `make daemon/daemon_cli_usage.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 42 | [`daemon/daemon_elf_ehframe.h`](../daemon/daemon_elf_ehframe.h) | 71 | ELF 심볼, DWARF LEB128/포인터 디코더, `.eh_frame`, AArch64 `RET` 스캐너 통합 공개 헤더 | `daemon_types.h` | `test -s daemon/daemon_elf_ehframe.h` |\n| 43 | [`daemon/daemon_elf_symbols.c`](../daemon/daemon_elf_symbols.c) | 219 | `libelf` `.symtab`/`.dynsym` 심볼 해석 및 `PT_LOAD` 가상주소->파일 오프셋 변환 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_elf_symbols.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 44 | [`daemon/daemon_dwarf_decode.c`](../daemon/daemon_dwarf_decode.c) | 163 | DWARF `ULEB128`/`SLEB128` 및 `DW_EH_PE_*` 포인터 인코딩 디코더 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_dwarf_decode.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 45 | [`daemon/daemon_dwarf_ehframe.c`](../daemon/daemon_dwarf_ehframe.c) | 283 | `.eh_frame` `CIE`/`FDE` 파서 및 스트립 바이너리 함수 경계(`[lo, hi)`) 해석 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_dwarf_ehframe.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 46 | [`daemon/daemon_aarch64_ret.c`](../daemon/daemon_aarch64_ret.c) | 343 | AArch64 예외 안전 `RET`/`RETAA`/`RETAB`·테일콜 명령 스캐너 번역 단위 | `daemon_elf_ehframe.h` | `make daemon/daemon_aarch64_ret.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 47 | [`daemon/daemon_preflight.h`](../daemon/daemon_preflight.h) | 19 | 권한(`CAP_BPF`), 커널 BTF, `cgroup v2` 메모리 여유 사전 진단 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_preflight.h` |\n| 48 | [`daemon/daemon_preflight.c`](../daemon/daemon_preflight.c) | 271 | 권한 검증(`EX_NOPERM=77`), `/sys/kernel/btf/vmlinux` 검사 및 `cgroup v2` 저메모리 플래그 판정 번역 단위 | `daemon_preflight.h` | `make daemon/daemon_preflight.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 49 | [`daemon/daemon_sweeper.h`](../daemon/daemon_sweeper.h) | 39 | 고아 XDP 청소, 30초 TTL 유휴 플로우 스위퍼 및 `tracefs r2048` kretprobe 레지스트리 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_sweeper.h` |\n| 50 | [`daemon/daemon_sweeper.c`](../daemon/daemon_sweeper.c) | 322 | `flush_orphan_xdp`, `sweep_stale_flows`, `kray_attach_kernel_program`(`r2048:`) 및 회수 번역 단위 | `daemon_sweeper.h` | `make daemon/daemon_sweeper.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 51 | [`daemon/daemon_uprobe.h`](../daemon/daemon_uprobe.h) | 39 | 사용자 공간 Uprobe 오프셋 해석 및 AArch64 예외 안전 `RET` 프로브 부착 공개 인터페이스 | `daemon_types.h` | `test -s daemon/daemon_uprobe.h` |\n| 52 | [`daemon/daemon_uprobe.c`](../daemon/daemon_uprobe.c) | 293 | `resolve_target_uprobe_offsets`, `attach_uprobe_set`, `cleanup_uprobe_links` 구현 번역 단위 | `daemon_uprobe.h`, `daemon_elf_ehframe.h` | `make daemon/daemon_uprobe.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 53 | [`daemon/daemon_attach.h`](../daemon/daemon_attach.h) | 52 | `struct kray_daemon_state`, BPF `autoload` 프루닝, 커널/XDP/Uprobe 부착 및 역순 정리 공개 인터페이스 | `daemon_types.h`, `daemon_sweeper.h`, `daemon_uprobe.h` | `test -s daemon/daemon_attach.h` |\n| 54 | [`daemon/daemon_attach.c`](../daemon/daemon_attach.c) | 244 | `apply_bpf_autoload_filters`, `write_initial_bpf_configs`, `attach_kernel_programs`, `cleanup_daemon_state` 번역 단위 | `daemon_attach.h` | `make daemon/daemon_attach.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 55 | [`daemon/daemon_formatter.h`](../daemon/daemon_formatter.h) | 67 | 이중 링버퍼 콜백(`handle_telemetry_event`, `handle_packet_sample_event`)·비동기 스택·요약 공개 헤더 | `daemon_types.h` | `test -s daemon/daemon_formatter.h` |\n| 56 | [`daemon/daemon_fmt_labels.c`](../daemon/daemon_fmt_labels.c) | 313 | 계층·색상(`NO_COLOR`)·IPv4/IPv6/UNIX 주소·프로토콜·TCP 플래그/이상 태그 포매팅 번역 단위 | `daemon_formatter.h` | `make daemon/daemon_fmt_labels.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 57 | [`daemon/daemon_fmt_packet.c`](../daemon/daemon_fmt_packet.c) | 146 | `__bpf_rb_pkt_events` 전용 콜백 `handle_packet_sample_event` 및 200B 패킷 JSONL/16진수/ASCII 출력 번역 단위 | `daemon_formatter.h` | `make daemon/daemon_fmt_packet.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 58 | [`daemon/daemon_fmt_async.c`](../daemon/daemon_fmt_async.c) | 198 | `daemon_ctx->perfmap_lru` 16슬롯 LRU 기반 `req_async_meta_map`·`user_stack_map` 심볼 해석·출력 번역 단위 | `daemon_formatter.h` | `make daemon/daemon_fmt_async.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 59 | [`daemon/daemon_fmt_event.c`](../daemon/daemon_fmt_event.c) | 332 | `__bpf_rb_events` 전용 64B 콜백 `handle_telemetry_event`(크기 분기 제거), ARM64 `__ATOMIC_ACQUIRE`, JSONL/텍스트 출력 | `daemon_formatter.h` | `make daemon/daemon_fmt_event.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 60 | [`daemon/daemon_fmt_summary.c`](../daemon/daemon_fmt_summary.c) | 260 | 종료 시 7×32 커널 히스토그램 분위수, 병목 판정(`[VERDICT]`) 및 Prometheus 텍스트파일 출력 번역 단위 | `daemon_formatter.h`, `daemon_hist.h` | `make daemon/daemon_fmt_summary.o` (Linux 번역 단위 단독 즉시 컴파일) |\n| 61 | [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c) | 386 | `main()` 최상단 배치, `kray_daemon_ctx` 수명 주기, `ring_buffer__new` + `ring_buffer__add` 이중 링버퍼 폴링 루프 | 위 공개 헤더 6종 + 19 `.o` 링크 | `make tracer_daemon && python3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs` |\n\n## Phase 3 · 네이티브 C 하네스·목업 및 컨테이너·패키징 설정 (`tests/native/` 5파일 · `Dockerfile` · `.dockerignore` · `pyproject.toml`) (8파일 · 3,579줄)\n\n학습서 8장 말미 대응 (**1차 목표 · 핵심 뼈대 완료**). `#1`~`#66` 완료 시 `make sim-lib mock-binaries test_progs && sudo ./test_progs all`(`7/7`) 및 실커널 `tracer_daemon` 단독 추적이 동작하는 `1차 목표`에 도달합니다.\n\n| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |\n| :-: | :--- | :-: | :--- | :--- | :--- |\n| 62 | [`tests/native/mock_bpf_runtime.h`](../tests/native/mock_bpf_runtime.h) | 603 | KRAY_USER_SIM 사용자 공간 BPF 맵·링버퍼·시간 함수 모의 런타임 | 없음 (리프) | `make sim-lib mock-binaries` |\n| 63 | [`tests/native/kernel_sim_harness.c`](../tests/native/kernel_sim_harness.c) | 1701 | progs/tracer_kernel.c를 ctypes 호출용 공유 라이브러리로 노출하는 C 시뮬레이터 | `tracer_kernel.c`, `daemon_hist.h` | `make sim-lib mock-binaries` |\n| 64 | [`tests/native/libcrypto_mock.cpp`](../tests/native/libcrypto_mock.cpp) | 34 | strip -x로 .dynsym만 남긴 스트립 공유 라이브러리 테스트 대상 | 없음 (리프) | `make sim-lib mock-binaries` |\n| 65 | [`tests/native/mock_server.cpp`](../tests/native/mock_server.cpp) | 496 | 10종 커널 워크로드 분기 및 워커 스레드 핸드오프를 구현한 C++ 테스트 서버 | 없음 (리프) | `make sim-lib mock-binaries` |\n| 66 | [`tests/native/test_progs.c`](../tests/native/test_progs.c) | 640 | 6개 마이크로 모듈 및 합본 BPF 스켈레톤 커널 검증기 셀프테스트 | `kray_common.h` | `make test_progs && sudo ./test_progs all` (Linux) |\n| 67 | [`Dockerfile`](../Dockerfile) | 43 | Rocky Linux 9 glibc 2.34 기반 kray CLI·데몬 컨테이너 빌드 명세 | 없음 (리프) | `test -s Dockerfile` |\n| 68 | [`.dockerignore`](../.dockerignore) | 25 | Docker 빌드 컨텍스트에서 캐시·생성 산출물·보존 아카이브를 제외하는 규칙 | 없음 (리프) | `test -s .dockerignore` |\n| 69 | [`pyproject.toml`](../pyproject.toml) | 37 | 외부 의존성 0개 PEP 517 패키징 및 Ruff/Pytest 정적 검사 설정 | 없음 (리프) | `test -s pyproject.toml` |\n\n## Phase 4 · 무의존 Python 제어 평면 (`kray/` 96 `.py` + `bin/kray` = 97파일) (97파일 · 27,323줄)\n\n학습서 9장 Stage 0~8 대응 (**2차 목표 · 제어 평면·검증**). 모든 하위 패키지의 `__init__.py`를 해당 패키지 말미에 배치해 전방·순환 임포트 `0`건(AST 증명 완료)을 보장하며, 모든 함수가 `ruff C901 <= 10`, 확장 순환 복잡도 `<= 12`, 모듈 임포트 팬아웃 `<= 15`를 충족합니다.\n\n| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |\n| :-: | :--- | :-: | :--- | :--- | :--- |\n| 70 | [`kray/__init__.py`](../kray/__init__.py) | 143 | eBPF Wire-to-Code Tracer 루트 패키지 상수·원격 환경 설정 SSOT 및 PEP 562 지연 색상 정책 | 없음 (리프) | `python3 -B -W error -c 'import kray'` |\n| 71 | [`kray/abi/constants.py`](../kray/abi/constants.py) | 118 | 64B KrayEvent 및 16B KrayRuntimeCfg 커널 ABI 상수·레이어 ID·분리된 IntFlag 정의 | 없음 (리프) | `python3 -B -W error -c 'import kray.abi.constants'` |\n| 72 | [`kray/_pep517.py`](../kray/_pep517.py) | 216 | 외부 의존성 0개 순수 stdlib PEP 517/660 휠·편집모드·sdist 빌드 백엔드 | `constants.py` | `python3 -B -W error -c 'import kray._pep517'` |\n| 73 | [`kray/abi/events.py`](../kray/abi/events.py) | 282 | 16B KrayRuntimeCfg·64B KrayEvent 바이너리 ABI 구조체와 순수 오프셋·이벤트 변환 유틸리티 | `constants.py` | `python3 -B -W error -c 'import kray.abi.events'` |\n| 74 | [`kray/abi/metadata_decoder.py`](../kray/abi/metadata_decoder.py) | 176 | 64B KrayEvent의 (layer_type, call_depth) 및 비트 패킹 메타데이터 순수 디코더 | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.abi.metadata_decoder'` |\n| 75 | [`kray/abi/__init__.py`](../kray/abi/__init__.py) | 148 | eBPF 커널 ABI 상수·구조체·메타데이터 디코더 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.abi'` |\n| 76 | [`kray/catalog_100.py`](../kray/catalog_100.py) | 970 | 100종 실전 단일-VM eBPF Wire-to-Code 랩 시나리오 카탈로그 데이터 테이블 | 없음 (리프) | `python3 -B -W error -c 'import kray.catalog_100'` |\n| 77 | [`kray/transport/cache_store.py`](../kray/transport/cache_store.py) | 530 | 범용 상한 LRU 인메모리 캐시·공용 0o700 소유자 검증 디렉터리·원자적 디스크 I/O 어댑터 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.cache_store'` |\n| 78 | [`kray/transport/cli_policy.py`](../kray/transport/cli_policy.py) | 215 | 횡단 CLI 표준 커널(NO_COLOR·TERM=dumb·독립 스트림 색상·XDG·SIGPIPE·POSIX '--') | `cache_store.py` | `python3 -B -W error -c 'import kray.transport.cli_policy'` |\n| 79 | [`kray/transport/process_runner.py`](../kray/transport/process_runner.py) | 228 | PID 단위 안전한 자식 프로세스 수명 관리 컨텍스트 매니저 및 종료 유틸리티 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.process_runner'` |\n| 80 | [`kray/transport/safe_regex.py`](../kray/transport/safe_regex.py) | 229 | ReDoS(중첩 수량자·길이 상한) 방어 정규식 검증 및 컴파일 유틸리티 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport.safe_regex'` |\n| 81 | [`kray/transport/ssh_transport.py`](../kray/transport/ssh_transport.py) | 293 | SSH ControlMaster·rsync 전송 옵션 단일 진실 원천(SSOT) 및 프로세스 캐시 ControlPath | `kray/__init__.py`, `constants.py`, `cache_store.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.transport.ssh_transport'` |\n| 82 | [`kray/transport/__init__.py`](../kray/transport/__init__.py) | 125 | L0 인프라 전송 어댑터(CLI 정책·안전 정규식·SSH·프로세스·범용 LRU 캐시) PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.transport'` |\n| 83 | [`kray/cli/daemon_locator.py`](../kray/cli/daemon_locator.py) | 217 | 설치 경로·PATH·환경변수 기반 kray-daemon/tracer_daemon 바이너리 탐색 SSOT | `kray/__init__.py` | `python3 -B -W error -c 'import kray.cli.daemon_locator'` |\n| 84 | [`kray/cli/kray_help.py`](../kray/cli/kray_help.py) | 147 | 통합 메인 CLI(kray) 도움말·버전·서브커맨드 매뉴얼 렌더러 | `kray/__init__.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.cli.kray_help'` |\n| 85 | [`kray/cli/trace_args.py`](../kray/cli/trace_args.py) | 425 | krayctl trace 및 remote_target.py 공통 CLI 인자 파서(Value Object·EC-29/30 검증) | 없음 (리프) | `python3 -B -W error -c 'import kray.cli.trace_args'` |\n| 86 | [`kray/cli/completion.py`](../kray/cli/completion.py) | 175 | kray CLI용 zsh·bash·fish 셸 자동완성 스크립트 생성기 | `kray/__init__.py`, `trace_args.py` | `python3 -B -W error -c 'import kray.cli.completion'` |\n| 87 | [`kray/cli/doctor.py`](../kray/cli/doctor.py) | 311 | kray doctor 커널 BTF·JIT·tracefs·권한·데몬 설치 사전 진단기(로컬/원격·JSON 출력) | `kray/__init__.py`, `daemon_locator.py`, `trace_args.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.doctor'` |\n| 88 | [`kray/help_docs.py`](../kray/help_docs.py) | 328 | krayctl 도움말·매뉴얼·치트시트 렌더러(stdout 전용 --help·NO_COLOR 동적 팔레트) | `kray/__init__.py`, `trace_args.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.help_docs'` |\n| 89 | [`kray/correlator/request_correlator.py`](../kray/correlator/request_correlator.py) | 264 | 64B KrayEvent 요청별 상관기(CQS 분리·상한 버퍼·유한 샘플링률·불변 백필·LCOM4=1 응집) | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.correlator.request_correlator'` |\n| 90 | [`kray/correlator/sim_correlator.py`](../kray/correlator/sim_correlator.py) | 395 | 64B KrayEvent 스트림의 단일 스레드 토폴로지 해석·요청 선택·메타데이터 디코딩 및 L7 심볼 상관기 | `constants.py`, `events.py`, `metadata_decoder.py`, `request_correlator.py` | `python3 -B -W error -c 'import kray.correlator.sim_correlator'` |\n| 91 | [`kray/correlator/__init__.py`](../kray/correlator/__init__.py) | 52 | 64B KrayEvent 요청 상관기·스레드 토폴로지·시뮬레이터 상관 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.correlator'` |\n| 92 | [`kray/proto/models.py`](../kray/proto/models.py) | 253 | 프로토콜 디섹터 핵심 값 객체(DissectedField, DissectedFrame, ProtocolSpec SSOT) 및 Hex 덤프 포매터 | 없음 (리프) | `python3 -B -W error -c 'import kray.proto.models'` |\n| 93 | [`kray/proto/dissectors_l3_l4.py`](../kray/proto/dissectors_l3_l4.py) | 347 | L3/L4 전송 계층(TCP, UDP, SCTP, QUIC, ICMP/v6) 패킷 프레임 해부기 | `models.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.proto.dissectors_l3_l4'` |\n| 94 | [`kray/proto/dissectors_l2_l4.py`](../kray/proto/dissectors_l2_l4.py) | 336 | OSI L2~L4 링크·네트워크·전송 프로토콜 디섹터(Ethernet/VLAN/QinQ/Wi-Fi/BT/ARP/ICMP/IPv4/IPv6/TCP/UDP/FullStack) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l2_l4'` |\n| 95 | [`kray/proto/dissectors_l7_db_mq.py`](../kray/proto/dissectors_l7_db_mq.py) | 353 | L7 데이터베이스·메시지 브로커(MySQL, PostgreSQL, Redis, Kafka, AMQP, MQTT) 프레임 해부기 | `models.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.proto.dissectors_l7_db_mq'` |\n| 96 | [`kray/proto/dissectors_l7_data.py`](../kray/proto/dissectors_l7_data.py) | 354 | 데이터·메시징·DNS L7 프로토콜 디섹터(DNS, Redis RESP2/3, MySQL, PostgreSQL, Kafka, MQTT) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_data'` |\n| 97 | [`kray/proto/dissectors_l7_storage.py`](../kray/proto/dissectors_l7_storage.py) | 367 | 스토리지·파일·원격관리·캐시·IPC 프로토콜 디섹터(SSH, NTP, AF_UNIX, NFS, SMB2/3, FTP, iSCSI, Memcached) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_storage'` |\n| 98 | [`kray/proto/dissectors_l7_web.py`](../kray/proto/dissectors_l7_web.py) | 635 | 웹·보안 L6/L7 프로토콜 디섹터(HTTP/1.1, HTTP/2+gRPC, TLS 1.2/1.3, WebSocket) | `models.py` | `python3 -B -W error -c 'import kray.proto.dissectors_l7_web'` |\n| 99 | [`kray/proto/sample_factories.py`](../kray/proto/sample_factories.py) | 321 | 30종 프로토콜 순수 와이어 샘플 바이트 팩토리 함수 집합(단일 진실 원천 등록용 리프 모듈) | 없음 (리프) | `python3 -B -W error -c 'import kray.proto.sample_factories'` |\n| 100 | [`kray/proto/catalog.py`](../kray/proto/catalog.py) | 418 | 22종 핵심 + 8종 확장 프로토콜 단일 진실 원천(ProtocolRegistry) 및 파생 포트·카탈로그 테이블 | `dissectors_l2_l4.py`, `dissectors_l7_data.py`, `dissectors_l7_storage.py`, `dissectors_l7_web.py`, 외 2개 | `python3 -B -W error -c 'import kray.proto.catalog'` |\n| 101 | [`kray/proto/detector.py`](../kray/proto/detector.py) | 345 | 위치 결합도 제거·SSOT 포트/강한 매직 우선 프로토콜 감지기 및 정규 ID 마스터 디섹터(EC-02) | `catalog.py`, `models.py` | `python3 -B -W error -c 'import kray.proto.detector'` |\n| 102 | [`kray/proto/packet_display.py`](../kray/proto/packet_display.py) | 289 | 라이브 200B 커널 패킷 샘플(kray_pkt_sample_t) 16진수·ASCII·계층 해부 및 자격 증명 마스킹 디스플레이(compact/detail/hex/json) | `models.py`, `dissectors_l2_l4.py`, `detector.py` | `python3 -B -W error -c 'import kray.proto.packet_display'` |\n| 103 | [`kray/proto/sample_builder.py`](../kray/proto/sample_builder.py) | 28 | ProtocolRegistry 단일 진실 원천에 위임하는 30종 프로토콜 샘플 와이어 프레임 생성 파사드 | `catalog.py` | `python3 -B -W error -c 'import kray.proto.sample_builder'` |\n| 104 | [`kray/proto/formatter.py`](../kray/proto/formatter.py) | 487 | REGISTRY 파생 포트 분류·프로토콜 트리 포매터·IEEE 802 안내·22종 자동감지+디섹트 자가검증 CLI | `constants.py`, `catalog.py`, `detector.py`, `models.py`, 외 2개 | `python3 -B -W error -c 'import kray.proto.formatter'` |\n| 105 | [`kray/proto/__init__.py`](../kray/proto/__init__.py) | 163 | 30종 프로토콜 디섹터·감지기·레지스트리·포매터 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.proto'` |\n| 106 | [`kray/sla/c_templates.py`](../kray/sla/c_templates.py) | 779 | Open-Loop 벤치마크용 임베디드 C 서버(FAST_HTTP_SERVER_C) 및 부하생성기(OPENLOOP_GEN_C) 소스 템플릿 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla.c_templates'` |\n| 107 | [`kray/sla/kernel_introspect.py`](../kray/sla/kernel_introspect.py) | 441 | Linux sysctl·bpftool·tracefs·/proc 조회 및 워커 스레드 안전 SysctlGuard 어댑터 | `constants.py`, `process_runner.py` | `python3 -B -W error -c 'import kray.sla.kernel_introspect'` |\n| 108 | [`kray/sla/openloop_stats.py`](../kray/sla/openloop_stats.py) | 450 | Open-Loop 지연 퍼센타일·RFC 5481 PDV·RFC 3393/5481 IPDV·BPF 델타·ABABAB SLA 순수 통계 엔진 및 TypedDict 스키마 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla.openloop_stats'` |\n| 109 | [`kray/sla/harness_runner.py`](../kray/sla/harness_runner.py) | 183 | SLA 벤치마크 C 하네스(fast_http_srv·openloop_gen) 컴파일·실행 및 준비 대기 어댑터 | `c_templates.py`, `kernel_introspect.py`, `openloop_stats.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.sla.harness_runner'` |\n| 110 | [`kray/sla/bpf_introspect.py`](../kray/sla/bpf_introspect.py) | 118 | kernel_introspect·harness_runner 분리 후 하위 호환성을 유지하는 PEP 562 지연 파사드 | `harness_runner.py`, `kernel_introspect.py` | `python3 -B -W error -c 'import kray.sla.bpf_introspect'` |\n| 111 | [`kray/sla/pillars.py`](../kray/sla/pillars.py) | 602 | SLA 벤치마크 3대 필러(ManagedSubprocess 수명관리·dropped_samples 전파·OpenLoopSlaConfig 직수용) | `constants.py`, `harness_runner.py`, `kernel_introspect.py`, `openloop_stats.py`, 외 1개 | `python3 -B -W error -c 'import kray.sla.pillars'` |\n| 112 | [`kray/sla/scorecard_sections.py`](../kray/sla/scorecard_sections.py) | 364 | SLA 성적표 Pillar 1/2/3 마크다운 표 섹션 렌더러 및 이스케이프 헬퍼 | `openloop_stats.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.sla.scorecard_sections'` |\n| 113 | [`kray/sla/scorecard_renderer.py`](../kray/sla/scorecard_renderer.py) | 401 | SLA 벤치마크 JSON 리포트를 순수 메모리 연산으로 결정론적 Markdown 성적표로 렌더링하는 모듈 | `constants.py`, `openloop_stats.py` | `python3 -B -W error -c 'import kray.sla.scorecard_renderer'` |\n| 114 | [`kray/sla/runner.py`](../kray/sla/runner.py) | 329 | SLA 벤치마크 로컬/원격 실행 오케스트레이터·CLI 파서·SIGTERM 원복·RFC 8259 JSON 출력 | `kray/__init__.py`, `constants.py`, `harness_runner.py`, `kernel_introspect.py`, 외 4개 | `python3 -B -W error -c 'import kray.sla.runner'` |\n| 115 | [`kray/sla/__init__.py`](../kray/sla/__init__.py) | 129 | SLA 벤치마크 순수 통계·C 템플릿·커널 어댑터·필러·렌더러 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.sla'` |\n| 116 | [`kray/symbolicator/perf_map.py`](../kray/symbolicator/perf_map.py) | 351 | Linux `/tmp/perf-<pid>.map` 보안 파서(`O_NOFOLLOW`·CWE-117)·컨테이너 `NSpid`·핫리로드 심볼리케이터 | Python 3.9+ 표준 라이브러리 전용 | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.symbolicator.perf_map'` |\n| 117 | [`kray/symbolicator/proc_maps.py`](../kray/symbolicator/proc_maps.py) | 61 | Linux /proc/<PID>/maps 실행 가능(r-xp) 메모리 세그먼트 순수 파서 | 없음 (리프) | `python3 -B -W error -c 'import kray.symbolicator.proc_maps'` |\n| 118 | [`kray/symbolicator/toolchain.py`](../kray/symbolicator/toolchain.py) | 152 | ELF 매직 검증·네이티브 툴체인(readelf/nm/objdump/addr2line/dot) 조회 및 심볼리케이터 LRU 캐시 | `cache_store.py` | `python3 -B -W error -c 'import kray.symbolicator.toolchain'` |\n| 119 | [`kray/symbolicator/elf_parser.py`](../kray/symbolicator/elf_parser.py) | 536 | ELF .text 섹션·.symtab/.dynsym(readelf/nm) 로컬 및 원격 SSH 배치 심볼 파서·오프셋 해석 SSOT | `toolchain.py`, `cache_store.py`, `ssh_transport.py` | `python3 -B -W error -c 'import kray.symbolicator.elf_parser'` |\n| 120 | [`kray/symbolicator/disassembler.py`](../kray/symbolicator/disassembler.py) | 380 | Stripped 바이너리 objdump -d 역어셈블리·분기 타깃 탐색 및 도메인 Bounded LRU 캐시 | `events.py`, `elf_parser.py`, `toolchain.py`, `cache_store.py`, 외 1개 | `python3 -B -W error -c 'import kray.symbolicator.disassembler'` |\n| 121 | [`kray/symbolicator/source_extractor.py`](../kray/symbolicator/source_extractor.py) | 258 | C/C++ DWARF(nm+addr2line) 및 소스 파일 스캔 기반 코드 증거 추출기 | `constants.py`, `toolchain.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.symbolicator.source_extractor'` |\n| 122 | [`kray/symbolicator/symbolicator.py`](../kray/symbolicator/symbolicator.py) | 317 | 3-Tier ELF/DWARF/Stripped 심볼리케이터 파사드 클래스(BinarySymbolicator, LCOM4=1, 공개 경로 해석 API) | `constants.py`, `events.py`, `disassembler.py`, `elf_parser.py`, 외 5개 | `python3 -B -W error -c 'import kray.symbolicator.symbolicator'` |\n| 123 | [`kray/symbolicator/__init__.py`](../kray/symbolicator/__init__.py) | 126 | 3-Tier ELF/DWARF/Stripped 심볼리케이터 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.symbolicator'` |\n| 124 | [`kray/render/dashboard_html.py`](../kray/render/dashboard_html.py) | 323 | 인터랙티브 7-Layer 웹 대시보드 HTML 생성기(EC-19 허구 비교 수치 제거·XSS 방어) | `cache_store.py` | `python3 -B -W error -c 'import kray.render.dashboard_html'` |\n| 125 | [`kray/render/graphviz_renderer.py`](../kray/render/graphviz_renderer.py) | 429 | 4-Tier Graphviz DOT/SVG 토폴로지 렌더러(자체 SVG_CACHE·동기/비동기 캡슐화·라벨 이스케이프) | `constants.py`, `dashboard_html.py`, `toolchain.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.render.graphviz_renderer'` |\n| 126 | [`kray/render/text_exporters.py`](../kray/render/text_exporters.py) | 134 | Mermaid 시퀀스·FlameGraph 접힌 스택·7-Layer 터미널 매트릭스 텍스트 렌더러 | `constants.py` | `python3 -B -W error -c 'import kray.render.text_exporters'` |\n| 127 | [`kray/render/__init__.py`](../kray/render/__init__.py) | 74 | L2 시각화 및 텍스트 내보내기 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.render'` |\n| 128 | [`kray/runtime/bpf_map_ops.py`](../kray/runtime/bpf_map_ops.py) | 296 | Linux BPF 고정 맵(PINNED_RUNTIME_CONFIG_MAP)·/proc 스캔·루프백 프로브·uprobe 오프셋 해석 SSOT | `constants.py`, `events.py`, `process_runner.py` | `python3 -B -W error -c 'import kray.runtime.bpf_map_ops'` |\n| 129 | [`kray/runtime/c_harness_bridge.py`](../kray/runtime/c_harness_bridge.py) | 176 | C 시뮬레이션 하네스(libtracer_kernel_sim) 원자적 컴파일 및 ctypes 브리지 | `constants.py`, `events.py` | `python3 -B -W error -c 'import kray.runtime.c_harness_bridge'` |\n| 130 | [`kray/runtime/capture_parser.py`](../kray/runtime/capture_parser.py) | 274 | 라이브 JSONL 이벤트 파싱·와이어 네트워크 메타데이터 요약 및 프로토콜 필터 순수 도메인 모듈 | `constants.py`, `events.py`, `metadata_decoder.py` | `python3 -B -W error -c 'import kray.runtime.capture_parser'` |\n| 131 | [`kray/runtime/slo_snapshot.py`](../kray/runtime/slo_snapshot.py) | 427 | DRAFT-4 비침습 타겟 프로파일(`spring-postgres`) 및 `R_net`·`R_tail`·`R_verdict`·`L2..L7` 분위수 정적 JSON 스냅샷 코어 | `kray/abi/constants.py`, `kray/runtime/capture_parser.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.slo_snapshot'` |\n| 132 | [`kray/runtime/comparison.py`](../kray/runtime/comparison.py) | 114 | 패치 전/후 ai_diagnosis.json 비교기(EC-13 허용 루트 경로 탈출 차단) | `cache_store.py` | `python3 -B -W error -c 'import kray.runtime.comparison'` |\n| 133 | [`kray/runtime/layer_metrics.py`](../kray/runtime/layer_metrics.py) | 366 | Stage-2 7-Layer 이벤트 나노초 누적 집계(LayerMetrics) 및 불변 값 객체(DiagnosisContext·HopSpec) | `constants.py`, `events.py`, `metadata_decoder.py`, `sim_correlator.py` | `python3 -B -W error -c 'import kray.runtime.layer_metrics'` |\n| 134 | [`kray/runtime/diagnostics_layers.py`](../kray/runtime/diagnostics_layers.py) | 454 | Stage-3 7-Layer 진단 딕셔너리(L2~L7)·네트워크 레이어 진단·병목 분류 순수 조립기 | `constants.py`, `layer_metrics.py` | `python3 -B -W error -c 'import kray.runtime.diagnostics_layers'` |\n| 135 | [`kray/runtime/diagnostics_timeline.py`](../kray/runtime/diagnostics_timeline.py) | 328 | 7계층 `hop_timeline` 조립, 병목 홉 판별 및 개선 전/후 권고안 생성기 | `constants.py`, `layer_metrics.py`, `symbolicator.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.diagnostics_timeline'` |\n| 136 | [`kray/runtime/diagnostics_hops.py`](../kray/runtime/diagnostics_hops.py) | 274 | `HopSpec` 기반 L2~L7 홉 딕셔너리 조립 및 심볼·소스 메타데이터 부착기 | `constants.py`, `diagnostics_timeline.py`, `layer_metrics.py`, `safe_regex.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.runtime.diagnostics_hops'` |\n| 137 | [`kray/runtime/diagnostics_builder.py`](../kray/runtime/diagnostics_builder.py) | 298 | Stage-3 HopSpec 타임라인·7-Layer 진단 번들·병목 분류 순수 도메인 조립기 | `constants.py`, `events.py`, `diagnostics_layers.py`, `layer_metrics.py`, 외 2개 | `python3 -B -W error -c 'import kray.runtime.diagnostics_builder'` |\n| 138 | [`kray/runtime/linux_daemon_runner.py`](../kray/runtime/linux_daemon_runner.py) | 335 | 로컬 Linux eBPF 데몬(tracer_daemon) 기동·/proc/maps 스냅샷·Uprobe 심볼 선택 어댑터 | `constants.py`, `events.py`, `daemon_locator.py`, `bpf_map_ops.py`, 외 4개 | `python3 -B -W error -c 'import kray.runtime.linux_daemon_runner'` |\n| 139 | [`kray/runtime/port_discovery.py`](../kray/runtime/port_discovery.py) | 279 | 0..65535 포트 명세 파서 및 활성 OS 소켓·8종 프로토콜 인벤토리 탐색기 | `constants.py` | `python3 -B -W error -c 'import kray.runtime.port_discovery'` |\n| 140 | [`kray/runtime/remote_vm_capture.py`](../kray/runtime/remote_vm_capture.py) | 153 | macOS 호스트에서 원격 Linux VM으로 라이브 eBPF 트레이스를 위임하는 SSH 브리지 어댑터 | `constants.py`, `events.py`, `bpf_map_ops.py`, `capture_parser.py`, 외 3개 | `python3 -B -W error -c 'import kray.runtime.remote_vm_capture'` |\n| 141 | [`kray/runtime/sim_capture.py`](../kray/runtime/sim_capture.py) | 66 | C 시뮬레이션 하네스(libtracer_kernel_sim) Wire-to-Code 이벤트 캡처 어댑터 | `events.py`, `c_harness_bridge.py` | `python3 -B -W error -c 'import kray.runtime.sim_capture'` |\n| 142 | [`kray/runtime/live_capture.py`](../kray/runtime/live_capture.py) | 232 | Wire-to-Code 캡처 오케스트레이터(CaptureConfig·엄격 계약 검증·FF-06 분해 파사드) | `sim_correlator.py`, `bpf_map_ops.py`, `capture_parser.py`, `linux_daemon_runner.py`, 외 3개 | `python3 -B -W error -c 'import kray.runtime.live_capture'` |\n| 143 | [`kray/runtime/pipeline.py`](../kray/runtime/pipeline.py) | 209 | 4단계(Capture → Aggregate → Diagnose → Emit) Wire-to-Code 트레이스 파이프라인 실행기 | `graphviz_renderer.py`, `bpf_map_ops.py`, `diagnostics_builder.py`, `live_capture.py`, 외 2개 | `python3 -B -W error -c 'import kray.runtime.pipeline'` |\n| 144 | [`kray/runtime/__init__.py`](../kray/runtime/__init__.py) | 122 | L2 Wire-to-Code 실행 런타임 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.runtime'` |\n| 145 | [`kray/cli/remote_trace_ops.py`](../kray/cli/remote_trace_ops.py) | 391 | 원격 Rocky Linux 9.8 게스트 라이브 eBPF 트레이스 실행기(SSOT 위임·FF-03 준수) | `trace_args.py`, `proto/__init__.py`, `bpf_map_ops.py`, `elf_parser.py`, 외 2개 | `python3 -B -W error -c 'import kray.cli.remote_trace_ops'` |\n| 146 | [`kray/cli/remote_claims.py`](../kray/cli/remote_claims.py) | 133 | 원격 리눅스 게스트 5대 실증 클레임(Claims 1–5) 검증 실행기 | `kray/cli/trace_args.py`, `kray/runtime/bpf_map_ops.py`, `kray/transport/process_runner.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.remote_claims'` |\n| 147 | [`kray/cli/remote_batch_handlers.py`](../kray/cli/remote_batch_handlers.py) | 209 | 100시나리오 배치 검증 비-트레이스 전략 핸들러(`proto`/`selftest`/`agent`/`remote_action`) 및 슬로우 컨슈머 프로브 | `kray/cli/trace_args.py`, `kray/transport/process_runner.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.remote_batch_handlers'` |\n| 148 | [`kray/cli/remote_verify_ops.py`](../kray/cli/remote_verify_ops.py) | 277 | 원격 게스트 5대 실증 클레임 검증 및 100개 시나리오 배치 실행기(FF-03·SSOT) | `trace_args.py`, `bpf_map_ops.py`, `elf_parser.py`, `process_runner.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.remote_verify_ops'` |\n| 149 | [`kray/cli/__init__.py`](../kray/cli/__init__.py) | 84 | L3 CLI 인자 파싱 및 원격 게스트 실행 오퍼레이션 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.cli'` |\n| 150 | [`kray/remote_target.py`](../kray/remote_target.py) | 428 | Rocky Linux 9.8 게스트 원격 실행 파사드 및 진입점(L3 kray.cli·L2 bpf_map_ops 위임) | `cli/__init__.py`, `remote_trace_ops.py`, `remote_verify_ops.py`, `trace_args.py`, 외 3개 | `python3 -B -W error -c 'import kray.remote_target'` |\n| 151 | [`kray/gateway/state_store.py`](../kray/gateway/state_store.py) | 303 | MCP/REST 공유 런타임 상태 저장소(펜싱 토큰·락 순서 보장·엄격 입력 검증) | `bpf_map_ops.py`, `c_harness_bridge.py`, `cache_store.py`, `cli_policy.py` | `python3 -B -W error -c 'import kray.gateway.state_store'` |\n| 152 | [`kray/gateway/mcp_server.py`](../kray/gateway/mcp_server.py) | 502 | JSON-RPC 2.0 MCP 게이트웨이 서버(6개 도구·스냅샷 캡슐화·엄격 파라미터 계약) | `constants.py`, `state_store.py`, `bpf_map_ops.py`, `c_harness_bridge.py`, 외 4개 | `python3 -B -W error -c 'import kray.gateway.mcp_server'` |\n| 153 | [`kray/gateway/rest_server.py`](../kray/gateway/rest_server.py) | 490 | HTTP REST API 게이트웨이 및 순수 인프로세스 요청 프로세서(EC-14 바디 한도·단일 위임) | `constants.py`, `mcp_server.py`, `port_discovery.py`, `cache_store.py` | `python3 -B -W error -c 'import kray.gateway.rest_server'` |\n| 154 | [`kray/gateway/tui.py`](../kray/gateway/tui.py) | 166 | 인터랙티브 터미널 TUI 진단 메뉴 디스패처(디스패치 테이블 기반 FF-03 준수) | `dashboard_html.py`, `graphviz_renderer.py`, `text_exporters.py`, `comparison.py`, 외 1개 | `python3 -B -W error -c 'import kray.gateway.tui'` |\n| 155 | [`kray/gateway/__init__.py`](../kray/gateway/__init__.py) | 74 | L3 MCP·REST·TUI 게이트웨이 서브패키지 PEP 562 지연 파사드 | 없음 (리프) | `python3 -B -W error -c 'import kray.gateway'` |\n| 156 | [`kray/cli/agent_cli.py`](../kray/cli/agent_cli.py) | 273 | 패키지 내장 kray agent(AI 진단·SVG/HTML·MCP·REST·TUI) CLI 실행기 | `constants.py`, `gateway/__init__.py`, `render/__init__.py`, `runtime/__init__.py`, 외 3개 | `python3 -B -W error -c 'import kray.cli.agent_cli'` |\n| 157 | [`kray/cli/snapshot_cli.py`](../kray/cli/snapshot_cli.py) | 131 | `kray snapshot` 명령줄 진입점(JSONL 입력 -> DRAFT-4 정적 JSON 스냅샷 출력) | `kray/__init__.py`, `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.cli.snapshot_cli'` |\n| 158 | [`kray/host_ops_install.py`](../kray/host_ops_install.py) | 147 | `kray install` / `kray uninstall` PATH 심링크 설치·제거기 | `kray/__init__.py`, `kray/cli/trace_args.py`, `kray/transport/cli_policy.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.host_ops_install'` |\n| 159 | [`kray/host_ops_suites.py`](../kray/host_ops_suites.py) | 224 | `kray chaos` / `claims` / `run-all` / `test` 호스트 측 스위트 오케스트레이터(`HostOpsSuiteDeps`) | `kray/__init__.py`, `kray/cli/trace_args.py`, `kray/help_docs.py`, `kray/transport/ssh_transport.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c 'import kray.host_ops_suites'` |\n| 160 | [`kray/host_ops.py`](../kray/host_ops.py) | 417 | 호스트 측 krayctl 서브커맨드 실행기(PEP 562 __dir__·FF-03·SSOT SSH·R1 심링크) | `kray/__init__.py`, `trace_args.py`, `help_docs.py`, `cli_policy.py`, 외 3개 | `python3 -B -W error -c 'import kray.host_ops'` |\n| 161 | [`kray/cli/kray_trace.py`](../kray/cli/kray_trace.py) | 335 | 프로덕션 우선 독립 실행 `kray trace` 실행기(로컬 kray-daemon·원격 SSH 직접 스트리밍·--demo 분리) | `kray/__init__.py`, `daemon_locator.py`, `kray_help.py`, `trace_args.py`, 외 4개 | `python3 -B -W error -c 'import kray.cli.kray_trace'` |\n| 162 | [`kray/verify_scenarios.py`](../kray/verify_scenarios.py) | 238 | 100개 실전 I/O·커널 장애 검증 랩 카탈로그 조회 및 실행기(EC-31 fail-fast·FF-03) | `kray/__init__.py`, `catalog_100.py`, `trace_args.py`, `help_docs.py`, 외 2개 | `python3 -B -W error -c 'import kray.verify_scenarios'` |\n| 163 | [`kray/cli/krayctl_main.py`](../kray/cli/krayctl_main.py) | 151 | krayctl 최상위 명령 디스패처(POSIX '--'·stderr 독립 ANSI 색상·help 토픽 검증) | `kray/__init__.py`, `help_docs.py`, `host_ops.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.krayctl_main'` |\n| 164 | [`kray/cli/kray_main.py`](../kray/cli/kray_main.py) | 262 | 독립 설치형 대표 CLI `kray` 최상위 지연 디스패처(--host/--daemon·전 서브커맨드 통합) | `kray/__init__.py`, `kray_help.py`, `trace_args.py`, `cli_policy.py`, 외 1개 | `python3 -B -W error -c 'import kray.cli.kray_main'` |\n| 165 | [`kray/__main__.py`](../kray/__main__.py) | 25 | `python3 -m kray` 모듈 실행 진입점 | `kray_main.py` | `python3 -B -m kray --version` |\n| 166 | [`bin/kray`](../bin/kray) | 40 | sys.dont_write_bytecode=True를 설정해 kray.cli.kray_main을 호출하는 진입점 | `kray_main.py` | `python3 -B bin/kray --version` |\n\n## Phase 5 · 스크립트·웹 자산·VHS 녹화·원전 동기화·지속적 통합 및 릴리스 (`scripts/` 11개 · `docs/` 웹 · `tapes/` · `ref/sync_ref.py` · `.github/workflows/`) (32파일 · 11,455줄)\n\n학습서 9장 Stage 9 대응. 정적 웹 자산과 `tapes/_common.tape` -> `tapes/01..08*.tape`를 `scripts/build_site.py`보다 먼저 배치했으며, 실커널 9종 패킷 검증기 `verify_live_kernel_packets.py`, ADR-02 Phase 1 검증기 `verify_phase1_live_e2e.py`, DRAFT-4 스냅샷 검증기 `verify_draft4_snapshot.py`와 지속적 통합 워크플로 `.github/workflows/ci.yml`을 포함합니다.\n\n| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |\n| :-: | :--- | :-: | :--- | :--- | :--- |\n| 167 | [`scripts/package_release.py`](../scripts/package_release.py) | 272 | GitHub Releases용 멀티 아키텍처 kray tar.gz 아카이브 및 SHA256SUMS 생성기 | `kray/__init__.py`, `completion.py` | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/package_release.py').read_text(encoding='utf-8'))\"` |\n| 168 | [`scripts/verify_release_gate.py`](../scripts/verify_release_gate.py) | 1012 | B안 배포 전 다중 검증 게이트(ELF 하드닝·다중 배포판 설치·실커널 eBPF/Uprobe·macOS SSH 원격 추적) | 없음 (리프) | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_release_gate.py').read_text(encoding='utf-8'))\"` |\n| 169 | [`docs/.nojekyll`](../docs/.nojekyll) | 0 | GitHub Pages Jekyll 파서 비활성화 마커 파일 | 없음 (리프) | `test -e docs/.nojekyll` (이후 `build_site.py --check --strict --json`) |\n| 170 | [`docs/favicon.svg`](../docs/favicon.svg) | 8 | 정적 웹 쇼케이스 브라우저 탭 SVG 파비콘 | 없음 (리프) | `test -e docs/favicon.svg` (이후 `build_site.py --check --strict --json`) |\n| 171 | [`docs/styles.css`](../docs/styles.css) | 1333 | 정적 쇼케이스 라이트·다크 레이아웃 및 반응형 스타일시트 | 없음 (리프) | `test -e docs/styles.css` (이후 `build_site.py --check --strict --json`) |\n| 172 | [`docs/index.html`](../docs/index.html) | 821 | GitHub Pages 인터랙티브 쇼케이스 정적 HTML 본문 | 없음 (리프) | `test -e docs/index.html` (이후 `build_site.py --check --strict --json`) |\n| 173 | [`docs/app.js`](../docs/app.js) | 1040 | docs/data.json 기반 8종 시나리오·프로토콜·100랩·9장 학습서 렌더러 | 없음 (리프) | `test -e docs/app.js` (이후 `build_site.py --check --strict --json`) |\n| 174 | [`tapes/_common.tape`](../tapes/_common.tape) | 12 | 실커널 VHS 터미널 녹화 공통 폰트·테마·창 크기 설정 조각 | 없음 (리프) | `test -s tapes/_common.tape` (공통 설정 조각) |\n| 175 | [`tapes/01-doctor-and-version.tape`](../tapes/01-doctor-and-version.tape) | 27 | VHS 녹화 01: kray --version 및 원격 커널 사전 진단(kray doctor) | `_common.tape` | `test -s tapes/01-doctor-and-version.tape` (VHS 실행 시 `vhs tapes/01-doctor-and-version.tape`) |\n| 176 | [`tapes/02-always-on-node-keepalive.tape`](../tapes/02-always-on-node-keepalive.tape) | 30 | VHS 녹화 02: 비모의 Node.js v24 Keep-Alive Always-On 상시 관측 실커널 추적 | `_common.tape` | `test -s tapes/02-always-on-node-keepalive.tape` (VHS 실행 시 `vhs tapes/02-always-on-node-keepalive.tape`) |\n| 177 | [`tapes/03-jvm-runtime-always-on.tape`](../tapes/03-jvm-runtime-always-on.tape) | 30 | VHS 녹화 03: 비모의 OpenJDK 25 자바 가상 머신 Always-On 실커널 추적 | `_common.tape` | `test -s tapes/03-jvm-runtime-always-on.tape` (VHS 실행 시 `vhs tapes/03-jvm-runtime-always-on.tape`) |\n| 178 | [`tapes/04-native-c-uprobe-json.tape`](../tapes/04-native-c-uprobe-json.tape) | 30 | VHS 녹화 04: 즉석 컴파일 네이티브 C L7 Uprobe JSONL On-CPU/Off-CPU 분리 | `_common.tape` | `test -s tapes/04-native-c-uprobe-json.tape` (VHS 실행 시 `vhs tapes/04-native-c-uprobe-json.tape`) |\n| 179 | [`tapes/05-agent-live-diagnosis.tape`](../tapes/05-agent-live-diagnosis.tape) | 38 | VHS 녹화 05: 비모의 Python 3.9 agent --mode live 진단 번들 생성 | `_common.tape` | `test -s tapes/05-agent-live-diagnosis.tape` (VHS 실행 시 `vhs tapes/05-agent-live-diagnosis.tape`) |\n| 180 | [`tapes/06-verify-live-100-and-always-on.tape`](../tapes/06-verify-live-100-and-always-on.tape) | 29 | VHS 녹화 06: 단일 VM 100개 시나리오 검증 배치 및 Always-On 실행 | `_common.tape` | `test -s tapes/06-verify-live-100-and-always-on.tape` (VHS 실행 시 `vhs tapes/06-verify-live-100-and-always-on.tape`) |\n| 181 | [`tapes/07-selftest-and-proto-pipe.tape`](../tapes/07-selftest-and-proto-pipe.tape) | 29 | VHS 녹화 07: 네이티브 7/7 BPF 셀프테스트 및 오프라인 프로토콜 파이프 해부 | `_common.tape` | `test -s tapes/07-selftest-and-proto-pipe.tape` (VHS 실행 시 `vhs tapes/07-selftest-and-proto-pipe.tape`) |\n| 182 | [`tapes/08-cli-guardrails-and-doctor-json.tape`](../tapes/08-cli-guardrails-and-doctor-json.tape) | 28 | VHS 녹화 08: EX_USAGE(64) 실패 닫힘 가드레일 및 doctor JSON 출력 | `_common.tape` | `test -s tapes/08-cli-guardrails-and-doctor-json.tape` (VHS 실행 시 `vhs tapes/08-cli-guardrails-and-doctor-json.tape`) |\n| 183 | [`scripts/showcase_scenarios.py`](../scripts/showcase_scenarios.py) | 282 | kray GitHub Pages 쇼케이스의 8종 실사용 VHS 시나리오 · 7계층 커널 훅 지도 · 5대 기술 명세 기둥 정적 메타데이터 | 없음 (리프) | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/showcase_scenarios.py').read_text(encoding='utf-8'))\"` |\n| 184 | [`scripts/site_data.py`](../scripts/site_data.py) | 1062 | kray GitHub Pages 정적 쇼케이스 데이터 조립 · 경로 살균 · GIF89a 블록 검증 · OWASP ASVS 정적 보안 감사 순수 코어 | `showcase_scenarios.py` | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/site_data.py').read_text(encoding='utf-8'))\"` |\n| 185 | [`scripts/verify_phase1_live_e2e.py`](../scripts/verify_phase1_live_e2e.py) | 617 | Rocky Linux 9.8 실커널 ADR-02 Phase 1 Tier 3/4 검증기(Python asyncio·Node.js v24·OpenJDK 25·컨테이너 NSpid·Keep-Alive·RST 혼돈) | `kray/runtime/capture_parser.py`, `kray/symbolicator/perf_map.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile scripts/verify_phase1_live_e2e.py` |\n| 186 | [`scripts/verify_draft4_snapshot.py`](../scripts/verify_draft4_snapshot.py) | 248 | Rocky Linux 9.8 실커널 DRAFT-4 기준선 대 `tc netem` 손실·지연 주입(`R_net`·`R_tail`·`R_verdict`) 검증기 | `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile scripts/verify_draft4_snapshot.py` |\n| 187 | [`scripts/build_site.py`](../scripts/build_site.py) | 383 | kray GitHub Pages 정적 쇼케이스(docs/data.json · data.js) 결정론적 생성·실측 샘플 캡처·엄격 검증 CLI | `site_data.py`, `kray/__init__.py`, `catalog_100.py`, `catalog.py` | `python3 -B scripts/build_site.py && python3 -B scripts/build_site.py --check --strict --json` |\n| 188 | [`scripts/export_prompts_archive.py`](../scripts/export_prompts_archive.py) | 461 | 프로젝트 전체 세션의 사용자 입력 프롬프트·어시스턴트 출력 마크다운 정제 및 원본 JSONL 로컬 보존 도구 | 없음 (리프) | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/export_prompts_archive.py').read_text(encoding='utf-8'))\"` |\n| 189 | [`scripts/showcase_workload.py`](../scripts/showcase_workload.py) | 383 | 실커널 VHS 녹화 및 쇼케이스 실측 샘플 수집용 비모의(Non-Mock) 원격 워크로드(Node.js · JVM · Python · Native C) 제어기 | `kray/__init__.py`, `ssh_transport.py` | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/showcase_workload.py').read_text(encoding='utf-8'))\"` |\n| 190 | [`scripts/verify_real_usage_e2e.py`](../scripts/verify_real_usage_e2e.py) | 624 | 논목(Non-Mock) 실사용 eBPF 커널·CLI E2E 검증 및 VHS/script 터미널 녹화 게이트 | `ssh_transport.py` | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_real_usage_e2e.py').read_text(encoding='utf-8'))\"` |\n| 191 | [`scripts/verify_live_kernel_packets.py`](../scripts/verify_live_kernel_packets.py) | 680 | 실커널 9종 입출력 패킷(IPv4/IPv6 TCP·UDP, AF_UNIX, ICMPv4/v6, veth VLAN/ARP, tc netem 손실) 검증 및 디스플레이 스위트 | `packet_display.py`, `capture_parser.py` | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('scripts/verify_live_kernel_packets.py').read_text(encoding='utf-8'))\"` |\n| 192 | [`ref/sync_ref.py`](../ref/sync_ref.py) | 729 | 116건 외부 공식 원전(ref/sources.tsv) 오프라인 동기화·검색·점검 CLI | 없음 (리프) | `python3 -B ref/sync_ref.py status` |\n| 193 | [`install.sh`](../install.sh) | 673 | 불변 태그 고정 SHA-256 검증 원격/로컬 설치·제거 부트스트랩 셸 스크립트 | 없음 (리프) | `sh -n install.sh` (Phase 7 `test_cli_installable.py`) |\n| 194 | [`.github/workflows/release.yml`](../.github/workflows/release.yml) | 431 | Rocky Linux 9 glibc 멀티 아키텍처 빌드·배포판 매트릭스·SLSA 릴리스 워크플로 | 없음 (리프) | `test -s .github/workflows/release.yml` (Phase 7 `test_cli_installable.py`) |\n| 195 | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | 82 | 오프라인 단위·변이·적합성(FF-01..10)·Ruff·ShellCheck·정적 쇼케이스 지속적 통합 워크플로 | 없음 (리프) | `test -s .github/workflows/ci.yml` |\n| 196 | [`.source-header.json`](../.source-header.json) | 29 | 저장소 소스·문서 4절 주석 형식(source-header lint) 규칙 설정 | 없음 (리프) | `python3 -B -m json.tool .source-header.json >/dev/null` |\n| 197 | [`.tool-versions`](../.tool-versions) | 4 | asdf/mise 런타임 버전 고정 설정 파일 | 없음 (리프) | `test -s .tool-versions` |\n| 198 | [`tests/e2e_tapes/real_usage_ebpf.tape`](../tests/e2e_tapes/real_usage_ebpf.tape) | 28 | 비모의 6단계 실사용 종단 간 검증 VHS 녹화 선언 스크립트 | 없음 (리프) | `test -s tests/e2e_tapes/real_usage_ebpf.tape` (`verify_real_usage_e2e.py --record-vhs` 템플릿) |\n\n## Phase 6 · 인터랙티브 플레이그라운드 (`playground/` 5파일) (5파일 · 2,308줄)\n\n`catalog_1000.py` → `runner.py` → `web_ui.py` → `play.py` → `__init__.py` 순으로 위상 정렬해 전방 임포트 오류 0건을 보장합니다(PEP 420 암묵적 네임스페이스 패키지 적용).\n\n| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |\n| :-: | :--- | :-: | :--- | :--- | :--- |\n| 199 | [`playground/catalog_1000.py`](../playground/catalog_1000.py) | 774 | 10개 계층·도메인 트랙 × 100개 = 1,000개 구조화 eBPF 장난감놀이 시나리오 생성·색인 엔진 | `catalog_100.py`, `catalog.py` | `python3 -B -W error -c 'import playground.catalog_1000'` |\n| 200 | [`playground/runner.py`](../playground/runner.py) | 441 | 1,000시나리오 안전 실행기(프로토콜 해부·CLI·시뮬레이션 파이프라인·Always-On 검증·원격 실커널) | `catalog.py`, `detector.py`, `pipeline.py`, `catalog_1000.py` | `python3 -B -W error -c 'import playground.runner'` |\n| 201 | [`playground/web_ui.py`](../playground/web_ui.py) | 861 | Zero-Dependency 인터랙티브 1,000시나리오 로컬 웹 플레이그라운드 HTTP 서버 및 UI 렌더러 | `catalog_1000.py`, `runner.py` | `python3 -B -W error -c 'import playground.web_ui'` |\n| 202 | [`playground/play.py`](../playground/play.py) | 210 | 1,000시나리오 eBPF 장난감놀이 통합 진입점 CLI (ui / list / show / run / search / stats / verify-all) | `catalog_1000.py`, `runner.py`, `web_ui.py` | `python3 -B -W error -c 'import playground.play'` |\n| 203 | [`playground/__init__.py`](../playground/__init__.py) | 22 | eBPF Wire-to-Code 1,000시나리오 인터랙티브 장난감놀이 패키지 초기화 | `catalog_1000.py` | `python3 -B -W error -c 'import playground'` |\n\n## Phase 7 · 단위·보안·감사·통합·적합도 테스트 스위트 (`tests/*.py` 16파일) (16파일 · 19,843줄)\n\n학습서 9장 Stage 9B 대응 (**2차 목표 핵심 검증 + 3차 목표 전체 게이트**). 각 기능 단계를 마칠 때마다 해당 단위 테스트를 연계 실행할 수 있으며, `test_live_packets.py` -> `test_verification_suite.py` -> `test_audit_remediations.py` -> `test_failure_conditions.py` -> `test_advanced_quality.py`(`FF-01..10`) 순서로 전방 임포트 `0`건을 유지합니다.\n\n| # | 파일 | 줄 수 | 역할 | 주요 선행 의존 | 확인 명령 |\n| :-: | :--- | :-: | :--- | :--- | :--- |\n| 204 | [`tests/_agent_compat.py`](../tests/_agent_compat.py) | 79 | 테스트 전용 kray 에이전트·ABI·런타임 심볼 집계 헬퍼(루트 파사드 제거 후 테스트 간결성 유지) | `abi/__init__.py`, `agent_cli.py`, `correlator/__init__.py`, `gateway/__init__.py`, 외 4개 | `python3 -B -c 'import tests._agent_compat'` |\n| 205 | [`tests/test_unit_abi_proto_symbolicator.py`](../tests/test_unit_abi_proto_symbolicator.py) | 2095 | ABI 이벤트·L7 데이터 디섹터·프로토콜 감지기·ELF 파서·심볼리케이터 변이 적정성(>=85%) 단위 테스트 | `abi/__init__.py`, `constants.py`, `events.py`, `metadata_decoder.py`, 외 16개 | `python3 -B -m unittest tests/test_unit_abi_proto_symbolicator.py` |\n| 206 | [`tests/test_unit_runtime_gateway_correlator.py`](../tests/test_unit_runtime_gateway_correlator.py) | 1905 | 렌더러·비교기·게이트웨이·상관기·CLI 파서·런타임 파서 10개 모듈의 변이 적정성(>=85%) 단위 테스트 | `abi/__init__.py`, `constants.py`, `events.py`, `metadata_decoder.py`, 외 24개 | `python3 -B -m unittest tests/test_unit_runtime_gateway_correlator.py` |\n| 207 | [`tests/test_unit_transport_and_sla.py`](../tests/test_unit_transport_and_sla.py) | 2205 | transport 5개 모듈 및 SLA 4개 모듈의 변이 테스트 적정성(>=85%) 보강 단위 테스트 | `sla/__init__.py`, `harness_runner.py`, `kernel_introspect.py`, `openloop_stats.py`, 외 9개 | `python3 -B -m unittest tests/test_unit_transport_and_sla.py` |\n| 208 | [`tests/test_round5_security_regressions.py`](../tests/test_round5_security_regressions.py) | 1041 | Round 5 보안·신뢰성 감사 및 후속 결함 20건(F01~F20)에 대한 결정론적·격리 회귀 테스트 스위트 | `kray/__init__.py`, `host_ops.py`, `cli/__init__.py`, `agent_cli.py`, 외 41개 | `python3 -B -m unittest tests/test_round5_security_regressions.py` |\n| 209 | [`tests/test_cli_installable.py`](../tests/test_cli_installable.py) | 1539 | 독립 설치형 kray CLI·PEP 517 오프라인 휠 설치·install.sh PREFIX 설치 및 저장소 외부 실행 검증 | `kray/__init__.py`, `cli/__init__.py`, `agent_cli.py`, `daemon_locator.py`, 외 17개 | `python3 -B -m unittest tests/test_cli_installable.py` |\n| 210 | [`tests/test_showcase_site.py`](../tests/test_showcase_site.py) | 125 | 정적 쇼케이스(docs/ · build_site.py · site_data.py) 보안·무결성·정본 동기화 단위 테스트 | `build_site.py`, `site_data.py` | `python3 -B -m unittest tests/test_showcase_site.py` |\n| 211 | [`tests/test_live_packets.py`](../tests/test_live_packets.py) | 818 | 23종 실제 소켓·프레임 송수신 및 프로토콜 해부 검증 스위트 | `proto/__init__.py`, `_agent_compat.py` | `python3 -B tests/test_live_packets.py` |\n| 212 | [`tests/test_verification_suite.py`](../tests/test_verification_suite.py) | 2634 | 24-스위트 마스터 통합·아키텍처 검증 및 C 시뮬레이션 하네스 45개 불변식 테스트 | `_agent_compat.py`, `proto/__init__.py`, `test_live_packets.py` | `python3 -B tests/test_verification_suite.py` |\n| 213 | [`tests/test_audit_remediations.py`](../tests/test_audit_remediations.py) | 661 | P0~P3 보안·정확성 감사 보완, 라이브 200B 패킷 캡처·디스플레이 마스킹·C 시뮬레이터 회귀 테스트 | `test_verification_suite.py`, `packet_display.py`, `capture_parser.py`, `rest_server.py`, 외 다수 | `python3 -B -m unittest tests/test_audit_remediations.py` |\n| 214 | [`tests/test_failure_conditions.py`](../tests/test_failure_conditions.py) | 605 | 로컬 단위·사용자 공간 C 시뮬레이터 8종 실패 조건(FAIL-01~08) 및 반복 결정론 검증 | `abi/__init__.py`, `correlator/__init__.py`, `proto/__init__.py`, `text_exporters.py`, 외 4개 | `python3 -B tests/test_failure_conditions.py` |\n| 215 | [`tests/test_property_and_regression.py`](../tests/test_property_and_regression.py) | 1420 | 프로토콜 디섹터·SLA 벤치마크·CLI 제어평면·C 시뮬레이터의 프로퍼티 기반 및 회귀·멱등성 테스트 | `proto/__init__.py`, `sla/__init__.py`, `kray/__init__.py`, `host_ops.py`, 외 3개 | `python3 -B -m unittest tests/test_property_and_regression.py` |\n| 216 | [`tests/test_phase1_mn_and_stack.py`](../tests/test_phase1_mn_and_stack.py) | 638 | ADR-02 Phase 1 Tier 0(`T0-01..10`) · Tier 1 C 시뮬레이터(`T1-01..10`: 멀티 PID LRU·이중 링버퍼 격리·가변 전역 0건 계약 포함) | `libtracer_kernel_sim`, `kray/symbolicator/perf_map.py`, `kray/runtime/slo_snapshot.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_phase1_mn_and_stack.py -v` |\n| 217 | [`tests/test_advanced_quality.py`](../tests/test_advanced_quality.py) | 2925 | 고급 품질 검증 7종(AST 변이·Stateful·Metamorphic·Differential·Pairwise·Fault·Concurrency) 및 `FF-01..10`(CC + C 파일 길이 `<= 400`줄 게이트) | `proto/__init__.py`, `abi/__init__.py`, `trace_args.py`, `correlator/__init__.py`, 외 39개 | `python3 -B -m unittest tests/test_advanced_quality.py` |\n| 218 | [`tests/test_cli_standards.py`](../tests/test_cli_standards.py) | 194 | Michael Kerrisk TLPI·POSIX CLI 규약 및 tracer_daemon 종료 코드(EX_OK/EX_USAGE/EX_NOPERM) 검증 | `ssh_transport.py` | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('tests/test_cli_standards.py').read_text(encoding='utf-8'))\"` (원격 VM 시 unittest) |\n| 219 | [`tests/test_all_command_scenarios.py`](../tests/test_all_command_scenarios.py) | 959 | krayctl 59개 단위 테스트·111개 CLI 시나리오 및 스트림 분리 불변식 검증 스위트 | `ssh_transport.py` | `python3 -B -c \"import ast, pathlib; ast.parse(pathlib.Path('tests/test_all_command_scenarios.py').read_text(encoding='utf-8'))\"` (원격 VM 시 unittest) |\n\n---\n\n**전체 합계**: `219`개 실행·빌드·테스트·웹·녹화·지속적 통합 파일 / `76,930`줄 (저장소 소스 대상 100% 커버, 누락 `0`건, 중복 `0`건, 전방 임포트 위반 `0`건)."
    },
    {
      "id": "tradeoffs-unverified",
      "badge": "감사 정본 · 트레이드오프 · 미검증 경계",
      "title": "과대포장 제거 · 트레이드오프(T-01~T-09) · 미검증 경계(U-01 종결 · U-02~U-08) 원장",
      "path": "references/01_claim_and_metric_audit.md",
      "summary": "이중 링버퍼(+1 MiB), 16슬롯 LRU(17+ PID 축출), BPF_F_NO_COMMON_LRU 코어별 슬롯 분할, --profile low-overhead L6 트레이드오프 및 타 배포판·외부 k3s 미검증 경계 원장.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/references/01_claim_and_metric_audit.md",
      "markdown": "# 과대포장 제거 및 수치·주장 원천 감사 원장\n\n## 1. 감사 원칙\n\n1. 문서·배지·웹 페이지에 적힌 모든 수치와 기능 주장은 원시 코드, 원시 JSON 산출물, 실제 컴파일·테스트 출력으로 1:1 대조합니다.\n2. 실측값이라 하더라도 측정 조건(단일 가상 머신, 루프백 인터페이스, 인위적 지연 주입, 맵 개수 시점 차이, 표본 수 부족)과 측정된 부작용(지연 시간 증가 등)을 빠뜨린 표기는 과대포장으로 분류해 수정합니다.\n3. 로컬 단위·시뮬레이션 반복 실행이나 오프라인 합성 바이트 파싱을 실커널 장애 검증처럼 보이게 적는 표현을 전면 제거합니다.\n\n## 2. 핵심 수치·주장 전수 대조표 (라운드 01~35 반영 완료)\n\n| 번호 | 기존 주장 | 원천 확인 위치 | 감사 판정 | 확인된 사실 및 숨겨진 조건 | 조치 결과 및 반영 위치 |\n| :-: | :--- | :--- | :---: | :--- | :--- |\n| **C-01** | `54`개 확장 버클리 패킷 필터 프로그램(`6`모듈), `24`개 맵 | [`progs/tracer_*.bpf.c`](../progs/), [`progs/kray_maps.h`](../progs/kray_maps.h) | **갱신 완료 (`24`→`28`맵)** | `l2:4, l3:6, l4:14, l5:21, l6:6, l7:3` 합계 `54`개(무동작 `sys_exit_write` 자동 적재 비활성화로 데몬 `53`개 적재). `2026-12-23` 하드닝 기준 `24`개 맵에서 `PR #3`(`tid_inflight_map`, `req_async_meta_map`, `user_stack_map`)과 `PR #4`(`pkt_events` 전용 `1 MiB` 링버퍼)로 **`28`개 맵**으로 확장됨 | **반영 완료** (`progs/kray_maps.h`, `daemon/tracer_daemon.c`, `docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md`, `README.md`, `docs/GUIDE.md`) |\n| **C-02** | `FAIL-01~08` `160/160 PASS` (\"160 Discrete Failure Injections\") | [`tests/test_failure_conditions.py`](../tests/test_failure_conditions.py), [`raw_evidence/failure_conditions_20_iterations_report.json`](raw_evidence/failure_conditions_20_iterations_report.json) | **과대포장 → 수정 완료** | 독립 실커널 장애 주입 160건이 아니라 로컬 단위·사용자 공간 C 시뮬레이터(`libtracer_kernel_sim`) 테스트 `8`개를 `20`회 반복 실행(`8 x 20 = 160`). 기존 `FAIL-05` 비시드 난수, `FAIL-07` 8슬롯 리스트 모델이었음 | **수정 완료** (`tests/test_failure_conditions.py` `FAIL-05` 시드 고정·`FAIL-07` 실제 64슬롯 C 링 랩어라운드 검증·문구 정직화, `README.md`, `docs/GUIDE.md`, `docs/index.html`, `docs/COMPLETE_LEARNING_REFERENCE.md`, `docs/learning/01`, `06`) |\n| **C-03** | `Rocky Linux 9.8` 단일 가상 머신 `100/100` 랩 실커널 전수 통과 | [`raw_evidence/verify_100_live_report.json`](raw_evidence/verify_100_live_report.json), [`kray/catalog_100.py`](../kray/catalog_100.py), [`tests/native/mock_server.cpp`](../tests/native/mock_server.cpp) | **과대포장 → 수정 완료** | 100개 중 `23`개는 오프라인 파이썬 패킷 파서(`offline_proto`), `7`개는 셀프테스트(`#53`은 앞 6개 합본), `6`개는 호스트 점검, `5`개는 에이전트, `59`개만 `mock_server` 실커널 추적(그중 실제 분기 워크로드 10종) | **수정 완료** (`README.md`, `docs/GUIDE.md`, `docs/README.md`, `docs/index.html`, `scripts/site_data.py`, `scripts/showcase_scenarios.py`, `kray/verify_scenarios.py`, `docs/learning/01`, `06`) |\n| **C-04** | 상시 관측 억제율 `95.49%` (정상 고속 요청 `100%`) | [`progs/kray_always_on.h`](../progs/kray_always_on.h), [`docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md`](../docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [`scripts/site_data.py`](../scripts/site_data.py) | **조건 누락 → 수정 완료** | 임계치 미만·무이상 고속 요청 링버퍼 `0 B` 억제 로직은 실존. `95.49%`는 `250` 고속 + `5` 저속(`50 ms`) 혼합에 `-m 25000`을 준 통제 실험 커널 억제율이며, 백필 포함 실제 링버퍼 순감소율은 `95.18%`(`310/6,433`). 5건 데모 순감소율은 Node.js `84.6%`, OpenJDK `69.8%` | **수정 완료** (`README.md`, `docs/GUIDE.md`, `docs/index.html`, `scripts/site_data.py`, `docs/learning/03`) |\n| **C-05** | 오픈 루프 `1,000` 초당 요청 수(최대 `8,000`), 중앙 처리 장치 `2.209%`, 드롭 `0`, `kretprobe` 누락 `0` | [`03_bpf_profiling_and_zero_drop_sla_benchmark.md`](../docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md), [`04_p95_hook_overhead_analysis_and_reproduction.md`](../docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md) | **`29`맵 재실측·최적화 완료 (2026-12-29)** | `K-Opt` 최적화 후 `Rocky Linux 9.8` `29`맵 실측: 최대 무손실 **`8,000 RPS`**(전 8구간 드롭 `0`), `kretprobe nmissed=0`, 정격 `500 RPS` BPF CPU **`1.435%`**(별도 `1,000 RPS` 4모드 전 모드 드롭 `0`: `FULL-STREAM 1.514%`, `LOWOVH-ALWAYS 1.092%`). 세부 `p50/p95/p99/p99.9`·4모드 표는 단일 정본 보고서 2건에 집계 | **단일 정본 반영 완료** ([`03_bpf_profiling...md`](../docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md), [`04_p95_hook_overhead...md`](../docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md), `docsync`) |\n| **C-06** | BPF 잠금 메모리 `21.21 MiB` + `24`개 맵 병기 | [`bpf_sla_benchmark_report.json`](../docs/audit_and_verification/bpf_sla_benchmark_report.json) | **`29`맵 실측 완료 (`U-01` 종결)** | `2026-12-29` `28`개 kray 맵+`.kconfig`(`29`맵) 실측 총 **`25.99 MiB`**(`29`맵 `25.40 MiB` + `53`프로브 `0.58 MiB`, `events` 링버퍼 `4.03 MiB` + `pkt_events` `1.02 MiB`, 데몬 `VmRSS 15.18 MiB`) — `<< 256 MiB` 통과 | **단일 정본 반영 완료** (`bpf_sla_benchmark_report.json`, `docs/docsync/facts.v1.json`) |\n| **C-07** | `musl -static` 정적 바이너리(`~1.9 MiB`, 공유 라이브러리 `0`개) | [`.github/workflows/release.yml`](../.github/workflows/release.yml), [`scripts/verify_release_gate.py`](../scripts/verify_release_gate.py), [`Makefile`](../Makefile), [`Dockerfile`](../Dockerfile), [`badges/release.svg`](../badges/release.svg) | **정책 전환 완료 (`musl` → `glibc`)** | 기존 CI 릴리스만 `alpine:3.21` `musl -static`이었고 로컬 `Makefile`·`Dockerfile`·VM은 전부 `glibc`였음. 사용자 지시에 따라 전체 릴리스·게이트·배지·문서를 **`GNU C Library (glibc 2.34+)`** 단일 기준으로 전환 | **전환 완료** (`.github/workflows/release.yml`, `scripts/verify_release_gate.py`, `Makefile`, `Dockerfile`, `badges/release.svg`, `kray/cli/kray_help.py`, `tests/test_cli_installable.py`, `README.md`, `docs/GUIDE.md`, `docs/index.html`, `docs/COMPLETE_LEARNING_REFERENCE.md`, `docs/learning/01~09`, `ref/sources.tsv`) |\n| **C-08** | 1,000개 검증 가능한 플레이그라운드 시나리오 & IPv6 `jhash` 주장 | [`playground/catalog_1000.py`](../playground/catalog_1000.py), [`progs/kray_abi.h`](../progs/kray_abi.h) | **과대포장·오기 → 수정 완료** | `catalog_1000.py`의 IPv6 `jhash` 설명이 `progs/kray_abi.h` 실제 구현(4워드 XOR `fold_ipv6_addr32`)과 불일치. live 모드 50건이 `--proto` 전달로 `rc=64` 실패 | **수정 완료** (`playground/catalog_1000.py` XOR 정정 및 `--proto` 50건 제거, `tests/test_round5_security_regressions.py` `test_f20` 회귀 검증 추가) |\n| **C-09** | \"Ubuntu 미검증\" vs 커널 ABI 이식성 (`rx_sk` 6.7 vs 6.11 · `tcp_recvmsg` `PARM5`) | [`ref/snapshots/linux_commit_rx_sk.txt`](../ref/snapshots/linux_commit_rx_sk.txt), [`progs/tracer_l4_tcp.bpf.c`](../progs/tracer_l4_tcp.bpf.c), [`progs/tracer_l5_syscall.bpf.c`](../progs/tracer_l5_syscall.bpf.c) | **CO-RE 가드 적용 완료** | `skb:kfree_skb.rx_sk`/`reason`은 `bpf_core_field_exists` 가드로, `tcp_recvmsg` `PARM4`/`PARM5`는 `.kconfig` `LINUX_KERNEL_VERSION >= 5.19` + `ctx` 직접 오프셋 배리어로 방어하고 Rocky 9.8(`5.14.0-687.10.1`) 검증기 통과(`test_progs 7/7`). 단, 바닐라 6.11+ Ubuntu 실부팅 교차 검증은 여전히 미검증 | **반영 완료** (`progs/kray_bpf_core_compat.h`, `progs/tracer_l4_tcp.bpf.c`, `progs/tracer_l5_syscall.bpf.c`, `scripts/site_data.py`) |\n| **C-10** | \"7대 마스터 테스트 스위트\", \"`trace` 라이브 페이로드 디코딩\", \"`65,536` 포트 스캔\" | [`kray/help_docs.py`](../kray/help_docs.py), [`kray/host_ops.py`](../kray/host_ops.py), [`kray/cli/kray_help.py`](../kray/cli/kray_help.py), [`kray/proto/packet_display.py`](../kray/proto/packet_display.py), [`raw_evidence/live_kernel_packets_report.json`](raw_evidence/live_kernel_packets_report.json) | **구현 보완 · 문구 정합 완료** | 실제 `tests/test_*.py`는 `16`개(`test_audit_remediations.py`, `test_phase1_mn_and_stack.py`, `test_draft4_snapshot.py` 포함). 기본 `64 B` `kray_event_t`는 메타데이터 전용을 유지하고, 선택형 `-P`/`--packets` 옵션에서 전용 `pkt_events` 링버퍼(`1 MiB`)로 `200 B` `kray_pkt_sample_t`(최대 `160 B` 입출력 미리보기) + 자격증명 마스킹 실시간 표시 구현 및 실커널 `9/9` 입출력 검증 완료 | **반영 완료** (`progs/kray_abi.h`, `progs/kray_maps.h`, `progs/kray_pkt_sample.h`, `daemon/daemon_fmt_packet.c`, `kray/proto/packet_display.py`, `scripts/verify_live_kernel_packets.py`) |\n| **C-11** | `PR #3`/`#4` `M:N` 1단계 · `kray snapshot` · 16슬롯 멀티 프로세스 캐시 · 멀티 번역 단위 · 이중 링버퍼 (`28`맵) | [`progs/kray_maps.h`](../progs/kray_maps.h), [`progs/kray_pkt_sample.h`](../progs/kray_pkt_sample.h), [`daemon/daemon_perfmap_lru.c`](../daemon/daemon_perfmap_lru.c), [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c), [`tests/test_phase1_mn_and_stack.py`](../tests/test_phase1_mn_and_stack.py), [`scripts/verify_phase1_live_e2e.py`](../scripts/verify_phase1_live_e2e.py), [`scripts/verify_draft4_snapshot.py`](../scripts/verify_draft4_snapshot.py) | **단일 가상 머신 실측 완료 · 대가/미검증 분리** | 오프라인 `make test-offline` `210/210`(`test_phase1_mn_and_stack.py` `19/19` 포함), `test_live_packets.py` `23/23`, `test_verification_suite.py` `24/24`, Rocky 9.8 실커널 `test_progs 7/7`(`28`맵), `verify_live_kernel_packets.py 9/9`, `verify_phase1_live_e2e.py 8/8`, `verify_draft4_snapshot.py PASS`, `kernel-live 5/5`, `verify_real_usage_e2e.py 6/6`, GitHub Actions CI `51524413191` 통과. 단, `28`+1맵(`29`맵) 잠금 메모리 재실측과 타 배포판 실부팅 등은 아래 제3·4절에 명시한 미검증 경계 | **반영 완료** (`docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md`, `README.md`, `docs/GUIDE.md`, `docs/index.html`, 아래 제3·4절) |\n\n## 3. 아키텍처 트레이드오프(Trade-Off) 정본 원장\n\n현행 `main`(`PR #2` · `PR #3` · `PR #4`)의 각 구조적 선택은 얻은 이점만큼 명시적인 대가(Trade-Off)를 감수합니다.\n\n| 항목 | 선택한 구조 | 얻은 이점 | 감수한 대가(Trade-Off) 및 상한 경계 | 근거 코드 |\n| :--- | :--- | :--- | :--- | :--- |\n| **T-01 · 이중 링버퍼 분리 (`events` + `pkt_events`)** | `64 B` 메타데이터용 `events`(`4 MiB`)와 `-P` 선택형 `200 B` 패킷 미리보기용 `pkt_events`(`1 MiB`) 분리, 데몬에서 `ring_buffer__new()` + `ring_buffer__add()` 다중화 | 바이트 크기 기반 타입 추측(`sz == 200` vs `sz == 64`) 제거, 패킷 스파이크가 텔레메트리 드롭을 유발하지 않음, 향후 200B 가변 확장 시 이진 인터페이스 충돌 차단 | BPF 맵 수 `27 → 28`개 증가, 기본 잠금 커널 메모리 `+1 MiB` 증가(저메모리 `cgroup v2` `< 128 MiB`에서는 `256 KiB`로 자동 축소). `-P` 미사용 시에도 커널 스켈레톤에 `pkt_events` 맵이 생성되어 해당 메모리를 점유함 | [`progs/kray_maps.h`](../progs/kray_maps.h), [`progs/kray_pkt_sample.h`](../progs/kray_pkt_sample.h), [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c) |\n| **T-02 · 16슬롯 멀티 프로세스 `perf-map` 캐시 (`LRU`)** | `-t 0` 전체 프로세스 추적 시 단일 슬롯 교체 스래싱을 막기 위해 고정 크기 `16`슬롯 최근 최소 사용(Least Recently Used, LRU) 캐시 적용 | 16개 이하 동시 활성 프로세스에서 `/tmp/perf-<pid>.map` 재파싱 0회, 동적 힙 연결 리스트 없는 `O(16)` 결정론적 메모리 상한 유지 | 동시 활성 JIT/인터프리터 프로세스가 **`17`개 이상**이면 최근 최소 사용 슬롯 축출(`eviction`)과 재파싱 발생. 슬롯당 최대 `16 MiB`·`262,144` 엔트리 상한이므로 최악 조건(`16`개 대형 맵 동시 적재) 시 데몬 사용자 공간 힙 사용량 증가 가능 | [`daemon/daemon_perfmap.h`](../daemon/daemon_perfmap.h), [`daemon/daemon_perfmap_lru.c`](../daemon/daemon_perfmap_lru.c) |\n| **T-03 · 멀티 번역 단위(Translation Unit) 및 명시적 컨텍스트 (`struct kray_daemon_ctx`)** | 단일 통합 파일(`#include \"*.h\"`) 대신 `daemon/` `11`개 공개 헤더 + `19`개 독립 `.c` 번역 단위 분리, 가변 정적 전역 `0`개(유일 예외: POSIX 시그널 플래그 `volatile sig_atomic_t g_kray_exiting`) | 파일당 `400`줄 이하·함수 순환 복잡도 상한 유지, 링크 시점 기호 격리, 상태 의존성이 함수 인자(`struct kray_daemon_ctx *`)에 명시적으로 드러남 | 파일 수 증가(`daemon/` `30`파일, 저장소 실행·테스트 의존성 역추적 해부도 총 `219`파일), 컴파일·링크 대상 관리 지점(`Makefile`, `kray/remote_target.py`, `c_harness_bridge.py`, `test_verification_suite.py`, CI) 확대, 일부 내부 함수가 번역 단위 경계 공개 심볼로 노출됨 | [`daemon/daemon_types.h`](../daemon/daemon_types.h), [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c), [`Makefile`](../Makefile) |\n| **T-04 · `M:N` 1단계 소켓 우선 귀속 및 `MULTIPLEXED_TID` 강등 표기** | `L2–L5`는 `sock_req_map[(u64)sk]`(`60초` TTL)로 교차 오염 0건 귀속, 동일 `TID`에 2개 이상 서버 소켓이 겹치면 `req_async_meta_map`에 `MULTIPLEXED_TID` 명시 | 무수정(Zero-Touch)으로 Python `asyncio`·Node.js `libuv`·JVM NIO에서 `L2–L5` 소켓 오귀속 제거, 거짓 1:1 주장 방지, `BPF` 검증기 `O(1)` 유지 | `tid_inflight_t`는 직계 형제 소켓 포인터 2개(`primary_sk`, `secondary_sk`) + `count`만 추적. `futex`·`block_rq`·`sched_switch` 같은 **비소켓 훅**에서는 `TID` 내부 어느 코루틴인지 커널이 알 수 없어 정밀 귀속 불가(`Phase 2` `OTEP 4947` 보류) | [`progs/kray_async_meta.h`](../progs/kray_async_meta.h), [`progs/l5_recv_helpers.h`](../progs/l5_recv_helpers.h), [`progs/l5_send_helpers.h`](../progs/l5_send_helpers.h) |\n| **T-05 · 꼬리 전용 사용자 스택(`BPF_F_USER_STACK`) + 프레임 포인터 의존** | 임계치(`-m`) 초과 또는 이상 플래그 시점의 프로세스 문맥 훅에서만 `bpf_get_stackid(BPF_F_USER_STACK | BPF_F_REUSE_STACKID)` 호출 | 정상 고속 요청 경로 스택 수집 오버헤드 `0%`, 커널 내부 `DWARF` 해석기 없이 검증기 100만 명령 한도 내 유지 | `-fomit-frame-pointer`로 빌드된 스트립 바이너리는 최상위 주소(`PC`)만 반환(`Phase 3` `.eh_frame`/`.sframe` 보류). `BPF_F_REUSE_STACKID`는 해시 충돌 시 슬롯 재사용·사용자 공간 읽기 시점 덮어쓰기(TOCTOU) 가능성을 감수하며, 스왑아웃된 사용자 스택 페이지는 커널에서 페이지 폴트 금지로 부분/빈 스택 반환 | [`progs/kray_async_meta.h`](../progs/kray_async_meta.h), [`daemon/daemon_fmt_async.c`](../daemon/daemon_fmt_async.c) |\n| **T-06 · 커널 맵 수동 수명 관리 vs `SK_STORAGE` / `TASK_STORAGE`** | `BPF_MAP_TYPE_LRU_HASH` + `TCP_CLOSE` 정리 + `60초` TTL 유지 | `Linux 5.14` RHEL/Rocky 9 백포트 포함 `kprobe`/`tracepoint` 전역 호환, 단일 맵 ABI 일관성 유지 | `BPF_MAP_TYPE_SK_STORAGE` 대비 커널 자동 가비지 컬렉션 부재, 고정 잠금 메모리 사전 예약, 극초고속 `struct sock *` 슬랩 재사용(ABA) 이론적 경계 잔존 | [`progs/kray_maps.h`](../progs/kray_maps.h), [`docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md`](../docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |\n| **T-07 · `GNU C Library (glibc 2.34+)` 동적 링크 + `libbpf.a` 정적 내장** | `musl -static` 폐기, `Rocky Linux 9` `glibc 2.34+` + `libbpf.a`/`libelf.a`/`libz.a`/`libzstd.a` 정적 내장 + `PIE`/`Full RELRO` | 로컬 `Makefile`·`Dockerfile`·릴리스 단일 C 런타임 통일, `NSS`/`dlopen` 호환성 및 보안 하드닝(`PIE`) 확보 | `Alpine Linux (musl)` 및 `glibc 2.33` 이하(예: `Ubuntu 20.04`, `RHEL 8`) 배포판에서는 사전 빌드 바이너리 실행 불가(소스 로컬 빌드 필요) | [`references/03_glibc_migration_decision.md`](03_glibc_migration_decision.md), [`scripts/verify_release_gate.py`](../scripts/verify_release_gate.py) |\n| **T-08 · 전 훅(`53`개) 동시 부착 vs `--profile low-overhead` / `-L` 격리** | 기본 `--profile full`은 `L2~L7` 전 계층 추적, 운영 경량화는 `--profile low-overhead` (`31`훅) · `-L <계층>` · `--always-on` 선택 | 단일 실행 전 계층 상관과 저오버헤드 선택을 분리(`1,000 RPS` BPF CPU `1.514%` full -> `1.092%` low-overhead+always-on) | `--profile low-overhead`는 호스트 전역 `sched/*`·`futex`·`read`·`write`·`mm_fault`·`block/*`·`epoll`·`skb_copy_datagram_*` 및 XDP 병행 시 `netif_receive_skb`를 부착하지 않으므로 `L6` 락·런큐 관측 불가(실측 전후 표는 [`04_p95_hook_overhead_analysis_and_reproduction.md`](../docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)) | [`daemon/daemon_attach.c`](../daemon/daemon_attach.c), [`04_p95_hook_overhead_analysis_and_reproduction.md`](../docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md) |\n| **T-09 · `BPF_F_NO_COMMON_LRU` · `BPF_RB_NO_WAKEUP` 배치 · 배치 `fflush`** | `13`개 LRU 맵에 코어별 프리리스트(`BPF_F_NO_COMMON_LRU`), 중간 홉 `BPF_RB_NO_WAKEUP` + 완료/이상 홉 `BPF_RB_FORCE_WAKEUP` + `10 ms` `ring_buffer__consume()`, 데몬 배치 `fflush(stdout)` | 전역 LRU 스핀락·홉별 self-IPI·건별 `write()` 시스콜(`-72.1%`) 제거로 핫패스 훅 `45~82%` 단축 및 `8,000 RPS` 드롭 `0`건 유지 | (1) `BPF_F_NO_COMMON_LRU`는 각 LRU `max_entries`를 코어 수로 분할(4 vCPU에서 `8,192 -> 2,048`/코어)해 단일 코어 편중 트래픽 시 조기 축출 가능, (2) Egress 없는 단방향·`-L 2` 격리 추적은 `ring_buffer__consume()` 타임아웃까지 최대 `10 ms` 출력 지연 가능 | [`progs/kray_bpf_core_compat.h`](../progs/kray_bpf_core_compat.h), [`progs/kray_always_on.h`](../progs/kray_always_on.h), [`daemon/tracer_daemon.c`](../daemon/tracer_daemon.c) |\n\n## 4. 미검증 경계(Unverified Boundaries) 정본 원장\n\n아래 항목은 현재 저장소 코드·문서에 설계·가드 또는 기준선 수치가 존재하더라도 **실제 환경에서 직접 실측·검증되지 않았음(`미검증`)**을 명시합니다.\n\n| 번호 | 미검증 항목 | 현재 보유한 근거 (어디까지 확인했는가) | 아직 확인하지 못한 경계 (무엇이 미검증인가) | 검증에 필요한 조건 |\n| :-: | :--- | :--- | :--- | :--- |\n| **U-01** | **`28`개 kray 맵(+`.kconfig`=`29`맵) 기준 `SLA` 잠금 메모리·BPF CPU% 재실측** | **종결 완료 (2026-12-29)**: Rocky 9.8 `kray bench --remote` 8단계 실측 완료(`29`맵 `25.99 MiB`, `8,000 RPS` 무손실, `9/9 PASS` — [`03_bpf_profiling...md`](../docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) · [`04_p95_hook_overhead...md`](../docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md)) | 단일 VM 기준 종결 완료(물리 NIC 다중 코어 재실측은 `U-07`로 통합 관리) | 완료 (`docsync` 반영) |\n| **U-02** | **타 리눅스 배포판·바닐라 커널 실부팅 검증 (`Ubuntu 22.04/24.04`, `Debian 12`, `Amazon Linux 2023`, `Linux 5.15/6.1/6.8/6.12`)** | `ADR-02 Step 0` CO-RE 가드(`C-01..C-05`) 적용 완료, `Rocky Linux 9.8` (`5.14.0-687.10.1` 백포트) 실커널 통과 및 GitHub Actions `ubuntu-24.04` 빌드·오프라인 테스트 통과 | 로컬에 Ubuntu/Debian/AL2023 실커널 가상 머신이 없어 바닐라 `5.15`·`6.1`·`6.8`·`6.12` 실부팅 BPF 검증기 적재·추적·`veristat` 명령어 수 실측은 **미검증**(`T2-03`) | 대상 배포판 실커널 가상 머신 또는 `virtme-ng` 매트릭스 실행 |\n| **U-03** | **오프라인 멀티 BTF CO-RE 재배치 매트릭스 (`T2-00`)** | 단일 로컬 커널(`5.14` RHEL 9.8) BTF로 `clang` 컴파일·검증 통과 | `bpftool gen min_core_btf`로 `5.15`/`6.1`/`6.8`/`7.0` 배포판 `vmlinux` BTF 묶음에 대해 전수 재배치 검증은 미실행 | 배포판별 `vmlinux` BTF 아카이브 확보 및 `T2-00` 자동화 |\n| **U-04** | **`Python 3.12+` `-X perf` 실커널 스택 심볼 해석 (`T3-04`)** | 오프라인 단위·C 시뮬레이터에서 `py::...` 형식 파싱 검증(`T0-02`, `T1-03`) | Rocky Linux 9.8 가상 머신 기본 Python이 `3.9.25`여서 `PYTHONPERFSUPPORT=1` 실커널 `py::...` 프레임 생성·해석은 건너뜀(`SKIP`) 상태 | `Python >= 3.12` 설치된 리눅스 실커널 환경 |\n| **U-05** | **Java `HotSpot JVM` `perf-map-agent` 실커널 JIT 심볼 해석 (`T3-06` 심볼 경로)** | Rocky Linux 9.8 `OpenJDK 25.0.5 LTS` NIO `M:N` 동시 요청 교차 오염 `0`건 실커널 검증(`verify_phase1_live_e2e.py`) 및 오프라인 JIT 핫리로드·중복 범위 파서 검증(`T0-04`, `T0-08`) | Rocky Linux 9.8 가상 머신에 `perf-map-agent`가 미설치되어 실제 JVM 실행 중 생성된 `/tmp/perf-<pid>.map`으로부터 Java 메서드 심볼을 뽑는 실커널 종단 간 검증은 미실행 | 대상 리눅스 가상 머신에 `perf-map-agent` 설치 후 `T3-06` 실행 |\n| **U-06** | **외부 실운영 `k3s` 멀티티어 서비스 직접 부착 (`DRAFT-4`)** | `kray snapshot --profile spring-postgres`(`R_net`·`R_tail`·`R_verdict`) 엔진 구현 + Rocky 9.8 루프백·`tc netem` 실커널 장애 주입 검증(`verify_draft4_snapshot.py` PASS) | 외부 대상 저장소(`react-next-spring-postgresql-terraform-aws`, 담당 `claude`)의 실제 `k3s` Spring Boot + PostgreSQL 18 클러스터가 미기동 상태여서 실서비스 직접 부착·장기 부하 검증은 미실행 | 외부 `k3s` 대상 환경 기동 후 읽기 전용 비침습 부착 실행 |\n| **U-07** | **`17`개 이상 동시 활성 JIT 프로세스 실커널 LRU 축출 부하 & 고트래픽 멀티 코어 운영 서버** | 오프라인 C 하네스에서 `16`슬롯 LRU 적중·`17`번째 PID 축출·재적재 단위 검증(`T1-08`) 완료 | 실커널 멀티 프로세스 17+ 동시 부하 및 프로덕션 다중 코어 물리 NIC(`XDP_DRV` 네이티브 드라이버 모드) 실측은 미실행(단일 4 vCPU 가상 머신 루프백/`veth` `XDP_SKB` Generic 모드 기준) | 물리 NIC Linux 서버 또는 다중 프로세스 실커널 부하 시험 |\n| **U-08** | **의도적 보류·범위 외 기능 (`Phase 2`, `Phase 3`, `HTTP/2` 다중 스트림, 라이브 `TLS` 복호화, `Go`/`Tokio`, `io_uring`)** | 설계 경계 및 대안 문서화([`ADR-01`](../docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [`ADR-02`](../docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md)) | 구현 자체가 의도적으로 보류·제외됨(`OTEP 4947` 비소켓 코루틴 귀속, `-fomit-frame-pointer` `.eh_frame`/`.sframe` 언와인딩, 단일 TCP 소켓 HTTP/2·gRPC 다중 스트림, 라이브 TLS 평문 복호화, Go `runtime.g`, Rust `Tokio`, `io_uring`) | 후속 아키텍처 결정 승인 후 별도 구현 단계 착수 |"
    },
    {
      "id": "specifications",
      "badge": "Pillar 1 · 규격 · 아키텍처 결정 기록",
      "title": "프로토콜 RFC · 텔레메트리 계약 · Always-On 및 ADR-02 Phase 1 완료 명세",
      "path": "docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md",
      "summary": "64바이트 바이너리 ABI, ADR-01 Always-On, ADR-02 Step 0 CO-RE + Phase 1 M:N 소켓 귀속·꼬리 스택 완료 및 Phase 2/3 보류·미검증 경계.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md"
    },
    {
      "id": "kernel-architecture",
      "badge": "Pillar 2 · 커널 물리 모델",
      "title": "sk_buff 생명주기 · TCP 호출 그래프 · RHEL 9.8 드롭 사유",
      "path": "docs/kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md",
      "summary": "SoftIRQ vs 프로세스 실행 문맥 경계, kfree_skb QUEUE_PURGE 필터링, 서버/클라이언트 소켓 역할 구분, 분할 송신 회계.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md"
    },
    {
      "id": "ebpf-internals",
      "badge": "Pillar 3 · 검증기 · 링버퍼",
      "title": "eBPF 검증기 제약 · 링버퍼 동시성 · RCU 탈착 프루닝",
      "path": "docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md",
      "summary": "320바이트 스택 회피, bpf_program__set_autoload 프루닝, 64슬롯 무잠금 핸드오프 링, 32비트 XOR IPv6 폴딩 경계.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md"
    },
    {
      "id": "runtime-abi",
      "badge": "Pillar 4 · 사용자 공간 ABI",
      "title": "ELF/DWARF 심볼 해석 · ARM64 .eh_frame 예외 안전 Uprobe",
      "path": "docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md",
      "summary": ".symtab/.dynsym 자동 오프셋 해석, AArch64 RET/RETAA/RETAB 명령어 스캔, 비동기 코루틴(M:N) 보류 경계 분석.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md"
    },
    {
      "id": "audit-sla",
      "badge": "Pillar 5 · 실측 감사 · 서비스 수준 협약",
      "title": "실커널 29맵 BPF CPU% · 잠금 메모리 · Open-Loop Zero-Drop SLA 성적표",
      "path": "docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md",
      "summary": "29맵(28+.kconfig) 실측 25.99 MiB, 8,000 RPS 전 구간 무손실, kretprobe nmissed=0, Service p95 포함 공식 SLA 성적표 정본.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md"
    },
    {
      "id": "p95-overhead-repro",
      "badge": "Pillar 5 · K-Doc & K-Opt 정본",
      "title": "53훅 p95/p99 오버헤드 7대 병목 분석, K-Opt 최적화 전후 및 재현 가이드",
      "path": "docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md",
      "summary": "BPF_F_NO_COMMON_LRU·BPF_RB_NO_WAKEUP/FORCE_WAKEUP·배치 fflush·--profile low-overhead 전후 4모드 비교(1,000 RPS 1.514% -> 1.092%, 드롭 0) 및 반증 시험 F-01..F-04 재현 정본.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/audit_and_verification/04_p95_hook_overhead_analysis_and_reproduction.md"
    },
    {
      "id": "complete-archive",
      "badge": "10권 마스터 아카이브",
      "title": "통합 10권 학습·명세·포스트모템 레퍼런스 (Book I~X)",
      "path": "docs/COMPLETE_LEARNING_REFERENCE.md",
      "summary": "최신 v2.0.4 동기화 Book I부터 UTM 설치(Book II), TLPI/POSIX CLI(Book VI), 8대 실패 조건(Book VIII), 원전 감사 기록(Book X)까지 수록.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/COMPLETE_LEARNING_REFERENCE.md"
    }
  ]
};
