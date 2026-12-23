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
    "bpf_maps": 24,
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
      "Ubuntu (로컬 가상 머신 미보유 · 본 실험에서 미검증)",
      "바닐라 Linux 5.15~6.10 (CO-RE rx_sk/tcp_recvmsg 가드 컴파일 완료 · 실부팅 교차 검증은 미검증)",
      "바닐라 Linux 6.11+ (CO-RE rx_sk/tcp_recvmsg 가드 컴파일 완료 · 실부팅 교차 검증은 미검증)",
      "macOS 로컬 커널 직접 적재 (원격 SSH 제어와 오프라인 해부만 지원)"
    ],
    "bpf_cpu_1000rps_pct": 2.485,
    "service_p999_overhead_pct": 10.61,
    "memlock_mib": 23.08,
    "memlock_baseline_maps": 25,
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
      "summary": "모의 서버 없이 실제 Node.js 순차 HTTP/1.1 Keep-Alive 분할 쓰기 미니 서버(정상 /fast + 35ms /slow)를 추적해 SKB Drops 0건, L7 App Processing Gap 귀속, 7계층 log2 히스토그램 억제(커널 억제 91.5% · 링버퍼 순감소 84.6%)를 확인합니다. (동시 M:N 인터리빙은 미지원)",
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
      "summary": "자바 에이전트(-javaagent)나 코드 수정 없이 실제 OpenJDK 25.0.5 HttpServer 미니 서버(1:1 OS 플랫폼 스레드 풀 4개, 35ms /slow)를 커널에서 직접 추적해 SKB Drops 0건과 L7 App Processing Gap · 7계층 히스토그램(커널 억제 84.4% · 링버퍼 순감소 69.8%)을 확인합니다. (Java 21+ Virtual Thread · WebFlux/Netty M:N은 미지원)",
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
      "summary": "실커널 텔레메트리와 원격 /proc/<pid>/maps를 수집해 25ms 지연의 주원인을 L7_APP_PROCESSING_GAP으로 판정하는 진단 JSON(ai.json)과 계층 필터 SVG가 포함된 HTML 대시보드를 자동 생성합니다. (asyncio 동시 M:N 코루틴은 미지원)",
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
      "summary": "Rocky Linux 9.8 커널에서 54개 BPF 프로그램과 24개 맵의 실제 검증기·맵 공유를 점검하는 test_progs all(7/7)과, 커널 없이 동작하는 22종 핵심(30종 카탈로그) 프로토콜 JSON 파이프를 함께 실증합니다.",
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
      "limit": "비수정 원형은 skb:kfree_skb rx_sk(Linux 6.11+ · RHEL 9.5+ 백포트)와 L5 tcp_recvmsg PARM5(<5.19)를 함께 사용해 RHEL/Rocky 9.5–9.8(5.14 백포트) 기준(바닐라 5.8~6.10 및 6.11+는 CO-RE 가드 필요); 라이브 kray-daemon은 80/8080 포트만 휴리스틱 HTTP 표기",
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
        "inflight_bio_map"
      ],
      "metrics": "sk_rcvbuf 체류 시간(dwell_ns), 복사 바이트, 페이지 폴트, 디스크 블록 입출력, sk_sndbuf 역압",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace -L 5 -p 8080 -d 5",
      "limit": "HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리는 보류(1-sock:1-req 및 sock_req_map 5초 TTL); tcp_recvmsg MSG_PEEK 필터가 pre-5.19 PT_REGS_PARM5 시그니처를 사용해 바닐라 Linux 5.19+에는 CO-RE 가드 필요",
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
      "limit": "sched_waking에서 8B comm 접두사('kray-dae'/'tracer_d')로 데몬 제외 + 16B same_comm 매칭; M:N 사용자 공간 다중화(Go goroutine · Rust Tokio · Java 21+ Virtual Thread · Java WebFlux/Netty · Node.js libuv 동시 인터리빙 · Python asyncio / FastAPI / Uvicorn 동시 코루틴)는 아직 미지원·보류(ADR-02 Proposed)",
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
        "events (RingBuf 4 MiB)"
      ],
      "metrics": "정상 고속 요청 100% 억제(0 B; 통제 250+5·-m 25000 실험 95.49% / 링버퍼 순감소 95.18%), 임계치 초과·DROP·RETRANS·RST 시 7슬롯 인과 역추적 방출",
      "isolate_cmd": "kray --host ebpf-wire-to-code-tracer trace --always-on -p 8080 -m 10000 -d 10",
      "limit": "log2 버킷 선형 보간 근사 및 req_exemplar_map 8,192(저메모리 2,048) LRU 상한 존재; 정밀 나노초는 Tail Exemplar로 확인",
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
      "title": "[이론 01] 왜 이 프로그램을 만들고, 어떤 순서로 모든 코드를 따라칠 것인가",
      "summary": "학습 단계: Stage 1 · 이론 (1/3장 · 전체 1/9장) — 이 저장소가 풀려는 문제(유령 지연), 전체 코드베이스의 실제 뼈대와 군살 구분, 과대포장을 걷어낸 정직한 한계, 그리고 저장소의 모든 코드를 막히지 않고 따라치기 위한 전체 로드맵을 정리합니다.",
      "headings": [
        "1. 왜 공부하기 어려웠는가: 10만 줄 저장소의 진짜 뼈대 파악하기",
        "2. 왜 커널 안으로 들어가야 하는가 (Why · 유령 지연의 4대 사각지대)",
        "3. 어떻게 동작하는가 (How · 이원화 구조와 확장 버클리 패킷 필터 안전 모델)",
        "4. 과대포장 없이 먼저 알아야 할 사실과 한계 (Verify & Limit)",
        "5. 전체 9장 따라치기 학습 순서"
      ],
      "path": "docs/learning/01_theory_ebpf_and_phantom_latency.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/01_theory_ebpf_and_phantom_latency.md",
      "markdown": "# [이론 01] 왜 이 프로그램을 만들고, 어떤 순서로 모든 코드를 따라칠 것인가\n\n> 학습 단계: Stage 1 · 이론 (1/3장 · 전체 1/9장) — 이 저장소가 풀려는 문제(유령 지연), 전체 코드베이스의 실제 뼈대와 군살 구분, 과대포장을 걷어낸 정직한 한계, 그리고 저장소의 모든 코드를 막히지 않고 따라치기 위한 전체 로드맵을 정리합니다.\n\n**이전 장**: [문서 허브 (`docs/README.md`)](../README.md) · **다음 장**: [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md)\n\n---\n\n## 1. 왜 공부하기 어려웠는가: 10만 줄 저장소의 진짜 뼈대 파악하기\n\n이 저장소를 처음 열면 파일이 150개를 넘고 문서와 테스트까지 합치면 10만 줄에 육박해 어디부터 읽어야 할지 막막합니다. 먼저 전체 저장소를 5개 덩어리로 분리해 보면 구조가 단순해집니다.\n\n| 영역 | 경로 | 실제 규모 | 핵심 역할 | 따라치기 우선순위 |\n| :--- | :--- | :---: | :--- | :---: |\n| **1. 커널 계측 평면** | [`progs/`](../../progs/) | 12 C/H파일 · 5,033줄 (+ `progs/Makefile` 66줄) | 리눅스 커널 안에 올라가는 `Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)` C 코드 (`54`개 훅 · `24`개 맵) | **1순위 (심장)** |\n| **2. 사용자 공간 C 데몬** | [`daemon/`](../../daemon/) | 7파일 · 3,243줄 | 커널 스켈레톤을 적재하고 링버퍼 이벤트를 읽어 JSONL/표로 출력하는 `GNU C Library (glibc 2.34+)` C 데몬 | **2순위 (심장)** |\n| **3. 파이썬 제어 평면** | [`kray/`](../../kray/) · [`bin/kray`](../../bin/kray) | 84파일 · 24,820줄 | 외부 패키지 `0`개 `Python 3.9+` 명령줄 인터페이스(`kray/` 83 `.py` + `bin/kray`), 원격 SSH 스트리밍, 30종 오프라인 프로토콜 파서, 대시보드·게이트웨이·벤치마크 러너 | **3순위 (제어·도구)** |\n| **4. 빌드·테스트·도구·웹·녹화** | [`Makefile`](../../Makefile), [`tests/`](../../tests/), [`scripts/`](../../scripts/), [`playground/`](../../playground/), [`tapes/`](../../tapes/) 외 | 55파일 | 루트 `Makefile`·`Dockerfile`·`pyproject.toml`·`install.sh`·`release.yml`·메타(`7`), `tests/`(`20`: `.py` 14 + `native/` 5 + `e2e_tapes/` 1), `scripts/`(`8`) + `ref/sync_ref.py`(`1`), `playground/`(`5`), 정적 웹 자산(`5`), `tapes/`(`9`) — 총 `159`개 따라치기 파일 완성 | **4순위 (검증·도구)** |\n| **5. 근거·문서 허브** | [`references/`](../../references/), [`docs/`](../../docs/), [`ref/`](../../ref/) | 근거·학습서 | 과대포장 감사 원장, 코드 결함 추적, `glibc` 전환 결정, 전체 파일 1:1 청사진, 116건 외부 공식 원전 | **상시 참고** |\n\n핵심 원리(커널 + C 데몬)는 전체의 약 8%인 **19개 파일(`8,276`줄)**에 모여 있습니다. 따라서 이 커리큘럼은 먼저 1~3장에서 개념과 경계를 잡고, 4~6장에서 실제 동작을 손으로 확인한 뒤, 7장(`progs/` 12 C/H파일 + `progs/Makefile` + 루트 `Makefile`) → 8장(`daemon/` 7파일 + `glibc` 빌드 + `tests/native/` 5파일) → 9장(`kray/` 83파일 + `bin/kray` + `scripts/` 8파일 + 웹/인프라/`tapes/`/`ref/sync_ref.py` + `playground/` 5파일 + `tests/` 14파일) 순서로 **총 159개 실행·빌드·테스트·웹·녹화 파일을 빠짐없이 따라칠 수 있게** 설계했습니다.\n\n---\n\n## 2. 왜 커널 안으로 들어가야 하는가 (Why · 유령 지연의 4대 사각지대)\n\n웹 서버 애플리케이션 로그와 상용 애플리케이션 성능 모니터링 도구는 서버 스레드가 `read()` 또는 `recvmsg()`로 커널 버퍼에서 바이트를 꺼낸 뒤 `write()`/`send()`를 반환할 때까지(설명용 예시 `2 ms`)만 잽니다. 클라이언트가 체감한 전체 응답 시간(설명용 예시 `100 ms`)과 서버 로그 사이의 차이는 아래 4곳의 리눅스 커널 사각지대에서 발생합니다.\n\n1. **네트워크 카드·IP·TCP 구간 (`L2~L4`)**: 방화벽 필터링, 라우팅, 커널 드롭(`kfree_skb`), 패킷 손실 재전송(`tcp_retransmit_skb`) 시간은 서버 애플리케이션에 보이지 않습니다.\n2. **소켓 수신 버퍼 방치 시간 (`L4.5`, `sk_rcvbuf dwell_ns`)**: 패킷은 커널 TCP 스택에 도착했지만 서버가 가비지 컬렉션 정지나 스레드 풀 고갈로 `read()`를 호출하지 못해 소켓 큐에 쌓여 기다린 시간입니다.\n3. **락·스레드 인계·중앙 처리 장치 실행 대기 (`L5~L6`)**: `futex` 락 대기, I/O 스레드에서 워커 스레드로의 작업 전달, 운영체제 실행 대기열(`runqlat`), 페이지 폴트(`handle_mm_fault`), 디스크 동기화(`block_rq_complete`) 시간입니다.\n4. **송신 버퍼 역압과 물리 송신 (`Egress`)**: `send()`가 반환된 뒤에도 커널 송신 큐(`Qdisc`)와 네트워크 카드 송신 완료(`net_dev_xmit`)까지 지연이나 드롭이 발생할 수 있습니다.\n\n`kray`는 패킷 수신 순간 64비트 요청 번호(`req_id`)를 하나 발급하고, 커널 맵 6단계 사슬을 통해 입구부터 출구까지 같은 `req_id`로 나노초 지연을 연결합니다.\n\n---\n\n## 3. 어떻게 동작하는가 (How · 이원화 구조와 확장 버클리 패킷 필터 안전 모델)\n\n리눅스 커널 모듈을 직접 수정하는 대신 확장 버클리 패킷 필터를 쓰는 이유는 **커널 검증기(Verifier)**가 적재 시점에 모든 분기를 정적 검증해 무한 루프, 널 포인터 역참조, 범위 밖 패킷 접근, `512`바이트 스택 초과를 차단하기 때문입니다.\n\n- **데이터 평면 (`progs/` + `daemon/`)**: `clang -target bpf`로 컴파일한 커널 오브젝트를 `bpftool gen skeleton`으로 C 헤더(`tracer_kernel.skel.h`)에 내장하고, **`GNU C Library (glibc 2.34+)`** 기반 C 데몬(`kray-daemon`)이 이를 커널에 적재해 4 MiB 링버퍼에서 64바이트 이벤트를 소비합니다.\n- **제어 평면 (`kray/`)**: 외부 `pip` 패키지 없이 `Python 3.9+` 표준 라이브러리만으로 로컬 Linux 실행, macOS에서 원격 Linux로의 SSH 스트리밍, 오프라인 22종 핵심(30종 카탈로그) 프로토콜 바이트 해부, 진단 JSON/HTML 생성을 처리합니다.\n\n---\n\n## 4. 과대포장 없이 먼저 알아야 할 사실과 한계 (Verify & Limit)\n\n학습을 시작하기 전에 이 도구가 **할 수 있는 일과 못 하는 일, 그리고 숨겨진 비용**을 명확히 짚고 넘어가야 합니다(전체 원천 대조표: [`references/01_claim_and_metric_audit.md`](../../references/01_claim_and_metric_audit.md)).\n\n1. **`M:N` 사용자 공간 다중화 미지원**: 현행 `active_ctx_map[tid]`와 `sock_req_map[sk]`는 운영체제 스레드 1개 = 요청 1개, 소켓 1개 = 요청 1개를 전제합니다. 따라서 Go `goroutine`, Rust `Tokio`, Java 21+ `Virtual Thread` / `WebFlux`, Node.js `libuv` 동시 인터리빙, Python `asyncio` 동시 코루틴, HTTP/2 단일 소켓 다중 스트림, 라이브 `TLS` 평문 복호화는 지원하지 않습니다.\n2. **커널 버전 호환성 제약**: 현행 코드가 `skb:kfree_skb`의 `args->rx_sk`(업스트림 Linux 6.11+ 커밋 `c53795d48ee8` · RHEL/Rocky 9.5+ 백포트)와 `tcp_recvmsg` 5번째 인자 `flags`(업스트림 Linux 5.19 미만 시그니처)를 동시에 사용하므로, 비수정 원형은 **RHEL/Rocky Linux 9.5–9.8 (5.14 백포트)** 커널에 묶여 있습니다.\n3. **54개 전 훅 부착 시 서비스 지연 대가**: 4 vCPU 루프백 `1,000` 초당 요청 수 벤치마크에서 커널 프로브 중앙 처리 장치 점유율은 `2.209%`였으나 순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms`(**`+104.78%`**, 2배 초과) 증가했습니다. 따라서 실전에서는 `-L` 계층 격리와 `--always-on` 모드가 필수입니다.\n4. **검증 숫자의 정직한 범위**:\n   - `100`개 시나리오(`kray verify all-100 --live`)는 `mock_server` 실커널 `59`건(실제 분기 워크로드 약 10종) + 오프라인 프로토콜 파서 `23`건 + C 셀프테스트 `7`건 + 호스트 `6`건 + 에이전트 `5`건입니다.\n   - `FAIL-01~08`([`tests/test_failure_conditions.py`](../../tests/test_failure_conditions.py))은 실커널 장애 주입이 아니라 로컬 단위·C 시뮬레이터 8종 검사(20회 반복 결정론 확인)입니다.\n   - 잠금 메모리 `21.21 MiB`는 상시 관측 맵 6개 추가 전 `18`맵 기준선 실측치이며 현행 `24`맵 정밀 재측정은 미검증입니다.\n\n---\n\n## 5. 전체 9장 따라치기 학습 순서\n\n1. **Stage 1 · 이론 (`01`~`03`장)**: 큰 그림 → 6단계 패킷·맵·64바이트 바이너리 규격 → 상시 관측·`glibc`·ARM64·실제 결함 교훈.\n2. **Stage 2 · 사용하기 (`04`~`06`장)**: 환경·`glibc` 빌드·`doctor`·오프라인 프로토콜 → 4대 실제 런타임 미니 서버 직접 작성·추적 → 100시나리오·`test_progs`·`FAIL-01~08`·SLA 벤치마크 검증.\n3. **Stage 3 · 제작하기 (`07`~`09`장)**: [`progs/`](../../progs/) 12 C/H파일 + `progs/Makefile` + 루트 `Makefile` → [`daemon/`](../../daemon/) 7파일과 `glibc` 빌드·게이트·`tests/native/` 5파일 → [`kray/`](../../kray/) 83파일 + `bin/kray` (`84`파일) + `scripts/`·웹·`tapes/`·`ref/sync_ref.py` + `playground/` 5파일 + `tests/` 14파일 (전체 `159`파일).\n\n모든 소스 파일의 1:1 따라치기 체크리스트는 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)에 수록되어 있습니다.\n\n다음 [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md)에서는 패킷 1개가 커널 안을 통과하며 6개 모듈과 24개 맵을 거치는 정확한 물리 경로를 따라갑니다."
    },
    {
      "id": "02_theory_l2_to_l7_and_64b_abi",
      "order": 2,
      "part": "theory",
      "part_label": "Stage 1 · 이론",
      "title": "[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본",
      "summary": "학습 단계: Stage 1 · 이론 (2/3장 · 전체 2/9장) — 패킷 1개가 네트워크 인터페이스 카드 수신(L2)부터 커널 스택(L3~L6), 사용자 공간(L7), 송신(Egress)까지 이동할 때 6개 커널 모듈(54개 훅)과 24개 맵, 그리고 64바이트 kray_event_t가 어떻게 맞물리는지 코드 기준으로 해부합니다.",
      "headings": [
        "1. 이 장을 읽는 이유 (Why): 문맥이 바뀔 때마다 번호표 키가 바뀐다",
        "2. 6개 커널 모듈(54개 프로그램)과 24개 맵 한눈에 보기",
        "3. 커널 ↔ 사용자 공간 64바이트 정본 계약 (struct kray_event_t)",
        "4. L5 소켓 체류 vs L7 앱 처리 구간을 가르는 기준 (Verify)",
        "5. 이 설계의 3가지 정직한 예외와 한계 (Limit)"
      ],
      "path": "docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "markdown": "# [이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본\n\n> 학습 단계: Stage 1 · 이론 (2/3장 · 전체 2/9장) — 패킷 1개가 네트워크 인터페이스 카드 수신(L2)부터 커널 스택(L3~L6), 사용자 공간(L7), 송신(Egress)까지 이동할 때 6개 커널 모듈(54개 훅)과 24개 맵, 그리고 64바이트 kray_event_t가 어떻게 맞물리는지 코드 기준으로 해부합니다.\n\n**이전 장**: [[이론 01] 왜 이 프로그램을 만들고, 어떤 순서로 모든 코드를 따라칠 것인가](01_theory_ebpf_and_phantom_latency.md) · **다음 장**: [[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)\n\n---\n\n## 1. 이 장을 읽는 이유 (Why): 문맥이 바뀔 때마다 번호표 키가 바뀐다\n\n리눅스 커널 네트워크 경로를 처음 추적할 때 가장 많이 막히는 지점은 **실행 문맥 단절**입니다.\n\n- 패킷이 네트워크 카드에서 커널로 들어오는 `L2~L4` 구간은 **소프트웨어 인터럽트 (`SoftIRQ`) 문맥**에서 실행됩니다. 이때 `bpf_get_current_pid_tgid()`를 호출하면 대상 서버 프로세스가 아니라 그 순간 CPU에 우연히 올라와 있던 아무 프로세스나 `pid=0`이 나옵니다.\n- 반대로 서버가 `read()`를 호출하는 `L4.5~L7` 구간은 **프로세스 문맥**이지만, 여기서는 원래 이더넷 프레임 포인터가 사라지고 `struct sock *`와 스레드 식별자(`tid`)만 남습니다.\n\n따라서 단일 `req_id`를 끝까지 유지하려면 **문맥이 바뀔 때마다 키를 갈아타는 5개 커널 맵 사슬**이 필요합니다.\n\n```text\n[SoftIRQ 수신 L2~L4]   4-튜플 (saddr, daddr, sport, dport, proto, family)\n                           └──▶ ingress_flow_map  (req_id 채번, xdp_ts, ip_rcv_ts, tcp_rcv_ts)\n                                     │\n[프로세스 경계 L4.5]    tcp_recvmsg()에서 소켓 4-튜플로 조회 -> dwell_ns = now - tcp_rcv_ts\n                           ├──▶ active_ctx_map[tid]      (현재 스레드 문맥, 16슬롯 Uprobe 그림자 스택)\n                           └──▶ sock_req_map[(u64)sk]    (소켓 포인터 -> req_id, 5초 TTL)\n                                     │\n[워커 풀 인계 L6]       futex / sched_waking -> pending_handoff_map[tgid] (64슬롯 FIFO 링)\n                           └──▶ 워커 스레드 active_ctx_map[worker_tid]로 req_id 인계\n                                     │\n[송신 완결 Egress]      tcp_sendmsg()에서 sock_req_map[sk] 조회 -> egress_flow_map[4-튜플] 기록\n                           └──▶ ip_output()에서 skb_egress_map[(u64)skb] 연결 -> net_dev_xmit() 완결\n```\n\n---\n\n## 2. 6개 커널 모듈(54개 프로그램)과 24개 맵 한눈에 보기\n\n| 모듈 파일 | 훅 개수 | 핵심 부착 지점 | 담당 구간과 산출 지표 |\n| :--- | :-: | :--- | :--- |\n| [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | 4 | `xdp`, `tp/net/netif_receive_skb`, `net_dev_queue`, `net_dev_xmit` | VLAN 언래핑, `req_id` 최초 채번, Qdisc 큐잉·물리 송신 완료 |\n| [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | 6 | `ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | L2→L3 라우팅·넷필터 지연, 송신 `skb_egress_map` 연결 |\n| [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | 14 | `tcp_v4_rcv`, `tcp_v6_rcv`, `inet_sock_set_state`, `tcp_retransmit_skb`, `kfree_skb`, `__tcp_transmit_skb`, UDP/UNIX | TCP 상태 전이, 드롭 사유(`QUEUE_PURGE` 제외), 재전송 귀속 |\n| [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | 21 | `tcp_recvmsg/ret`, `tcp_sendmsg/ret`, `skb_copy_datagram_*`, `handle_mm_fault`, `epoll_*`, `block_rq_*`, `udp_recvmsg` | `sk_rcvbuf` 체류 시간(`dwell_ns`), 복사 바이트, 페이지 폴트, 블록 입출력, `L7 App Gap` |\n| [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | 6 | `sys_enter/exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` | `futex` 대기, 64슬롯 워커 핸드오프, `runqlat`, 누적 `Off-CPU` |\n| [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | 3 | `uprobe` (`entry`, ARM64 `ret_insn`), `uretprobe` | 16단계 그림자 스택(`active_ctx_map` 내부), `On-CPU`/`Off-CPU` 분리 |\n\n[`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L46)에 선언된 `24`개 맵은 다음 4종류로 구성됩니다.\n\n- **`BPF_LRU_HASH` 12개**: `ingress_flow_map`, `active_ctx_map`, `pending_handoff_map`, `egress_flow_map`, `skb_egress_map`, `inflight_bio_map`, `ipv6_addr_map`, `req_meta_map`, `flow_meta_map`, `sock_req_map`, `sock_role_map`, `req_exemplar_map`.\n- **`BPF_PERCPU_ARRAY` 7개**: `zero_ctx_map`, `zero_ring_map`, `zero_exemplar_map`(스택 `320`B 한도 회피용 0-초기화 템플릿), `kprobe_recursion_guard`, `always_on_stats_map`, `layer_hist_map`, `always_on_scratch_map`.\n- **`BPF_ARRAY` 4개**: `runtime_config_map`, `drop_cnt_map`, `uprobe_rate_limit_map`, `always_on_cfg_map`.\n- **`BPF_MAP_TYPE_RINGBUF` 1개**: `events` (기본 `4 MiB`, `--ringbuf-mb` 또는 `cgroup v2` 저메모리 시 `1 MiB`로 축소).\n\n---\n\n## 3. 커널 ↔ 사용자 공간 64바이트 정본 계약 (`struct kray_event_t`)\n\n커널 C 코드([`progs/kray_abi.h`](../../progs/kray_abi.h#L172-L189)), C 데몬([`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h)), 파이썬 `ctypes`([`kray/abi/events.py`](../../kray/abi/events.py#L63-L83))는 **정확히 64바이트 리틀 엔디언 레이아웃**을 공유합니다.\n\n| 바이트 오프셋 | C 타입 | 필드명 | 의미 |\n| :---: | :---: | :--- | :--- |\n| `0..7` | `u64` | `req_id` | 단일 64비트 요청 식별자 (`SYN/FIN/ACK` 연결 제어는 `0x0`) |\n| `8..15` | `u64` | `ip` | 함수 명령 포인터(Uprobe) 또는 패킷 길이·CPU·VLAN·드롭 사유 비트 인코딩 |\n| `16..23` | `u64` | `timestamp` | `bpf_ktime_get_ns()` 단조 시계 나노초 |\n| `24..31` | `u64` | `duration_ns` | 구간 지연(`dwell_ns`, `runqlat`, `App Gap`, `On-CPU` 연산 시간 등) |\n| `32..43` | `u32 x 3` | `pid`, `tid`, `parent_tid` | 프로세스(TGID), 스레드(TID), 핸드오프 시 깨운 스레드(Waker TID) |\n| `44..55` | `u32 x 2`, `u16 x 2` | `src_ip`, `dst_ip`, `src_port`, `dst_port` | IPv4 주소(또는 IPv6 32비트 XOR 폴딩 해시) 및 포트 |\n| `56..59` | `u8 x 4` | `layer_type`, `is_return`, `call_depth`, `flags` | 이벤트 종류(1..6), 진입/복귀, 호출 깊이 또는 OSI 계층, 이상 플래그 비트마스크 |\n| `60..63` | `u32` | `drop_count` | 누적 링버퍼 드롭 카운터 스냅샷 |\n\n모든 필드가 `8B → 4B → 2B → 1B` 자연 정렬을 만족해 암묵적 패딩이 0바이트입니다. 따라서 파이썬 `kray/abi/events.py`에서도 `ctypes.LittleEndianStructure`만으로 Python 3.9~3.15+에서 경고 없이 1:1 매핑됩니다.\n\n---\n\n## 4. `L5 소켓 체류` vs `L7 앱 처리 구간`을 가르는 기준 (Verify)\n\n`Uprobe`(`-b -s`)를 붙이지 않은 Node.js·Java·Python 서버에서 병목이 커널인지 앱 코드인지 가르는 핵심은 두 시점의 차이입니다.\n\n- **`L5:SOCKET_RECV` (`dwell_ns`)**: `tcp_recvmsg` 진입 시각 − `tcp_v4_rcv` 패킷 도착 시각. 이 값이 크면 서버 스레드가 제때 `read()`를 못 불렀거나 이벤트 루프가 멈춘 것입니다.\n- **`L7:App Processing Gap` (`recv->send`)**: `tcp_sendmsg` 진입 시각 − `tcp_recvmsg` 완료 시각. [`progs/kray_always_on.h`](../../progs/kray_always_on.h#L43-L46)와 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h)가 이 구간을 소켓(`L5`)이 아니라 **`L7_APP` 슬롯**으로 분리 집계해, 느린 비즈니스 로직이 소켓 병목으로 오판되지 않게 막습니다.\n\n---\n\n## 5. 이 설계의 3가지 정직한 예외와 한계 (Limit)\n\n1. **연결 제어 패킷(`0x0`)**: 페이로드가 `0`바이트인 `SYN`, `FIN`, 순수 `ACK`는 응용 요청이 아니라 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다.\n2. **소켓 매핑 수명(`5초` TTL)**: [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c#L421-L423)의 `sock_req_map` 보존 시간은 `5초`입니다. 요청 수신 후 응답 시작까지 `5초`를 넘는 초장기 작업은 송신 시 `req_id`가 만료됩니다.\n3. **1:1 매핑 전제와 알려진 제약**: `active_ctx_map[tid]`는 스레드당 1개, `sock_req_map[sk]`는 소켓당 1개만 보관합니다. 또한 128비트 IPv6 주소는 32비트 XOR 폴딩([`progs/kray_abi.h`](../../progs/kray_abi.h#L125))을 사용하므로 대칭 주소(`a:b::a:b`)가 `0`으로 접힐 수 있는 해시 한계가 있습니다.\n\n다음 [[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md)에서는 전수 스트리밍의 오버헤드를 줄이는 2단 상시 관측 엔진과 `glibc` 채택 이유, 그리고 무맥락 감사로 발견한 실전 커널 결함 교훈을 다룹니다."
    },
    {
      "id": "03_theory_always_on_arm64_and_postmortems",
      "order": 3,
      "part": "theory",
      "part_label": "Stage 1 · 이론",
      "title": "[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈",
      "summary": "학습 단계: Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장) — 모든 패킷을 사용자 공간으로 올릴 때 생기는 관측자 효과를 줄이는 Always-On 2단 엔진, musl 대신 GNU C Library (glibc)를 택한 공학적 근거, ARM64 예외 안전 Uprobe, 그리고 실제 커널과 무맥락 감사에서 드러난 핵심 결함 교훈을 정리합니다.",
      "headings": [
        "1. 왜 상시 관측(Always-On) 2단 엔진이 필요한가 (Why & How)",
        "2. 왜 musl 대신 GNU C Library (glibc)를 사용하는가",
        "3. 커널·ARM64 안전성 하드닝 4대 핵심",
        "4. 코드를 따라치며 반드시 기억할 실전 결함 교훈 (Postmortems)"
      ],
      "path": "docs/learning/03_theory_always_on_arm64_and_postmortems.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/03_theory_always_on_arm64_and_postmortems.md",
      "markdown": "# [이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈\n\n> 학습 단계: Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장) — 모든 패킷을 사용자 공간으로 올릴 때 생기는 관측자 효과를 줄이는 Always-On 2단 엔진, musl 대신 GNU C Library (glibc)를 택한 공학적 근거, ARM64 예외 안전 Uprobe, 그리고 실제 커널과 무맥락 감사에서 드러난 핵심 결함 교훈을 정리합니다.\n\n**이전 장**: [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md)\n\n---\n\n## 1. 왜 상시 관측(Always-On) 2단 엔진이 필요한가 (Why & How)\n\n모든 패킷마다 `64`바이트 이벤트를 링버퍼로 올리고 사용자 공간에서 문자열을 포매팅하면, 트래픽이 늘어날수록 추적기 자체가 중앙 처리 장치를 소모하고 서비스 지연 시간을 늘립니다. 실제로 `4 vCPU` 가상 머신 루프백에서 54개 전 훅을 켜고 `1,000` 초당 요청 수로 교차 측정한 결과([`bpf_sla_benchmark_report.json`](../../docs/audit_and_verification/bpf_sla_benchmark_report.json)), 커널 프로브 중앙 처리 장치 점유율은 `2.209%`였지만 **순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms`(`+104.78%`)**로 증가했습니다.\n\n[`progs/kray_always_on.h`](../../progs/kray_always_on.h#L152-L294)는 이를 완화하기 위해 커널 안에서 2단 구조를 수행합니다.\n\n1. **1단 — 무잠금 `7계층 × 32버킷` `log2(µs)` 히스토그램**: 모든 이벤트의 `duration_ns`를 비트 시프트 기반 `kray_log2_u64()`로 버킷 인덱스로 변환해 `BPF_PERCPU_ARRAY`(`layer_hist_map`)에 원자적 잠금 없이 더합니다.\n2. **2단 — 조건부 7슬롯 꼬리 지연 역추적(Tail Exemplar Backfill)**: 임계치(`-m`, 기본 `10,000 us`) 미만이며 `DROP`/`RETRANS`/`RST`가 없는 정상 고속 요청은 **링버퍼에 `0`바이트도 쓰지 않고 즉시 반환**합니다. 임계치를 넘거나 이상 플래그가 발생한 순간에만 `req_exemplar_map[req_id]`에 임시 보관해 둔 앞선 `L2~L7` 홉을 역추적해 링버퍼로 방출합니다.\n\n> **정직한 수치 해석**: `95.49%` 억제율은 `250` 고속 + `5` 저속(`50 ms`) 혼합 요청에 `-m 25000` 임계치를 둔 단일 통제 실험의 커널 억제율이며, 백필 방출을 포함한 실제 링버퍼 순감소율은 `95.18%`(`310 / 6,433`)입니다. 저속 요청 비율이 높아지면 억제율은 그에 비례해 낮아집니다.\n\n---\n\n## 2. 왜 `musl` 대신 `GNU C Library (glibc)`를 사용하는가\n\n기존 릴리스 파이프라인은 `Alpine Linux 3.21`의 `musl -static`으로 빌드했지만, 로컬 [`Makefile`](../../Makefile), [`Dockerfile`](../../Dockerfile)(`rockylinux:9`), 그리고 모든 실커널 벤치마크·테스트는 이미 `glibc` 기반이었습니다. 본 저장소는 다음 근거로 **`GNU C Library (glibc 2.34+)` 단일 기준**으로 통일했습니다([`references/03_glibc_migration_decision.md`](../../references/03_glibc_migration_decision.md)).\n\n- **이중 C 런타임 괴리 제거**: 개발·테스트 환경(`Rocky Linux 9` `glibc 2.34`)과 릴리스 산출물의 C 런타임을 일치시켜 동작 차이와 디버깅 혼선을 없앱니다.\n- **비표준 호환 아카이브 제거**: `musl` 정적 빌드에서 `elfutils`의 `libelf.a`를 링크하려면 `libargp.a`, `libfts.a`, `libobstack.a` 같은 별도 GNU 확장 호환 패키지를 끼워 넣어야 했습니다. `glibc`에서는 표준 도구 체인으로 바로 빌드됩니다.\n- **이식성과 하드닝 균형**: 릴리스 빌드([`.github/workflows/release.yml`](../../.github/workflows/release.yml))는 `Rocky Linux 9` (`glibc 2.34`)에서 **`libbpf.a`를 정적 내장**하고 C 런타임(`libc.so.6`)만 `glibc`에 동적 링크하며, `-Wl,-z,noexecstack -Wl,-z,relro,-z,now`를 적용합니다. 대상 서버에 `libbpf-devel`을 따로 깔지 않고도 `Rocky/RHEL 9+`, `Debian 12+`, `Ubuntu 22.04+`에서 바로 실행됩니다.\n- **감수하는 한계**: `glibc 2.33` 이하 구형 리눅스 배포판과 순정 `Alpine Linux (musl)` 컨테이너에서는 릴리스 바이너리를 직접 실행할 수 없으므로 로컬 소스 빌드(`make tracer_daemon`)나 원격 SSH 제어 모드를 사용해야 합니다.\n\n---\n\n## 3. 커널·ARM64 안전성 하드닝 4대 핵심\n\n1. **`kretprobe` 인스턴스 풀 고갈(`nmissed`) 방지**: 리눅스 `5.14` 기본 perf-event 부착은 `maxactive = max(10, 2 * NR_CPUS)`(= 4코어에서 10)만 할당해 동시 블로킹 소켓 64개에서 54건의 반환 훅이 무음 누락됩니다. [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h#L161-L224)는 `tracefs` `kprobe_events`에 `r2048:`을 명시 등록해 누락을 `0`건으로 낮춥니다.\n2. **ARM64 예외 안전 Uprobe (`.eh_frame` + `RET` 스캔)**: `AArch64`에서 C++ 예외가 발생해 스택을 풀 때(Unwind) 일반 `uretprobe` 트램펄린은 복귀 주소를 변조해 프로세스를 크래시시킬 수 있습니다. [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h)는 `DWARF` `.eh_frame`으로 함수 범위를 찾고 `RET`/`RETAA`/`RETAB`/꼬리 분기 명령 오프셋에 일반 `uprobe`를 부착합니다.\n3. **`cgroup v2` 저메모리 보호**: [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h#L164-L194)가 컨테이너의 `memory.max - memory.current` 여유량이 `64 MiB` 미만이거나 `memory.max`가 `128 MiB` 이하인지 판정해 `s_cgroup_low_headroom`을 설정하고, [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L445-L499)의 `apply_bpf_map_sizing()`이 링버퍼와 주요 LRU 맵 크기를 자동 축소해 `ENOMEM` 적재 실패를 예방합니다.\n4. **시그널·종료 위생**: `SIGINT`, `SIGTERM`, 그리고 파이프 조기 종료 시 발생하는 `SIGPIPE`를 안전하게 처리해야 종료 시 `tracefs` `r2048` 이벤트, 핀 고정 맵(`/sys/fs/bpf/kray_runtime_config_map`), XDP 부착이 잔류하지 않습니다.\n\n---\n\n## 4. 코드를 따라치며 반드시 기억할 실전 결함 교훈 (Postmortems)\n\n실제 커널 실행과 무맥락 코드 감사([`references/02_code_implementation_audit.md`](../../references/02_code_implementation_audit.md))에서 드러난 대표적 함정들입니다. Stage 3에서 직접 코드를 작성할 때 아래 5가지를 매번 확인해야 합니다.\n\n1. **`SKB_DROP_REASON_QUEUE_PURGE` 정상 종료 오탐**: TCP 소켓을 정상 종료할 때 수신 큐 정리가 `kfree_skb`를 호출합니다. [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L666)처럼 CO-RE 열거형 검사로 `QUEUE_PURGE`를 걸러야 정상 종료가 드롭으로 잡히지 않습니다.\n2. **플래그 비트 충돌 (`0x02`)**: `progs/kray_abi.h`에서 `FLAG_TCP_RST`와 `FLAG_STRIPPED_SYMBOL`이 같은 `0x02` 비트를 쓰므로, 네트워크 계층(`L2~L4`)이 아닌 이벤트에서 `0x02`를 `RST` 이상 플래그로 해석하지 않도록 반드시 계층 마스크를 적용해야 합니다.\n3. **비부호 64비트 타임스탬프 언더플로**: 멀티 코어 환경에서 공유 맵의 이전 시각보다 현재 `bpf_ktime_get_ns()`가 미세하게 작거나 덮어쓰일 수 있으므로, 모든 `now - old_ts` 뺄셈 앞에 반드시 `now > old_ts` 가드를 둬야 합니다.\n4. **`SIGPIPE` 미처리로 인한 커널 리소스 누수**: `kray-daemon -j | head -n 5`처럼 파이프가 먼저 닫히면 기본 `SIGPIPE` 동작이 데몬을 즉시 종료해 `cleanup_daemon_state()`를 건너뜁니다. 반드시 `SIGPIPE`를 무시하고 쓰기 오류 시 정상 정리 루프를 타야 합니다.\n5. **로컬 시뮬레이터와 실커널의 경계 혼동**: macOS용 `libtracer_kernel_sim.dylib`는 검증기나 커널 스케줄러를 대체하지 못합니다. 로직 단위 테스트는 시뮬레이터로 빠르게 돌리되, 실제 검증기 통과와 레이턴시는 반드시 BTF 지원 리눅스 커널에서 확인해야 합니다.\n\n이것으로 Stage 1 이론 3장을 마칩니다. 다음 [[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md)부터 실제로 명령을 쳐보며 도구의 동작을 확인합니다."
    },
    {
      "id": "04_use_setup_doctor_and_offline",
      "order": 4,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부",
      "summary": "학습 단계: Stage 2 · 사용하기 (1/3장 · 전체 4/9장) — 내 컴퓨터 환경(Track A 리눅스 직접 실행 vs Track B macOS 원격 제어)을 명확히 나누고, GNU C Library (glibc) 기반 빌드·설치, 커널 진단(kray doctor), 오프라인 30종 프로토콜 해부기(kray proto) 구조와 실행 방법을 순서대로 실습합니다.",
      "headings": [
        "1. 실행 환경 구분 (Track A vs Track B)",
        "2. Track A 리눅스 호스트 필수 패키지 설치 (맨바닥 기준)",
        "3. 설치 및 glibc 데몬 빌드 확인",
        "4. 커널 준비 상태 진단 (kray doctor)",
        "5. 오프라인 30종 프로토콜 해부기 (kray proto) 체험과 구조",
        "6. 프로덕션 실패 닫힘 가드레일 확인 (EX_USAGE = 64)"
      ],
      "path": "docs/learning/04_use_setup_doctor_and_offline.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/04_use_setup_doctor_and_offline.md",
      "markdown": "# [사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부\n\n> 학습 단계: Stage 2 · 사용하기 (1/3장 · 전체 4/9장) — 내 컴퓨터 환경(Track A 리눅스 직접 실행 vs Track B macOS 원격 제어)을 명확히 나누고, GNU C Library (glibc) 기반 빌드·설치, 커널 진단(kray doctor), 오프라인 30종 프로토콜 해부기(kray proto) 구조와 실행 방법을 순서대로 실습합니다.\n\n**이전 장**: [[이론 03] 상시 관측 히스토그램, glibc 전환, ARM64 하드닝 및 실전 결함 교훈](03_theory_always_on_arm64_and_postmortems.md) · **다음 장**: [[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)](05_use_live_runtimes_node_jvm_py_c.md)\n\n---\n\n## 1. 실행 환경 구분 (Track A vs Track B)\n\n확장 버클리 패킷 필터 프로그램은 리눅스 커널 전용입니다. 작업 환경에 따라 경로가 갈립니다.\n\n| 경로 | 실행 환경 | 할 수 있는 작업 |\n| :--- | :--- | :--- |\n| **Track A · 리눅스 직접 실행** | `Rocky Linux 9.5–9.8` (`5.14` 백포트, `glibc 2.34`, `CONFIG_DEBUG_INFO_BTF=y`) 또는 BTF 지원 리눅스 호스트 | 커널 `.bpf.c` 컴파일, `kray-daemon` `glibc` 빌드·실행, `test_progs`, 모든 실커널 추적 |\n| **Track B · macOS 제어 단말** | `macOS` (`arm64` · `x86_64`, `Python 3.9+`) + 원격 리눅스 가상 머신(`--host ebpf-wire-to-code-tracer`) | 오프라인 30종 프로토콜 해부, 사용자 공간 C 시뮬레이터 단위 테스트, 원격 SSH 실시간 추적 |\n\n---\n\n## 2. Track A 리눅스 호스트 필수 패키지 설치 (맨바닥 기준)\n\n`Rocky Linux 9.8` 기준 로컬 빌드와 4대 런타임 실습에 필요한 전체 패키지입니다.\n\n```bash\nsudo dnf install -y dnf-plugins-core\nsudo dnf config-manager --set-enabled crb\nsudo dnf install -y \\\n  clang llvm gcc gcc-c++ make binutils bpftool \\\n  elfutils-libelf-devel libbpf-devel zlib-devel \\\n  python3 iproute jq curl\n# bpffs 마운트 확인\nmountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf\ntest -r /sys/kernel/btf/vmlinux && echo \"BTF READY\"\n```\n\n---\n\n## 3. 설치 및 `glibc` 데몬 빌드 확인\n\n### 방법 1: 저장소 클론 후 로컬 `glibc` 빌드·설치 (따라치기 학습 권장)\n\n```bash\n# 리눅스 호스트 (Track A): 커널 BPF 오브젝트 + 스켈레톤 + glibc kray-daemon 빌드\nmake clean\nmake all\n./tracer_daemon --version\nreadelf -d ./tracer_daemon | grep NEEDED\n./install.sh --user\nexport PATH=\"$HOME/.local/bin:$PATH\"\n\n# macOS 호스트 (Track B): 제어 평면 CLI 및 로컬 C 시뮬레이터 빌드\nmake sim-lib mock-binaries\n./install.sh --user --no-daemon\nexport PATH=\"$HOME/.local/bin:$PATH\"\n```\n\n`readelf -d ./tracer_daemon` 출력에 `libc.so.6`가 보이고 `musl`이 없어야 정상입니다. 릴리스 산출물과 동일한 `glibc` 하드닝 게이트를 로컬에서 확인할 수도 있습니다.\n\n```bash\npython3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs\n```\n\n### 방법 2: 서명된 릴리스 태그 고정 설치\n\n```bash\ncurl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4\nkray --version\n```\n\n---\n\n## 4. 커널 준비 상태 진단 (`kray doctor`)\n\n```bash\n# Track A (리눅스 직접)\nkray doctor\nkray doctor --json\n\n# Track B (macOS -> 원격 리눅스 가상 머신)\nkray doctor --host ebpf-wire-to-code-tracer\nkray doctor --host ebpf-wire-to-code-tracer --json\n```\n\n> **코드 대조 주의사항**: [`kray/cli/doctor.py`](../../kray/cli/doctor.py)는 `kernel_btf`와 `kray_daemon`을 필수 통과 조건으로 보며, `privileges`·`tracefs`·`bpf_jit` 항목은 경고 항목으로 표시합니다. 따라서 `Status: READY`가 출력되더라도 실제 `kray trace` 실행 전에 `privileges`와 `tracefs` 줄이 모두 `[OK]`인지 직접 눈으로 확인해야 합니다.\n\n---\n\n## 5. 오프라인 30종 프로토콜 해부기 (`kray proto`) 체험과 구조\n\nmacOS든 리눅스든 커널 권한 없이 바로 실행해 볼 수 있는 영역이 [`kray/proto/`](../../kray/proto/)입니다. **중요한 경계**: 이 모듈은 라이브 커널 링버퍼와 연결되어 있지 않으며, RFC 바이트 프레이밍을 학습·진단하기 위한 순수 오프라인 파이썬 해부기(핵심 22종 + 확장 8종 = 30종)입니다.\n\n```bash\n# 1) 핵심 22종 프로토콜 목록 및 JSON 출력\nkray proto list --json | python3 -m json.tool | head -n 30\n\n# 2) HTTP/2, TLS 1.3, Redis, PostgreSQL, DNS 합성 프레임 비트 해부\nkray proto inspect http2\nkray proto inspect tls\nkray proto inspect redis\nkray proto inspect postgres\n\n# 3) 22종 핵심 프로토콜 자가 검증\nkray proto test\n```\n\n---\n\n## 6. 프로덕션 실패 닫힘 가드레일 확인 (`EX_USAGE = 64`)\n\n프로덕션 `kray trace`는 데모 전용 플래그(`--proto`, `-u`, `--no-autostart`)가 섞여 들어오면 조용히 무시하지 않고 BSD `<sysexits.h>`의 `EX_USAGE (64)`로 즉시 종료합니다([`kray/cli/kray_trace.py`](../../kray/cli/kray_trace.py)).\n\n```bash\nkray trace -p 8080 --proto tcp\necho \"exit_code=$?\"\n# 기대 결과: stderr 오류 출력 후 exit_code=64\n```\n\n다음 [[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)](05_use_live_runtimes_node_jvm_py_c.md)에서는 `mock_server` 없이 실제 4개 언어 미니 서버를 직접 띄우고 커널 숫자를 한 줄씩 읽어 봅니다."
    },
    {
      "id": "05_use_live_runtimes_node_jvm_py_c",
      "order": 5,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)",
      "summary": "학습 단계: Stage 2 · 사용하기 (2/3장 · 전체 5/9장) — 미리 만들어진 스크립트나 모의 서버(mock_server)에 기대지 않고, Node.js · OpenJDK · 네이티브 C · Python 미니 서버를 직접 작성해 띄운 뒤 kray로 커널 지연을 실측하고 출력 숫자를 한 줄씩 해석합니다.",
      "headings": [
        "1. 실습 전제와 정직한 범위 (Why & Limit)",
        "2. 실습 1 · Node.js 순차 Keep-Alive 분할 쓰기 (L7 App Processing Gap)",
        "3. 실습 2 · OpenJDK HttpServer 플랫폼 스레드 풀",
        "4. 실습 3 · 네이티브 C 서버와 L7 Uprobe (On-CPU vs Off-CPU 분리)",
        "5. 실습 4 · Python ThreadingHTTPServer와 kray agent --mode live"
      ],
      "path": "docs/learning/05_use_live_runtimes_node_jvm_py_c.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/05_use_live_runtimes_node_jvm_py_c.md",
      "markdown": "# [사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)\n\n> 학습 단계: Stage 2 · 사용하기 (2/3장 · 전체 5/9장) — 미리 만들어진 스크립트나 모의 서버(mock_server)에 기대지 않고, Node.js · OpenJDK · 네이티브 C · Python 미니 서버를 직접 작성해 띄운 뒤 kray로 커널 지연을 실측하고 출력 숫자를 한 줄씩 해석합니다.\n\n**이전 장**: [[사용하기 04] 실행 환경 구성, glibc 빌드·설치, 커널 진단 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md) · **다음 장**: [[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기](06_use_verify_100_selftest_and_e2e.md)\n\n---\n\n## 1. 실습 전제와 정직한 범위 (`Why & Limit`)\n\n- **왜 미니 서버를 직접 치는가**: 내부 지연을 정확히 아는 서버(예: `35 ms` 수면)를 띄워 추적해 보면, `kray`가 출력하는 `L2`~`L7` 숫자가 진짜인지 즉시 검증할 수 있습니다.\n- **적용 경계**: 아래 4개 실습은 모두 **1:1 운영체제 스레드 또는 순차 HTTP/1.1 요청** 기준입니다. `M:N` 동시 인터리빙(Node.js 동시 요청, Java 가상 스레드, Python `asyncio`, Go 고루틴, Rust Tokio)에서는 `active_ctx_map[tid]` 덮어쓰기가 발생하므로 현행 `v2.0.4` 지원 범위 밖입니다.\n\n---\n\n## 2. 실습 1 · Node.js 순차 Keep-Alive 분할 쓰기 (`L7 App Processing Gap`)\n\n### 서버 작성 및 실행 (리눅스 터미널 1)\n\n```bash\nnode -e \"\nconst http = require('http');\nconst srv = http.createServer((req, res) => {\n  res.writeHead(200, {'Content-Type': 'text/plain', 'Connection': 'keep-alive'});\n  if (req.url.includes('slow')) {\n    res.write('chunk1-');\n    setTimeout(() => res.end('chunk2\\n'), 35);\n  } else {\n    res.end('fast\\n');\n  }\n});\nsrv.listen(18201, '127.0.0.1', () => console.log('node ready on 18201'));\n\"\n```\n\n### 추적 및 요청 발송 (리눅스 터미널 2·3)\n\n```bash\n# 터미널 2: Always-On 모드 (임계치 10,000 us = 10 ms; kray가 내부적으로 kray-daemon만 sudo로 승격 실행)\nkray trace --always-on -p 18201 -m 10000 -d 6\n\n# 터미널 3: 빠른 요청 3회 + 느린 요청 2회\ncurl -s http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast http://127.0.0.1:18201/fast \\\n        http://127.0.0.1:18201/slow http://127.0.0.1:18201/slow >/dev/null\n```\n\n### 출력 해석 체크포인트\n- `SKB Drops: 0` (정상 종료 `QUEUE_PURGE`가 드롭으로 오탐되지 않음).\n- `/fast` 3건은 `10 ms` 미만이므로 링버퍼에 안 올라오고, `/slow` 2건만 `L3`·`L4`·`L5` 앞선 홉이 역추적(Backfill)되며 **`L7 (App Processing Gap: recv->send)`가 약 `35,000 ~ 38,000 us`**로 판정됩니다.\n- 히스토그램 요약에서 커널 억제율(`Suppressed / Observed`)과 실제 링버퍼 방출 건수(`Exemplars Emitted`)가 다름(역추적 홉 추가 방출 때문)을 함께 확인합니다.\n\n---\n\n## 3. 실습 2 · OpenJDK `HttpServer` 플랫폼 스레드 풀\n\n### 서버 작성 및 실행 (리눅스 터미널 1)\n\n```bash\ncat <<'EOF' > /tmp/KrayDemoJvm.java\nimport com.sun.net.httpserver.HttpServer;\nimport java.io.OutputStream;\nimport java.net.InetSocketAddress;\nimport java.nio.charset.StandardCharsets;\nimport java.util.concurrent.Executors;\n\npublic class KrayDemoJvm {\n    public static void main(String[] args) throws Exception {\n        HttpServer srv = HttpServer.create(new InetSocketAddress(\"127.0.0.1\", 18204), 32);\n        srv.createContext(\"/\", ex -> {\n            if (ex.getRequestURI().getPath().contains(\"slow\")) {\n                try { Thread.sleep(35); } catch (InterruptedException ignored) {}\n            }\n            byte[] body = \"jvm-ok\\n\".getBytes(StandardCharsets.UTF_8);\n            ex.sendResponseHeaders(200, body.length);\n            try (OutputStream os = ex.getResponseBody()) { os.write(body); }\n        });\n        srv.setExecutor(Executors.newFixedThreadPool(4));\n        srv.start();\n        System.out.println(\"jvm ready on 18204\");\n    }\n}\nEOF\njavac /tmp/KrayDemoJvm.java && java -cp /tmp KrayDemoJvm\n```\n\n### 추적 및 확인\n```bash\nkray trace --always-on -p 18204 -m 10000 -d 6\n# 다른 터미널에서:\ncurl -s http://127.0.0.1:18204/fast http://127.0.0.1:18204/slow >/dev/null\n```\n\n`-javaagent`나 자바 코드 계측 없이도 `L5:SOCKET_RECV`와 `L7 (App Processing Gap: recv->send)` 약 `35 ms` 이상이 분리 집계됩니다.\n\n---\n\n## 4. 실습 3 · 네이티브 C 서버와 `L7 Uprobe` (`On-CPU` vs `Off-CPU` 분리)\n\n### 서버 작성 및 컴파일 (리눅스 터미널 1)\n\n```bash\ncat <<'EOF' > /tmp/kray_demo_c.c\n#include <arpa/inet.h>\n#include <netinet/in.h>\n#include <stdio.h>\n#include <string.h>\n#include <sys/socket.h>\n#include <unistd.h>\n\n__attribute__((noinline)) int real_app_compute(int req_num) {\n    usleep(12000); /* 12 ms Off-CPU 수면 */\n    volatile int acc = req_num;\n    for (int i = 0; i < 200000; i++) acc = (acc * 31) ^ i; /* On-CPU 연산 */\n    return acc;\n}\n\nint main(void) {\n    int srv = socket(AF_INET, SOCK_STREAM, 0);\n    int opt = 1;\n    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));\n    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(18202) };\n    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);\n    bind(srv, (struct sockaddr *)&addr, sizeof(addr));\n    listen(srv, 16);\n    const char *resp = \"HTTP/1.1 200 OK\\r\\nContent-Length: 4\\r\\nConnection: close\\r\\n\\r\\nc-ok\";\n    char buf[512];\n    for (int i = 0; i < 6; i++) {\n        int cfd = accept(srv, NULL, NULL);\n        if (cfd < 0) break;\n        if (recv(cfd, buf, sizeof(buf) - 1, 0) > 0) {\n            (void)real_app_compute(i + 1);\n            (void)send(cfd, resp, strlen(resp), 0);\n        }\n        close(cfd);\n    }\n    close(srv);\n    return 0;\n}\nEOF\ngcc -O0 -g -fno-inline /tmp/kray_demo_c.c -o /tmp/kray_demo_c\n/tmp/kray_demo_c\n```\n\n### Uprobe 부착 및 JSON Lines 확인\n```bash\nkray trace -p 18202 -b /tmp/kray_demo_c -s real_app_compute -j -d 6 \\\n  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'\n# 다른 터미널에서:\ncurl -s http://127.0.0.1:18202/test >/dev/null\n```\n\n같은 `req_id` 아래에서 `osi: 6` (`Off-CPU` 수면 약 `12~15 ms`)과 `osi: 7, is_ret: 1` (순수 `On-CPU` 연산 `~1 ms` 미만)이 분리되어 출력됩니다.\n\n---\n\n## 5. 실습 4 · Python `ThreadingHTTPServer`와 `kray agent --mode live`\n\n```bash\npython3 -c \"\nimport http.server, time\nclass H(http.server.BaseHTTPRequestHandler):\n    def do_GET(self):\n        time.sleep(0.025)\n        self.send_response(200); self.send_header('Content-Length', '5'); self.end_headers()\n        self.wfile.write(b'py-ok')\n    def log_message(self, *a): pass\nhttp.server.ThreadingHTTPServer(('127.0.0.1', 18203), H).serve_forever()\n\"\n```\n\n```bash\nmkdir -p /tmp/kray_py_diag\n# kray agent는 내부적으로 kray-daemon에만 sudo를 적용하므로, 산출물 ai.json(0600)은 현재 사용자 소유로 안전하게 생성됩니다.\nkray agent --mode live --port 18203 --iface lo \\\n  --out /tmp/kray_py_diag/trace \\\n  --ai-report /tmp/kray_py_diag/ai.json \\\n  --html-out /tmp/kray_py_diag/dash.html\njq '{req_id, total_rtt_ms, drop_count, bottleneck: .bottleneck_summary}' /tmp/kray_py_diag/ai.json\n```\n\n> **주의**: `-i lo`를 주면 `daemon_sweeper.h`가 해당 인터페이스의 기존 XDP 프로그램을 `bpf_xdp_detach()`로 해제합니다. 운영 네트워크 인터페이스에서 기존 XDP(예: Cilium·방화벽)가 돌고 있다면 `-i`를 생략하고 트레이스포인트 전용으로 실행해야 합니다.\n\n다음 [[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기](06_use_verify_100_selftest_and_e2e.md)에서는 저장소의 모든 자동 검증 스위트가 실제로 무엇을 검사하는지 투명하게 분해합니다."
    },
    {
      "id": "06_use_verify_100_selftest_and_e2e",
      "order": 6,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기",
      "summary": "학습 단계: Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장) — 저장소에 들어 있는 4대 검증 체계(100개 시나리오, test_progs 셀프테스트, FAIL-01~08 로컬 실패 조건, SLA 벤치마크)의 실제 구성과 한계를 과대포장 없이 해부하고, tests/native/ 5개 파일 따라치기 순서를 정리합니다.",
      "headings": [
        "1. 4대 검증 체계의 실체 비교표 (과대포장 걷어낸 분류)",
        "2. tests/native/mock_server.cpp가 실제로 재현하는 10종 워크로드",
        "3. 커널 SLA 벤치마크 실행과 부작용 해석 (kray bench --remote)",
        "4. tests/native/ 5개 C/C++ 테스트 하네스 파일 이해하기 (실제 따라치기 시점: 7~8장 완료 직후)"
      ],
      "path": "docs/learning/06_use_verify_100_selftest_and_e2e.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/06_use_verify_100_selftest_and_e2e.md",
      "markdown": "# [사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기\n\n> 학습 단계: Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장) — 저장소에 들어 있는 4대 검증 체계(100개 시나리오, test_progs 셀프테스트, FAIL-01~08 로컬 실패 조건, SLA 벤치마크)의 실제 구성과 한계를 과대포장 없이 해부하고, tests/native/ 5개 파일 따라치기 순서를 정리합니다.\n\n**이전 장**: [[사용하기 05] 4대 비모의 실제 런타임 미니 서버 직접 작성·추적하기 (Node.js · OpenJDK · C · Python)](05_use_live_runtimes_node_jvm_py_c.md) · **다음 장**: [[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md)\n\n---\n\n## 1. 4대 검증 체계의 실체 비교표 (과대포장 걷어낸 분류)\n\n| 검증 체계 | 실행 명령 | 실제 실행 대상 | 정직한 범위와 한계 |\n| :--- | :--- | :--- | :--- |\n| **1. 네이티브 C BPF 셀프테스트 (`7/7`)** | `sudo ./test_progs all` (리눅스) | [`tests/native/test_progs.c`](../../tests/native/test_progs.c)가 6개 `.bpf.o`와 합본을 실제 커널 검증기에 적재 | 실제 커널 검증기·맵 공유 검증. 단 `test_l7_uprobe`는 `/proc/self/exe` 오프셋 0에 기본 uprobe/uretprobe만 시험 |\n| **2. 비모의 6단계 종단 간 게이트 (`6/6`)** | `python3 -B scripts/verify_real_usage_e2e.py --host <vm>` | Node.js · OpenJDK · Python · 즉석 C 미니 서버 | 실제 런타임 프로세스 대상 실커널 추적. 단 고정 `sleep`이 들어간 루프백 미니 서버 기준 |\n| **3. 100개 시나리오 (`verify all-100`)** | `kray --host <vm> verify all-100 --live` | [`kray/catalog_100.py`](../../kray/catalog_100.py) + [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp) | **실제 구성**: `mock_server` 실커널 `59`건(실제 분기 10종) + **오프라인 프로토콜 파서 `23`건** + `test_progs` `7`건 + 호스트 `6`건 + 에이전트 `5`건 |\n| **4. 로컬 실패 조건 (`FAIL-01~08`)** | `python3 -B tests/test_failure_conditions.py` | [`tests/test_failure_conditions.py`](../../tests/test_failure_conditions.py) + `libtracer_kernel_sim` | **실커널 장애 주입 아님**: macOS/Linux 오프라인 단위 테스트 + 사용자 공간 C 시뮬레이터 8종 검사(`--iterations 20`은 동일 8종 20회 반복) |\n\n---\n\n## 2. `tests/native/mock_server.cpp`가 실제로 재현하는 10종 워크로드\n\n`kray/catalog_100.py`에는 100개의 시나리오가 정의되어 있지만, 실커널 추적 `59`건이 호출하는 [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp)가 URL 쿼리 문자열로 실제 커널 동작을 바꾸는 분기는 다음 **10종**입니다.\n\n1. `rcvbuf_stall` / `gc_pause`: `read()` 전 `usleep(20000)` → 소켓 수신 버퍼 체류(`dwell_ns ≈ 20 ms`) 재현.\n2. `page_fault` / `fsync_disk_mm` / `mm_fault`: 미할당 익명 `mmap(65536)` 버퍼로 `read()` → `handle_mm_fault` 재현.\n3. `fsync` / `disk` / `storage_io_sync`: `O_DIRECT | O_SYNC` `pwrite` + `fsync` → 블록 입출력 재현.\n4. `mid_fn_preempt`: `execute_storage_query` 내부 `sleep_for(12ms)` + `sched_yield()` → 함수 중 `Off-CPU` 재현.\n5. `core_migrat`: `pthread_setaffinity_np`로 코어 `0 -> 2 -> 1` 이동 → 코어 이주 재현.\n6. `nagle` / `cork`: `TCP_CORK` 활성화 후 `usleep(12000)` → 송신 지연 재현(주의: 실제 40 ms Nagle+Delayed ACK 아님).\n7. `slow_consumer` / `sndbuf`: `SO_SNDBUF=4096` + `512 KB` 응답 `send()` → 송신 버퍼 역압 재현.\n8. `futex` / `convoy` / `thundering_herd`: `pthread_mutex_lock` 8 ms 점유 → `futex` 경합 재현.\n9. `large_mtu` / `skb_copy`: 32 KB JSON 페이로드 전송 → `skb_copy_datagram_iter` 복사량 증가 재현(단 루프백 MTU 65536B이므로 IP 단편화는 미발생).\n10. `normal` / `pure_alu` / 기본 경로: 결정론적 On-CPU ALU 루프(`5,000` / `400,000` / `5,500,000`회).\n\n이 10종을 제외한 쿼리 이름(`syn_backlog`, `ephemeral_port`, `cfs_runqlat` 등)은 `mock_server.cpp`의 기본 경로로 실행됩니다.\n\n---\n\n## 3. 커널 SLA 벤치마크 실행과 부작용 해석 (`kray bench --remote`)\n\n```bash\n# 원격 리눅스 가상 머신에서 Pillar 1(BPF CPU/메모리) + Pillar 2(kretprobe nmissed) + Pillar 3(Open-Loop ABABAB) 재실행\nkray bench --remote\n```\n\n결과 파일 [`docs/audit_and_verification/bpf_sla_benchmark_report.json`](../../docs/audit_and_verification/bpf_sla_benchmark_report.json)을 읽을 때 반드시 함께 봐야 하는 4가지 사실입니다.\n1. `total_bpf_memlock_mib = 21.21 MiB`는 상시 관측 맵 6개 추가 전 **`18`개 맵 기준선** 측정치입니다.\n2. `1,000` 초당 요청 수에서 커널 프로브 중앙 처리 장치 점유율은 `2.209%`이지만, **54개 전 훅을 켠 순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms`(`+104.78%`)**로 증가했습니다.\n3. 교차 측정 라운드가 `N=3 vs 3`뿐이라 통계적 유의수준(`alpha=0.05`)에 미달하며, 가상 머신 절전 상태(C-state) 깨어남 왜곡이 포함되어 있습니다.\n4. IP 패킷 지연 변동(`IPDV`) 공식 `|lat_i - lat_{i-1}|`의 표준 근거는 `IETF RFC 3393` / `RFC 5481`입니다(JSON 필드명 `rfc8239_ipdv_*`는 하위 호환 키로만 유지).\n\n---\n\n## 4. `tests/native/` 5개 C/C++ 테스트 하네스 파일 이해하기 (실제 따라치기 시점: 7~8장 완료 직후)\n\n> **의존성 순서 주의**: 이 절은 검증 도구 5개 파일의 역할을 먼저 이해하기 위한 안내입니다. **`tests/native/kernel_sim_harness.c`는 `progs/tracer_kernel.c`와 `daemon/daemon_hist.h`를 포함하고, `tests/native/test_progs.c`는 `tracer_kernel.skel.h`와 `progs/*.skel.h`를 포함하므로**, 백지에서 모든 파일을 직접 따라칠 때는 반드시 **7장(`progs/` 12파일)과 8장(`daemon/` 7파일)을 끝낸 직후(전체 청사진 Phase 3)**에 이 5개 파일을 작성하고 `make sim-lib mock-binaries test_progs`로 빌드해야 합니다.\n\n1. [`tests/native/mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) (`539`줄): `KRAY_USER_SIM` 모드에서 `BPF_LRU_HASH`, `BPF_RINGBUF_OUTPUT`, `bpf_ktime_get_ns` 등을 사용자 공간 C 메모리 배열로 흉내 내는 런타임 스텁.\n2. [`tests/native/kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) (`1,219`줄): `progs/tracer_kernel.c`와 `daemon/daemon_hist.h`를 사용자 공간 공유 라이브러리(`libtracer_kernel_sim.dylib`/`.so`)로 컴파일해 파이썬 `ctypes`에서 호출할 수 있게 감싸는 하네스.\n3. [`tests/native/libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) (`34`줄): `strip -x`로 `.symtab`을 제거하고 `.dynsym`만 남긴 공유 라이브러리(`verify_request_token`).\n4. [`tests/native/mock_server.cpp`](../../tests/native/mock_server.cpp) (`420`줄): I/O 스레드 → 조건변수 워커 스레드 핸드오프와 위 10종 워크로드를 구현한 C++ 서버.\n5. [`tests/native/test_progs.c`](../../tests/native/test_progs.c) (`444`줄): 실제 리눅스 커널에서 6개 `.skel.h`와 통합 스켈레톤을 적재·검증하는 네이티브 셀프테스트.\n\n```bash\n# macOS / Linux 공통 무캐시 오프라인 검증\nmake clean && make sim-lib mock-binaries\nmake test-offline\nmake test-standalone\n```\n\n이제 Stage 2 사용·검증을 마쳤습니다. 다음 [[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md)부터 저장소의 모든 소스 코드를 파일 단위로 직접 따라칩니다."
    },
    {
      "id": "07_build_kernel_bpf_probe_and_maps",
      "order": 7,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기",
      "summary": "학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장) — 0단계 최소 실행 1훅 파이프부터 시작해 progs/ 아래 12개 커널 C·헤더 파일(5,033줄 · 54개 프로그램 · 24개 맵)과 progs/Makefile을 정확한 의존성 순서로 한 파일씩 직접 따라치고 빌드·검증하는 제작 가이드입니다.",
      "headings": [
        "1. 따라치기 설계도 (Why · How · Verify · Limit)",
        "2. 0단계 워밍업: 40줄짜리 최소 실행 커널 프로브 (표준 libbpf 문법)",
        "3. progs/ 12개 파일 전체 따라치기 순서 (의존성 0충돌 위상 순서)",
        "4. 단계별 빌드·검증 명령 (Verify)"
      ],
      "path": "docs/learning/07_build_kernel_bpf_probe_and_maps.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/07_build_kernel_bpf_probe_and_maps.md",
      "markdown": "# [제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기\n\n> 학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장) — 0단계 최소 실행 1훅 파이프부터 시작해 progs/ 아래 12개 커널 C·헤더 파일(5,033줄 · 54개 프로그램 · 24개 맵)과 progs/Makefile을 정확한 의존성 순서로 한 파일씩 직접 따라치고 빌드·검증하는 제작 가이드입니다.\n\n**이전 장**: [[사용하기 06] 100개 시나리오·셀프테스트·로컬 실패 조건·SLA 벤치마크 정직하게 이해하고 실행하기](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기](08_build_static_daemon_and_uprobe.md)\n\n---\n\n## 1. 따라치기 설계도 (`Why · How · Verify · Limit`)\n\n- **왜 이 순서로 따라치는가 (Why)**: `progs/` 12개 파일을 알파벳 순으로 열면 `BPF_LRU_HASH`, `TRACEPOINT_PROBE`, `struct kray_event_t`, `emit_kray_event`가 어디서 정의되었는지 몰라 막힙니다. 먼저 0단계에서 **표준 `libbpf` 최소 1훅 + 링버퍼**로 커널 파이프 원리를 체득한 뒤, 5개 공통 헤더 → 6개 계층 모듈 → 1개 합본 래퍼 순으로 따라쳐야 매 단계 컴파일이 통과합니다.\n- **어떻게 구성되는가 (How)**: `vmlinux.h` → `kray_bpf_core_compat.h` → `kray_abi.h` → `kray_maps.h` → `kray_always_on.h` → `kray_common.h` → `tracer_l2..l7_*.bpf.c` → `tracer_kernel.c`.\n- **무엇으로 확인하는가 (Verify)**: `clang -target bpf -mcpu=v3 -DKRAY_BPF_CORE -O2 -g -Wframe-larger-than=320 -Wall -Werror` 0경고 컴파일 + `bpftool gen object` + `bpftool gen skeleton` + `sudo ./test_progs all`.\n- **적용 경계 (Limit)**: `progs/tracer_l4_tcp.bpf.c`의 `args->rx_sk`(업스트림 Linux 6.11+ 커밋 `c53795d48ee8` · RHEL 9.5+ 백포트)와 `progs/tracer_l5_syscall.bpf.c`의 `tcp_recvmsg` `PARM5`(<5.19) 조합으로 인해 비수정 원형은 `Rocky/RHEL 9.5–9.8 (5.14 백포트)` 기준입니다. `x86_64`나 다른 커널에서는 호스트 `/sys/kernel/btf/vmlinux`로 `vmlinux.h`를 새로 덤프해야 합니다.\n\n---\n\n## 2. 0단계 워밍업: 40줄짜리 최소 실행 커널 프로브 (표준 `libbpf` 문법)\n\n`kray`의 커스텀 호환 매크로(`kray_bpf_core_compat.h`)를 보기 전에, 표준 `libbpf` 문법만으로 `vmlinux.h` 추출 → 링버퍼 1개 → 트레이스포인트 1개를 직접 컴파일해 원리를 잡습니다.\n\n```bash\n# 리눅스 호스트에서 실행 중인 커널 BTF를 단일 헤더로 추출\nbpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/min_vmlinux.h\n```\n\n```c\n/* /tmp/min_read_probe.bpf.c — 표준 libbpf CO-RE 최소 1훅 + 링버퍼 */\n#include \"min_vmlinux.h\"\n#include <bpf/bpf_helpers.h>\n\nstruct min_event_t {\n    __u64 timestamp;\n    __u32 pid;\n    __u32 tid;\n};\n\nstruct {\n    __uint(type, BPF_MAP_TYPE_RINGBUF);\n    __uint(max_entries, 256 * 1024);\n} min_events SEC(\".maps\");\n\nSEC(\"tp/syscalls/sys_enter_read\")\nint handle_enter_read(void *ctx)\n{\n    struct min_event_t *ev = bpf_ringbuf_reserve(&min_events, sizeof(*ev), 0);\n    if (!ev)\n        return 0;\n    __u64 pid_tgid = bpf_get_current_pid_tgid();\n    ev->timestamp = bpf_ktime_get_ns();\n    ev->pid = (__u32)(pid_tgid >> 32);\n    ev->tid = (__u32)pid_tgid;\n    bpf_ringbuf_submit(ev, 0);\n    return 0;\n}\n\nchar LICENSE[] SEC(\"license\") = \"GPL\";\n```\n\n```bash\nclang -target bpf -mcpu=v3 -O2 -g -I/tmp -Wframe-larger-than=320 -Wall -Werror \\\n  -c /tmp/min_read_probe.bpf.c -o /tmp/min_read_probe.bpf.o\nbpftool gen skeleton /tmp/min_read_probe.bpf.o > /tmp/min_read_probe.skel.h\nrm -f /tmp/min_vmlinux.h /tmp/min_read_probe.bpf.c /tmp/min_read_probe.bpf.o /tmp/min_read_probe.skel.h\n```\n\n여기서 일부러 함수 안에 `char big[600];`을 넣어 `-Wframe-larger-than=320` 경고가 어떻게 막는지 직접 눈으로 확인해 두면, 아래 `zero_ctx_map`의 존재 이유가 바로 이해됩니다.\n\n---\n\n## 3. `progs/` 12개 파일 전체 따라치기 순서 (의존성 0충돌 위상 순서)\n\n### A. 공통 기반 헤더 5개 (Step 1 ~ Step 5)\n\n| 순서 | 파일 | 줄 수 | 핵심 내용과 따라칠 때 주의할 점 |\n| :-: | :--- | :-: | :--- |\n| **Step 1** | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) | 152 | `TRACEPOINT_PROBE`, `BPF_LRU_HASH`, `BPF_PERCPU_ARRAY`, `BPF_RINGBUF_OUTPUT` 매크로가 내부적으로 표준 `SEC(\".maps\")` + `__attribute__((weak))` 심볼(`__bpf_map_*`)을 생성합니다. 23종 `tp_args_*` 구조체와 31종 `SEC(...)` 전방 선언을 정의합니다. |\n| **Step 2** | [`progs/kray_abi.h`](../../progs/kray_abi.h) | 400 | 3가지 빌드 모드(`KRAY_BPF_CORE`, `KRAY_USER_SIM`, `KRAY_USER_DAEMON`)의 공통 진입점. [`kray_runtime_cfg_t`](../../progs/kray_abi.h#L163), [`kray_event_t`](../../progs/kray_abi.h#L172), [`flow_key_t`](../../progs/kray_abi.h#L222), [`tid_ctx_t`](../../progs/kray_abi.h#L270), [`handoff_ring_t`](../../progs/kray_abi.h#L345) 구조체를 선언합니다. |\n| **Step 3** | [`progs/kray_maps.h`](../../progs/kray_maps.h) | 311 | `24`개 BPF 맵 정본과 공용 인라인 헬퍼([`kprobe_enter_guard`](../../progs/kray_maps.h#L49), [`get_target_port`](../../progs/kray_maps.h#L303), [`populate_sock_flow_key`](../../progs/kray_maps.h#L351), [`record_sock_req`](../../progs/kray_maps.h#L396), [`publish_handoff_slot_ex`](../../progs/kray_maps.h#L415), [`claim_handoff_slot`](../../progs/kray_maps.h#L475)). 수백 바이트 구조체는 스택에 만들지 않고 `zero_ctx_map`/`zero_ring_map` per-CPU 템플릿으로 초기화합니다. |\n| **Step 4** | [`progs/kray_always_on.h`](../../progs/kray_always_on.h) | 435 | [`kray_log2_u64`](../../progs/kray_always_on.h#L18), [`kray_latency_bucket`](../../progs/kray_always_on.h#L30), [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41), [`kray_ringbuf_emit_raw`](../../progs/kray_always_on.h#L122), [`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L139), [`kray_always_on_handle`](../../progs/kray_always_on.h#L344), [`emit_kray_event`](../../progs/kray_always_on.h#L394). `KRAY_NOINLINE`와 전역 약결합(weak) BPF 서브프로그램으로 분리해 각 호출자 스택을 320B 이내로 억제하고 커널 검증기가 1회만 검증하도록 유지합니다. |\n| **Step 5** | [`progs/kray_common.h`](../../progs/kray_common.h) | 35 | Step 2~4를 한 번에 포함하는 우산 헤더. Step 5까지 치면 이후 6개 계층 모듈을 각각 독립 `.bpf.o`로 컴파일할 수 있습니다. |\n\n### B. 6개 계층 마이크로 모듈 + 합본 래퍼 + 빌드 파일 (Step 6 ~ Step 12)\n\n| 순서 | 파일 | 훅 수 | 따라치며 집중할 핵심 함수·불변식 |\n| :-: | :--- | :-: | :--- |\n| **Step 6** | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | 4 | [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L334)의 매 단계 `(void *)(hdr + 1) > data_end` 경계 증명, VLAN 2단 언롤링, [`record_l2_ingress_flow`](../../progs/tracer_l2_xdp.bpf.c#L137)의 0바이트 제어 패킷 `req_id=0x0` 분리, [`netif_receive_skb`](../../progs/tracer_l2_xdp.bpf.c#L486) · [`net_dev_xmit`](../../progs/tracer_l2_xdp.bpf.c#L570) 송신 완료 |\n| **Step 7** | [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | 6 | [`kprobe__ip_rcv`](../../progs/tracer_l3_ip.bpf.c#L78)의 `L2->L3` 지연 계산, [`kprobe__ip_output`](../../progs/tracer_l3_ip.bpf.c#L362)의 `skb_egress_map[(u64)skb]` 바인딩, `ipv6_rcv`/`ip6_output`/`icmp_rcv`/`arp_rcv` |\n| **Step 8** | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | 14 | [`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L88), `inet_sock_set_state`, `tcp_retransmit_skb`, [`is_benign_skb_drop_reason`](../../progs/tracer_l4_tcp.bpf.c#L534) CO-RE `QUEUE_PURGE` 가드, [`kprobe____tcp_transmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L595), UDP/AF_UNIX 훅 |\n| **Step 9** | [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | 21 | **전체 프로젝트의 심장**: [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13)와 [`kprobe__tcp_recvmsg`](../../progs/tracer_l5_syscall.bpf.c#L186)에서 SoftIRQ `ingress_flow_map`을 `active_ctx_map[tid]`·`sock_req_map[sk]`로 인계하며 `dwell_ns` 계산. [`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L526)의 `L7 App Processing Gap`, [`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L369), `skb_copy_datagram_*`, `epoll_*`, `block_rq_*` |\n| **Step 10** | [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | 6 | [`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L48) 대기 및 64슬롯 링 게시/수거, `sched_process_fork`, [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L157)의 데몬 자기 깨움(`kray-dae`/`tracer_d`) 제외, [`sched_switch`](../../progs/tracer_l6_sched.bpf.c#L341)의 `runqlat` 및 `acc_off_cpu_ns` 누적 |\n| **Step 11** | [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | 3 | [`trace_uprobe_entry`](../../progs/tracer_l7_uprobe.bpf.c#L114)의 16단계 그림자 스택(Per-TID `active_ctx_map` 내부) 푸시, [`handle_uprobe_return_common`](../../progs/tracer_l7_uprobe.bpf.c#L236)의 쿠키 매칭 팝과 `wall_dur - off_cpu_delta` 순수 `On-CPU` 계산 |\n| **Step 12** | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) + [`progs/Makefile`](../../progs/Makefile) | 합본 | 6개 `.bpf.c`를 단일 번역 단위로 묶는 래퍼(`KRAY_USER_SIM` 시뮬레이터 공유). `progs/Makefile`은 `ifeq ($(ARCH),arm64)` 가드로 `aarch64` 참조 `vmlinux.h`를 보호하고 `x86`에서는 호스트 `/sys/kernel/btf/vmlinux` 덤프를 요구하며, 6개 `.bpf.o` 컴파일 → `bpftool gen object` 링크 → `bpftool gen skeleton` 생성 규칙을 정의합니다(루트 [`Makefile`](../../Makefile)과 함께 작성). |\n\n---\n\n## 4. 단계별 빌드·검증 명령 (Verify)\n\n```bash\n# 리눅스 호스트에서 6개 모듈 컴파일 -> 단일 오브젝트 링크 -> C 스켈레톤 생성 (7장 완료 직후 독립 실행 가능)\nmake -C progs clean\nmake -C progs all\nls -lh progs/*.bpf.o progs/tracer_modular_combined.bpf.o progs/*.skel.h\n\n# 기존 저장소 체크아웃 또는 8~9장(daemon_hist.h · tests/native/ · tests/) 완료 후 macOS/Linux 무캐시 C 시뮬레이터 검증:\nmake clean && make sim-lib\nPYTHONDONTWRITEBYTECODE=1 python3 -B tests/test_failure_conditions.py\n```\n\n다음 [[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기](08_build_static_daemon_and_uprobe.md)에서는 방금 생성한 `tracer_kernel.skel.h`를 커널에 올리고 이벤트를 소비하는 `daemon/` 7개 파일 전체를 따라칩니다."
    },
    {
      "id": "08_build_static_daemon_and_uprobe",
      "order": 8,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기",
      "summary": "학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장) — 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 링버퍼 이벤트를 소비하는 daemon/ 아래 7개 C 파일(3,243줄)을 의존성 순서대로 따라치고, GNU C Library (glibc 2.34+) 빌드·ELF 하드닝 게이트·tests/native/ 5개 파일까지 직접 검증합니다.",
      "headings": [
        "1. 따라치기 설계도 (Why · How · Verify · Limit)",
        "2. daemon/ 7개 파일 전체 따라치기 순서",
        "3. 데몬 수명 주기 7단계 코드 흐름 (daemon/tracer_daemon.c)",
        "4. GNU C Library (glibc 2.34+) 빌드 및 ELF 하드닝 검증"
      ],
      "path": "docs/learning/08_build_static_daemon_and_uprobe.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/08_build_static_daemon_and_uprobe.md",
      "markdown": "# [제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기\n\n> 학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장) — 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 링버퍼 이벤트를 소비하는 daemon/ 아래 7개 C 파일(3,243줄)을 의존성 순서대로 따라치고, GNU C Library (glibc 2.34+) 빌드·ELF 하드닝 게이트·tests/native/ 5개 파일까지 직접 검증합니다.\n\n**이전 장**: [[제작하기 07] 커널 eBPF 프로브와 맵 12개 파일 전체 따라치기](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기](09_build_python_cli_and_verification_gates.md)\n\n---\n\n## 1. 따라치기 설계도 (`Why · How · Verify · Limit`)\n\n- **왜 사용자 공간 C 데몬이 별도로 필요한가 (Why)**: `libbpf` 스켈레톤 적재, `bpf_program__set_autoload` 프루닝, `cgroup v2` 저메모리 맵 크기 조정, `tracefs` `r2048:` `kretprobe` 등록, `ELF` `.symtab`/`.dynsym`/`.eh_frame` 파싱, 고속 링버퍼 소비는 파이썬 인터프리터가 아닌 저오버헤드 C 바이너리가 맡아야 합니다.\n- **어떻게 구성되는가 (How)**: [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L19-L22)는 4개 헤더(`daemon_types.h`, `daemon_preflight.h`, `daemon_sweeper.h`, `daemon_formatter.h`)를 직접 포함하며, `daemon_preflight.h`([`#L246`](../../daemon/daemon_preflight.h#L246))가 `daemon_elf_ehframe.h`를, `daemon_formatter.h`([`#L17`](../../daemon/daemon_formatter.h#L17))가 `daemon_hist.h`를 전이 포함해 단일 번역 단위로 `glibc` 바이너리 `tracer_daemon`(`kray-daemon`)을 컴파일합니다.\n- **무엇으로 확인하는가 (Verify)**: `make tracer_daemon` (`-O2 -g -Wall -Werror -Wl,-z,noexecstack -Wl,-z,relro,-z,now`), `scripts/verify_release_gate.py elf`, `sudo ./test_progs all`.\n- **적용 경계 (Limit)**: 데몬 자체는 리눅스 전용입니다(`macOS`에서는 컴파일 대상에서 제외되며, `daemon_hist.h`만 `libtracer_kernel_sim.dylib`에서 재사용됩니다). 릴리스 아티팩트는 `Rocky Linux 9` `glibc 2.34+` 기준이며 순정 `Alpine (musl)`에서는 직접 실행되지 않습니다.\n\n---\n\n## 2. `daemon/` 7개 파일 전체 따라치기 순서\n\n| 순서 | 파일 | 줄 수 | 선행 의존 파일 | 따라치며 익힐 핵심 메커니즘 |\n| :-: | :--- | :-: | :--- | :--- |\n| **Step 1** | [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | 157 | `progs/kray_common.h` (`KRAY_USER_DAEMON`) | [`kray_hist_layer_label`](../../daemon/daemon_hist.h#L26)과 [`kray_hist_quantile_us`](../../daemon/daemon_hist.h#L40)로 32개 `log2(us)` 버킷 경계 선형 보간을 수행하는 순수 C 헤더. 시뮬레이터에서도 단독 테스트 가능 |\n| **Step 2** | [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 164 | `progs/kray_common.h`, `tracer_kernel.skel.h` | 전역 `config` 구조체, `volatile sig_atomic_t exiting`, 시그널 핸들러, 버전·아키텍처 매크로(`KRAY_DAEMON_VERSION`, `KRAY_BUILD_ARCH`), `<sysexits.h>` 종료 코드 |\n| **Step 3** | [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) | 763 | `daemon_types.h` | `libelf` 기반 [`resolve_elf_symbol_offset`](../../daemon/daemon_elf_ehframe.h#L154)(`.symtab`/`.dynsym` 해석 · `STT_FUNC`·`SHN_LORESERVE` 검증), `DWARF` `.eh_frame` CIE/FDE 파서, [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L755) ARM64 `RET` 스캐너 |\n| **Step 4** | [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) | 248 | `daemon_types.h`, `daemon_elf_ehframe.h` | [`has_ebpf_capabilities`](../../daemon/daemon_preflight.h#L22), [`inspect_cgroup_v2_memory_limit`](../../daemon/daemon_preflight.h#L154), [`check_system_prerequisites`](../../daemon/daemon_preflight.h#L230)로 권한(`CAP_SYS_ADMIN` 또는 `CAP_BPF+CAP_PERFMON+CAP_NET_ADMIN`)·BTF·`cgroup v2` 저메모리 판정 |\n| **Step 5** | [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) | 261 | `daemon_types.h` | 30초 TTL 고아 플로우 정리([`sweep_stale_flows`](../../daemon/daemon_sweeper.h#L53)), `tracefs` `kprobe_events` `r2048:` 등록·부착·해제([`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L266), [`kray_cleanup_kretprobe_registry`](../../daemon/daemon_sweeper.h#L288)) |\n| **Step 6** | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) | 695 | `daemon_types.h`, `daemon_hist.h` | 링버퍼 콜백 [`handle_event`](../../daemon/daemon_formatter.h#L590), `fflush(stdout)` 파이프 종료 감지, 드롭 카운터 추적, `0x02` 플래그 계층 분리, Uprobe 진입 전용 속도 제한기, JSON Lines(`-j`) 및 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L810) |\n| **Step 7** | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 955 | 위 6개 헤더 전부 | [`parse_cli_args`](../../daemon/tracer_daemon.c#L367), [`apply_bpf_map_sizing`](../../daemon/tracer_daemon.c#L527), [`apply_bpf_autoload_filters`](../../daemon/tracer_daemon.c#L602), [`attach_kernel_programs`](../../daemon/tracer_daemon.c#L691), [`cleanup_daemon_state`](../../daemon/tracer_daemon.c#L921) 전체 수명 주기 |\n\n---\n\n## 3. 데몬 수명 주기 7단계 코드 흐름 (`daemon/tracer_daemon.c`)\n\n`tracer_daemon.c`를 따라칠 때는 아래 7단계가 어떤 순서로 실행되고 종료 시 역순으로 정리되는지 확인해야 합니다.\n\n```text\n1. parse_cli_args()           -- getopt_long(\":p:t:L:...\"), 잘못된 인자는 EX_USAGE(64)\n2. check_system_prerequisites -- 권한(EX_NOPERM=77), BTF, cgroup v2 저메모리 점검\n3. tracer_kernel_bpf__open()  -- 스켈레톤 열기 (아직 커널 적재 전)\n4. apply_bpf_map_sizing()     -- cgroup 저메모리 시 링버퍼(1 MiB) 및 LRU 맵 축소\n   apply_bpf_autoload_filters -- -L/-i/-b 미사용 프로브를 적재 전 set_autoload(false) 프루닝\n5. tracer_kernel_bpf__load()  -- 커널 검증기 통과 및 맵 생성\n6. attach_kernel_programs()   -- kretprobe는 tracefs r2048:, XDP는 -i 지정 시만, Uprobe는 .eh_frame RET\n7. ring_buffer__poll() 루프   -- SIGPIPE 무시, SIGINT/SIGTERM/duration/max-events 시 cleanup_daemon_state()\n```\n\n---\n\n## 4. `GNU C Library (glibc 2.34+)` 빌드 및 ELF 하드닝 검증\n\n### 로컬 리눅스 빌드 (`Makefile`)\n\n```bash\nmake tracer_daemon\n./tracer_daemon --version\nreadelf -d ./tracer_daemon | grep NEEDED\nreadelf -lW ./tracer_daemon | grep -E 'GNU_STACK|GNU_RELRO'\npython3 -B scripts/verify_release_gate.py elf ./tracer_daemon --allow-system-libs\n```\n\n### 릴리스 컨테이너 빌드 (`.github/workflows/release.yml` — `Rocky Linux 9` `glibc 2.34`)\n\n릴리스 파이프라인은 `rockylinux:9` 컨테이너에서 `libbpf.a`, `libelf.a`, `libz.a`, `libzstd.a`를 필수 정적 내장(어느 하나라도 없으면 실패 닫힘)하고, C 런타임(`libc.so.6`)만 `glibc`에 동적 링크한 뒤 아래 게이트를 통과시킵니다.\n\n```bash\n# 릴리스 게이트 기준: libc.so.6 필수, musl 0건, GLIBC <= 2.34, GNU_STACK RW(NX), .debug_info 0건\npython3 -B scripts/verify_release_gate.py elf ./tracer_daemon \\\n  --expected-version v2.0.4 \\\n  --expected-arch arm64 \\\n  --max-glibc 2.34 \\\n  --require-stripped\n```\n\n### 네이티브 C 하네스·목업·검증기 따라치기 (Phase 3 — `tests/native/` 5개 파일 + 루트 `Makefile`)\n\n`progs/`(7장)와 `daemon/`(8장)이 모두 완성되었으므로, 이제 루트 [`Makefile`](../../Makefile)과 `tests/native/` 5개 파일([`mock_bpf_runtime.h`](../../tests/native/mock_bpf_runtime.h) → [`kernel_sim_harness.c`](../../tests/native/kernel_sim_harness.c) → [`libcrypto_mock.cpp`](../../tests/native/libcrypto_mock.cpp) → [`mock_server.cpp`](../../tests/native/mock_server.cpp) → [`test_progs.c`](../../tests/native/test_progs.c))을 작성하고 빌드·검증합니다.\n\n```bash\nmake sim-lib mock-binaries\nmake test_progs && sudo ./test_progs all\n```\n\n`test_progs.c`는 6개 마이크로 모듈 스켈레톤과 합본 스켈레톤을 커널에 직접 올려 검증기·맵 공유를 점검합니다.\n\n다음 [[제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기](09_build_python_cli_and_verification_gates.md)에서는 파이썬 제어 평면(`kray/` 83 `.py` + `bin/kray`), 스크립트(`scripts/` 8개), 테스트(`tests/` 14개) 전체를 순환 의존성 없이 바닥부터 쌓아 올립니다."
    },
    {
      "id": "09_build_python_cli_and_verification_gates",
      "order": 9,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기",
      "summary": "학습 단계: Stage 3 · 제작하기 (3/3장 · 전체 커리큘럼 완결 · 전체 9/9장) — 외부 패키지 0개 Python 3.9+ 제어 평면(kray/ 83개 .py + bin/kray = 84개 파일 · 24,820줄), 패키징·빌드·검증 스크립트(scripts/ 8개), 테스트 스위트(tests/ 14개)를 순환 의존성 0건의 9단계 위상 순서로 모두 따라치고 무캐시로 검증하는 가이드입니다.",
      "headings": [
        "1. 따라치기 설계도 (Why · How · Verify · Limit)",
        "2. kray/ 83개 .py + bin/kray (총 84개 파일) 9단계 위상 따라치기 순서",
        "3. 패키징·스크립트(scripts/ 8개) 및 테스트 스위트(tests/ 14개) 따라치기 (Stage 9)",
        "4. 전체 파일 체크리스트 및 40회 검증 원장"
      ],
      "path": "docs/learning/09_build_python_cli_and_verification_gates.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/09_build_python_cli_and_verification_gates.md",
      "markdown": "# [제작하기 09] 무의존 Python 제어 평면 84개 파일과 자동 검증 게이트 전체 따라치기\n\n> 학습 단계: Stage 3 · 제작하기 (3/3장 · 전체 커리큘럼 완결 · 전체 9/9장) — 외부 패키지 0개 Python 3.9+ 제어 평면(kray/ 83개 .py + bin/kray = 84개 파일 · 24,820줄), 패키징·빌드·검증 스크립트(scripts/ 8개), 테스트 스위트(tests/ 14개)를 순환 의존성 0건의 9단계 위상 순서로 모두 따라치고 무캐시로 검증하는 가이드입니다.\n\n**이전 장**: [[제작하기 08] GNU C Library (glibc) 사용자 공간 C 데몬과 ARM64 안전 Uprobe 따라치기](08_build_static_daemon_and_uprobe.md) · **전체 파일 청사진**: [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)\n\n---\n\n## 1. 따라치기 설계도 (`Why · How · Verify · Limit`)\n\n- **왜 84개 파이썬 파일이 9단계로 나뉘는가 (Why)**: AST 전수 분석 결과 [`kray/`](../../kray/) 전체 83개 `.py` 모듈에는 순환 임포트가 `0`건입니다. 다만 `kray/cli/` 안에 하위 계층이 가져다 쓰는 리프 헬퍼(`daemon_locator.py`, `trace_args.py`)와 최상위 디스패처(`kray_main.py`)가 함께 들어 있어, 디렉터리 알파벳 순이 아니라 **아래 9단계 위상 정렬 순서**대로 따라쳐야 매 파일 작성 직후 `import`가 즉시 성공합니다.\n- **어떻게 검증하는가 (Verify)**: 각 단계를 칠 때마다 `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error -c \"import <모듈>\"`로 경고·순환 임포트 0건을 확인하고, 해당 계층의 `tests/test_unit_*.py`를 무캐시 실행합니다.\n- **적용 경계 (Limit)**: 파이썬 표준 라이브러리만 사용(`pip` 의존성 0개, Python 3.9–3.15+ 호환)합니다. `kray/proto/` 30종 해부기는 오프라인 전용이며, 라이브 커널 이벤트는 64바이트 `KrayEvent` 메타데이터만 전달받습니다.\n\n---\n\n## 2. `kray/` 83개 `.py` + `bin/kray` (총 84개 파일) 9단계 위상 따라치기 순서\n\n> **Python 3 PEP 420 네임스페이스 패키지 주의**: 아래 각 단계(`Stage 0, 1, 2, 3A~3D, 4, 5, 7`)에서는 하위 모듈을 먼저 작성하고 패키지 `__init__.py`를 해당 단계 말미(또는 `kray/cli/__init__.py`의 경우 Stage 6)에 작성합니다. 따라치는 동안 빈 `__init__.py`나 상위 모듈을 미리 임포트하는 `__init__.py`를 앞당겨 만들지 말고 Python 3 PEP 420 암묵적 네임스페이스 패키지 해석에 맡기면 매 파일 작성 직후 `import`가 즉시 통과합니다.\n\n| 단계 | 디렉터리 · 파일 순서 (왼쪽 → 오른쪽) | 역할과 핵심 개념 | 완료 확인 명령 (무캐시, 선행 테스트 파일 불필요) |\n| :-: | :--- | :--- | :--- |\n| **Stage 0** | `kray/__init__.py` → `kray/abi/constants.py` → `events.py` → `metadata_decoder.py` → `abi/__init__.py` → `kray/catalog_100.py` → `kray/_pep517.py` | **순수 도메인 ABI**: 16B `KrayRuntimeCfg` · 64B `KrayEvent` (`ctypes.LittleEndianStructure`, 자연 정렬, Python 3.15 경고 0건), 프로토콜·계층 상수, 100개 시나리오 정적 데이터 | `python3 -B -W error -c \"import kray.abi, kray.catalog_100\"` |\n| **Stage 1** | `kray/transport/`: `cache_store.py`, `process_runner.py`, `safe_regex.py` → `cli_policy.py` → `ssh_transport.py` → `__init__.py` | **안전 입출력 어댑터**: `O_NOFOLLOW` 원자 캐시, `ManagedSubprocess`, AST 예산 기반 ReDoS 방어 정규식(`importlib` 3.9–3.15 호환), `NO_COLOR`/`SIGPIPE`, SSH ControlMaster 인자 검증 | `python3 -B -W error -c \"import kray.transport\"` |\n| **Stage 2** | `kray/cli/daemon_locator.py`, `kray/cli/trace_args.py` → `kray/cli/completion.py`, `kray/cli/kray_help.py`, `kray/help_docs.py`, `kray/cli/doctor.py` | **초기 CLI 리프**: `runtime`·`host_ops`보다 먼저 쳐야 하는 데몬 탐색기·플래그 검증기·자동완성·도움말·`doctor` 사전 진단 *(Stage 6에서 PEP 562 지연 `__getattr__`로 `kray/cli/__init__.py` 작성)* | `python3 -B -W error -c \"import kray.cli.daemon_locator, kray.cli.trace_args, kray.cli.doctor\"` |\n| **Stage 3A** | `kray/correlator/`: `request_correlator.py` → `sim_correlator.py` → `__init__.py` | **요청 상관기**: 64바이트 이벤트 스트림을 `req_id`별로 묶고 TTL 만료·드롭 수를 집계 | `python3 -B -W error -c \"import kray.correlator\"` |\n| **Stage 3B** | `kray/proto/`: `models.py`, `sample_factories.py` → `dissectors_l2_l4.py`, `dissectors_l7_data.py`, `dissectors_l7_storage.py`, `dissectors_l7_web.py` → `catalog.py` → `detector.py`, `sample_builder.py` → `formatter.py` → `__init__.py` | **오프라인 30종 프로토콜 해부기**: 매직 바이트 판별, 자격 증명 마스킹, RFC 22종 핵심 + 8종 확장 프레임 해부 | `python3 -B -W error -c \"import kray.proto; assert len(kray.proto.REGISTRY.all_specs()) == 30\"` |\n| **Stage 3C** | `kray/symbolicator/`: `proc_maps.py`, `toolchain.py` → `source_extractor.py`, `elf_parser.py` → `disassembler.py` → `symbolicator.py` → `__init__.py` | **심볼 해석기**: `/proc/<pid>/maps` PIE/ASLR 역매핑, `.symtab`/`.dynsym` 오프셋 계산, 소스 스니펫 추출 | `python3 -B -W error -c \"import kray.symbolicator\"` |\n| **Stage 3D** | `kray/sla/`: `c_templates.py`, `openloop_stats.py` → `kernel_introspect.py`, `scorecard_renderer.py` → `harness_runner.py` → `bpf_introspect.py`, `pillars.py` → `runner.py` → `__init__.py` | **SLA 벤치마크 하네스**: 임베디드 C 서버/오픈 루프 생성기, `bpftool -j` 조회, `RFC 5481` PDV · `RFC 3393` IPDV, `MEASURED (Overhead Warning)` 판정 | `python3 -B -W error -c \"import kray.sla\"` |\n| **Stage 4** | `kray/render/`: `dashboard_html.py`, `text_exporters.py` → `graphviz_renderer.py` → `__init__.py` | **시각화·출력기**: 이스케이프 강제 HTML 대시보드, 7계층 텍스트 매트릭스, DOT/SVG 그래프 생성 | `python3 -B -W error -c \"import kray.render\"` |\n| **Stage 5** | `kray/runtime/`: `comparison.py`, `port_discovery.py`, `bpf_map_ops.py`, `c_harness_bridge.py` → `capture_parser.py`, `sim_capture.py`, `layer_metrics.py` → `diagnostics_layers.py` → `diagnostics_builder.py`, `linux_daemon_runner.py` → `remote_vm_capture.py` → `live_capture.py` → `pipeline.py` → `__init__.py` | **실행 파이프라인**: 라이브 데몬 캡처, 원격 SSH 캡처, C 시뮬레이터 브리지, 계층별 지연 집계 및 진단 JSON 빌더 | `python3 -B -W error -c \"import kray.runtime\"` |\n| **Stage 6** | `kray/cli/remote_trace_ops.py`, `remote_verify_ops.py` → `kray/cli/__init__.py` → `kray/remote_target.py` | **원격 게스트 실행기**: 원격 리눅스 호스트 내부에서 5대 클레임·100개 시나리오 배치·데모 트레이스 수행 | `python3 -B -W error -c \"import kray.remote_target\"` |\n| **Stage 7** | `kray/gateway/`: `state_store.py` → `mcp_server.py`, `tui.py` → `rest_server.py` → `__init__.py` | **게이트웨이·대화형 화면**: 루프백 전용 CSRF/Bearer 가드 REST 서버, MCP 서버, 터미널 UI | `python3 -B -W error -c \"import kray.gateway\"` |\n| **Stage 8** | `kray/cli/agent_cli.py` → `kray/host_ops.py` → `kray/cli/kray_trace.py`, `kray/verify_scenarios.py` → `kray/cli/krayctl_main.py` → `kray/cli/kray_main.py` → `kray/__main__.py` → `bin/kray` | **최상위 진입점**: 모든 서브커맨드 통합 라우팅, `EX_USAGE(64)` 프로덕션 가드레일, `bin/kray` 실행 래퍼 | `python3 -B bin/kray --version && python3 -B bin/kray --help` |\n\n---\n\n## 3. 패키징·스크립트(`scripts/` 8개) 및 테스트 스위트(`tests/` 14개) 따라치기 (Stage 9)\n\n제어 평면을 다 치고 나면 패키징 설정([`pyproject.toml`](../../pyproject.toml), [`Makefile`](../../Makefile), [`Dockerfile`](../../Dockerfile)), 배포·검증 스크립트 **8개**(`scripts/*.py`) 및 원전 동기화 스크립트([`ref/sync_ref.py`](../../ref/sync_ref.py)), 테스트 파일 **14개**(`tests/*.py`)를 다음 순서로 따라칩니다(84개 `kray/` 모듈과 159개 전체 소스·빌드·테스트·웹·녹화 파일의 개별 역할·선행 의존·확인 명령은 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md) 참조).\n\n1. **릴리스 패키징 & `glibc` ELF 게이트 (`scripts/` 2개 + 인프라)**: [`pyproject.toml`](../../pyproject.toml) → [`scripts/package_release.py`](../../scripts/package_release.py) → [`scripts/verify_release_gate.py`](../../scripts/verify_release_gate.py) → [`install.sh`](../../install.sh) → [`.github/workflows/release.yml`](../../.github/workflows/release.yml).\n2. **정적 쇼케이스 웹 자산 · VHS 녹화 · 빌더 (`scripts/` 4개 + 웹 + `tapes/` + `ref/sync_ref.py`)**: [`docs/index.html`](../../docs/index.html) / [`docs/styles.css`](../../docs/styles.css) / [`docs/app.js`](../../docs/app.js) → `tapes/_common.tape` → `tapes/01..08*.tape` → [`scripts/showcase_scenarios.py`](../../scripts/showcase_scenarios.py) → [`scripts/site_data.py`](../../scripts/site_data.py) → [`scripts/build_site.py`](../../scripts/build_site.py) → [`scripts/export_prompts_archive.py`](../../scripts/export_prompts_archive.py) → [`ref/sync_ref.py`](../../ref/sync_ref.py).\n3. **실사용 E2E 게이트 및 플레이그라운드 (`scripts/` 2개 + `playground/` 5개)**: [`scripts/showcase_workload.py`](../../scripts/showcase_workload.py) → [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py) → [`playground/catalog_1000.py`](../../playground/catalog_1000.py) → [`playground/runner.py`](../../playground/runner.py) → [`playground/web_ui.py`](../../playground/web_ui.py) → [`playground/play.py`](../../playground/play.py) → [`playground/__init__.py`](../../playground/__init__.py) *(반드시 아래 `tests/`보다 먼저 작성해야 `test_round5_security_regressions.py`와 `test_cli_installable.py` 임포트가 통과합니다)*.\n4. **테스트 스위트 14개 (`tests/*.py` AST 위상 순서)**:\n   - **호환 헬퍼**: [`tests/_agent_compat.py`](../../tests/_agent_compat.py)\n   - **단위 테스트 (3개)**: [`tests/test_unit_abi_proto_symbolicator.py`](../../tests/test_unit_abi_proto_symbolicator.py) → [`tests/test_unit_runtime_gateway_correlator.py`](../../tests/test_unit_runtime_gateway_correlator.py) → [`tests/test_unit_transport_and_sla.py`](../../tests/test_unit_transport_and_sla.py)\n   - **보안·설치·쇼케이스 (3개)**: [`tests/test_round5_security_regressions.py`](../../tests/test_round5_security_regressions.py) → [`tests/test_cli_installable.py`](../../tests/test_cli_installable.py) → [`tests/test_showcase_site.py`](../../tests/test_showcase_site.py)\n   - **소켓·통합·로컬 실패 조건·속성·품질 적합도 (5개)**: [`tests/test_live_packets.py`](../../tests/test_live_packets.py) → [`tests/test_verification_suite.py`](../../tests/test_verification_suite.py) *(내부 `TEST-12`에서 `test_live_packets` 임포트; 단독 실행 `python3 -B tests/test_verification_suite.py`)* → [`tests/test_failure_conditions.py`](../../tests/test_failure_conditions.py) *(내부에서 `test_verification_suite` 임포트)* → [`tests/test_property_and_regression.py`](../../tests/test_property_and_regression.py) → [`tests/test_advanced_quality.py`](../../tests/test_advanced_quality.py)\n   - **CLI·원격 VM 시나리오 (2개)**: [`tests/test_cli_standards.py`](../../tests/test_cli_standards.py) → [`tests/test_all_command_scenarios.py`](../../tests/test_all_command_scenarios.py)\n5. **전체 무캐시 검증 게이트 실행**:\n\n```bash\n# 캐시 제거 후 린트 + C 시뮬레이터 + 오프라인 전수 테스트 + 정적 쇼케이스 엄격 검증\nfind . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true\nruff check --no-cache kray scripts playground tests\nmake clean && make sim-lib mock-binaries\nmake test-offline\nmake test-standalone\nPYTHONDONTWRITEBYTECODE=1 python3 -B scripts/build_site.py --check --strict --json\n```\n\n---\n\n## 4. 전체 파일 체크리스트 및 40회 검증 원장\n\n저장소의 모든 소스 파일 목록(줄 수·선행 파일·역할·확인 명령)은 [`references/05_full_follow_along_blueprint.md`](../../references/05_full_follow_along_blueprint.md)에서 1:1 체크리스트로 확인할 수 있으며, 본 저장소의 과대포장 제거·`glibc` 전환·결함 수정의 모든 40회 무맥락·무캐시 감사 내역은 [`references/audit_rounds/40_rounds_audit_log.md`](../../references/audit_rounds/40_rounds_audit_log.md)에 기록되어 있습니다."
    }
  ],
  "reference_pillars": [
    {
      "id": "specifications",
      "badge": "Pillar 1 · 규격 · 아키텍처 결정 기록",
      "title": "프로토콜 RFC · 텔레메트리 계약 · Always-On 및 M:N 보류 결정 기록",
      "path": "docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md",
      "summary": "64바이트 바이너리 ABI, W3C Trace Context, IANA 포트 매트릭스, ADR-01 Always-On 구현 완료 및 ADR-02 M:N 다중화 보류 경계.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md"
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
      "title": "실커널 BPF CPU% · 잠금 메모리 · Open-Loop Zero-Drop 서비스 수준 협약 성적표",
      "path": "docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md",
      "summary": "1,000 RPS 정격 2.485% BPF CPU(7L mock_server 0.511%), 24맵+.kconfig 23.08 MiB memlock, kretprobe nmissed=0, 53훅 ABABAB 서비스 지연 p99.9 +10.61% 재실측 보고서.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md"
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
