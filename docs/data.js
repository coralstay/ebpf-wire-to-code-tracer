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
      "바닐라 Linux 5.8~6.10 (rx_sk 백포트 부재로 적재 불가)",
      "macOS 로컬 커널 직접 적재 (원격 SSH 제어와 오프라인 해부만 지원)"
    ],
    "bpf_cpu_1000rps_pct": 2.209,
    "memlock_mib": 21.21,
    "memlock_baseline_maps": 18,
    "kretprobe_nmissed": 0,
    "always_on_suppression_pct": 95.49,
    "ringbuf_default_mib": 4,
    "non_mock_e2e_gates": "6/6 PASS"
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
      "summary": "macOS 제어 단말에서 원격 Rocky Linux 9.8 가상 머신(ebpf-wire-to-code-tracer)의 커널 BTF, BPF JIT 컴파일러, tracefs, 권한 및 정적 데몬 준비 상태를 1회 명령으로 점검합니다.",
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
      "summary": "모의 서버 없이 실제 Node.js 순차 HTTP/1.1 Keep-Alive 분할 쓰기 서버(정상 /fast + 35ms /slow)를 추적해 SKB Drops 0건, L7 App Processing Gap 정확 귀속, 7계층 log2 히스토그램 억제(정상 100% · 5건 실증 91.5%)를 실증합니다. (동시 M:N 인터리빙은 미지원)",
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
      "summary": "자바 에이전트(-javaagent)나 코드 수정 없이 실제 OpenJDK 25.0.5 HttpServer(1:1 OS 플랫폼 스레드 풀 4개, 35ms /slow)를 커널에서 직접 추적해 SKB Drops 0건과 L7 App Processing Gap · 7계층 히스토그램(5건 실증 84.4%)을 실측합니다. (Java 21+ Virtual Thread · WebFlux/Netty M:N은 미지원)",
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
      "summary": "결정론적 mock_server · test_progs · 오프라인 프로토콜로 구성된 100대 랩 중 Always-On 랩(#59)을 실시간 검증하고, 100/100 전수 실행 증빙 JSON(계층별 분류 포함)을 확인합니다.",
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
      "limit": "skb:kfree_skb rx_sk 필드가 있는 업스트림 Linux 6.11+ 또는 RHEL/Rocky 9(5.14 백포트) 필요; 라이브 kray-daemon은 80/8080 포트만 휴리스틱 HTTP 표기",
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
      "limit": "HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리는 보류(현행 1-sock:1-req 매핑 및 sock_req_map 5초 TTL 적용)",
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
      "metrics": "정상 고속 요청 100% 억제(0 B; 통제 250+5 95.49% · 5건 실증 84.4~91.5%), 임계치 초과·DROP·RETRANS·RST 시 7슬롯 인과 역추적 방출",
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
      "title": "[이론 01] 왜 유령 지연이 생기는가: Extended Berkeley Packet Filter (eBPF) 핵심 원리와 kray 설계 경계",
      "summary": "학습 단계: Stage 1 · 이론 (1/3장 · 전체 1/9장) — 왜 커널 내부 계측이 필요한지, Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)가 어떻게 커널 안에서 안전하게 동작하는지, kray v2.0.4이 어디까지 구현했고 어디서 선을 그었는지(M:N 사용자 공간 다중화 아직 미지원 · 보류 포함)를 정리합니다.",
      "headings": [
        "1. 문제의 출발점 (Why): 애플리케이션 시계는 왜 패킷보다 늦게 켜지는가?",
        "2. Extended Berkeley Packet Filter (eBPF) 핵심 원리 7선",
        "3. 정직한 구현 경계 (v2.0.4): 지금 되는 것 vs 아직 미지원 · 보류 경계",
        "4. 앞으로 할 일 (향후 과제)",
        "5. 이 학습 커리큘럼의 3단계 구성 (이론 → 사용하기 → 제작하기)"
      ],
      "path": "docs/learning/01_theory_ebpf_and_phantom_latency.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/01_theory_ebpf_and_phantom_latency.md",
      "markdown": "# [이론 01] 왜 유령 지연이 생기는가: Extended Berkeley Packet Filter (eBPF) 핵심 원리와 kray 설계 경계\n\n> **학습 단계**: **Stage 1 · 이론 (1/3장 · 전체 1/9장)** — 왜 커널 내부 계측이 필요한지, Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF)가 어떻게 커널 안에서 안전하게 동작하는지, `kray v2.0.4`이 어디까지 구현했고 어디서 선을 그었는지(**`M:N` 사용자 공간 다중화 아직 미지원 · 보류** 포함)를 정리합니다.\n>\n> **정본 코드 기준**: `v2.0.4` (`GPL-2.0-only`) · 커널 `6`개 모듈 `54`개 프로그램 · `24`개 커널 맵 · `22`종 핵심(`30`종 카탈로그) 오프라인 프로토콜 해부기 · `100`대 검증 랩 · `6`단계 비모의(Non-Mock) 실사용 종단 간 (End-to-End) 게이트.\n> **다음 장**: [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md)\n\n---\n\n## 1. 문제의 출발점 (Why): 애플리케이션 시계는 왜 패킷보다 늦게 켜지는가?\n\nJava Netty, Go `netpoll`, Node.js `libuv`, Python `asyncio`, Rust Tokio와 상용 애플리케이션 성능 모니터링 (Application Performance Monitoring, APM) 도구는 사용자 코드 내부 함수의 실행 시간은 잘 측정합니다. 하지만 **애플리케이션의 시계는 패킷이 네트워크 인터페이스 카드 (Network Interface Card, NIC)에 도착한 순간 켜지지 않고, 스레드가 `read()`·`recvmsg()` 시스템 호출로 커널 소켓 수신 버퍼에서 바이트를 꺼낸 뒤에야 켜집니다.** *(참고: 위 런타임 목록은 커널 사각지대의 보편적 원리를 설명하는 예시이며, 현행 `kray v2.0.4`의 정격 지원은 1:1 운영체제 스레드 및 순차 HTTP/1.1 요청까지입니다. `M:N` 다중화 런타임의 동시 인터리빙 추적은 아직 미지원·보류 상태입니다.)*\n\n그 결과 실무에서 자주 겪는 **대표 예시 상황(*“클라이언트는 100ms가 걸렸는데 서버 로그는 2ms만 찍히는”*)** 처럼, 서버 코드 바깥 커널 구간에서 숨어 버리는 **유령 지연(Phantom Latency)** 이 4가지 물리 사각지대에서 발생합니다 *(여기서 `100ms` 대 `2ms`는 특정 1회 측정값이 아니라 클라이언트 체감 시간과 서버 로그 시간의 괴리를 설명하는 대표 예시입니다)*.\n\n| 사각지대 | 애플리케이션 로그·성능 모니터링의 시야 | 리눅스 커널 내부에서 `kray`가 실측하는 물리 사건 |\n| :--- | :--- | :--- |\n| **1. 수신 사각지대 (Ingress)** | `epoll_pwait()`가 깨어나 `read()`를 부른 시점부터 기록 | 패킷은 이미 수십 ms 전 네트워크 인터페이스 카드([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136))와 전송 제어 프로토콜 (Transmission Control Protocol, TCP) 스택([`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L20))에 도착했으나, 가비지 컬렉션 멈춤·이벤트 루프 포화로 소켓 수신 버퍼(`sk_rcvbuf`)에 방치됨 |\n| **2. 스레드 전달·스케줄러 대기** | 워커 풀에 작업을 넘기면 곧장 실행되는 것처럼 보임 | Fast Userspace Mutex (`futex`) 락 대기([`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L16)), 64슬롯 스레드 핸드오프, 중앙처리장치 실행 대기열(`sched_waking` ➔ `sched_switch`) 대기와 코어 이주가 누적됨 |\n| **3. 실행 중 비실행 착시 (Off-CPU)** | 함수 벽시계 시간이 30ms여서 연산 로직이 느리다고 오판 | 실제 연산(`On-CPU`)은 1ms이고 나머지 29ms는 페이지 폴트([`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L298)), 블록 입출력([`block_rq_complete`](../../progs/tracer_l5_syscall.bpf.c#L852)), 또는 스케줄러 선점(`acc_off_cpu_ns`)으로 소모됨 |\n| **4. 송신 완료 착각 (Egress)** | `send()`/`write()`가 0.1ms에 반환되면 전송 완료로 오인 | 커널 송신 버퍼([`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390))로 복사만 끝났을 뿐, 실제 패킷은 커널 내부에서 드롭([`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L666))되거나 재전송([`tcp_retransmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L394))되고 있음 |\n\n---\n\n## 2. Extended Berkeley Packet Filter (eBPF) 핵심 원리 7선\n\n| # | 핵심 원리 | 왜 필요한가 / 어떻게 동작하는가 | `kray` 실제 코드 근거 |\n| :-: | :--- | :--- | :--- |\n| **1** | **커널 공간 안전 실행** | 커널 모듈(`.ko`)과 달리 커널 패닉 위험 없이 검증된 바이트코드를 커널 이벤트 지점에 실시간 부착·탈착합니다. | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) |\n| **2** | **정적 검증기 (Verifier) & 실시간 기계어 컴파일러 (Just-In-Time Compiler, JIT)** | 적재 전 모든 분기 경로·패킷 경계·`512`바이트(빌드 강제 `320`바이트) 스택 상한을 정적 검증한 뒤 `x86_64`/`aarch64` 네이티브 기계어로 번역합니다. | [`zero_ctx_map`](../../progs/kray_maps.h#L23), [`kray/cli/doctor.py`](../../kray/cli/doctor.py) |\n| **3** | **BPF Type Format (BTF) & Compile Once - Run Everywhere (CO-RE)** | 커널 `/sys/kernel/btf/vmlinux` 구조체 메타데이터를 읽어 커널 버전(`5.14` 백포트 vs 업스트림 `6.11+`)마다 다른 필드 오프셋을 로드 시점에 자동 재배치합니다. | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) |\n| **4** | **4종 커널 맵 (`24`개)** | 최근 최소 사용 자동 퇴거 해시 (`Least Recently Used Hash, LRU_HASH`, 12개), 코어별 배열 (`PERCPU_ARRAY`, 7개 · 무잠금 집계 및 스택 회피), 고정 배열 (`ARRAY`, 4개 · 설정·통계), 순서 보존 링버퍼 (`RINGBUF`, 1개 · 기본 `4 MiB`)로 역할을 나눕니다. | [`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L47) |\n| **5** | **4대 커널·유저 훅 계열 (`6`종 `SEC` 유형)** | 드라이버 고속 수신 (`eXpress Data Path, XDP`, `-i` 지정 시), 정적 안정 지점 (`Tracepoint`), 임의 커널 함수 (`Kprobe`/`Kretprobe`), 사용자 공간 네이티브 함수 (`Uprobe`/`Uretprobe`)를 계층별로 선택합니다. | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) ~ [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) |\n| **6** | **단일 `req_id` 상관 & 상시 관측 (Always-On) 집계** | 수신 시 채번한 64비트 `req_id`를 전 계층으로 전파하되, 임계치 미만의 정상 고속 요청은 커널 내 `7×32` `log2` 히스토그램에만 누적(**정상 요청 100% · 링버퍼 `0 B`**; 혼합 트래픽 통제 `250+5` 실험 `95.49%`, 소규모 5건 실증 `84.4%–91.5%`)하고 꼬리 이상치만 역추적 방출합니다. | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) |\n| **7** | **이원화 경량 배포 (Dual-Plane)** | 대상 리눅스 서버에 컴파일러 없이 실행되는 `musl -static` 정적 C 데몬(`kray-daemon`, `~1.9 MiB`, 공유 라이브러리 `0`개)과 외부 의존성 `0`개 `Python 3.9+` 제어 평면(`kray`)을 분리합니다. | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c), [`bin/kray`](../../bin/kray) |\n\n---\n\n## 3. 정직한 구현 경계 (`v2.0.4`): 지금 되는 것 vs 아직 미지원 · 보류 경계\n\n| 구분 | 항목 | 상태 (`v2.0.4`) | 근거 문서 |\n| :--- | :--- | :---: | :--- |\n| **실제 구현 (실커널 검증 완료)** | L2~L7 단일 `req_id` 추적 (`54`개 프로그램 · `24`개 맵), Always-On `7×32` 히스토그램, Tail Exemplar 역추적, HTTP/1.1 Keep-Alive 분할 쓰기, `SKB_DROP_REASON_QUEUE_PURGE` 필터, `L7 App Processing Gap` 분리, `AArch64` `.eh_frame` 안전 Uprobe | **구현 · 검증 완료** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) |\n| **실커널 검증 대상 런타임 (비모의 6단계 · 1:1/순차)** | **Node.js `v24`** 순차 HTTP/1.1 Keep-Alive 분할 쓰기, **자바 가상 머신 (Java Virtual Machine, `OpenJDK 25.0.5 LTS`)** 1:1 `HttpServer` 스레드 풀, **Python 3** 순차 `http.server` + `kray agent --mode live`, **즉석 컴파일 네이티브 C** L7 Uprobe `On-CPU`/`Off-CPU` 분리 | **비모의 6/6 통과** | [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py) |\n| **오프라인 기능** | `kray proto`: `22`종 핵심(`30`종 카탈로그) 통신 프로토콜(HTTP/1.1, HTTP/2+gRPC, TLS 1.3, DNS, Redis 등) 와이어 바이트 해부 (macOS/Linux 공통) | **구현 · 22/22 통과** | [`kray/proto/catalog.py`](../../kray/proto/catalog.py) |\n| **아직 미지원 · 명시적 보류 (Deferred)** | **`M:N` 사용자 공간 다중화 및 코루틴 문맥 추적** — Go `goroutine (runtime.g)`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙 요청, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴의 동일 운영체제 스레드(`TID`) 내 전환 귀속 및 **HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리** | **아직 미지원 · 보류 (`ADR-02 Proposed`)** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [ADR-02 제안서](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |\n| **환경·커널·측정 경계 (`Limit` · 미검증)** | **Ubuntu (로컬 가상 머신 미보유 · 본 실험에서 미검증)**, `skb:kfree_skb rx_sk` 백포트 없는 바닐라 Linux `5.8~6.10` 커널, 비특권 컨테이너 내부 단독 적재, `macOS` 로컬 커널 적재 불가, L7 Uprobe 네이티브 ELF 전용(`10,000`/s 속도 제한), `sock_req_map` `5초` TTL, 라이브 `80`/`8080` 포트 휴리스틱 `HTTP` 표기 | **미검증 / 의도적 경계** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) |\n\n---\n\n## 4. 앞으로 할 일 (향후 과제)\n\n현행 `v2.0.4` 마감 이후 후속 단계로 남겨 둔 4가지 과제입니다.\n\n1. **실운영 타겟 연동 (`DRAFT-4`, 미착수)**: 외부 멀티티어 서비스(`react-next-spring-postgresql-terraform-aws`: Spring Boot · PostgreSQL 18 · Rocky Linux 가상 머신/`k3s`)에 타겟 소스 수정 없이 비침습 부착하고, 커널 드롭·재전송률(`R_net`) · 커널 지연 꼬리 초과율(`R_tail`) · 병목·장애 판정 빈도(`R_verdict`) 3대 지표와 `L2~L7` 분위수를 단일 `JSON` 스냅샷으로 집계합니다([`backlog/drafts/`](../../backlog/drafts/)).\n2. **`M:N` 사용자 공간 다중화 (`ADR-02 Proposed` 및 범위 외 장기 보류)**: 1차 대상(`ADR-02 Proposed`)인 Java 21+ `Virtual Thread (가상 스레드)`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴에서 1단계 `L2–L5` 소켓 경로 교차 오염을 차단하고(`MULTIPLEXED_TID` 분리) 2단계 `OTEP 4947` 코루틴 귀속을 검토합니다([`05_adr_phase1_mn_multiplex_and_tail_stack.md`](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md)). `Go goroutine (runtime.g)`와 `Rust Tokio`는 `ADR-02` 1차 대상에서 제외된 별도 장기 보류 항목입니다.\n3. **단일 소켓 다중 스트림 및 라이브 `TLS` (보류)**: `HTTP/2` · `gRPC` 단일 TCP 소켓 다중 스트림 분리(`1 소켓 = 1 req_id` 제약 해제, [`04_adr_track_c_always_on_roadmap_and_boundaries.md`](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md))와 라이브 커널 `Transport Layer Security (TLS)` 평문 경계 연계([`01_protocol_rfcs_and_framing.md`](../specifications/01_protocol_rfcs_and_framing.md))를 검토합니다.\n4. **추가 커널·배포판 교차 검증 및 장기 요청 정책 (미착수 · `ADR-02 Step 0`)**: `Ubuntu` (`Linux 6.11+` 업스트림 `skb:kfree_skb rx_sk` 포함 커널 및 멀티 커널 `CO-RE` 이식성 `Step 0`) 실가상 머신에서 `verify_real_usage_e2e.py`와 `verify all-100 --live`를 교차 실측하고, `sock_req_map` `5초 -> 60초` TTL 확장 정책을 검토합니다([`05_adr_phase1_mn_multiplex_and_tail_stack.md`](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md)).\n\n---\n\n## 5. 이 학습 커리큘럼의 3단계 구성 (이론 → 사용하기 → 제작하기)\n\n1. **Stage 1 · 이론 (`01`~`03`장)**: 유령 지연과 eBPF 원리 → L2~L7 문맥 인계와 64바이트 규격 → Always-On 히스토그램·ARM64 하드닝·8대 포스트모템.\n2. **Stage 2 · 사용하기 (`04`~`06`장)**: 환경 구성·`doctor`·오프라인 해부 → **4대 실제 런타임(Node.js · 자바 가상 머신 `OpenJDK 25` · 네이티브 C · Python)** 비모의 추적 실습 → `100`대 랩·`7`계층 C 셀프테스트·`6`단계 종단 간 자동 검증·서비스 수준 협약 벤치마크.\n3. **Stage 3 · 제작하기 (`07`~`09`장)**: 커널 `.bpf.c` 프로브와 맵 직접 작성·검증 → 정적 C 데몬(`musl -static`)과 ARM64 안전 Uprobe 제작 → 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축.\n\n이제 [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md)으로 넘어가 패킷이 들어와 나갈 때까지 단일 `req_id`가 커널 내부를 어떻게 통과하는지 코드와 1:1로 확인합니다."
    },
    {
      "id": "02_theory_l2_to_l7_and_64b_abi",
      "order": 2,
      "part": "theory",
      "part_label": "Stage 1 · 이론",
      "title": "[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본",
      "summary": "학습 단계: Stage 1 · 이론 (2/3장 · 전체 2/9장) — 패킷 1개가 네트워크 인터페이스 카드 수신(L2)부터 커널 스택(L3~L6), 사용자 함수(L7), 송신 완료(Egress)까지 흐를 때 kray의 54개 커널 BPF 프로그램과 24개 맵이 단일 req_id를 유지하는 물리 메커니즘과 64바이트 바이너리 규격을 정본 코드와 1:1 대조합니다.",
      "headings": [
        "1. 6개 커널 마이크로 모듈 (54개 프로그램 · 24개 맵) 전체 지도",
        "2. 패킷 입구부터 출구까지: 단일 req_id 6단계 인계 사슬과 3가지 예외",
        "3. 64바이트 고정 바이너리 인터페이스 정본 (struct kray_event_t)",
        "4. L5 소켓 체류 vs L7 앱 처리 구간 귀속 분리 원리"
      ],
      "path": "docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "markdown": "# [이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본\n\n> **학습 단계**: **Stage 1 · 이론 (2/3장 · 전체 2/9장)** — 패킷 1개가 네트워크 인터페이스 카드 수신(`L2`)부터 커널 스택(`L3~L6`), 사용자 함수(`L7`), 송신 완료(`Egress`)까지 흐를 때 `kray`의 `54`개 커널 BPF 프로그램과 `24`개 맵이 단일 `req_id`를 유지하는 물리 메커니즘과 64바이트 바이너리 규격을 정본 코드와 1:1 대조합니다.\n>\n> **이전 장**: [[이론 01] 왜 유령 지연이 생기는가: Extended Berkeley Packet Filter (eBPF) 핵심 원리와 kray 설계 경계](01_theory_ebpf_and_phantom_latency.md) · **다음 장**: [[이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템](03_theory_always_on_arm64_and_postmortems.md)\n\n---\n\n## 1. 6개 커널 마이크로 모듈 (`54`개 프로그램 · `24`개 맵) 전체 지도\n\n| 계층 | 커널 소스 모듈 | 프로그램 수 | 핵심 훅 (`SEC` / `TRACEPOINT_PROBE`) | 핵심 상관 맵 |\n| :--- | :--- | :---: | :--- | :--- |\n| **`L2` 데이터링크** | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | `4` | `xdp`, `tp/net/netif_receive_skb`, `tp/net/net_dev_queue`, `tp/net/net_dev_xmit` | `ingress_flow_map`, `skb_egress_map` |\n| **`L3` 네트워크** | [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | `6` | `kprobe/ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | `ingress_flow_map`, `ipv6_addr_map`, `skb_egress_map` |\n| **`L4` 전송 계층** | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | `14` | `tcp_v4_rcv`, `tcp_v6_rcv`, `__tcp_transmit_skb`, `udp_*`, `unix_stream_*`, `tp/sock/inet_sock_set_state`, `tp/tcp/tcp_retransmit_skb`, `tp/skb/kfree_skb` | `ingress_flow_map`, `egress_flow_map`, `sock_role_map` |\n| **`L4.5`·`L5` 소켓·시스콜** | [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | `21` | `tcp_recvmsg`/`tcp_sendmsg` 진입·복귀, `skb_copy_datagram_iovec`/`iter`, `handle_mm_fault`, `epoll_pwait`/`read`/`write`, `block_rq_insert`/`issue`/`complete` | `active_ctx_map`, `sock_req_map`, `inflight_bio_map` |\n| **`L6` 스케줄러·락** | [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | `6` | `sys_enter_futex`, `sys_exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` | `pending_handoff_map`, `zero_ring_map`, `active_ctx_map` |\n| **`L7` 유저 함수** | [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | `3` | `trace_uprobe_entry`, `trace_uprobe_ret_insn` (`AArch64`), `trace_uprobe_return` (`x86_64` 및 `AArch64` 경계 부재 시 폴백) | `active_ctx_map`, `uprobe_rate_limit_map` |\n\n---\n\n## 2. 패킷 입구부터 출구까지: 단일 `req_id` 6단계 인계 사슬과 3가지 예외\n\n소프트웨어 인터럽트 (Software Interrupt, SoftIRQ) 패킷 수신 문맥에서는 `bpf_get_current_pid_tgid()`가 대상 애플리케이션의 프로세스·스레드 식별자 (Process ID / Thread ID, PID/TID)를 가리키지 않으므로, 패킷이 커널 안을 통과하며 자료구조가 바뀔 때마다 **4-튜플 → 스레드(`tid`)·소켓(`sock *`) → 송신 패킷(`sk_buff *`)** 순으로 같은 64비트 번호표(`req_id`)를 넘깁니다([실행 문맥 경계 상세](../kernel_architecture/03_execution_context_boundaries.md)).\n\n```text\n[SoftIRQ 수신 문맥 — current PID/TID 신뢰 금지]\n  1) L2 xdp_ingress_filter (-i 지정 시) 또는 netif_receive_skb (기본 tracepoint-only)\n       └─▶ 출발지·목적지 IP:Port 4-튜플 flow_key_t로 ingress_flow_map[flow_key] = { req_id, xdp_ts } 생성\n  2) L3 ip_rcv / ipv6_rcv  ➔  L4 tcp_v4_rcv / tcp_v6_rcv\n       └─▶ ingress_flow_map[flow_key] 조회 -> L2->L3, L3->L4 지연 계산 및 tcp_rcv_ts 기록\n       └─▶ 패킷 드롭 시 kfree_skb가 reason(정상 종료 QUEUE_PURGE 제외)과 req_id를 귀속\n\n[프로세스 문맥 합류점 — 여기서부터 current PID/TID 유효, 서버 앱 로그 시계 시작]\n  3) L4.5/L5 consume_tcp_recvmsg_ingress (tcp_recvmsg)\n       └─▶ dwell_ns = now - tcp_rcv_ts 산출 (소켓 수신 버퍼 sk_rcvbuf 체류 시간)\n       └─▶ active_ctx_map[tid] 및 sock_req_map[(u64)sk]에 req_id 바인딩\n       └─▶ Keep-Alive 다음 요청 도착 시 이전 req_exemplar_map[old_rid] 정리\n\n[스레드 풀 전달 및 CPU 스케줄링 (1:1 OS 스레드 모델; M:N 다중화는 아직 미지원·보류)]\n  4) L6 sys_enter/exit_futex · sched_waking · sched_wakeup · sched_switch\n       └─▶ 64-슬롯 무잠금 선입선출 링(pending_handoff_map[tgid]) 및 sched_waking O(1) 직접 전파\n       └─▶ sched_waking은 8바이트 comm 접두사(\"kray-dae\"/\"tracer_d\")로 데몬 자기 깨움을 제외하고, 16바이트 same_comm으로 같은 프로세스 스레드 간 깨움만 연결\n\n[사용자 공간 실행 & 송신 인과 완결]\n  5) L7 Uprobe (-b -s 지정 시) 또는 L7 앱 처리 구간 (-b -s 미지정 시)\n       └─▶ Uprobe 지정(네이티브 ELF 전용): 16단계 Shadow Stack에서 wall_ns - delta_off_cpu_ns = 순수 On-CPU 분리\n       └─▶ Uprobe 미지정: kprobe__tcp_sendmsg 진입에서 recv->send 간격을 슬롯 8(L7 App Processing Gap)로 분리\n  6) Egress 동기 송신: kprobe/tcp_sendmsg -> __tcp_transmit_skb -> ip_output -> net_dev_queue -> net_dev_xmit -> kretprobe/tcp_sendmsg\n       └─▶ 물리 커널 인과 불변식: net_dev_xmit은 항상 kretprobe__tcp_sendmsg보다 먼저 발생\n       └─▶ skb_egress_map[(u64)skb]로 물리 네트워크 인터페이스 송신 완료까지 req_id 유지\n```\n\n> **단일 `req_id`가 끊기거나 예외로 처리되는 3가지 정직한 경계**:\n> 1. **연결 제어 패킷 (`SYN`/`FIN`/`ACK`, 페이로드 `0 B`)**: 응용 요청이 아니라 TCP 연결 생명주기이므로 `req_id = 0x0`으로 분리합니다.\n> 2. **`sock_req_map` 5초 보존 시간 (TTL)**: 수신 후 `tcp_sendmsg` 응답 시작까지 `5초`를 초과하는 초장기 대기는 `v2.0.4`에서 소켓-요청 매핑이 만료될 수 있습니다.\n> 3. **`M:N` 사용자 공간 다중화 (아직 미지원)**: 단일 `TID` 위에서 두 개 이상의 동시 요청이 겹치는 Go `goroutine`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux/Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴에서는 `active_ctx_map[tid]`가 덮어쓰여 교차 오염이 발생합니다.\n\n---\n\n## 3. 64바이트 고정 바이너리 인터페이스 정본 (`struct kray_event_t`)\n\n커널 BPF 링버퍼(`events`)에서 사용자 공간 데몬(`kray-daemon`)으로 전달되는 모든 이벤트는 [`struct kray_event_t`](../../progs/kray_abi.h#L172-L189) (`sizeof == 64`, C ↔ Python `ctypes` 1:1 패킹 일치) 단일 구조체를 사용합니다.\n\n| 바이트 오프셋 | 필드명 (`C` 타입) | 정본 의미 (`progs/kray_abi.h`) |\n| :---: | :--- | :--- |\n| `0..7` | `req_id` (`u64`) | L2~L7·Egress 전 구간을 관통하는 64비트 상관 요청 식별자 |\n| `8..15` | `ip` (`u64`) | L7 명령어 포인터(Instruction Pointer, IP) 또는 패킷 길이·드롭 사유(`skb_drop_reason`)·`futex`/CPU 패킹 메타데이터 |\n| `16..23` | `timestamp` (`u64`) | `bpf_ktime_get_ns()` 단조 나노초 타임스탬프 |\n| `24..31` | `duration_ns` (`u64`) | 계층 구간 지연, `sk_rcvbuf dwell_ns`, `runqlat`, 블록 입출력, 또는 함수 실행 시간(ns) |\n| `32..35` | `pid` (`u32`) | 프로세스 식별자 (`tgid`) |\n| `36..39` | `tid` (`u32`) | 커널 스레드 식별자 (`tid`) |\n| `40..43` | `parent_tid` (`u32`) | 핸드오프 시 깨워 준 원본 스레드 식별자 (`waker_tid`, 없으면 `0`) |\n| `44..47` | `src_ip` (`u32`) | 출발지 IPv4(네트워크 바이트 순서) 또는 32비트 배타적 논리합(XOR) 폴딩 IPv6 키([`fold_ipv6_addr32`](../../progs/kray_abi.h#L125) · `ipv6_addr_map` 역조회) |\n| `48..51` | `dst_ip` (`u32`) | 목적지 IPv4(네트워크 바이트 순서) 또는 32비트 XOR 폴딩 IPv6 키 |\n| `52..53` | `src_port` (`u16`) | 출발지 포트(호스트 바이트 순서) |\n| `54..55` | `dst_port` (`u16`) | 목적지 포트(호스트 바이트 순서) |\n| `56` | `layer_type` (`u8`) | `enum kray_layer_e` (`1` Ingress NIC, `2` Kernel Net, `3` User Entry, `4` User Func, `5` User Exit, `6` Egress NIC) |\n| `57` | `is_return` (`u8`) | `0`: 진입/단발 이벤트, `1`: 함수 복귀(`uprobe` ret / `uretprobe`) |\n| `58` | `call_depth` (`u8`) | `layer_type == 4`일 때 방출 이벤트 Uprobe 호출 깊이(`0..15`, `MAX_CALL_DEPTH=16`; 내부 `tid_ctx_t.call_depth`는 `u8` `0..255` 포화), 그 외 [`enum kray_osi_layer_e`](../../progs/kray_abi.h#L136-L144) 코드 (`2..8`) |\n| `59` | `flags` (`u8`) | [`enum kray_flags_e`](../../progs/kray_abi.h#L146-L160) 비트마스크 (`HANDOFF`, `RST`/`STRIPPED`, `RETRANS`, `SKB_DROP`, `SYN/ACK/PSH/FIN`) |\n| `60..63` | `drop_count` (`u32`) | 링버퍼 오버런 누적 드롭 카운터 스냅샷 |\n\n> **알려진 표현 한계**: [`fold_ipv6_addr32`](../../progs/kray_abi.h#L125)는 128비트 IPv6 주소를 4워드 XOR로 32비트 키에 접어 `ipv6_addr_map`에 저장하므로 대칭 워드 쌍에서 이론적 해시 충돌 가능성이 남아 있습니다([RHEL 9.8 상세 문서](../ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md)). 또한 `kray-daemon` 라이브 스트림은 커널에서 L7 페이로드 바이트를 복호화하지 않으므로 `80`/`8080` 포트만 휴리스틱 `HTTP`로 표기하며, 바이트 단위 RFC 판별은 오프라인 `kray proto` 해부기가 담당합니다.\n\n---\n\n## 4. L5 소켓 체류 vs L7 앱 처리 구간 귀속 분리 원리\n\nUprobe(`-b <bin> -s <sym>`, 네이티브 ELF 실행 파일·`.so` 전용 · 초당 `10,000`건 속도 제한)를 붙이지 않은 상태에서 1:1 운영체제 스레드 또는 순차 HTTP/1.1 모드의 Node.js · 자바 가상 머신 (`OpenJDK 25`) · Python 서버를 추적할 때, 두 시간 구간을 반드시 갈라내야 합니다:\n\n1. **`L5 (Socket sk_rcvbuf Dwell & Copy)`**: 패킷이 TCP 스택에 도착한 시각(`tcp_rcv_ts`)부터 앱 스레드가 `tcp_recvmsg`로 꺼낼 때까지 커널 버퍼에 방치된 시간 (`consume_tcp_recvmsg_ingress`).\n2. **`L7 (App Processing Gap: recv->send)`**: 앱이 요청을 꺼낸 뒤 비즈니스 로직·외부 대기·수면을 거쳐 `tcp_sendmsg`로 응답을 쓰기 시작할 때까지 걸린 시간 (`LAYER_USER_EXIT`, `is_return == 0`).\n\n[`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (슬롯 `8`), [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L492), Python 라이브 진단기([`kray/runtime/diagnostics_builder.py`](../../kray/runtime/diagnostics_builder.py)), 그리고 Always-On 히스토그램([`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41))의 `L7_APP` 슬롯(`6U`)은 이 둘을 일관되게 분리해 느린 애플리케이션 로직이 소켓 버퍼(`L5`) 병목으로 오인되지 않게 합니다.\n\n다음 [[이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템](03_theory_always_on_arm64_and_postmortems.md)에서는 정상 요청을 커널 안에서 억제하는 2단 엔진과 실사용에서 찾아낸 8대 결함의 근본 원인을 확인합니다."
    },
    {
      "id": "03_theory_always_on_arm64_and_postmortems",
      "order": 3,
      "part": "theory",
      "part_label": "Stage 1 · 이론",
      "title": "[이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템",
      "summary": "학습 단계: Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장) — 프로덕션 트래픽에서 관측자 효과 없이 전 계층 분포를 집계하는 2단 커널 엔진, 검증기와 ARM64 하드닝 규칙, 그리고 실제 런타임 추적 과정에서 적발·수정한 8대 결함 포스트모템을 정리합니다.",
      "headings": [
        "1. 상시 관측 (Always-On) 2단 커널 내 엔진 원리",
        "2. 검증기 (Verifier) · ARM64 (aarch64) 하드닝 · Control Group v2 (cgroup v2) 서비스 수준 협약 기준",
        "3. 실커널·실사용 테스트에서 적발해 수정한 8대 결함 포스트모템",
        "4. 대가 및 한계 (Trade-off & Limit)"
      ],
      "path": "docs/learning/03_theory_always_on_arm64_and_postmortems.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/03_theory_always_on_arm64_and_postmortems.md",
      "markdown": "# [이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템\n\n> **학습 단계**: **Stage 1 · 이론 (3/3장 · 이론 완결 · 전체 3/9장)** — 프로덕션 트래픽에서 관측자 효과 없이 전 계층 분포를 집계하는 2단 커널 엔진, 검증기와 ARM64 하드닝 규칙, 그리고 실제 런타임 추적 과정에서 적발·수정한 8대 결함 포스트모템을 정리합니다.\n>\n> **이전 장**: [[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 바이너리 인터페이스 정본](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[사용하기 04] 실행 환경 구성, 설치, 커널 진단 (kray doctor) 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md)\n\n---\n\n## 1. 상시 관측 (Always-On) 2단 커널 내 엔진 원리\n\n구현 소스: [`progs/kray_always_on.h`](../../progs/kray_always_on.h) · [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h).\n\n전수 스트리밍은 요청 1건당 `20~25`개의 `64`바이트 이벤트를 링버퍼로 올려 고부하에서 관측자 효과를 키우고, 사용자 공간 사후 필터링은 느린 요청의 빠른 앞선 홉(`L2 6µs`, `L4 22µs`)을 잘라내 인과를 끊습니다. `--always-on` 모드는 [`progs/kray_maps.h`](../../progs/kray_maps.h#L41-L46)의 6개 전용 맵으로 아래 2단계를 커널 내부에서 처리합니다.\n\n1. **Stage 1 — 7계층 × 32버킷 무잠금 `log2(µs)` 히스토그램**:\n   - [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41)와 [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h#L29-L35)가 이벤트를 7개 슬롯(`0: L2_DATALINK`, `1: L3_IP`, `2: L4_TRANSPORT`, `3: L4.5_SOCKET`, `4: L5_SYSCALL`, `5: L6_SCHED`, `6: L7_APP`)에 매핑합니다.\n   - [`kray_latency_bucket`](../../progs/kray_always_on.h#L30)이 지연을 32개 `log2(µs)` 버킷(`b[0] = <1µs`, `b[k] = [2^(k-1), 2^k)µs`)으로 변환해 `BPF_PERCPU_ARRAY`인 [`layer_hist_map`](../../progs/kray_maps.h#L43)에 락 없이 누적합니다.\n   - 임계치 미만의 정상 고속 요청은 여기서 즉시 반환해 **정상 요청 100% 억제 (`0`바이트 링버퍼 전송)** 를 달성합니다. 혼합 트래픽 전체 억제율은 고속·저속 요청 비율에 따라 결정됩니다(통제 `250 고속 + 5 스파이크` 실험 **`95.49%`**, 소규모 5건 실증 Node.js **`91.5%`** · 자바 가상 머신 `OpenJDK 25` **`84.4%`**).\n2. **Stage 2 — Tail Exemplar 7슬롯 스냅샷 인과 역추적 (Backfill)**:\n   - 정상 경로에서도 요청의 7개 계층 슬롯(`stage_ns[0..6]`, Uprobe 미지정 시 최대 6개 · Uprobe 지정 시 최대 7개)과 최초 인그레스 4-튜플 방향을 [`req_exemplar_map`](../../progs/kray_maps.h#L44)에 기록합니다.\n   - 임계치(`-m`, 기본 `10,000µs = 10ms`)를 넘거나, 지연이 `0ms`라도 `FLAG_SKB_DROP` / `FLAG_TCP_RETRANSMIT` / `FLAG_TCP_RST`가 발생한 순간 [`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L99)가 보관된 앞선 인그레스 홉을 인과 순서대로 한꺼번에 방출합니다.\n   - **Keep-Alive 분할 쓰기 보호**: 송신 이벤트는 인그레스 4-튜플과 `stage_mask`를 덮어쓰지 않으며, 미트리거 `req_exemplar_map[req_id]`는 다음 요청의 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13-L71)에서 안전하게 정리됩니다.\n   - 종료 시 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L645-L684)이 전 코어 버킷을 합산해 `p50` · `p95` · `p99` · `p999` · `max` 및 억제율을 출력합니다.\n\n---\n\n## 2. 검증기 (Verifier) · ARM64 (`aarch64`) 하드닝 · `Control Group v2 (cgroup v2)` 서비스 수준 협약 기준\n\n| 영역 | 물리적 위험 | `kray v2.0.4` 정본 해법 |\n| :--- | :--- | :--- |\n| **스택 한도 (`-Wframe-larger-than=320`)** | 512B BPF 스택 초과 시 검증기 적재 거부 | [`zero_ctx_map`](../../progs/kray_maps.h#L23), `zero_ring_map`, `zero_exemplar_map` (`BPF_PERCPU_ARRAY`) 템플릿으로 스택 회피 |\n| **패킷 경계 및 재귀 가드** | 범위 외 읽기 및 중첩 kprobe 무한 재귀 | `(void *)(hdr + 1) > data_end` 매 헤더 증명 + `kprobe_recursion_guard` (`>= 4` 조기 반환) |\n| **AArch64 약한 메모리 순서** | Load/Store 재배치로 링버퍼 소비 순서 역전 가능 | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L417)에 `__atomic_thread_fence(__ATOMIC_ACQUIRE)` (`dmb ishld`) 배치 |\n| **AArch64 C++ 예외 언와인딩 충돌** | 일반 `uretprobe`가 Link Register(`X30`)를 치환해 예외 시 `SIGABRT` 유발 | [`collect_elf_func_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L684)가 `.symtab`/`.dynsym`·`.eh_frame` 프레임 기술 항목 (Frame Description Entry, FDE) 경계를 구하고 [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)로 `RET`/`RETAA`/`RETAB` 오프셋을 스캔해 [`attach_optional_uprobes`](../../daemon/tracer_daemon.c#L672)가 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260)을 부착 |\n| **`kretprobe` 풀 고갈 (`nmissed`)** | Linux 5.14 기본 `maxactive=10`에서 64~128 소켓 누락 | [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159-L222) tracefs `r2048` 등록으로 `nmissed == 0` 달성 |\n| **다중 훅 읽기-복사-갱신 (`synchronize_rcu`) 탈착 지연** | 불필요한 훅까지 로드하면 Read-Copy-Update (RCU) 탈착이 8~14초로 증가 | 적재 전 [`apply_bpf_autoload_filters`](../../daemon/tracer_daemon.c#L499) 프루닝 (`-i`/`-b`/`-L`에 따라 불필요 훅 생략) |\n| **소형 컨테이너 메모리 부족 (Out of Memory, OOM · `cgroup v2`)** | 고정 `256 MiB` 링버퍼로 `MemoryMax=96M` 적재 실패 | 기본 `4 MiB`([`KRAY_RINGBUF_DEFAULT_MB`](../../daemon/daemon_types.h#L100)), [`s_cgroup_low_headroom`](../../daemon/daemon_types.h#L76) `< 64 MiB` 감지 시 `1 MiB` + 8개 LRU `2,048` 엔트리 자동 축소 |\n\n- **실커널 서비스 수준 협약 기준선 ([벤치마크 보고서](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md), Rocky Linux 9.8 `4 vCPU` aarch64)**:\n  - 정격 초당 `1,000`요청 (Requests Per Second, RPS) 전체 54 BPF 프로그램 CPU 점유율: **`2.209%`** (`< 3.0%` 기준 통과), `kretprobe nmissed == 0`, 최대 무손실 `8,000 RPS` (`drop_cnt_map == 0`).\n  - 커널 잠금 메모리(`bytes_memlock`): 18맵 기준선 **`21.21 MiB`** (현행 24맵 Always-On 6맵 추가 상태에서도 기본 링버퍼 `4 MiB` 및 저메모리 `MemoryMax=96M` `0 ENOMEM` 검증 완료).\n  - **관측자 꼬리 지연 주의 (`ABABAB`)**: 4 vCPU 루프백에서 54훅 전수 부착 + `1,000 RPS` 교차 측정 시 마이크로벤치마크 순수 서비스 지연 `p99.9`는 `2.442 -> 5.000 ms` (`+104.78%`, `N=3 vs 3` 표본력·VM C-state 지터 포함)로 측정되었으므로, 운영에서는 `-L` 선택 계층 격리와 `--always-on` 모드를 권장합니다.\n\n---\n\n## 3. 실커널·실사용 테스트에서 적발해 수정한 8대 결함 포스트모템\n\n모의 테스트(`mock_server`)만으로는 보이지 않았으나, 실제 Node.js · 자바 가상 머신 · Python · 네이티브 C 서버를 Rocky Linux 9.8 실커널에 올려 적발·수정한 결함 목록입니다.\n\n| # | 실사용에서 관찰된 증상 | 근본 원인 | 적용한 수정 (정본 코드) |\n| :-: | :--- | :--- | :--- |\n| **1** | 정상 TCP 종료마다 `SKB Drops > 0` 거짓 드롭 보고 | 정상 소켓 종료 시 수신 큐 비움 경로가 `kfree_skb`에 `SKB_DROP_REASON_QUEUE_PURGE`(`97`) 전달 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L641-L664): `enum skb_drop_reason___kray` CO-RE 조회로 `QUEUE_PURGE`만 정밀 제외 (`NETFILTER_DROP` 등 실제 드롭은 유지) |\n| **2** | Uprobe 없이 느린 앱 추적 시 `L5 (Socket sk_rcvbuf)` 또는 `tcp_recvmsg`가 병목으로 오판 | `tcp_sendmsg` 진입의 `recv→send` 처리 간격을 L5 슬롯·L4.5 히스토그램 및 Python 라이브 진단기의 `sys_out_ms`에 합산 | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97), [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41) `L7_APP` 슬롯(`6U`), [`kray/runtime/diagnostics_builder.py`](../../kray/runtime/diagnostics_builder.py) `L7_APP_PROCESSING_GAP`으로 분리 |\n| **3** | Always-On에서 Keep-Alive 분할 쓰기 4-튜플 반전 및 백필 누락 | 송신 이벤트가 인그레스 4-튜플·`stage_mask`를 덮어쓰고 첫 쓰기 종료 시 엔트리 조기 삭제 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) 인그레스 방향 보존 + [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13-L71) 다음 요청 시 정리 |\n| **4** | `bpf_ringbuf_submit()`이 `kray-daemon`을 깨울 때 `req_id`가 데몬으로 오염 | `sched_waking`이 `comm` 앞 4바이트만 비교하고 데몬 제외 가드 부재 | [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L188): 8바이트 `comm` 접두사(`\"kray-dae\"`/`\"tracer_d\"`)로 데몬 제외 + 16바이트 `same_comm` 비교 |\n| **5** | `-i <iface>` 없이 실행했는데 배너에 `Interface: auto/lo` 허위 출력 | 미지정 시 기본 문자열을 `auto/lo`로 하드코딩 | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352): `Interface: none (tracepoint-only; pass -i <dev> for XDP)`로 사실대로 표시 |\n| **6** | 프로덕션 `kray trace`에 `--proto`/`-u` 데모 플래그를 넘겨도 무시 | 프로덕션 vs `--demo` 플래그 경계 검증 부재 | [`_reject_demo_only_flags_in_production`](../../kray/cli/kray_trace.py#L195): `EX_USAGE (64)` 실패 닫힘 차단 |\n| **7** | `kray agent --mode live`가 원격에서 데모 플래그·없는 `mock_server` 경로 전달 | 라이브 모드가 시뮬레이터용 인자와 로컬 `/proc` 경로를 공유 | [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py): 실커널 유효 인자만 전달하고 원격 `/proc/<pid>/maps`를 SSH로 수집 |\n| **8** | 8슬롯 핸드오프 링이 20~32 동시 워커 버스트에서 `60~75%` 유실·교착 | 만료 슬롯에서 `read_idx`를 전진시키지 않고 8슬롯이 즉시 포화 | [`pending_handoff_map`](../../progs/kray_maps.h#L24): 64슬롯 확장 및 원자적 비교-교환 (Compare-And-Swap, CAS) `read_idx` 전진 |\n\n---\n\n## 4. 대가 및 한계 (Trade-off & Limit)\n\n- **히스토그램 버킷 해상도**: `log2(µs)` 버킷은 `O(1)` 연산과 고정 메모리를 얻는 대신 버킷 경계 간 보간 오차가 있으므로, 정밀 나노초 값은 임계치 초과 시 방출된 `Tail Exemplar`로 확인합니다.\n- **LRU 퇴거 경계**: `req_exemplar_map`은 기본 `8,192` 엔트리(저메모리 `2,048` 엔트리)이므로 동시 인플라이트 요청이 이를 크게 초과하면 오래된 미완료 스냅샷이 조기 퇴거될 수 있습니다.\n- **`M:N` 사용자 공간 다중화 아직 미지원 · 보류**: Go `goroutine (runtime.g)`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴처럼 동일 운영체제 스레드(`TID`) 위에서 코루틴이 교체되는 환경은 현 단계(`v2.0.4`)에서 **아직 미지원 · 명시적 보류 (`ADR-02 Proposed`)** 로 유지합니다.\n\n이로써 **Stage 1 · 이론 (`01`~`03`장)** 을 마쳤습니다. 이제 **Stage 2 · 사용하기**([[사용하기 04] 실행 환경 구성, 설치, 커널 진단 (kray doctor) 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md))로 넘어가 실행 환경을 점검하고 실제 `kray` 명령을 직접 실행합니다."
    },
    {
      "id": "04_use_setup_doctor_and_offline",
      "order": 4,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 04] 실행 환경 구성, 설치, 커널 진단 (kray doctor) 및 오프라인 프로토콜 해부",
      "summary": "학습 단계: Stage 2 · 사용하기 (1/3장 · 전체 4/9장) — 내 컴퓨터 실행 환경(Track A 리눅스 직접 vs Track B macOS 제어 + UTM 가상 머신 ebpf-wire-to-code-tracer)을 명확히 구분해 kray를 설치하고, 커널 준비 상태 진단(doctor), 오프라인 프로토콜 해부(proto), 프로덕션 실패 닫힘 가드레일(EX_USAGE 64)까지 위에서 아래로 그대로 따라 합니다.",
      "headings": [
        "0. 실행 환경 경계 먼저 확인하기",
        "Step 1. kray 설치 및 버전·라이선스 확인",
        "Step 2. (Track B macOS 사용자) UTM Rocky Linux 9.8 가상 머신 ebpf-wire-to-code-tracer 연결 확인",
        "Step 3. 커널 사전 환경 진단 (kray doctor)",
        "Step 4. 오프라인 22종 핵심(30종 카탈로그) 통신 프로토콜 와이어 해부 (kray proto)",
        "Step 5. 프로덕션 실패 닫힘(Fail-Closed) 가드레일 확인 (EX_USAGE 64)"
      ],
      "path": "docs/learning/04_use_setup_doctor_and_offline.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/04_use_setup_doctor_and_offline.md",
      "markdown": "# [사용하기 04] 실행 환경 구성, 설치, 커널 진단 (kray doctor) 및 오프라인 프로토콜 해부\n\n> **학습 단계**: **Stage 2 · 사용하기 (1/3장 · 전체 4/9장)** — 내 컴퓨터 실행 환경(Track A 리눅스 직접 vs Track B macOS 제어 + UTM 가상 머신 `ebpf-wire-to-code-tracer`)을 명확히 구분해 `kray`를 설치하고, 커널 준비 상태 진단(`doctor`), 오프라인 프로토콜 해부(`proto`), 프로덕션 실패 닫힘 가드레일(`EX_USAGE 64`)까지 위에서 아래로 그대로 따라 합니다.\n>\n> **이전 장**: [[이론 03] Always-On 히스토그램, ARM64 하드닝, 서비스 수준 협약 (Service Level Agreement, SLA) 및 실커널 8대 포스트모템](03_theory_always_on_arm64_and_postmortems.md) · **다음 장**: [[사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)](05_use_live_runtimes_node_jvm_py_c.md)\n\n---\n\n## 0. 실행 환경 경계 먼저 확인하기\n\nExtended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF) 바이트코드 적재와 커널 추적은 **리눅스 커널 전용**입니다. 맥북(macOS) 커널에는 리눅스 eBPF가 없으므로, 본 프로젝트는 아래 두 가지 실행 트랙으로 정확히 역할을 분리합니다.\n\n| 트랙 | 계측 대상 런타임·커널 데몬 위치 | 제어 평면 위치 | 필수 커널·권한 요건 |\n| :--- | :--- | :--- | :--- |\n| **Track A (리눅스 직접)** | 로컬 리눅스 호스트 (`sudo kray ...` 직접 실행) | 로컬 리눅스 | 업스트림 `Linux 6.11+` 또는 RHEL/Rocky/Alma 9 (`5.14` 백포트, `CONFIG_DEBUG_INFO_BTF=y`), `root` 또는 `CAP_BPF + CAP_PERFMON + CAP_NET_ADMIN` *(주의: `rx_sk` 백포트 없는 바닐라 `5.8~6.10` 커널 및 비특권 컨테이너 내부 단독 적재 불가)* |\n| **Track B (macOS 제어 + 원격 리눅스 가상 머신)** | 원격 UTM 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`, Node.js · 자바 가상 머신 `OpenJDK 25.0.5 LTS` · Python · `gcc` · `kray-daemon`) | macOS 호스트 (`kray --host ebpf-wire-to-code-tracer ...`, `vhs` 녹화, 오프라인 `kray proto`) | macOS → `ebpf-wire-to-code-tracer` 비밀번호 없는 `SSH` 접속 및 원격 `sudo` 권한 |\n\n> **단일 실측 실행 환경 고정 원칙**: 본 학습 커리큘럼의 모든 실험, 명령줄 녹화(`VHS GIF`), 6단계 비모의 검증, 100대 랩 실행은 로컬 UTM 가상 머신 **`ebpf-wire-to-code-tracer`** (`Rocky Linux 9.8`, 커널 `5.14.0-687.10.1.el9_8.0.1.aarch64`) 1대 안에서 직접 실행한 결과만 기준으로 삼습니다. 로컬에 Ubuntu 가상 머신이 없으므로 Ubuntu 및 기타 배포판 커널 동작은 본 실험 환경에서 **미검증(결과 제외)** 입니다.\n\n---\n\n## Step 1. `kray` 설치 및 버전·라이선스 확인\n\n### [1-A] 원격 서명 릴리스 설치 (저장소 클론 없이 즉시 설치)\n```bash\n# Track B (macOS 제어 단말, 사용자 경로 ~/.local/bin)\ncurl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4 --user\nexport PATH=\"$HOME/.local/bin:$PATH\"\n\n# Track A (리눅스 호스트에서 sudo kray 를 바로 쓰려면 --system 권장: /usr/local/bin)\ncurl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sudo sh -s -- --version v2.0.4 --system\n```\n> **주의 (`sudo` 경로 함정)**: 리눅스에서 `--user`(`~/.local/bin`)로만 설치하면 `sudo`의 기본 `secure_path`에 `~/.local/bin`이 빠져 `sudo: kray: command not found`가 발생합니다. 리눅스에서 `sudo kray`를 쓰려면 `--system`(`/usr/local/bin`)으로 설치하거나 `sudo env \"PATH=$PATH\" kray ...`를 사용하세요.\n\n### [1-B] 또는 클론한 저장소에서 로컬 설치\n```bash\n./install.sh --user           # macOS 제어 단말 (또는 리눅스: sudo ./install.sh --system)\nexport PATH=\"$HOME/.local/bin:$PATH\"\n```\n\n### [확인] 버전 및 라이선스 출력 확인\n```bash\nkray --version\n```\n- **정상 기대 출력**:\n  ```text\n  kray 2.0.4 (eBPF Wire-to-Code Tracer)\n  License: GPL-2.0-only (BPF kernel programs: GPL-2.0)\n  Runtime: Python 3.9+ stdlib CLI + CO-RE eBPF Always-On Engine (24 BPF maps)\n  ```\n\n---\n\n## Step 2. (Track B macOS 사용자) UTM Rocky Linux 9.8 가상 머신 `ebpf-wire-to-code-tracer` 연결 확인\n\n이미 `ssh ebpf-wire-to-code-tracer 'uname -r'`가 비밀번호 없이 동작한다면 **Step 3**으로 건너뛰세요.\n\n1. UTM(`Apple Virtualization.framework`)으로 `Rocky-9.8-aarch64-minimal.iso` 기반 가상 머신 **`ebpf-wire-to-code-tracer`** (`4 vCPU`, `4.5 GiB (4608 MB) RAM`, 공유 네트워크)를 생성합니다(전체 설치 절차는 [COMPLETE_LEARNING_REFERENCE.md Book II](../COMPLETE_LEARNING_REFERENCE.md) 참조).\n2. macOS `~/.ssh/config`(또는 `~/.ssh/config.d/`)에 저장소 이름과 동일한 호스트명 **`ebpf-wire-to-code-tracer`** 를 등록한 뒤 원격 런타임 4종과 데몬을 점검합니다:\n   ```bash\n   ssh -o BatchMode=yes ebpf-wire-to-code-tracer \\\n     'uname -r && command -v kray kray-daemon node java javac python3 gcc curl'\n   ```\n   - **정상 기대 출력**: `5.14.0-687.10.1.el9_8.0.1.aarch64` 및 8개 바이너리 경로 출력.\n\n---\n\n## Step 3. 커널 사전 환경 진단 (`kray doctor`)\n\n### Track A (리눅스 호스트 로컬 실행)\n```bash\nkray doctor\n```\n\n### Track B (macOS에서 원격 가상 머신 `ebpf-wire-to-code-tracer` 진단)\n```bash\nkray doctor --host ebpf-wire-to-code-tracer\n```\n- **정상 기대 출력**:\n  ```text\n  kray doctor v2.0.4 (remote-linux) -> ebpf-wire-to-code-tracer\n    [OK] ssh_connect      ebpf-wire-to-code-tracer (5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64)\n    [OK] kernel_btf       /sys/kernel/btf/vmlinux\n    [OK] bpf_jit          bpf_jit_enable=1\n    [OK] tracefs          /sys/kernel/tracing\n    [OK] privileges       root or passwordless sudo\n    [OK] kray_daemon      ~/.local/bin/kray-daemon\n  Status: READY\n  ```\n- **기계 판독용 JSON 출력 확인** (`ready` 불리언 키와 `checks` 배열):\n  ```bash\n  kray doctor --host ebpf-wire-to-code-tracer --json | jq '{ready, checks: (.checks | length)}'\n  ```\n  - **정상 기대 출력**: `{\"ready\": true, \"checks\": 6}`.\n\n---\n\n## Step 4. 오프라인 `22`종 핵심(`30`종 카탈로그) 통신 프로토콜 와이어 해부 (`kray proto`)\n\n리눅스 커널이나 `sudo` 권한 없이 macOS와 리눅스 어디서나 즉시 실행됩니다 *(주의: 아래 `http2`·`tls` 해부는 오프라인 와이어 바이트 분석 전용이며, 라이브 커널 `kray-daemon`의 HTTP/2 단일 소켓 다중 스트림 분리 및 TLS 평문 복호화는 `v2.0.4` 미지원 범위입니다)*.\n\n```bash\n# 1) 핵심 22종 프로토콜 목록을 표준 JSON 파이프로 조회\nkray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}'\n\n# 2) RFC 9113 HTTP/2 9바이트 이진 프레임 헤더 + gRPC 페이로드 해부 (오프라인 전용)\nkray proto inspect http2\n\n# 3) RFC 8446 TLS 1.3 ClientHello 레코드 해부 (오프라인 전용)\nkray proto inspect tls\n\n# 4) 22종 전체 디섹터 자가 검증\nkray proto test\n```\n- **정상 기대 출력**:\n  - `kray proto list --json`에서 `\"tool\": \"kray\"`, `\"verdict\": \"PASS\"`, `\"total\": 22`.\n  - `kray proto test` 마지막 줄에 `Summary: 22/22 PASSED (100% VERIFIED)`.\n\n---\n\n## Step 5. 프로덕션 실패 닫힘(Fail-Closed) 가드레일 확인 (`EX_USAGE 64`)\n\n프로덕션 `kray trace` 모드에 랩/데모 전용 옵션(`--proto`, `-u/--url`, `--no-autostart`)을 전달하면 조용히 무시하지 않고 POSIX `EX_USAGE (64)`로 즉시 차단합니다([`_reject_demo_only_flags_in_production`](../../kray/cli/kray_trace.py#L195)).\n\n```bash\nkray trace -p 8080 --proto tcp; printf 'exit_code=%s\\n' \"$?\"\n```\n- **정상 기대 출력**: `Error: Option '--proto tcp' is not supported by kray-daemon in direct trace mode...` 및 `exit_code=64`.\n\n준비가 끝났습니다. 이제 [[사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)](05_use_live_runtimes_node_jvm_py_c.md)으로 넘어가 실제 서버 4종을 직접 띄우고 커널 지연을 실측합니다."
    },
    {
      "id": "05_use_live_runtimes_node_jvm_py_c",
      "order": 5,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)",
      "summary": "학습 단계: Stage 2 · 사용하기 (2/3장 · 전체 5/9장) — 모의 서버(mock_server)를 단 한 번도 쓰지 않고, Rocky Linux 9.8 가상 머신 ebpf-wire-to-code-tracer 내부에서 실제 Node.js v24 · 실제 자바 가상 머신 (Java Virtual Machine, OpenJDK 25.0.5 LTS) · 즉석 gcc 컴파일 네이티브 C · 실제 Python 3 http.server 4대 런타임을 직접 기동·추적·해석·정리합니다.",
      "headings": [
        "실습 1. 실제 Node.js (v24) 순차 HTTP/1.1 Keep-Alive 분할 쓰기 + Always-On (포트 18201)",
        "실습 2. 실제 자바 가상 머신 (OpenJDK 25.0.5 LTS) 1:1 HttpServer 스레드 풀 + Always-On (포트 18204)",
        "실습 3. 즉석 컴파일 네이티브 C 바이너리 L7 Uprobe On-CPU vs L6 Off-CPU 분리 (포트 18202)",
        "실습 4. 실제 Python http.server 대상 kray agent --mode live 자동 진단 JSON 및 HTML 대시보드 (포트 18203)",
        "실무 4대 런타임 출력 해석표 (1:1 OS 스레드 · 순차 요청 기준)"
      ],
      "path": "docs/learning/05_use_live_runtimes_node_jvm_py_c.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/05_use_live_runtimes_node_jvm_py_c.md",
      "markdown": "# [사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)\n\n> **학습 단계**: **Stage 2 · 사용하기 (2/3장 · 전체 5/9장)** — 모의 서버(`mock_server`)를 단 한 번도 쓰지 않고, Rocky Linux 9.8 가상 머신 **`ebpf-wire-to-code-tracer`** 내부에서 **실제 Node.js `v24` · 실제 자바 가상 머신 (Java Virtual Machine, `OpenJDK 25.0.5 LTS`) · 즉석 `gcc` 컴파일 네이티브 C · 실제 Python 3 `http.server`** 4대 런타임을 직접 기동·추적·해석·정리합니다.\n>\n> **이전 장**: [[사용하기 04] 실행 환경 구성, 설치, 커널 진단 (kray doctor) 및 오프라인 프로토콜 해부](04_use_setup_doctor_and_offline.md) · **다음 장**: [[사용하기 06] 100대 검증 랩 전수 실행, 6단계 비모의 종단 간 (End-to-End) 게이트, 7계층 셀프테스트 및 서비스 수준 협약 벤치마크](06_use_verify_100_selftest_and_e2e.md)\n\n> **실습 전제 조건 및 정격 범위 (`1:1 · 순차 요청` 한정)**:\n> - 먼저 04장에서 `kray doctor`가 `Status: READY`인지 확인하세요.\n> - 아래 Track B 명령의 `scripts/showcase_workload.py`는 저장소를 클론한 루트 디렉터리(`git clone ... && cd ebpf-wire-to-code-tracer`)에서 실행합니다. Track A(로컬 리눅스 직접 실행) 사용자는 각 서버를 로컬 터미널에서 직접 띄우고 `sudo kray trace ...`로 대체할 수 있습니다.\n> - **중요 (`M:N` 아직 미지원)**: 아래 Node.js · 자바 가상 머신 · Python 실습은 모두 **1:1 운영체제 스레드 풀 또는 순차 HTTP/1.1 요청** 기준입니다. 동일 스레드(`TID`) 위에서 동시 요청이 인터리빙되는 `M:N` 비동기 모드(Go `goroutine`, Rust `Tokio`, Java 21+ `Virtual Thread`, Java `WebFlux / Netty`, Node.js `libuv` 동시 인터리빙, Python `asyncio / FastAPI / Uvicorn` 동시 코루틴)는 현행 `v2.0.4`에서 **아직 미지원 · 보류 (`ADR-02 Proposed`)** 입니다.\n\n---\n\n## 실습 1. 실제 Node.js (`v24`) 순차 HTTP/1.1 Keep-Alive 분할 쓰기 + Always-On (포트 `18201`)\n\n> **무엇을 확인하는가**: `-b/-s` Uprobe 없이 실제 Node.js 서버(정상 `/fast` + `35ms` 지연 `/slow`, 순차 Keep-Alive 2회 분할 쓰기)를 추적해 `SKB Drops: 0`, **`[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)`**, 7계층 `log2` 히스토그램 억제를 확인합니다.\n\n### Track B (macOS에서 원격 가상 머신 `ebpf-wire-to-code-tracer` 실행)\n```bash\n# 1) 실제 Node.js Keep-Alive 서버 기동 + 워밍업 완료 + 커널 준비 시점 연동 curl 예약\npython3 scripts/showcase_workload.py start-node --host ebpf-wire-to-code-tracer --port 18201\n\n# 2) Always-On 상시 관측 실행 (10ms 초과 꼬리 지연만 6계층 역추적 방출)\nkray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4\n\n# 3) 원격 Node.js 서버 프로세스 및 임시 파일 정리\npython3 scripts/showcase_workload.py stop-node --host ebpf-wire-to-code-tracer --port 18201\n```\n\n### Track A (리눅스 호스트 로컬 직접 실행 — 터미널 2개)\n```bash\n# [터미널 1] 실제 Node.js 서버 기동\nnode -e \"const http=require('http');http.createServer((req,res)=>{const d=req.url.includes('slow')?35:0;setTimeout(()=>{res.writeHead(200,{'Content-Type':'text/plain','Connection':'keep-alive'});res.write('chunk1-');setTimeout(()=>res.end('chunk2-ok\\n'),2);},d);}).listen(18201,'127.0.0.1',()=>console.log('NODE_READY'));\"\n\n# [터미널 2] 워밍업 1회 후 Always-On 추적 및 요청 전송\ncurl -sS http://127.0.0.1:18201/fast >/dev/null\n(sleep 1.5; curl -sS --http1.1 http://127.0.0.1:18201/fast http://127.0.0.1:18201/slow >/dev/null) &\nsudo kray trace --always-on -p 18201 -m 10000 -d 4\n```\n\n### 정상 기대 출력 판정\n- 배너: `Interface: none (tracepoint-only; pass -i <dev> for XDP)`.\n- 요약표: `SKB Drops: 0 | TCP Retransmits: 0 | RingBuf Drops: 0`, **`[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)`**.\n- 하단 히스토그램: `L2_DATALINK`~`L7_APP` 7개 계층과 억제율(정상 고속 요청 100% 억제; 5건 혼합 실증 기준 `Suppressed: 91.5%`).\n\n---\n\n## 실습 2. 실제 자바 가상 머신 (`OpenJDK 25.0.5 LTS`) 1:1 `HttpServer` 스레드 풀 + Always-On (포트 `18204`)\n\n> **무엇을 확인하는가**: 실제 `javac`로 컴파일해 실행한 자바 가상 머신 `com.sun.net.httpserver.HttpServer` (`Executors.newFixedThreadPool(4)`, 정상 `/fast` + `35ms` 지연 `/slow`)에서, **자바 에이전트(`-javaagent`)나 바이트코드 조작 없이** 리눅스 커널 수준에서 스레드 풀 핸드오프(`L6`), 소켓 수신 체류(`L5`), 자바 핸들러 지연(`L7 App Processing Gap`), `SKB Drops: 0`, 7계층 `log2` 히스토그램(5건 혼합 실증 기준 `Suppressed: 84.4%`)을 실측합니다.\n\n### Track B (macOS에서 원격 가상 머신 `ebpf-wire-to-code-tracer` 실행)\n```bash\n# 1) 원격 가상 머신에서 KrayJvmServer.java 컴파일 · OpenJDK 25 기동 · 워밍업 완료\npython3 scripts/showcase_workload.py start-jvm --host ebpf-wire-to-code-tracer --port 18204\n\n# 2) Always-On 실커널 추적 (10ms 초과 자바 요청만 6계층 인과 역추적 방출)\nkray --host ebpf-wire-to-code-tracer trace --always-on -p 18204 -m 10000 -d 4\n\n# 3) 원격 자바 프로세스 및 /tmp/KrayJvmServer.* 정리\npython3 scripts/showcase_workload.py stop-jvm --host ebpf-wire-to-code-tracer --port 18204\n```\n\n### 정상 기대 출력 판정\n- 인그레스 역추적 홉(`L3:KERNEL_IP` → `L4:KERNEL_TCP` → `L5:SOCKET_RECV`)이 모두 `127.0.0.1:<client> -> 127.0.0.1:18204` 정방향 유지.\n- `SKB Drops: 0` 및 **`[VERDICT] Primary Bottleneck: L7 (App Processing Gap: recv->send)`** (`~35ms` `/slow` 핸들러 구간 정확 귀속).\n- `[KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]`에 `L7_APP`를 포함한 7계층 분포 출력.\n\n> **자바 가상 머신 적용 경계 (`M:N` 아직 미지원 명시)**: 본 실습은 1:1 운영체제 플랫폼 스레드 풀(`Executors.newFixedThreadPool`) 기반 자바 서버(Spring `Tomcat`, `Jetty`, 표준 `HttpServer`)를 실측합니다. **자바 21+ 가상 스레드 (`Virtual Thread`)** 나 **Spring `WebFlux / Netty`** 처럼 단일 운영체제 스레드(`TID`) 위에서 여러 요청이 인터리빙되는 **`M:N` 다중화 귀속은 아직 미지원 · 명시적 보류 (`ADR-02 Proposed`)** 범위입니다.\n\n---\n\n## 실습 3. 즉석 컴파일 네이티브 C 바이너리 `L7` Uprobe `On-CPU` vs `L6 Off-CPU` 분리 (포트 `18202`)\n\n> **무엇을 확인하는가**: `real_app_compute()` 함수가 순수 연산 루프(`~1ms` On-CPU)와 `usleep(14000)`(`~14ms` Off-CPU 수면)을 모두 수행할 때, 실행 및 링크 가능 형식 (Executable and Linkable Format, ELF) `.symtab` 자동 해석 Uprobe(`-b -s`, 네이티브 바이너리·`.so` 전용)로 **동일한 `req_id` 안에서 `L6 Off-CPU (~14ms)`와 `L7 순수 On-CPU (~0.6~1.5ms)`를 분리**합니다.\n\n```bash\n# 1) 원격 가상 머신에 /tmp/kray_vhs_c_app.c 작성·gcc 컴파일·기동 및 curl 예약\npython3 scripts/showcase_workload.py start-c --host ebpf-wire-to-code-tracer --port 18202\n\n# 2) 네이티브 L7 Uprobe(-b -s) 부착 및 JSON Lines 파이프 필터링\nkray --host ebpf-wire-to-code-tracer trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 \\\n  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'\n\n# 3) 원격 C 서버 및 /tmp 바이너리 정리\npython3 scripts/showcase_workload.py stop-c --host ebpf-wire-to-code-tracer --port 18202\n```\n\n### 정상 기대 출력 해석 (실제 녹화 샘플)\n```json\n{\"req_id\":\"0xf2338da784fa\",\"osi\":7,\"is_ret\":0,\"ms\":0}\n{\"req_id\":\"0xf2338da784fa\",\"osi\":6,\"is_ret\":0,\"ms\":15.21}\n{\"req_id\":\"0xf2338da784fa\",\"osi\":7,\"is_ret\":1,\"ms\":0.75}\n```\n- `osi: 7, is_ret: 0`: 함수 진입 → `osi: 6, ms: 15.21`: `usleep(14000)` Off-CPU 수면 → `osi: 7, is_ret: 1, ms: 0.75`: 벽시계에서 Off-CPU를 차감한 **순수 On-CPU 연산 시간** *(실행마다 `req_id`와 밀리초 수치는 달라집니다)*.\n\n---\n\n## 실습 4. 실제 Python `http.server` 대상 `kray agent --mode live` 자동 진단 JSON 및 HTML 대시보드 (포트 `18203`)\n\n```bash\n# 1) 로컬 산출물 디렉터리 생성 및 원격 Python 3 순차 HTTP 서버 기동 (25ms 지연 주입)\nmkdir -p /tmp/kray_live_lab\npython3 scripts/showcase_workload.py start-py --host ebpf-wire-to-code-tracer --port 18203\n\n# 2) 실커널 캡처 + 원격 /proc/<pid>/maps 수집 -> 진단 JSON + SVG/HTML 대시보드 생성\nKRAY_HOST=ebpf-wire-to-code-tracer kray agent --mode live --port 18203 --iface lo \\\n  --out /tmp/kray_live_lab/trace \\\n  --ai-report /tmp/kray_live_lab/ai.json \\\n  --html-out /tmp/kray_live_lab/dash.html\n\n# 3) 진단 JSON 핵심 필드 확인 (bottleneck이 L7_APP_PROCESSING_GAP / app_processing_gap(recv->send)로 귀속)\njq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_live_lab/ai.json\n\n# 4) 정리\npython3 scripts/showcase_workload.py stop-py --host ebpf-wire-to-code-tracer --port 18203\nrm -rf /tmp/kray_live_lab\n```\n\n---\n\n## 실무 4대 런타임 출력 해석표 (`1:1 OS 스레드 · 순차 요청` 기준)\n\n| `kray` 관측 계층 | 커널 물리 사건 | 자바 가상 머신 (`Spring Tomcat` · `OpenJDK HttpServer` 1:1 스레드; `Virtual Thread`/`WebFlux Netty`는 `M:N` 보류) | Node.js · Python (순차 HTTP/1.1 · `WSGI`; `libuv`/`asyncio` 동시 인터리빙은 `M:N` 보류) | 네이티브 C / C++ (`.so` 포함) |\n| :--- | :--- | :--- | :--- | :--- |\n| **`L2 ~ L4`** | NIC 수신 · IP/TCP 드롭·재전송 | 가상 머신 도달 전 병목: `accept-count` 백로그 포화, 넷필터 드롭, 재전송 | `--backlog` 포화, 방화벽 드롭(`NETFILTER_DROP`), TCP 재전송 | NIC 큐 포화, 최대 전송 단위 (Maximum Transmission Unit, MTU) 단편화, 커널 `kfree_skb` 드롭 |\n| **`L4.5` 소켓 큐** | `sk_rcvbuf` 체류 (`dwell_ns`) | Stop-the-World 가비지 컬렉션 멈춤, 1:1 워커 스레드 풀 고갈 | 순차 처리 중 동기 블로킹 호출로 `read()` 지연 | `accept`/`recv` 스레드 포화 |\n| **`L5` 시스콜·메모리·I/O** | 복사 · 페이지 폴트 · 블록 I/O | 대용량 직렬화 페이지 폴트, 동기 `fsync` 로그 파일 스톨 | 대용량 버퍼 페이지 폴트, 동기 디스크 I/O | `mmap` 요구 페이징, 대용량 소켓 복사 비용 |\n| **`L6` 스케줄러·락** | `futex` 대기 · `runqlat` · 이주 | 커넥션 풀 대기, `ReentrantLock` 경합, `cgroup v2 cpu.max` 스로틀링 | Python 전역 인터프리터 락 (`GIL`) 경합, 워커 풀 핸드오프 지연 | `pthread_mutex` 락 호송(Convoy), 코어 이주 |\n| **`L7` 앱 구간 / Uprobe** | `recv→send` 처리 간격 / 네이티브 `On-CPU` | `-b/-s` 미지정 시 `L7 App Processing Gap`, 자바 네이티브 인터페이스 (Java Native Interface, JNI) `.so`만 `.dynsym` Uprobe 부착 가능 *(JIT 자바 메서드는 불가)* | `-b/-s` 미지정 시 `L7 App Processing Gap`, C 확장(`.so`)만 Uprobe 부착 가능 *(JS/Python 함수는 불가)* | `.symtab`/`.dynsym` Uprobe로 `On-CPU` vs `Off-CPU` 정밀 분리 |\n\n4대 실제 런타임 수동 추적을 마쳤습니다. 이제 [[사용하기 06] 100대 검증 랩 전수 실행, 6단계 비모의 종단 간 (End-to-End) 게이트, 7계층 셀프테스트 및 서비스 수준 협약 벤치마크](06_use_verify_100_selftest_and_e2e.md)로 넘어가 자동화 전수 검증과 벤치마크를 실행합니다."
    },
    {
      "id": "06_use_verify_100_selftest_and_e2e",
      "order": 6,
      "part": "use",
      "part_label": "Stage 2 · 사용하기",
      "title": "[사용하기 06] 100대 검증 랩 전수 실행, 6단계 비모의 종단 간 (End-to-End) 게이트, 7계층 셀프테스트 및 서비스 수준 협약 벤치마크",
      "summary": "학습 단계: Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장) — 100대 검증 랩(kray verify all-100 --live)의 실제 실행 계층 분류와 전수 검증 방법, 모의 서버 없는 6단계 실제 런타임 종단 간 (End-to-End) 게이트(scripts/verify_real_usage_e2e.py), 네이티브 C 7계층 BPF 검증기 셀프테스트(test_progs), 커널 서비스 수준 협약 (Service Level Agreement, SLA) 벤치마크(kray bench --remote)를 정직하게 구분해 실행합니다.",
      "headings": [
        "1. 두 가지 검증 스위트의 정직한 구분 (모의 100랩 vs 비모의 6게이트)",
        "2. 6단계 비모의(Non-Mock) 실사용 종단 간 게이트 한 번에 실행하기",
        "3. 100대 단일 가상 머신 검증 랩 (kray verify all-100 --live) 실행하기",
        "4. 네이티브 C 7계층 BPF 셀프테스트 · 커널 직접 검사 · 서비스 수준 협약 벤치마크"
      ],
      "path": "docs/learning/06_use_verify_100_selftest_and_e2e.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/06_use_verify_100_selftest_and_e2e.md",
      "markdown": "# [사용하기 06] 100대 검증 랩 전수 실행, 6단계 비모의 종단 간 (End-to-End) 게이트, 7계층 셀프테스트 및 서비스 수준 협약 벤치마크\n\n> **학습 단계**: **Stage 2 · 사용하기 (3/3장 · 사용 완결 · 전체 6/9장)** — 100대 검증 랩(`kray verify all-100 --live`)의 **실제 실행 계층 분류와 전수 검증 방법**, 모의 서버 없는 6단계 실제 런타임 종단 간 (End-to-End) 게이트(`scripts/verify_real_usage_e2e.py`), 네이티브 C 7계층 BPF 검증기 셀프테스트(`test_progs`), 커널 서비스 수준 협약 (Service Level Agreement, SLA) 벤치마크(`kray bench --remote`)를 정직하게 구분해 실행합니다.\n>\n> **이전 장**: [[사용하기 05] 4대 비모의 (Non-Mock) 실제 런타임 추적 실습 (Node.js · 자바 가상 머신 · 네이티브 C · Python)](05_use_live_runtimes_node_jvm_py_c.md) · **다음 장**: [[제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기](07_build_kernel_bpf_probe_and_maps.md)\n\n---\n\n## 1. 두 가지 검증 스위트의 정직한 구분 (모의 100랩 vs 비모의 6게이트)\n\n문서와 실동작의 괴리를 없애기 위해 `kray`의 두 가지 자동 검증 스위트가 **무엇을 실제로 테스트하는지** 정확히 분리해 둡니다.\n\n| 검증 스위트 | 실행 명령 | 대상 트래픽·런타임 | 실제 검증 내용 |\n| :--- | :--- | :--- | :--- |\n| **비모의(Non-Mock) 6단계 실사용 종단 간 (E2E) 게이트** | `python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer` | **모의 서버 `0`개** — 실제 Node.js `v24` · 자바 가상 머신 `OpenJDK 25.0.5 LTS` · Python 3 · 즉석 `gcc` 컴파일 C *(1:1 OS 스레드·순차 HTTP/1.1 기준)* | 실서비스 Always-On 히스토그램, `SKB Drops: 0`, `L7 App Gap`, 네이티브 Uprobe `On-CPU`/`Off-CPU`, `kray agent --mode live`, 명령줄 `EX_USAGE(64)` 계약, 종료 후 커널 누수 `0`건 |\n| **100대 단일 가상 머신 검증 랩** | `kray --host ebpf-wire-to-code-tracer verify all-100 --live` | 결정론적 C++ `mock_server` + `libcrypto_mock.so` + 네이티브 `test_progs` + 오프라인 `kray proto` | **100/100 전수 통과**: 실커널 eBPF 추적 `59`건(`trace` `58` + `proto_trace` `1`, Always-On `#59` 포함) + 실커널 BPF 검증기 셀프테스트 `7`건 + 실커널 `kray agent --mode live` `5`건 + 실커널 호스트·실증 점검 `6`건(`claims`/`ELF`/훅 격리/이벤트 상한 `-c`/포트/상태) + 오프라인 와이어 프로토콜 해부 `23`건 |\n\n---\n\n## 2. 6단계 비모의(Non-Mock) 실사용 종단 간 게이트 한 번에 실행하기\n\n> **전제 조건**: 이 절의 `scripts/verify_real_usage_e2e.py`는 저장소 체크아웃 루트(`git clone ... && cd ebpf-wire-to-code-tracer`)에서 실행하며, 원격 가상 머신 `ebpf-wire-to-code-tracer`에 `kray-daemon`과 4대 런타임(Node.js · OpenJDK 25 · Python 3 · `gcc`)이 설치되어 있어야 합니다.\n\n```bash\npython3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer\n```\n- **검증되는 6개 게이트 (전원 `passed: true`, 종료 코드 `0`)**:\n  1. `Gate 1/6`: `kray doctor --host ebpf-wire-to-code-tracer --json` (`ready: true`, BTF · JIT · `kray-daemon`)\n  2. `Gate 2/6`: **Node.js `v24`** 순차 HTTP/1.1 Keep-Alive 분할 쓰기 Always-On (`SKB Drops: 0`, `L7 App Processing Gap`, 인그레스 4-튜플 정방향)\n  3. `Gate 3/6`: **자바 가상 머신 (`OpenJDK 25.0.5 LTS`)** 1:1 `HttpServer` 스레드 풀 Always-On (`SKB Drops: 0`, `L7 App Processing Gap`, 7계층 히스토그램)\n  4. `Gate 4/6`: **Python 3 `http.server`** + `kray agent --mode live` (`agent_live_ai.json` `total_rtt_ms > 0` · 비어 있지 않은 `hop_timeline` + 계층 필터 HTML 대시보드 `<svg` · `filterLayer(` · `KRAY_API_TOKEN` 생성 확인; 런타임 `bottleneck_summary`에 `L7_APP_PROCESSING_GAP` 출력)\n  5. `Gate 5/6`: **즉석 컴파일 네이티브 C** L7 Uprobe (`real_app_compute` 동일 `req_id` `On-CPU` vs `Off-CPU` 분리)\n  6. `Gate 6/6`: 프로덕션 명령줄 실패 닫힘(`EX_USAGE 64`) 및 종료 후 잔류 데몬(`kray-daemon`/`tracer_daemon`), 핀 고정 `/sys/fs/bpf/kray_runtime_config_map`, tracefs `kprobe_events`/`uprobe_events` 누수 `0`건\n\n---\n\n## 3. 100대 단일 가상 머신 검증 랩 (`kray verify all-100 --live`) 실행하기\n\n> **전제 조건**: 100대 랩의 `--live` 실행은 소스 저장소 체크아웃 및 원격 가상 머신 `ebpf-wire-to-code-tracer`에 `tracer_daemon` · `test_progs` · `mock_server` · `libcrypto_mock.so` 빌드가 완료된 환경에서 동작합니다(`kray sync && kray build`).\n\n```bash\n# 1) 오프라인 카탈로그·개별 브리핑 조회 (macOS/Linux 즉시 실행)\nkray verify list\nkray verify incidents\nkray verify 1                  # 랩 #1 (sk_rcvbuf 체류) 브리핑\nkray verify 59                 # 랩 #59 (Always-On 7계층 log2 히스토그램) 브리핑\n\n# 2) 개별 랩 실커널 단건 검증 (배치와 동일한 엄격 단언 실행)\nkray --host ebpf-wire-to-code-tracer verify 59 --live\nkray --host ebpf-wire-to-code-tracer verify 92 --live\n\n# 3) 1번~100번 전체 100개 시나리오 실커널 전수 검증 (~10분 소요)\nkray --host ebpf-wire-to-code-tracer verify all-100 --live\n```\n\n- **정상 기대 출력 마지막 2줄**:\n  ```text\n  [+] TARGET VM LIVE VERIFICATION COMPLETE: 100/100 SCENARIOS PASSED (breakdown: live_ebpf_trace=59, live_bpf_selftest=7, live_agent=5, live_host_checks=6, offline_proto=23).\n  [+] VERIFIED ALL 100/100 REAL-WORLD SINGLE-VM PRODUCTION LAB SCENARIOS (1..100) PASSED.\n  ```\n- 전수 검증의 기계 판독 가능한 실제 실행 증빙 파일은 [`docs/assets/verify_100_live_report.json`](../assets/verify_100_live_report.json)에 저장되어 GitHub Pages 100대 랩 탐색기에 그대로 표시됩니다.\n\n---\n\n## 4. 네이티브 C 7계층 BPF 셀프테스트 · 커널 직접 검사 · 서비스 수준 협약 벤치마크\n\n*(소스 저장소 체크아웃 + `kray sync && kray build` 완료 환경 전용)*\n\n```bash\n# 1) 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트 (7/7 PASSED)\nssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'\n\n# 2) 커널에 실제 적재된 BPF 프로그램·맵 직접 관찰 (eBPF 심화 학습용)\nssh ebpf-wire-to-code-tracer 'sudo bpftool prog show | head -n 20'\nssh ebpf-wire-to-code-tracer 'sudo bpftool map show | head -n 20'\n\n# 3) 실커널 표준 BPF CPU% · 잠금 메모리 · kretprobe nmissed · Open-Loop Zero-Drop 서비스 수준 협약 벤치마크\n#    (참고: 18맵 기준선 21.21 MiB 및 54훅 ABABAB 마이크로벤치마크 p99.9 +104.78% 주의 포함 — docs/audit_and_verification/03 참조)\nkray bench --remote\n```\n\n이제 `kray`의 이론(Stage 1)과 실전 사용·전수 검증(Stage 2)을 모두 마쳤습니다. 다음 **Stage 3 · 제작하기**([[제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기](07_build_kernel_bpf_probe_and_maps.md))에서는 이 도구의 커널 `.bpf.c` 모듈, 정적 C 데몬, 무의존 Python 제어 평면과 검증 게이트를 직접 밑바닥부터 설계하고 빌드하는 방법을 다룹니다."
    },
    {
      "id": "07_build_kernel_bpf_probe_and_maps",
      "order": 7,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기",
      "summary": "학습 단계: Stage 3 · 제작하기 (1/3장 · 전체 7/9장) — 이제 도구를 쓰는 사용자를 넘어, kray의 커널 평면(progs/) 설계 패턴 그대로 64바이트 바이너리 인터페이스, 스택 한도(320B) 회피 맵, 실행 문맥 인계 사슬, Compile Once - Run Everywhere (CO-RE) 재배치 커널 프로브를 직접 작성하고 clang -target bpf 및 bpftool gen skeleton으로 빌드·검증하는 제작 가이드입니다.",
      "headings": [
        "1. 제작 설계도 (Why · How · Verify · Limit)",
        "Step 1. 실행 중 리눅스 커널에서 vmlinux.h 추출하기",
        "Step 2. 커널 ↔ 사용자 공간 64바이트 고정 ABI (progs/kray_abi.h) 설계 규칙",
        "Step 3. SoftIRQ → 프로세스 문맥 인계와 CO-RE 열거형 가드 작성",
        "Step 4. 6개 마이크로 모듈 컴파일 · 단일 오브젝트 링크 · 스켈레톤 생성 실습"
      ],
      "path": "docs/learning/07_build_kernel_bpf_probe_and_maps.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/07_build_kernel_bpf_probe_and_maps.md",
      "markdown": "# [제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기\n\n> **학습 단계**: **Stage 3 · 제작하기 (1/3장 · 전체 7/9장)** — 이제 도구를 쓰는 사용자를 넘어, `kray`의 커널 평면(`progs/`) 설계 패턴 그대로 **64바이트 바이너리 인터페이스, 스택 한도(`320`B) 회피 맵, 실행 문맥 인계 사슬, `Compile Once - Run Everywhere (CO-RE)` 재배치 커널 프로브**를 직접 작성하고 `clang -target bpf` 및 `bpftool gen skeleton`으로 빌드·검증하는 제작 가이드입니다.\n>\n> **이전 장**: [[사용하기 06] 100대 검증 랩 전수 실행, 6단계 비모의 종단 간 (End-to-End) 게이트, 7계층 셀프테스트 및 서비스 수준 협약 벤치마크](06_use_verify_100_selftest_and_e2e.md) · **다음 장**: [[제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기](08_build_static_daemon_and_uprobe.md)\n\n> **Stage 3 제작 실습 전제 조건**: 이 장과 `08`·`09`장의 빌드·검증 명령은 소스 저장소를 클론(`git clone`)한 뒤 `kray sync`로 가상 머신 `ebpf-wire-to-code-tracer`의 `~/ebpf-wire-to-code-tracer` 디렉터리에 소스를 동기화한 상태에서 실행합니다.\n\n---\n\n## 1. 제작 설계도 (`Why · How · Verify · Limit`)\n\n- **왜 이렇게 설계하는가 (Why)**: 커널 버전마다 `struct sk_buff`·`struct sock` 오프셋이 다르고, 검증기(Verifier)는 `512`바이트 스택 초과나 경계 미증명 패킷 접근을 적재 즉시 거부합니다.\n- **어떻게 구성하는가 (How)**: `vmlinux.h`(커널 `BPF Type Format, BTF` 덤프) → [`progs/kray_abi.h`](../../progs/kray_abi.h) (64바이트 이벤트/맵 키 규격) → [`progs/kray_maps.h`](../../progs/kray_maps.h) (`24`개 맵 단일 정본) → `progs/tracer_l2..l7_*.bpf.c` (계층별 6개 마이크로 모듈) → `bpftool gen object` + `bpftool gen skeleton`.\n- **무엇으로 확인하는가 (Verify)**: `clang -target bpf -mcpu=v3 -Wframe-larger-than=320 -Wall -Werror` 0경고 컴파일 + `sudo ./test_progs all` `7/7 PASSED`.\n- **경계 (Limit)**: 컴파일된 `.bpf.o`가 대상 커널에서 CO-RE 재배치되려면 대상 커널에 `/sys/kernel/btf/vmlinux`가 있어야 합니다. 또한 현행 `kfree_skb` 훅은 `args->rx_sk`를 직접 참조하므로 백포트가 없는 바닐라 `Linux 5.8~6.10` 커널에서는 적재가 실패하며, `active_ctx_map[tid]`/`sock_req_map[sk]` 설계상 `M:N` 사용자 공간 다중화와 HTTP/2 다중 스트림 인터리빙은 아직 미지원(`ADR-02 Proposed`)입니다.\n\n---\n\n## Step 1. 실행 중 리눅스 커널에서 `vmlinux.h` 추출하기\n\n리눅스 가상 머신 **`ebpf-wire-to-code-tracer`** 에서 커널 헤더 패키지 대신 BTF 단일 헤더(`vmlinux.h`)를 생성합니다([Makefile BTF 생성 규칙](../../Makefile#L63-L75)):\n\n```bash\nssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/my_vmlinux.h && ls -lh /tmp/my_vmlinux.h && rm -f /tmp/my_vmlinux.h'\n```\n\n---\n\n## Step 2. 커널 ↔ 사용자 공간 64바이트 고정 ABI (`progs/kray_abi.h`) 설계 규칙\n\n1. **암묵적 패딩 제거**: 모든 필드를 `8B → 4B → 2B → 1B` 순서(또는 명시적 패딩)로 정렬해 `C` 구조체와 Python `ctypes.Structure`([`kray/abi/events.py`](../../kray/abi/events.py))가 정확히 `64`바이트로 1:1 일치하게 만듭니다.\n2. **스택 320바이트 방어 규칙**: [`struct tid_ctx_t`](../../progs/kray_abi.h#L239) 나 [`struct handoff_ring_t`](../../progs/kray_abi.h#L313)처럼 수백 바이트에 이르는 구조체는 절대로 BPF 함수 지역 변수로 초기화하지 말고, 0으로 채워진 `BPF_PERCPU_ARRAY` 템플릿([`zero_ctx_map`](../../progs/kray_maps.h#L23))을 조회해 `bpf_map_update_elem()`에 넘깁니다.\n\n```c\n/* progs/tracer_l5_syscall.bpf.c 패턴: BPF 512B(강제 320B) 스택을 쓰지 않는 안전한 맵 초기화 */\nu32 zero_key = 0;\nstruct tid_ctx_t *zero_ctx = zero_ctx_map.lookup(&zero_key);\nif (!zero_ctx)\n    return 0;\nactive_ctx_map.update(&tid, zero_ctx);\n```\n\n---\n\n## Step 3. SoftIRQ → 프로세스 문맥 인계와 CO-RE 열거형 가드 작성\n\n1. **패킷 경계 증명 (`L2 XDP`)**: [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136)에서 Ethernet·VLAN·IPv4/IPv6·TCP 헤더를 한 단계 읽을 때마다 반드시 `(void *)(hdr + 1) > data_end`를 검사해 검증기 증명을 통과합니다.\n2. **SoftIRQ → 프로세스 인계 (`L4` → `L5`)**: SoftIRQ에서 `ingress_flow_map[flow_key]`에 `{ req_id, tcp_rcv_ts }`를 저장하고, 프로세스 문맥의 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L13-L71)가 4-튜플로 이를 꺼내 `dwell_ns = now - tcp_rcv_ts`를 계산한 뒤 `active_ctx_map[tid]`와 `sock_req_map[(u64)sk]`에 바인딩합니다.\n3. **커널 버전 독립적 `QUEUE_PURGE` 드롭 필터 (`CO-RE`)**: RHEL 9(`5.14` 백포트)와 업스트림 `Linux 6.11+`에서 `SKB_DROP_REASON_QUEUE_PURGE` 열거형 숫자 값이 달라질 수 있으므로 [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L641-L664)처럼 무시 접미사(`___kray`) CO-RE 열거형과 `is_benign_skb_drop_reason()`으로 런타임 해석합니다:\n\n```c\n/* progs/tracer_l4_tcp.bpf.c#L641-L664 실제 CO-RE 패턴 */\nenum skb_drop_reason___kray {\n    SKB_DROP_REASON_QUEUE_PURGE___kray = 97,\n};\n\nstatic __always_inline bool is_benign_skb_drop_reason(int reason)\n{\n    if (reason <= 2)\n        return true;\n    if (bpf_core_enum_value_exists(enum skb_drop_reason___kray, SKB_DROP_REASON_QUEUE_PURGE___kray)) {\n        if ((u64)reason == bpf_core_enum_value(enum skb_drop_reason___kray, SKB_DROP_REASON_QUEUE_PURGE___kray))\n            return true;\n    }\n    return false;\n}\n```\n\n---\n\n## Step 4. 6개 마이크로 모듈 컴파일 · 단일 오브젝트 링크 · 스켈레톤 생성 실습\n\n실제 `ebpf-wire-to-code-tracer` 가상 머신에서 `-Wframe-larger-than=320 -Wall -Werror` 엄격 규칙으로 6개 `.bpf.c`를 컴파일하고 통합 `tracer_kernel_bpf.o` 및 `tracer_kernel.skel.h`를 생성해 확인합니다:\n\n```bash\nssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && rm -f tracer_kernel_bpf.o tracer_kernel.skel.h && make -C progs clean && make bpf skeleton && ls -lh progs/*.bpf.o tracer_kernel_bpf.o tracer_kernel.skel.h'\n```\n\n### 정상 기대 출력 판정\n- `clang -target bpf -mcpu=v3 -D__TARGET_ARCH_arm64 -DKRAY_BPF_CORE -O2 -g ... -Wframe-larger-than=320 -Wall -Werror` 0경고 통과.\n- `progs/tracer_l2_xdp.bpf.o` ~ `progs/tracer_l7_uprobe.bpf.o` 6개 오브젝트, 통합 `tracer_kernel_bpf.o`, 생성된 C 스켈레톤 `tracer_kernel.skel.h`가 오류 없이 생성됩니다.\n\n다음 [[제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기](08_build_static_daemon_and_uprobe.md)에서는 이 스켈레톤을 로드해 링버퍼 이벤트를 소비하는 정적 C 데몬을 직접 제작·빌드합니다."
    },
    {
      "id": "08_build_static_daemon_and_uprobe",
      "order": 8,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기",
      "summary": "학습 단계: Stage 3 · 제작하기 (2/3장 · 전체 8/9장) — 커널 스켈레톤(tracer_kernel.skel.h)을 적재해 이벤트를 소비하는 사용자 공간 C 데몬(daemon/)의 핵심 5대 메커니즘(적재 전 autoload 프루닝 · cgroup v2 저메모리 축소 · AArch64 dmb ishld 링버퍼 소비 · .eh_frame 예외 안전 Uprobe · musl -static 무의존 정적 빌드)과 네이티브 C 검증기 테스트(test_progs.c) 제작 방법을 다룹니다.",
      "headings": [
        "1. 데몬 모듈 분해 구조 (daemon/ — 7개 파일)",
        "Step 1. 적재 전 autoload 프루닝과 cgroup v2 저메모리 축소 순서",
        "Step 2. AArch64 약한 메모리 순서(dmb ishld)와 .eh_frame 안전 Uprobe",
        "Step 3. 네이티브 빌드 · ARM64 dmb 디스어셈블리 · test_progs 검증기 테스트 실습",
        "Step 4. 릴리스용 무의존 musl -static 정적 바이너리 빌드 및 ELF 하드닝 검증"
      ],
      "path": "docs/learning/08_build_static_daemon_and_uprobe.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/08_build_static_daemon_and_uprobe.md",
      "markdown": "# [제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기\n\n> **학습 단계**: **Stage 3 · 제작하기 (2/3장 · 전체 8/9장)** — 커널 스켈레톤(`tracer_kernel.skel.h`)을 적재해 이벤트를 소비하는 사용자 공간 C 데몬(`daemon/`)의 핵심 5대 메커니즘(적재 전 autoload 프루닝 · `cgroup v2` 저메모리 축소 · AArch64 `dmb ishld` 링버퍼 소비 · `.eh_frame` 예외 안전 Uprobe · `musl -static` 무의존 정적 빌드)과 네이티브 C 검증기 테스트(`test_progs.c`) 제작 방법을 다룹니다.\n>\n> **이전 장**: [[제작하기 07] 커널 Extended Berkeley Packet Filter (eBPF) 프로브와 맵 직접 설계·빌드하기](07_build_kernel_bpf_probe_and_maps.md) · **다음 장**: [[제작하기 09] 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축하기](09_build_python_cli_and_verification_gates.md)\n\n---\n\n## 1. 데몬 모듈 분해 구조 (`daemon/` — 7개 파일)\n\n| 파일 | 단일 책임 (Single Responsibility) | 핵심 심볼 |\n| :--- | :--- | :--- |\n| [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c) | 옵션 파싱(`getopt_long`), 맵 크기 조정, `autoload` 프루닝, 스켈레톤 적재·폴링·탈착 루프 | `apply_bpf_map_sizing`, `apply_bpf_autoload_filters`, `attach_optional_uprobes`, `main` |\n| [`daemon/daemon_types.h`](../../daemon/daemon_types.h) | 설정 상태, 저메모리 플래그, 원자적 종료·통계 카운터, 9슬롯 계층 요약(`L5` vs `L7 App Gap`) | `s_cgroup_low_headroom`, `KRAY_STAT_SLOT_APP_GAP`, `KRAY_RINGBUF_DEFAULT_MB` |\n| [`daemon/daemon_preflight.h`](../../daemon/daemon_preflight.h) | 권한(`CAP_BPF`/`CAP_PERFMON`/`CAP_NET_ADMIN`), BTF, `/sys/fs/bpf`, `cgroup v2` 메모리 여유분 사전 점검 | `check_system_prerequisites`, `check_cgroup_v2_memory_headroom` |\n| [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) | ELF `.symtab`/`.dynsym` 심볼 오프셋 해석, AArch64 `.eh_frame` FDE 경계 분석 및 하드웨어 `RET`/`RETAA`/`RETAB` 오프셋 스캔 | `resolve_elf_symbol_offset`, `collect_elf_func_ret_offsets`, `scan_aarch64_ret_offsets` |\n| [`daemon/daemon_sweeper.h`](../../daemon/daemon_sweeper.h) | tracefs `r2048` `kretprobe` 풀 등록(`nmissed == 0`), 30초 TTL 고아 플로우 청소, XDP 해제 | `kray_attach_kernel_program`, `sweep_stale_flows`, `flush_orphan_xdp` |\n| [`daemon/daemon_hist.h`](../../daemon/daemon_hist.h) | Always-On `7×32` `log2(µs)` Per-CPU 히스토그램 합산, `p50/p95/p99/p999` 보간 및 JSON 포맷 | `kray_hist_aggregate_percpu`, `kray_hist_format_json_line` |\n| [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h) | AArch64 `__ATOMIC_ACQUIRE` 링버퍼 소비, ANSI/JSON Lines 포맷, 9슬롯 판정 & 히스토그램 표 출력 | `__atomic_thread_fence`, `kray_print_always_on_hist_table`, `print_always_on_kernel_histogram` |\n\n---\n\n## Step 1. 적재 전 `autoload` 프루닝과 `cgroup v2` 저메모리 축소 순서\n\n`libbpf` 스켈레톤은 반드시 **`open()` → 크기·autoload 조정 → `load()` → `attach()`** 순서를 지켜야 합니다(`load()` 이후에는 맵 크기와 검증기 비용을 되돌릴 수 없습니다).\n\n```c\n/* daemon/tracer_daemon.c 실제 생명주기 패턴 (configure_bpf_maps_and_autoload 래퍼 경유) */\nstruct tracer_kernel_bpf *skel = tracer_kernel_bpf__open();\n/* 1) cgroup v2 가용 메모리 < 64 MiB면 링버퍼 <= 2 MiB(기본 1 MiB) + 8개 LRU 2048 축소 */\napply_bpf_map_sizing(skel);\n/* 2) -i/-b/-L 옵션에 따라 불필요한 프로브는 검증기 로드 자체를 생략(RCU 탈착 시간 단축) */\napply_bpf_autoload_filters(skel, uprobe_offset_cnt, &skipped_sched);\n/* 3) 커널 CO-RE 재배치 + Verifier 검증 적재 */\ntracer_kernel_bpf__load(skel);\n```\n\n---\n\n## Step 2. AArch64 약한 메모리 순서(`dmb ishld`)와 `.eh_frame` 안전 Uprobe\n\n1. **AArch64 링버퍼 소비 배리어**: [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L417)에서 링버퍼 이벤트 콜백 진입 시 `__atomic_thread_fence(__ATOMIC_ACQUIRE)`를 배치해 `aarch64` 기계어에 `dmb ishld`가 생성되도록 보장합니다.\n2. **AArch64 예외 안전 복귀 Uprobe**: ARM64에서는 일반 `uretprobe`가 Link Register(`X30`)를 트램펄린으로 바꿔 C++ 예외 언와인딩 시 `SIGABRT`를 일으킬 수 있습니다. 이를 막기 위해 [`collect_elf_func_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L684)가 `.symtab`/`.dynsym` 또는 `.eh_frame` FDE에서 대상 함수 경계를 구하고, [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)로 `RET`/`RETAA`/`RETAB` 기계어 오프셋을 스캔해 [`attach_optional_uprobes`](../../daemon/tracer_daemon.c#L672)가 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260)을 직접 부착합니다 *(적용 경계: 네이티브 ELF 실행 파일·`.so` 전용이며, 초당 `10,000`건 초과 시 커널 적응형 속도 제한기가 1초 동안 억제합니다)*.\n\n---\n\n## Step 3. 네이티브 빌드 · ARM64 `dmb` 디스어셈블리 · `test_progs` 검증기 테스트 실습\n\n```bash\n# 1) ebpf-wire-to-code-tracer 가상 머신에서 tracer_daemon 및 test_progs 빌드\nssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && make tracer_daemon test_progs'\n\n# 2) 빌드된 ARM64 바이너리에 실제 dmb ishld 메모리 배리어가 포함되었는지 디스어셈블리 검증\nssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && objdump -d tracer_daemon | grep -m 3 dmb'\n\n# 3) 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트(tests/native/test_progs.c) 전량 실행\nssh ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'\n```\n\n---\n\n## Step 4. 릴리스용 무의존 `musl -static` 정적 바이너리 빌드 및 ELF 하드닝 검증\n\n사용자 공간 공유 라이브러리(`glibc`) 버전 충돌을 없애기 위해 릴리스 파이프라인([`.github/workflows/release.yml`](../../.github/workflows/release.yml#L54-L93))은 Alpine 3.21 컨테이너에서 다음 플래그로 정적 링크합니다 *(단, 사용자 공간 `musl` 정적 링크는 커널 eBPF 적재 호환성과 별개이며, 커널 측 `rx_sk`/BTF 요건을 충족해야 합니다. 로컬 실커널 검증은 Rocky Linux 9.8 가상 머신 `ebpf-wire-to-code-tracer` 1대 기준이며 Ubuntu는 미검증)*:\n\n```bash\n# 릴리스 파이프라인 표준 정적 빌드 플래그 (공유 라이브러리 0개 · 비실행 스택 · 디버그 심볼 스트립)\nmake tracer_daemon \\\n  KRAY_DAEMON_CFLAGS=\"-static -Wl,-z,noexecstack -I/tmp/libbpf-stage/usr/include\" \\\n  LIBBPF_LDFLAGS=\"/tmp/libbpf-stage/usr/lib/libbpf.a /usr/lib/libelf.a /usr/lib/libz.a /usr/lib/libzstd.a $EXTRA_LIBS\"\nstrip --strip-debug ./tracer_daemon\n```\n- **하드닝 자동 게이트 ([`scripts/verify_release_gate.py`](../../scripts/verify_release_gate.py))**: `.dynamic` 섹션(`PT_DYNAMIC` 프로그램 헤더) `0`개(완전 정적), `GNU_STACK` `RW`(실행 불가 스택, `RWE` 금지), 디버그 섹션 스트립 완료를 ELF 헤더 파싱으로 검증합니다.\n\n이제 마지막 [[제작하기 09] 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축하기](09_build_python_cli_and_verification_gates.md)에서 이 정적 데몬을 로컬·원격에서 제어하고 회귀를 차단하는 제어 평면과 자동 검증 체계를 완성합니다."
    },
    {
      "id": "09_build_python_cli_and_verification_gates",
      "order": 9,
      "part": "build",
      "part_label": "Stage 3 · 제작하기",
      "title": "[제작하기 09] 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축하기",
      "summary": "학습 단계: Stage 3 · 제작하기 (3/3장 · 전체 커리큘럼 완결 · 전체 9/9장) — 외부 pip 의존성 0개인 Python 3.9+ 제어 평면(kray/)의 계층형 아키텍처, POSIX 실패 닫힘 명령줄 계약, SSH ControlMaster 원격 스트리밍, 그리고 이 저장소가 문서-코드 불일치와 실사용 결함을 차단하는 4중 자동 검증 게이트를 직접 설계·확장하는 방법입니다.",
      "headings": [
        "1. 제어 평면 계층 아키텍처 (Functional Core, Imperative Shell (함수형 코어, 명령형 셸) & FF-01..09)",
        "Step 1. 실패 닫힘(Fail-Closed) 명령줄 계약 구현 패턴",
        "Step 2. 64바이트 C ↔ Python ctypes ABI 1:1 패킹 검증",
        "Step 3. 4중 자동 검증 게이트 직접 실행·확장하기",
        "4. 확장 시 지켜야 할 경계와 다음 과제"
      ],
      "path": "docs/learning/09_build_python_cli_and_verification_gates.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/09_build_python_cli_and_verification_gates.md",
      "markdown": "# [제작하기 09] 무의존 Python 제어 평면과 4중 검증 게이트 직접 구축하기\n\n> **학습 단계**: **Stage 3 · 제작하기 (3/3장 · 전체 커리큘럼 완결 · 전체 9/9장)** — 외부 `pip` 의존성 `0`개인 `Python 3.9+` 제어 평면(`kray/`)의 계층형 아키텍처, POSIX 실패 닫힘 명령줄 계약, `SSH ControlMaster` 원격 스트리밍, 그리고 이 저장소가 문서-코드 불일치와 실사용 결함을 차단하는 **4중 자동 검증 게이트**를 직접 설계·확장하는 방법입니다.\n>\n> **이전 장**: [[제작하기 08] 정적 사용자 공간 C 데몬 (musl -static)과 ARM64 안전 Uprobe 제작하기](08_build_static_daemon_and_uprobe.md) · **전체 목차**: [문서 허브 (`docs/README.md`)](../README.md)\n\n---\n\n## 1. 제어 평면 계층 아키텍처 (`Functional Core, Imperative Shell (함수형 코어, 명령형 셸)` & `FF-01..09`)\n\n`kray/` 패키지는 외부 라이브러리 없이 표준 라이브러리만 사용하며, [`tests/test_advanced_quality.py`](../../tests/test_advanced_quality.py)의 아키텍처 적합도 함수 (Architectural Fitness Functions, `FF-01..09`)가 매 변경마다 아래 규칙을 자동 강제합니다.\n\n| 계층 | 디렉터리 | 역할 및 순수성 규칙 | 아키텍처 적합도 게이트 |\n| :--- | :--- | :--- | :--- |\n| **L0 순수 도메인** | `kray/abi/`, `kray/proto/`, `kray/sla/openloop_stats.py` | 64B `ctypes` ABI, 22/30 프로토콜 해부, Open-Loop 통계(네트워크·파일 입출력 `0`건) | `FF-04/05/09`: 순환 의존 `0`건, 입출력 모듈 로드 `0`건 |\n| **L1 전송·보안 어댑터** | `kray/transport/` | `SSH ControlMaster`, `NO_COLOR`, 정규식 서비스 거부 공격 (Regular Expression Denial of Service, ReDoS) 방어, 안전한 프로세스 종료 | `FF-01..03`: 함수 `<= 65`줄, 파라미터 `<= 7`, 중첩 `<= 3`, 순환 복잡도 (Cyclomatic Complexity, CC) `<= 12` |\n| **L2 런타임·상관·렌더** | `kray/runtime/`, `kray/correlator/`, `kray/render/`, `kray/gateway/` | 라이브 캡처 파서, 7계층 진단 JSON(`L7_APP_PROCESSING_GAP` 포함), SVG/HTML 대시보드, 게이트웨이 | `FF-06`: 모듈당 `imports <= 15`, 외부 결합도 (Efferent Coupling, Ce) `<= 12` |\n| **L3 명령줄 진입점** | `bin/kray`, `kray/cli/` | 지연 디스패치(`importlib`), `--host`/`--daemon` 전파, 실패 닫힘 `EX_USAGE (64)` | `test_cli_installable.py`: `stdout`/`stderr` 순수성 및 격리 설치 검증 |\n\n---\n\n## Step 1. 실패 닫힘(Fail-Closed) 명령줄 계약 구현 패턴\n\n운영자가 프로덕션 `kray trace`에 데모 전용 옵션(`--proto`, `-u/--url`, `--no-autostart`)을 실수로 넘겼을 때 조용히 무시하거나 가짜 데이터를 돌려주지 않도록, [`_reject_demo_only_flags_in_production`](../../kray/cli/kray_trace.py#L195)이 실행 직전 `BSD <sysexits.h>` `EX_USAGE (64)`로 즉시 차단합니다.\n\n```python\n# kray/cli/kray_trace.py 실패 닫힘 가드 패턴\n# --demo 없이 데모 전용 플래그가 들어오면 stderr에 안내 후 EX_USAGE(64) 반환\nif flag in (\"--proto\", \"-u\", \"--url\", \"--custom-url\", \"--no-autostart\"):\n    sys.stderr.write(f\"Error: Option '{flag}' is not supported in direct trace mode...\\n\")\n    return EX_USAGE  # 64\n```\n\n---\n\n## Step 2. 64바이트 C ↔ Python `ctypes` ABI 1:1 패킹 검증\n\n커널 [`struct kray_event_t`](../../progs/kray_abi.h#L172-L189)와 Python [`KrayEvent`](../../kray/abi/events.py#L64)의 바이트 크기가 단 1바이트라도 어긋나면 모든 텔레메트리가 깨집니다. 오프라인 단위 테스트에서 `ctypes.sizeof(KrayEvent) == 64`를 항상 검증합니다:\n\n```bash\npython3 -B -c 'import ctypes; from kray.abi.events import KrayEvent; assert ctypes.sizeof(KrayEvent) == 64; print(\"ABI OK:\", ctypes.sizeof(KrayEvent), \"bytes\")'\n```\n\n---\n\n## Step 3. 4중 자동 검증 게이트 직접 실행·확장하기\n\n새 프로브, 런타임, 또는 학습 문서를 추가한 뒤에는 아래 4개 게이트를 모두 통과시켜 **문서·코드·실동작·웹 쇼케이스**의 일치를 확정합니다.\n\n```bash\n# 게이트 1) 아키텍처 적합도(FF-01..09) · 변이 테스트(>=85%) · 설치/보안 단위 스위트\npython3 -B -m unittest tests.test_advanced_quality tests.test_cli_installable tests.test_round5_security_regressions -v\n\n# 게이트 2) 문서-코드 줄 번호·심볼 앵커 회귀 및 정적 웹 (OWASP Application Security Verification Standard, ASVS · GIF89a · 경로 살균) 엄격 감사\npython3 -B -m unittest tests.test_all_command_scenarios.TestAllCommandScenarios.test_scen_105_documentation_consistency_and_clickable_links tests.test_showcase_site -v\npython3 -B scripts/build_site.py --check --strict --json\n\n# 게이트 3) 모의 서버 없는 6단계 실제 런타임 종단 간 검증 (Node.js · 자바 가상 머신 · Python · Native C)\npython3 -B scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer\n\n# 게이트 4) 선언형 VHS 터미널 녹화 문법 검증 + 100대 단일 가상 머신 랩 전수 검증\nvhs validate tapes/*.tape\nkray --host ebpf-wire-to-code-tracer verify all-100 --live\n```\n\n---\n\n## 4. 확장 시 지켜야 할 경계와 다음 과제\n\n- **코드 스타일·헤더 규칙**: 모든 Python 소스·테스트 파일은 `ruff check` `0`건과 coralstay 워크스페이스 주석 검사 도구인 `source-header lint` (`YAML` 헤더 + `[왜] [동작] [확인] [한계]` 4절)를 통과해야 합니다.\n- **향후 보류 과제 (`ADR-01` 경계 및 `ADR-02 Proposed`)**: 본 커리큘럼과 `v2.0.4`은 1:1 운영체제 스레드 및 순차 HTTP/1.1 모델을 정격으로 삼습니다. **1차 보류 설계 제안서 ([ADR-02](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md))** 는 Java (`Virtual Thread` · `WebFlux / Netty`), Node.js (`libuv` 동시 인터리빙), Python (`asyncio / FastAPI / Uvicorn`)의 `M:N` 소켓 경로 교차 오염 차단과 멀티 커널 `Step 0` 이식성·꼬리 스택 수집을 다루며, **Go `goroutine (runtime.g)` · Rust `Tokio`** 와 **HTTP/2·gRPC 단일 소켓 다중 스트림 인터리빙 분리 ([ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md))** 는 `ADR-02` 1차 범위에서도 제외된 별도 보류 경계로 유지합니다.\n\n**이론 (`01`~`03`) → 사용하기 (`04`~`06`) → 제작하기 (`07`~`09`)** 전체 9장 커리큘럼을 모두 마쳤습니다. 심화 원전·포스트모템·10권 아카이브는 [문서 허브 (`docs/README.md`)](../README.md)와 [외부 원전 허브 (`ref/README.md`)](../../ref/README.md)에서 이어서 탐색할 수 있습니다."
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
      "summary": "1,000 RPS 정격 2.209% BPF CPU, 18맵 기준선 21.21 MiB memlock, kretprobe nmissed=0, 54훅 ABABAB 서비스 지연 p99.9 +104.78% 주의 실측 보고서.",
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
