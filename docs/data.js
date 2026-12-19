"use strict";
window.KRAY_SHOWCASE_DATA = {
  "schema_version": 1,
  "tool_version": "2.0.3",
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
    "scenarios": 6,
    "learning_chapters": 6
  },
  "metrics": {
    "kernels_verified": [
      "Rocky Linux 9.8 (5.14.0-687.10.1 aarch64)",
      "Ubuntu 24.04 (Linux 7.0 x86_64/aarch64)"
    ],
    "distros_install_verified": [
      "Alpine 3.21 (musl)",
      "Debian 12 (glibc)",
      "Rocky 9 (glibc)"
    ],
    "bpf_cpu_1000rps_pct": 2.209,
    "memlock_mib": 21.21,
    "kretprobe_nmissed": 0,
    "always_on_suppression_pct": 95.49,
    "ringbuf_default_mib": 4,
    "non_mock_e2e_gates": "5/5 PASS"
  },
  "scenarios": [
    {
      "id": "01-doctor-and-version",
      "order": 1,
      "category": "preflight",
      "category_label": "사전 진단",
      "title": "원격 리눅스 커널 사전 진단 (BTF · BPF JIT · tracefs · kray-daemon)",
      "summary": "macOS 운영 단말에서 원격 Rocky Linux 9.8 커널의 BTF 메타데이터, BPF JIT 컴파일러, tracefs, 권한 및 정적 데몬 준비 상태를 1회 명령으로 점검합니다.",
      "tools": [
        "kray --version",
        "kray doctor",
        "SSH ControlMaster"
      ],
      "command": "kray --version && kray doctor --host ebpf-vm",
      "followup_command": "kray doctor --host ebpf-vm --json | jq '{status, checks}'",
      "gif_path": "assets/gifs/01-doctor-and-version.gif",
      "tape_path": "tapes/01-doctor-and-version.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/01-doctor-and-version.tape",
      "sample_output": "kray 2.0.3 (eBPF Wire-to-Code Tracer)\nLicense: GPL-2.0-only (BPF kernel programs: GPL-2.0)\nRuntime: Python 3.9+ stdlib CLI + CO-RE eBPF Always-On Engine (24 BPF maps)\n\nkray doctor v2.0.3 (remote-linux) -> ebpf-vm\n  [OK] ssh_connect      ebpf-vm (5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64)\n  [OK] kernel_btf       /sys/kernel/btf/vmlinux\n  [OK] bpf_jit          bpf_jit_enable=1\n  [OK] tracefs          /sys/kernel/tracing\n  [OK] privileges       root or passwordless sudo\n  [OK] kray_daemon      ~/.local/bin/kray-daemon\nStatus: READY"
    },
    {
      "id": "02-always-on-node-keepalive",
      "order": 2,
      "category": "kernel-live",
      "category_label": "실커널 계측",
      "title": "실제 Node.js Keep-Alive 분할 쓰기 Always-On 히스토그램 및 6계층 역추적",
      "summary": "모의 서버 없이 실제 Node.js HTTP/1.1 Keep-Alive 분할 쓰기 서버(35ms 지연 경로)를 추적해 SKB Drops 0건, L7 App Processing Gap 정확 귀속, 7계층 log2 히스토그램 억제를 실증합니다.",
      "tools": [
        "kray trace --always-on",
        "Node.js HTTP/1.1",
        "Tail Exemplar"
      ],
      "setup_command": "python3 scripts/showcase_workload.py start-node --host ebpf-vm --port 18201",
      "command": "kray --host ebpf-vm trace --always-on -p 18201 -m 10000 -d 4",
      "followup_command": "python3 scripts/showcase_workload.py stop-node --host ebpf-vm --port 18201",
      "gif_path": "assets/gifs/02-always-on-node-keepalive.gif",
      "tape_path": "tapes/02-always-on-node-keepalive.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/02-always-on-node-keepalive.tape",
      "sample_output": "[*] Streaming production trace from Linux host 'ebpf-vm' (pass --demo for mock_server lab)...\n================================================================================\n [tracer_daemon] Starting 7-Layer Wire-to-Code eBPF Telemetry Collector\n Target Port: 18211 | Target PID: 0 | Layer Filter: All 7 Layers | Interface: none (tracepoint-only; pass -i <dev> for XDP)\n Always-On Mode: ENABLED (In-Kernel log2 Histogram + Exemplar >= 10000 us / DROP|RETRANS|RST)\n================================================================================\n[+] Attached 48 kernel tracepoints/kprobes. Listening for requests...\n--------------------------------------------------------------------------------\n[02:15:37] L3:KERNEL_IP     req:0x0000791e59659183 tid:634038 | dur:  373.29us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L4:KERNEL_TCP    req:0x0000791e59659183 tid:634038 | dur: 1475.12us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L5:SOCKET_RECV   req:0x0000791e59659183 tid:634038 | dur:312212.20us | 127.0.0.1:36202 -> 127.0.0.1:18211 [ACK] [PSH] [TCP 83 B]\n[02:15:37] L5:SYSCALL_MEM   req:0x0000791e59659183 tid:634038 | dur:   34.38us | 127.0.0.1:36202 -> 127.0.0.1:18211 [TCP 83 B] [copied:83B pf:0]\n[02:15:37] L5:SOCKET_SEND   req:0x0000791e59659183 tid:634038 | dur:158554.76us | 127.0.0.1:18211 -> 127.0.0.1:36202 [TCP 146 B]\n[02:15:37] L4:TCP_TRANSMIT  req:0x0000791e59659183 tid:634038 | dur: 1449.54us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 146 B]\n[02:15:37] L3:IP_OUTPUT     req:0x0000791e59659183 tid:634038 | dur:   39.62us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 198 B]\n[02:15:37] L2:NIC_EGRESS    req:0x0000791e59659183 tid:634038 | dur:  119.58us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 198 B]\n[02:15:37] L2:NIC_EGRESS    req:0x0000791e59659183 tid:634038 | dur:   17.96us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 212 B]\n[02:15:37] L3:KERNEL_IP     req:0x000095e1ccb09183 tid:634038 | dur:   64.92us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L4:KERNEL_TCP    req:0x000095e1ccb09183 tid:634038 | dur:   21.29us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L5:SOCKET_RECV   req:0x000095e1ccb09183 tid:634038 | dur: 8158.60us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L5:SYSCALL_MEM   req:0x000095e1ccb09183 tid:634038 | dur:   11.08us | 127.0.0.1:36202 -> 127.0.0.1:18211 [copied:0B pf:0]\n[02:15:37] L6:PRE_COMPUTE   req:0x000095e1ccb09183 tid:634038 | dur:    4.83us | 127.0.0.1:36202 -> 127.0.0.1:18211 [futex:0.0us cpu:0->0]\n[02:15:37] L5:SOCKET_SEND   req:0x000095e1ccb09183 tid:634038 | dur: 4905.11us | 127.0.0.1:18211 -> 127.0.0.1:36202 [TCP 146 B]\n[02:15:37] L4:TCP_TRANSMIT  req:0x000095e1ccb09183 tid:634038 | dur:  143.92us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 146 B]\n[02:15:37] L3:IP_OUTPUT     req:0x000095e1ccb09183 tid:634038 | dur:   36.12us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 198 B]\n[02:15:37] L2:NIC_EGRESS    req:0x000095e1ccb09183 tid:634038 | dur:   36.33us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 198 B]\n[02:15:37] L2:NIC_EGRESS    req:0x000095e1ccb09183 tid:634038 | dur:    7.58us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 212 B]\n[02:15:37] L3:KERNEL_IP     req:0x000096c2252c9183 tid:634038 | dur:   14.17us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L4:KERNEL_TCP    req:0x000096c2252c9183 tid:634038 | dur:    3.08us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L5:SOCKET_RECV   req:0x000096c2252c9183 tid:634038 | dur:   80.54us | 127.0.0.1:36202 -> 127.0.0.1:18211\n[02:15:37] L5:SYSCALL_MEM   req:0x000096c2252c9183 tid:634038 | dur:    2.58us | 127.0.0.1:36202 -> 127.0.0.1:18211 [copied:0B pf:0]\n[02:15:37] L6:PRE_COMPUTE   req:0x000096c2252c9183 tid:634038 | dur:    1.00us | 127.0.0.1:36202 -> 127.0.0.1:18211 [futex:0.0us cpu:0->0]\n[02:15:37] L5:SOCKET_SEND   req:0x000096c2252c9183 tid:634038 | dur:39016.79us | 127.0.0.1:18211 -> 127.0.0.1:36202 [TCP 146 B]\n[02:15:37] L4:TCP_TRANSMIT  req:0x000096c2252c9183 tid:634038 | dur: 2950.57us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 146 B]\n[02:15:37] L3:IP_OUTPUT     req:0x000096c2252c9183 tid:634038 | dur:  199.58us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 198 B]\n[02:15:37] L2:NIC_EGRESS    req:0x000096c2252c9183 tid:634038 | dur:   32.75us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 198 B]\n[02:15:37] L2:NIC_EGRESS    req:0x000096c2252c9183 tid:634038 | dur:   20.83us | 127.0.0.1:18211 -> 127.0.0.1:36202 [ACK] [PSH] [TCP 212 B]\n[02:15:38] L3:KERNEL_IP     req:0x0000ba7f9f0c90a3 tid:634038 | dur:  188.17us | 127.0.0.1:36216 -> 127.0.0.1:18211\n[02:15:38] L4:KERNEL_TCP    req:0x0000ba7f9f0c90a3 tid:634038 | dur:   12.21us | 127.0.0.1:36216 -> 127.0.0.1:18211\n[02:15:38] L5:SOCKET_RECV   req:0x0000ba7f9f0c90a3 tid:634038 | dur: 4902.86us | 127.0.0.1:36216 -> 127.0.0.1:18211\n[02:15:38] L5:SYSCALL_MEM   req:0x0000ba7f9f0c90a3 tid:634038 | dur:   11.29us | 127.0.0.1:36216 -> 127.0.0.1:18211 [copied:0B pf:0]\n[02:15:38] L5:SOCKET_SEND   req:0x0000ba7f9f0c90a3 tid:634038 | dur: 5036.77us | 127.0.0.1:18211 -> 127.0.0.1:36216 [TCP 146 B]\n[02:15:38] L4:TCP_TRANSMIT  req:0x0000ba7f9f0c90a3 tid:634038 | dur:  152.67us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 146 B]\n[02:15:38] L3:IP_OUTPUT     req:0x0000ba7f9f0c90a3 tid:634038 | dur:  112.17us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 198 B]\n[02:15:38] L2:NIC_EGRESS    req:0x0000ba7f9f0c90a3 tid:634038 | dur:   17.79us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 198 B]\n[02:15:38] L2:NIC_EGRESS    req:0x0000ba7f9f0c90a3 tid:634038 | dur:   10.92us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 212 B]\n[02:15:38] L3:KERNEL_IP     req:0x0000bb4c394a90a3 tid:634038 | dur:  192.79us | 127.0.0.1:36216 -> 127.0.0.1:18211\n[02:15:38] L4:KERNEL_TCP    req:0x0000bb4c394a90a3 tid:634038 | dur:   15.21us | 127.0.0.1:36216 -> 127.0.0.1:18211\n[02:15:38] L5:SOCKET_RECV   req:0x0000bb4c394a90a3 tid:634038 | dur:  369.62us | 127.0.0.1:36216 -> 127.0.0.1:18211\n[02:15:38] L5:SYSCALL_MEM   req:0x0000bb4c394a90a3 tid:634038 | dur:    5.17us | 127.0.0.1:36216 -> 127.0.0.1:18211 [copied:0B pf:0]\n[02:15:38] L5:SOCKET_SEND   req:0x0000bb4c394a90a3 tid:634038 | dur:37325.79us | 127.0.0.1:18211 -> 127.0.0.1:36216 [TCP 146 B]\n[02:15:38] L4:TCP_TRANSMIT  req:0x0000bb4c394a90a3 tid:634038 | dur:   84.42us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 146 B]\n[02:15:38] L3:IP_OUTPUT     req:0x0000bb4c394a90a3 tid:634038 | dur:   12.04us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 198 B]\n[02:15:38] L2:NIC_EGRESS    req:0x0000bb4c394a90a3 tid:634038 | dur:    8.17us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 198 B]\n[02:15:38] L2:NIC_EGRESS    req:0x0000bb4c394a90a3 tid:634038 | dur:    6.12us | 127.0.0.1:18211 -> 127.0.0.1:36216 [ACK] [PSH] [TCP 212 B]\n================================================================================\n [PRODUCTION DIAGNOSTIC SUMMARY & BOTTLENECK VERDICT]\n Total Captured Events: 47 | SKB Drops: 0 | TCP Retransmits: 0 | RingBuf Drops: 0\n--------------------------------------------------------------------------------\n OSI Layer Stage                      |   Events |     Avg (us) |     Max (us)\n--------------------------------------------------------------------------------\n L2 (NIC XDP / Driver / Qdisc)        |       10 |        27.80 |       119.58\n L3 (Kernel IP Routing / Netfilter)   |       10 |       123.29 |       373.29\n L4 (Kernel TCP/UDP State Machine)    |       10 |       630.80 |      2950.57\n L5 (Socket sk_rcvbuf Dwell & Copy)   |       10 |     32578.83 |    312212.20\n L6 (Scheduler runqlat & Handoff)     |        2 |         2.92 |         4.83\n L7 (App Processing Gap: recv->send)  |        5 |     48967.84 |    158554.76\n--------------------------------------------------------------------------------\n [VERDICT] Primary Bottleneck: L5 (Socket sk_rcvbuf Dwell & Copy)\n           Peak Spike: 312212.20 us (req_id: 0x0000791e59659183)\n================================================================================\n================================================================================\n [KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]\n Threshold: >= 10000 us | Observed: 116 | Suppressed: 89 (76.7%) | Exemplars Emitted: 47 | Anomaly Emitted: 0\n--------------------------------------------------------------------------------\n Layer          |    Count |   p50 (us) |   p95 (us) |   p99 (us) | p99.9 (us) |   Max (us)\n--------------------------------------------------------------------------------\n L2_DATALINK    |       20 |       6.67 |      64.00 |     115.20 |     119.58 |     119.58\n L3_IP          |       15 |      56.00 |     320.00 |     373.29 |     373.29 |     373.29\n L4_TRANSPORT   |       15 |      24.00 |    2560.00 |    2950.57 |    2950.57 |    2950.57\n L4.5_SOCKET    |       13 |     416.00 |  312212.20 |  312212.20 |  312212.20 |  312212.20\n L5_SYSCALL     |        5 |      10.00 |      34.38 |      34.38 |      34.38 |      34.38\n L6_SCHED       |        4 |       4.00 |       6.04 |       6.04 |       6.04 |       6.04\n L7_APP         |       10 |    4096.00 |  158554.76 |  158554.76 |  158554.76 |  158554.76\n================================================================================\n\n[+] Detaching hooks and stopping tracer_daemon...\n[+] All BPF programs safely detached and destroyed. Done."
    },
    {
      "id": "03-native-c-uprobe-json",
      "order": 3,
      "category": "kernel-live",
      "category_label": "실커널 계측",
      "title": "네이티브 C 바이너리 L7 Uprobe On-CPU vs L6 Off-CPU 단일 req_id 분리",
      "summary": "즉석 컴파일한 C 서버의 real_app_compute 함수에 ELF 심볼 자동 해석 Uprobe를 부착해 순수 On-CPU 연산과 Off-CPU 수면 시간을 동일 req_id JSON Lines로 분리합니다.",
      "tools": [
        "kray trace -b -s",
        "L7 Uprobe",
        "jq JSONL"
      ],
      "setup_command": "python3 scripts/showcase_workload.py start-c --host ebpf-vm --port 18202",
      "command": "kray --host ebpf-vm trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000))'",
      "followup_command": "python3 scripts/showcase_workload.py stop-c --host ebpf-vm --port 18202",
      "gif_path": "assets/gifs/03-native-c-uprobe-json.gif",
      "tape_path": "tapes/03-native-c-uprobe-json.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/03-native-c-uprobe-json.tape",
      "sample_output": "{\"req_id\":\"0x6a9c10d02d24\",\"osi\":7,\"is_ret\":0,\"ms\":0}\n{\"req_id\":\"0x6a9c10d02d24\",\"osi\":6,\"is_ret\":0,\"ms\":14.38}\n{\"req_id\":\"0x6a9c10d02d24\",\"osi\":7,\"is_ret\":1,\"ms\":0.58}\n{\"req_id\":\"0x8b1370c92d64\",\"osi\":7,\"is_ret\":0,\"ms\":0}\n{\"req_id\":\"0x8b1370c92d64\",\"osi\":6,\"is_ret\":0,\"ms\":14.11}\n{\"req_id\":\"0x8b1370c92d64\",\"osi\":7,\"is_ret\":1,\"ms\":0.72}"
    },
    {
      "id": "04-agent-live-diagnosis",
      "order": 4,
      "category": "ai-diagnosis",
      "category_label": "진단 · 대시보드",
      "title": "실제 Python HTTP 서버 대상 kray agent --mode live 진단 JSON 및 대시보드",
      "summary": "실커널 텔레메트리와 원격 /proc/<pid>/maps를 수집해 7계층 병목 진단 JSON(ai_diagnosis.json)과 계층 필터 SVG가 포함된 HTML 대시보드를 자동 생성합니다.",
      "tools": [
        "kray agent --mode live",
        "Python http.server",
        "HTML Dashboard"
      ],
      "setup_command": "mkdir -p /tmp/kray_vhs_agent && python3 scripts/showcase_workload.py start-py --host ebpf-vm --port 18203",
      "command": "KRAY_HOST=ebpf-vm kray agent --mode live --port 18203 --iface lo --out /tmp/kray_vhs_agent/trace --ai-report /tmp/kray_vhs_agent/ai.json --html-out /tmp/kray_vhs_agent/dash.html",
      "followup_command": "jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_vhs_agent/ai.json && python3 scripts/showcase_workload.py stop-py --host ebpf-vm --port 18203 && rm -rf /tmp/kray_vhs_agent",
      "gif_path": "assets/gifs/04-agent-live-diagnosis.gif",
      "tape_path": "tapes/04-agent-live-diagnosis.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/04-agent-live-diagnosis.tape",
      "sample_output": "{\n  \"req_id\": \"0x55d53707e185\",\n  \"total_rtt_ms\": 65.96,\n  \"drop_count\": 0,\n  \"hops\": 10,\n  \"bottleneck\": {\n    \"primary_suspect\": \"kprobe/kretprobe:tcp_recvmsg\",\n    \"layer\": \"L4_5_SOCKET_QUEUE\",\n    \"symbol_or_offset\": \"kprobe/kretprobe:tcp_recvmsg\",\n    \"duration_ms\": 18.787,\n    \"pct_of_rtt\": 28.48,\n    \"category\": \"KERNEL_SOCKET_OR_SYSCALL_STALL\",\n    \"root_cause\": \"Kernel/socket queue latency concentrated in kprobe/kretprobe:tcp_recvmsg (18.787 ms, 28.5% of RTT)\",\n    \"recommended_fix\": \"Tune socket buffer / epoll consumer loop for kprobe/kretprobe:tcp_recvmsg or offload blocking I/O / syscalls.\"\n  }\n}"
    },
    {
      "id": "05-proto-dissector-pipe",
      "order": 5,
      "category": "proto-cli",
      "category_label": "프로토콜 · CLI",
      "title": "오프라인 22종 핵심(30종 카탈로그) 통신 프로토콜 와이어 프레임 비트 해부",
      "summary": "리눅스 커널 없이 macOS·Linux 어디서나 표준 JSON 파이프 목록 조회와 RFC 9113 HTTP/2 9바이트 이진 프레임·TLS 1.3·IEEE 802 헤더를 즉시 해부합니다.",
      "tools": [
        "kray proto list --json",
        "kray proto inspect",
        "jq"
      ],
      "command": "kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}'",
      "followup_command": "kray proto inspect http2 && kray proto test",
      "gif_path": "assets/gifs/05-proto-dissector-pipe.gif",
      "tape_path": "tapes/05-proto-dissector-pipe.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/05-proto-dissector-pipe.tape",
      "sample_output": "{\n  \"tool\": \"krayctl\",\n  \"verdict\": \"PASS\",\n  \"total\": 22,\n  \"sample\": [\n    {\n      \"id\": \"http1\",\n      \"name\": \"HTTP/1.1\",\n      \"osi\": \"L7 (Application)\"\n    },\n    {\n      \"id\": \"http2\",\n      \"name\": \"HTTP/2 & gRPC\",\n      \"osi\": \"L7 (Application)\"\n    },\n    {\n      \"id\": \"tls\",\n      \"name\": \"HTTPS / TLS Record Layer\",\n      \"osi\": \"L6/L7 (Presentation/Session)\"\n    },\n    {\n      \"id\": \"websocket\",\n      \"name\": \"WebSocket\",\n      \"osi\": \"L7 (Application)\"\n    }\n  ]\n}\n\n┌─ [HTTP/2 & gRPC] gRPC / HTTP/2 DATA: Stream=1, gRPC MsgLen=10B (Compressed=0)\n│  OSI Layer: L7 (Application) | Total Size: 65 bytes\n├─────────────────────────────────────────────────────────────────────────────\n│  • Connection Preface   : PRI * HTTP/2.0 (505249202a20485454502f322e300d0a0d0a534d0d0a0d0a)  — Client Connection Preface (24 bytes)\n│  • Payload Length       : 8 (000008)  — 8 bytes\n│  • Frame Type           : HEADERS (0x01) (01) \n│  • Flags                : 0x04 [END_HEADERS] (04) \n│  • Stream ID            : 1 (00000001)  — 31-bit stream identifier\n│  • Frame Payload        : 828684418a089d5c  — 8 bytes\n│  • gRPC DATA Frame      : Stream=1, Len=15B (00000f000100000001) \n│  • gRPC Compressed-Flag : 0 (00)  — Uncompressed\n│  • gRPC Message-Length  : 10 bytes (0000000a) \n│  • Protobuf Wire Field  : field #1 (wire_type=2 LEN): 'kray_rpc' (0a086b7261795f727063) \n├─────────────────────────────────────────────────────────────────────────────\n│  [RAW FRAME DATA & HEX DUMP]\n    0000  50 52 49 20 2a 20 48 54   54 50 2f 32 2e 30 0d 0a  |PRI * HTTP/2.0..|"
    },
    {
      "id": "06-cli-guardrails-and-labs",
      "order": 6,
      "category": "proto-cli",
      "category_label": "프로토콜 · CLI",
      "title": "프로덕션 실패 닫힘 가드레일(EX_USAGE 64) 및 100대 커널 검증 랩 조회",
      "summary": "프로덕션 trace 모드에 데모 전용 플래그(--proto 등)를 전달하면 조용히 무시하지 않고 EX_USAGE(64)로 즉시 차단하며, 100대 실무 검증 랩 카탈로그를 즉시 조회합니다.",
      "tools": [
        "kray trace EX_USAGE(64)",
        "kray verify 1",
        "POSIX Contract"
      ],
      "command": "kray trace -p 8080 --proto tcp; echo \"exit_code=$?\"",
      "followup_command": "kray verify 1 && kray verify list",
      "gif_path": "assets/gifs/06-cli-guardrails-and-labs.gif",
      "tape_path": "tapes/06-cli-guardrails-and-labs.tape",
      "tape_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/tapes/06-cli-guardrails-and-labs.tape",
      "sample_output": "Error: Option '--proto tcp' is not supported by kray-daemon in direct trace mode. Pass '--demo' for the built-in lab workflow, or filter protocols via 'kray agent --proto ...'.\nexit_code=64\n\n\n================================================================================\n           krayctl — eBPF-WireToCode-Tracer Command-Line Control\n  Target: Rocky Linux 9.8 aarch64 (ebpf-vm -> ebpf-wire-to-code-tracer)\n================================================================================\n\n[VERIFICATION SCENARIO 1] [L4.5 Sock] Socket Receive Buffer (sk_rcvbuf) Dwell vs App Delay\n  * Domain       : Domain 1: Core Architecture & SRE\n  * Prod Symptom : Client reports 100ms tail latency, but Java/Go server logs 2ms processing time.\n  * Kernel/Probe : dwell_ns = kprobe:tcp_recvmsg(now) - kprobe:tcp_v4_rcv(tcp_rcv_ts) in ingress_flow_map\n  * Step 1 (Info): kray verify 1\n  * Step 2 (Live): kray verify 1 --live\n  * Step 3 (Raw) : ./krayctl trace -L 5 -u /compute?input=rcvbuf_stall -c 4 -d 3"
    }
  ],
  "kernel_layers": [
    {
      "layer": "L2",
      "name": "데이터링크 · NIC 수신 및 송신 (XDP · Netif · Qdisc)",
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
      "isolate_cmd": "sudo kray trace -L 2 -i lo -p 8080 -d 5",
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
      "isolate_cmd": "sudo kray trace -L 3 -p 8080 -d 5",
      "limit": "Verifier 루프 제약을 지키기 위해 IPv6 확장 헤더 탐색 깊이를 고정 상한으로 제한",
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
      "isolate_cmd": "sudo kray trace -L 4 -p 8080 -d 5",
      "limit": "skb:kfree_skb rx_sk 필드가 있는 업스트림 Linux 6.11+ 또는 RHEL/Rocky 9(5.14 백포트) 필요",
      "program_count": 14,
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/progs/tracer_l4_tcp.bpf.c"
    },
    {
      "layer": "L4.5 / L5",
      "name": "소켓 수신 큐(sk_rcvbuf) · 시스템 콜 · 메모리 복사 · 블록 I/O",
      "source_path": "progs/tracer_l5_syscall.bpf.c",
      "hooks": [
        "tcp_recvmsg",
        "tcp_sendmsg",
        "skb_copy_datagram_iter",
        "handle_mm_fault",
        "epoll_pwait",
        "block_rq_issue/complete"
      ],
      "maps": [
        "active_ctx_map",
        "sock_req_map",
        "inflight_bio_map"
      ],
      "metrics": "sk_rcvbuf 체류 시간(dwell_ns), 복사 바이트, 페이지 폴트, 디스크 블록 I/O, sk_sndbuf 역압",
      "isolate_cmd": "sudo kray trace -L 5 -p 8080 -d 5",
      "limit": "단일 TCP 소켓 다중 스트림 인터리빙(HTTP/2 Multiplexing)은 현행 1-sock:1-req 매핑 범위 밖",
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
      "metrics": "futex 대기, 64슬롯 FIFO 핸드오프, 런큐 대기(runqlat), 코어 이주, 누적 Off-CPU",
      "isolate_cmd": "sudo kray trace -L 6 -p 8080 -d 5",
      "limit": "sched_waking에서 kray-daemon 16B comm 제외; M:N 유저 코루틴 내부 전환은 런타임 Uprobe 추가 필요",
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
      "isolate_cmd": "sudo kray trace -L 7 -p 8080 -b /path/to/app -s handle_req -d 5",
      "limit": "Uprobe 트랩 비용 보호를 위해 초당 10,000회 적응형 속도 제한 가드 적용",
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
        "layer_hist_map",
        "req_exemplar_map",
        "always_on_cfg_map",
        "always_on_stats_map",
        "events (RingBuf 4 MiB)"
      ],
      "metrics": "정상 요청 94~98% 링버퍼 억제, 임계치 초과·DROP·RETRANS·RST 시 6계층 인과 역추적 방출",
      "isolate_cmd": "sudo kray trace --always-on -p 8080 -m 10000 -d 10",
      "limit": "log2 버킷 보간 해상도 대가 존재; 정확한 나노초 실측값은 방출된 Tail Exemplar로 확인",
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
      "title": "Socket Receive Buffer (sk_rcvbuf) Dwell vs App Delay",
      "symptom": "Client reports 100ms tail latency, but Java/Go server logs 2ms processing time.",
      "command": "kray verify 1",
      "live_command": "kray verify 1 --live"
    },
    {
      "id": 2,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L6 Sched",
      "title": "Reactor/Epoll -> Worker Pool Futex & Runqueue Handoff Tax",
      "symptom": "Passing a request from EventLoop to Worker Pool adds hidden multi-ms queueing latency.",
      "command": "kray verify 2",
      "live_command": "kray verify 2 --live"
    },
    {
      "id": 3,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L7 Code",
      "title": "Pure On-CPU ALU Compute vs Off-CPU Preemption Separation",
      "symptom": "A business method takes 30ms wall-clock time; developers blame slow algorithm.",
      "command": "kray verify 3",
      "live_command": "kray verify 3 --live"
    },
    {
      "id": 4,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L5 Mem/IO",
      "title": "Kernel-to-User Memory Copy, Page Faults & Block I/O Attribution",
      "symptom": "Large payload read() stalls sporadically without obvious GC or CPU spikes.",
      "command": "kray verify 4",
      "live_command": "kray verify 4 --live"
    },
    {
      "id": 5,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L4 TCP",
      "title": "Egress Blindness, Per-Request kfree_skb Drop Reason & Retransmits",
      "symptom": "writeAndFlush() / send() returns in 0.1ms, yet client experiences timeouts.",
      "command": "kray verify 5",
      "live_command": "kray verify 5 --live"
    },
    {
      "id": 6,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L7 .so",
      "title": "Stripped Shared Library (.so .dynsym) Zero-Code Blackbox Audit",
      "symptom": "Third-party stripped .so library (no .symtab) causes native crypto/AI inference latency.",
      "command": "kray verify 6",
      "live_command": "kray verify 6 --live"
    },
    {
      "id": 7,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L2-L7 All",
      "title": "Cloud FinOps ROI Verdict (Scale-Out vs Kernel/Lock Tuning)",
      "symptom": "Team wants to double cloud VM instances, unsure if bottleneck is CPU ALU or lock/socket wait.",
      "command": "kray verify 7",
      "live_command": "kray verify 7 --live"
    },
    {
      "id": 8,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L7 Sec",
      "title": "Security Forensics (External 4-Tuple IP:Port -> Internal Function Offset)",
      "symptom": "Need to prove which remote IP:Port packet triggered a sensitive native library function.",
      "command": "kray verify 8",
      "live_command": "kray verify 8 --live"
    },
    {
      "id": 9,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "L5/L7 DB",
      "title": "Database & Cache (Redis/PostgreSQL/MySQL/Kafka) Wire + Kernel I/O Lab",
      "symptom": "Disambiguate Redis/PostgreSQL wire query latency from kernel page fault & block I/O stalls.",
      "command": "kray verify 9",
      "live_command": "kray verify 9 --live"
    },
    {
      "id": 10,
      "domain": "Domain 1: Core Architecture & SRE",
      "layer": "CI/CD JSON",
      "title": "CI/CD Performance Regression Gate (Pure JSON Stream + Event Cap)",
      "symptom": "Prevent deploying code with hidden kernel page faults or spike regressions into production.",
      "command": "kray verify 10",
      "live_command": "kray verify 10 --live"
    },
    {
      "id": 11,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "AIOps L2-7",
      "title": "AIOps / LLM Deterministic Kernel Ground-Truth Slice Diagnosis",
      "symptom": "LLMs hallucinate on text logs; need nanosecond kernel ground-truth slices for remediation.",
      "command": "kray verify 11",
      "live_command": "kray verify 11 --live"
    },
    {
      "id": 12,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4 TCP",
      "title": "SYN Backlog / Accept Queue Burst & Connection State Transition",
      "symptom": "Intermittent Connect Timeout under burst load while server CPU appears idle.",
      "command": "kray verify 12",
      "live_command": "kray verify 12 --live"
    },
    {
      "id": 13,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4 TCP",
      "title": "Ephemeral Port Exhaustion & TIME_WAIT Socket Accumulation",
      "symptom": "Cannot assign requested address (EADDRNOTAVAIL) on rapid short-lived HTTP calls.",
      "command": "kray verify 13",
      "live_command": "kray verify 13 --live"
    },
    {
      "id": 14,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4 TCP",
      "title": "Nagle's Algorithm (TCP_NODELAY Off) vs Delayed ACK 40ms Stall",
      "symptom": "Small REST/gRPC/Redis payloads suffer mysterious 40ms step-function latency spikes.",
      "command": "kray verify 14",
      "live_command": "kray verify 14 --live"
    },
    {
      "id": 15,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L3/L4 IP",
      "title": "Large Payload MTU Mismatch, IP Fragmentation & Silent Drop",
      "symptom": "Small health-check pings succeed 100%, but large JSON/payload queries stall.",
      "command": "kray verify 15",
      "live_command": "kray verify 15 --live"
    },
    {
      "id": 16,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L2/L4 NIC",
      "title": "SoftIRQ (NET_RX_SOFTIRQ) Saturation & TCP Retransmit Storm",
      "symptom": "Single-core si% spikes causing packet drops and cascading TCP retransmissions.",
      "command": "kray verify 16",
      "live_command": "kray verify 16 --live"
    },
    {
      "id": 17,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4.5 Sock",
      "title": "Stop-the-World GC / EventLoop Freeze Masking as Network Delay (sk_rcvbuf)",
      "symptom": "Client sees 200ms timeout, but server application log prints 0.8ms handler time.",
      "command": "kray verify 17",
      "live_command": "kray verify 17 --live"
    },
    {
      "id": 18,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L4.5 Sock",
      "title": "Slow Consumer Egress Backpressure (sk_sndbuf Stall on write/sendmsg)",
      "symptom": "Slow client window stalls server worker threads during socket response flush.",
      "command": "kray verify 18",
      "live_command": "kray verify 18 --live"
    },
    {
      "id": 19,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L5 Memory",
      "title": "Demand-Paging / Minor & Major Page Fault Spike (handle_mm_fault)",
      "symptom": "Newly allocated heap/mmap buffers trigger mid-request kernel page faults.",
      "command": "kray verify 19",
      "live_command": "kray verify 19 --live"
    },
    {
      "id": 20,
      "domain": "Domain 2: AIOps & L2-L4 Network Outages",
      "layer": "L5 Block",
      "title": "Synchronous Disk Logging (fsync/O_SYNC) & Journal Flush I/O Stall",
      "symptom": "Worker threads freeze for milliseconds when WAL/audit logs flush to disk.",
      "command": "kray verify 20",
      "live_command": "kray verify 20 --live"
    },
    {
      "id": 21,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L5 Copy",
      "title": "Excessive Kernel-to-Userspace Buffer Copy Tax (skb_copy_datagram_iter)",
      "symptom": "High %sys kernel CPU usage copying socket buffers without zero-copy splice.",
      "command": "kray verify 21",
      "live_command": "kray verify 21 --live"
    },
    {
      "id": 22,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Futex",
      "title": "Global Mutex / DB Connection Pool Lock Convoy (futex Contention)",
      "symptom": "Throughput collapses under concurrency while total CPU utilization drops.",
      "command": "kray verify 22",
      "live_command": "kray verify 22 --live"
    },
    {
      "id": 23,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Sched",
      "title": "Kubernetes Container CPU CFS Quota Throttling & Runqueue Delay (runqlat)",
      "symptom": "Woken thread waits in OS runqueue due to container cpu.max CFS throttling.",
      "command": "kray verify 23",
      "live_command": "kray verify 23 --live"
    },
    {
      "id": 24,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Core",
      "title": "Cross-Core Thread Migration (Core A -> Core B) & L1/L2 Cache Thrashing",
      "symptom": "Unpinned worker threads bounce across vCPUs, invalidating L1/L2 caches.",
      "command": "kray verify 24",
      "live_command": "kray verify 24 --live"
    },
    {
      "id": 25,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6 Pool",
      "title": "Reactor (epoll Listener) -> Worker Pool Handoff Ring Saturation",
      "symptom": "EventLoop reads socket immediately, but worker pool queue adds queueing delay.",
      "command": "kray verify 25",
      "live_command": "kray verify 25 --live"
    },
    {
      "id": 26,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L6/L7 CPU",
      "title": "False-Positive 'Slow Function' Caused by Mid-Function OS Preemption",
      "symptom": "Wall-clock profiler blames C++ function, but thread was preempted off-CPU.",
      "command": "kray verify 26",
      "live_command": "kray verify 26 --live"
    },
    {
      "id": 27,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 C++",
      "title": "Pathological Regex Backtracking (ReDoS) / Tight Loop Pure ALU Spike",
      "symptom": "Single request pegs vCPU at 100% inside business logic function.",
      "command": "kray verify 27",
      "live_command": "kray verify 27 --live"
    },
    {
      "id": 28,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 .so",
      "title": "Stripped Third-Party Crypto/JNI Shared Library (.dynsym) Bottleneck",
      "symptom": "Stripped vendor .so library (no .symtab) stalls inside token verification.",
      "command": "kray verify 28",
      "live_command": "kray verify 28 --live"
    },
    {
      "id": 29,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 Spike",
      "title": "Microsecond p99.9 Tail Spike Buried in 99.9% Fast Traffic (-m Filter)",
      "symptom": "Normal traffic floods logs while 99Hz sampling profilers miss rare >500us spikes.",
      "command": "kray verify 29",
      "live_command": "kray verify 29 --live"
    },
    {
      "id": 30,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L7 Guard",
      "title": "Observer Effect & High-Frequency Scheduler Tracepoint Overload Triage",
      "symptom": "Full-kernel tracing on overloaded node risks extra CPU tax from sched_switch.",
      "command": "kray verify 30",
      "live_command": "kray verify 30 --live"
    },
    {
      "id": 31,
      "domain": "Domain 3: Top Production Incidents (L5-L7)",
      "layer": "L2-L7 All",
      "title": "War-Room Cross-Team Blame Game (Network vs OS Kernel vs App Code)",
      "symptom": "Network, Infra, and App teams blame each other during a mystery outage.",
      "command": "kray verify 31",
      "live_command": "kray verify 31 --live"
    },
    {
      "id": 32,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L2 XDP",
      "title": "XDP Generic Ingress Fast-Path Packet Inspection & Latency Baseline",
      "symptom": "Verify sub-microsecond L2 XDP ingress hook attachment on loopback interface.",
      "command": "kray verify 32",
      "live_command": "kray verify 32 --live"
    },
    {
      "id": 33,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L2 Qdisc",
      "title": "Linux Traffic Control (tc qdisc) Egress Queueing Delay Audit",
      "symptom": "Packets queued in dev_queue_xmit experience egress qdisc contention before NIC DMA.",
      "command": "kray verify 33",
      "live_command": "kray verify 33 --live"
    },
    {
      "id": 34,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 IPv4",
      "title": "IPv4 Routing Table Lookup & Netfilter (iptables/nftables) Hook Tax",
      "symptom": "Thousands of kube-proxy iptables rules slow down L3 ip_rcv -> ip_local_deliver.",
      "command": "kray verify 34",
      "live_command": "kray verify 34 --live"
    },
    {
      "id": 35,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 Egress",
      "title": "L3 IP Output to L2 NIC Device Transmission Correlation",
      "symptom": "Verify per-request sk_buff pointer tracking from L3 ip_output down to L2 net_dev_xmit.",
      "command": "kray verify 35",
      "live_command": "kray verify 35 --live"
    },
    {
      "id": 36,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L4 Selftest",
      "title": "L4 TCP State Machine & kfree_skb Drop Reason Kernel Selftest",
      "symptom": "Verify L4 BPF kprobes/tracepoints attach and track TCP state transitions cleanly.",
      "command": "kray verify 36",
      "live_command": "kray verify 36 --live"
    },
    {
      "id": 37,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 ARP",
      "title": "ARP Neighbor Cache Miss & Broadcast Resolution Frame Audit",
      "symptom": "First packet to a peer IP stalls for milliseconds waiting for ARP Who-Has / Is-At reply.",
      "command": "kray verify 37",
      "live_command": "kray verify 37 --live"
    },
    {
      "id": 38,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L3 ICMP",
      "title": "ICMP Destination Unreachable / Fragmentation Needed Diagnostic Audit",
      "symptom": "Path MTU blackhole or firewall reject emits ICMP control packets on the wire.",
      "command": "kray verify 38",
      "live_command": "kray verify 38 --live"
    },
    {
      "id": 39,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L4 KeepAlive",
      "title": "HTTP Connection Close vs Keep-Alive FIN/ACK Teardown Overhead",
      "symptom": "Non-pooled clients trigger full TCP FIN-ACK teardown on every single HTTP request.",
      "command": "kray verify 39",
      "live_command": "kray verify 39 --live"
    },
    {
      "id": 40,
      "domain": "Domain 4: Deep L2-L4 Kernel Networking",
      "layer": "L2-L4 Verbose",
      "title": "Verbose Kernel Hook Attachment & RingBuffer Diagnostic Stream (-v)",
      "symptom": "Operators need detailed hook attachment diagnostics alongside live packet telemetry.",
      "command": "kray verify 40",
      "live_command": "kray verify 40 --live"
    },
    {
      "id": 41,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Selftest",
      "title": "L5 Socket Queue, VFS Syscall, Page Fault & Block I/O Kernel Selftest",
      "symptom": "Verify all 10 BPF programs in progs/tracer_l5_syscall.bpf.c attach and pass verification.",
      "command": "kray verify 41",
      "live_command": "kray verify 41 --live"
    },
    {
      "id": 42,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Read",
      "title": "Userspace sys_enter_read / sys_exit_read Syscall Duration Audit",
      "symptom": "Determine exact time spent inside read()/recvfrom() syscall when draining HTTP request.",
      "command": "kray verify 42",
      "live_command": "kray verify 42 --live"
    },
    {
      "id": 43,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Write",
      "title": "Userspace sys_enter_write / sys_exit_write Response Flush Audit",
      "symptom": "Measure kernel socket buffer copy cost during HTTP 200 OK JSON response write().",
      "command": "kray verify 43",
      "live_command": "kray verify 43 --live"
    },
    {
      "id": 44,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Epoll",
      "title": "Reactor Epoll Wait Multiplexer Wakeup Latency (tcp_v4_rcv -> tcp_recvmsg)",
      "symptom": "Measure delay between NIC/TCP ingress and epoll thread invoking tcp_recvmsg.",
      "command": "kray verify 44",
      "live_command": "kray verify 44 --live"
    },
    {
      "id": 45,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Iovec",
      "title": "Scatter-Gather I/O (skb_copy_datagram_iter) Byte Accounting",
      "symptom": "Verify exact payload byte count copied from kernel sk_buff to userspace iovec.",
      "command": "kray verify 45",
      "live_command": "kray verify 45 --live"
    },
    {
      "id": 46,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 JSON",
      "title": "Pure JSON Telemetry Streaming of L5 Socket & Memory Events (-L 5 -j)",
      "symptom": "Export structured L5 socket dwell and syscall telemetry to Elasticsearch/ClickHouse.",
      "command": "kray verify 46",
      "live_command": "kray verify 46 --live"
    },
    {
      "id": 47,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Spike",
      "title": "Filtering Sub-Microsecond Noise on L5 Socket Queue (-L 5 -m 5)",
      "symptom": "Suppress fast syscall noise and only display L5 events taking >= 5 microseconds.",
      "command": "kray verify 47",
      "live_command": "kray verify 47 --live"
    },
    {
      "id": 48,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 IPC",
      "title": "Linux AF_UNIX Local Domain Socket IPC Frame & Syscall Dissection",
      "symptom": "Inspect local sidecar/Envoy/Docker daemon communication over AF_UNIX sockets.",
      "command": "kray verify 48",
      "live_command": "kray verify 48 --live"
    },
    {
      "id": 49,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Storage",
      "title": "Storage Query Endpoint (/compute?input=storage_io_sync) Kernel Trace",
      "symptom": "Trace storage query handler path from socket read through L7 storage function.",
      "command": "kray verify 49",
      "live_command": "kray verify 49 --live"
    },
    {
      "id": 50,
      "domain": "Domain 5: L5 Syscall, VFS, Memory & Block I/O",
      "layer": "L5 Verdict",
      "title": "L5 Socket Bottleneck Verdict Isolation Test",
      "symptom": "Generate an automated bottleneck summary focused exclusively on Layer 5.",
      "command": "kray verify 50",
      "live_command": "kray verify 50 --live"
    },
    {
      "id": 51,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L6 Selftest",
      "title": "L6 Scheduler Runqueue, Futex & 64-Slot Handoff Ring Kernel Selftest",
      "symptom": "Verify all L6 scheduler and futex tracepoints attach and pass in-kernel selftest.",
      "command": "kray verify 51",
      "live_command": "kray verify 51 --live"
    },
    {
      "id": 52,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 Selftest",
      "title": "L7 Userspace Uprobe/Uretprobe & 16-Slot Shadow Stack Kernel Selftest",
      "symptom": "Verify L7 Uprobe/Uretprobe skeleton loading and rate-limiter map integrity.",
      "command": "kray verify 52",
      "live_command": "kray verify 52 --live"
    },
    {
      "id": 53,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L2-7 Selftest",
      "title": "Full 48-Attached-Hook (54 BPF Programs) 7-Layer Kernel eBPF Skeleton Integration Selftest",
      "symptom": "Verify simultaneous attachment and detachment of all 48 statically attached kernel hooks (+ dynamic XDP/Uprobe, 54 BPF programs total) across L2-L7.",
      "command": "kray verify 53",
      "live_command": "kray verify 53 --live"
    },
    {
      "id": 54,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 Offset",
      "title": "Direct Hex Offset (-o 0x3200) Uprobe Attachment to C++ Binary",
      "symptom": "Attach Uprobe using explicit hexadecimal file offset when pre-calculated by readelf.",
      "command": "kray verify 54",
      "live_command": "kray verify 54 --live"
    },
    {
      "id": 55,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 .so Offset",
      "title": "Direct Hex Offset (-o 0x6e4) Uprobe Attachment to Stripped .so",
      "symptom": "Attach Uprobe to stripped libcrypto_mock.so via explicit .dynsym offset 0x6e4.",
      "command": "kray verify 55",
      "live_command": "kray verify 55 --live"
    },
    {
      "id": 56,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 JSON",
      "title": "Pure JSON Streaming of L7 Stripped .so Function Latency (-L 7 -j)",
      "symptom": "Export nanosecond Uprobe entry/exit telemetry as JSON Lines for automated profiling.",
      "command": "kray verify 56",
      "live_command": "kray verify 56 --live"
    },
    {
      "id": 57,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L6 JSON",
      "title": "Pure JSON Streaming of L6 Scheduler & Futex Events (-L 6 -j)",
      "symptom": "Stream OS scheduler wakeup, switch, and futex telemetry as machine-parsable JSON.",
      "command": "kray verify 57",
      "live_command": "kray verify 57 --live"
    },
    {
      "id": 58,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L7 Crypto",
      "title": "Token Authentication Spike Filter (-b ./libcrypto_mock.so -m 400)",
      "symptom": "Capture only crypto token verification calls exceeding 400 microseconds.",
      "command": "kray verify 58",
      "live_command": "kray verify 58 --live"
    },
    {
      "id": 59,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L6/L7 Chain",
      "title": "End-to-End Correlation from L2 Ingress to L7 C++ Storage Query",
      "symptom": "Trace a single HTTP request across all 7 layers from loopback RX to C++ Uprobe exit.",
      "command": "kray verify 59",
      "live_command": "kray verify 59 --live"
    },
    {
      "id": 60,
      "domain": "Domain 6: L6 Scheduler & L7 Native Uprobes",
      "layer": "L6/L7 Chain",
      "title": "End-to-End Correlation from L2 Ingress to L7 Stripped Crypto .so",
      "symptom": "Trace a single HTTP request from L2 packet arrival into stripped libcrypto_mock.so.",
      "command": "kray verify 60",
      "live_command": "kray verify 60 --live"
    },
    {
      "id": 61,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 HTTP/1.1",
      "title": "HTTP/1.1 Request Wire Header & Hex Payload Dissection",
      "symptom": "Inspect raw HTTP/1.1 GET method, URI, Host header, and CRLF frame layout.",
      "command": "kray verify 61",
      "live_command": "kray verify 61 --live"
    },
    {
      "id": 62,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 HTTP/2",
      "title": "HTTP/2 Binary Frame & Multiplexed Stream ID Dissection",
      "symptom": "Inspect HTTP/2 9-byte frame header (Length, Type, Flags, 31-bit Stream Identifier).",
      "command": "kray verify 62",
      "live_command": "kray verify 62 --live"
    },
    {
      "id": 63,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 gRPC",
      "title": "gRPC over HTTP/2 Length-Prefixed Protobuf Message Dissection",
      "symptom": "Audit gRPC Compressed-Flag (1B), Message-Length (4B), and Protobuf wire tags.",
      "command": "kray verify 63",
      "live_command": "kray verify 63 --live"
    },
    {
      "id": 64,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Redis",
      "title": "Redis RESP2/RESP3 In-Memory Cache Command Frame Dissection",
      "symptom": "Inspect Redis array (*3\\r\\n$3\\r\\nSET...) wire command structure and byte offsets.",
      "command": "kray verify 64",
      "live_command": "kray verify 64 --live"
    },
    {
      "id": 65,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Postgres",
      "title": "PostgreSQL v3.0 Frontend/Backend Simple Query ('Q') Wire Dissection",
      "symptom": "Inspect PostgreSQL 1-byte tag ('Q'), 4-byte Int32 length, and SQL string payload.",
      "command": "kray verify 65",
      "live_command": "kray verify 65 --live"
    },
    {
      "id": 66,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 MySQL",
      "title": "MySQL Client/Server Protocol COM_QUERY (0x03) Packet Dissection",
      "symptom": "Inspect MySQL 3-byte payload length, 1-byte sequence ID, and command byte (0x03).",
      "command": "kray verify 66",
      "live_command": "kray verify 66 --live"
    },
    {
      "id": 67,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Kafka",
      "title": "Apache Kafka Produce/Fetch RPC Request Header Wire Dissection",
      "symptom": "Inspect Kafka ApiKey, ApiVersion, CorrelationId, and ClientId wire fields.",
      "command": "kray verify 67",
      "live_command": "kray verify 67 --live"
    },
    {
      "id": 68,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 DNS",
      "title": "DNS Query/Response Transaction ID, Flags & Question Section Audit",
      "symptom": "Diagnose Kubernetes CoreDNS lookup latency by inspecting raw 12-byte DNS header.",
      "command": "kray verify 68",
      "live_command": "kray verify 68 --live"
    },
    {
      "id": 69,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L7 Memcached",
      "title": "Memcached Binary/ASCII Key-Value Cache Protocol Dissection",
      "symptom": "Inspect Memcached request magic byte (0x80), opcode, key length, and CAS field.",
      "command": "kray verify 69",
      "live_command": "kray verify 69 --live"
    },
    {
      "id": 70,
      "domain": "Domain 7: DB, Cache, Broker & App Protocols",
      "layer": "L6 TLS 1.3",
      "title": "TLS 1.3 Record Layer & ClientHello Handshake Wire Dissection",
      "symptom": "Inspect TLS ContentType (0x16), Legacy Version (0x0303), and SNI extension.",
      "command": "kray verify 70",
      "live_command": "kray verify 70 --live"
    },
    {
      "id": 71,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.3",
      "title": "IEEE 802.3 Standard Ethernet II Frame Bit-by-Bit Dissection",
      "symptom": "Audit Destination MAC (48b), Source MAC (48b), and EtherType (16b) bit layout.",
      "command": "kray verify 71",
      "live_command": "kray verify 71 --live"
    },
    {
      "id": 72,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.1Q",
      "title": "IEEE 802.1Q VLAN Tagged Ethernet Frame (TPID 0x8100, PCP, DEI, VID)",
      "symptom": "Verify VLAN ID (12-bit VID) and QoS Priority Code Point (3-bit PCP) on trunk port.",
      "command": "kray verify 72",
      "live_command": "kray verify 72 --live"
    },
    {
      "id": 73,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.1ad",
      "title": "IEEE 802.1ad QinQ Double-VLAN (S-TAG 0x88A8 + C-TAG 0x8100) Audit",
      "symptom": "Inspect carrier/cloud provider outer S-VLAN tag and customer inner C-VLAN tag.",
      "command": "kray verify 73",
      "live_command": "kray verify 73 --live"
    },
    {
      "id": 74,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "IEEE 802.11",
      "title": "IEEE 802.11 Wi-Fi Wireless MAC Header (4-Address WDS & QoS Control)",
      "symptom": "Inspect 802.11 Frame Control (16b), Duration/ID, Addr1-4 MACs, and Sequence Control.",
      "command": "kray verify 74",
      "live_command": "kray verify 74 --live"
    },
    {
      "id": 75,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L2-L7 Stack",
      "title": "Full 7-Layer Encapsulation Walkthrough (L2 Ethernet -> L3 IP -> L4 TCP -> L7 HTTP)",
      "symptom": "Visualize how a single packet's bytes are sliced across L2, L3, L4, and L7 headers.",
      "command": "kray verify 75",
      "live_command": "kray verify 75 --live"
    },
    {
      "id": 76,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L3 IPv4 Bit",
      "title": "IPv4 20-Byte Header Bit Audit (Version, IHL, DSCP, ECN, DF/MF Flags, TTL)",
      "symptom": "Inspect IPv4 Don't Fragment (DF) bit and Differentiated Services (DSCP) QoS bits.",
      "command": "kray verify 76",
      "live_command": "kray verify 76 --live"
    },
    {
      "id": 77,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L3 IPv6 Bit",
      "title": "IPv6 40-Byte Header Bit Audit (Traffic Class, 20-Bit Flow Label, Next Header)",
      "symptom": "Inspect IPv6 128-bit source/destination addresses and Flow Label routing hash.",
      "command": "kray verify 77",
      "live_command": "kray verify 77 --live"
    },
    {
      "id": 78,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L4 TCP Bit",
      "title": "TCP 20-Byte Header & Control Flags (CWR, ECE, URG, ACK, PSH, RST, SYN, FIN)",
      "symptom": "Audit TCP Sequence/Ack numbers, Data Offset, Window Size, and 8 control flag bits.",
      "command": "kray verify 78",
      "live_command": "kray verify 78 --live"
    },
    {
      "id": 79,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L4 UDP Bit",
      "title": "UDP 8-Byte Low-Overhead Datagram Header Bit Audit",
      "symptom": "Inspect UDP Source Port, Destination Port, Length, and Checksum fields.",
      "command": "kray verify 79",
      "live_command": "kray verify 79 --live"
    },
    {
      "id": 80,
      "domain": "Domain 8: IEEE 802 & L2-L4 Bit-Level Frame Audit",
      "layer": "L2-L7 Catalog",
      "title": "Complete 22-Protocol Wire Dissector Matrix Verification",
      "symptom": "Verify all 22 L2-L7 protocol schemas and bit dissectors registered in krayctl.",
      "command": "kray verify 80",
      "live_command": "kray verify 80 --live"
    },
    {
      "id": 81,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Sec SQLi",
      "title": "SQL Injection Probe (?input=select_sleep_probe) to Storage Function Trace",
      "symptom": "Track a suspicious SQL-like query parameter from TCP socket into execute_storage_query.",
      "command": "kray verify 81",
      "live_command": "kray verify 81 --live"
    },
    {
      "id": 82,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Sec Token",
      "title": "Forged Auth Token Probe (?input=forged_jwt_token) into Stripped Crypto .so",
      "symptom": "Prove that a malformed token payload reached verify_request_token inside libcrypto_mock.so.",
      "command": "kray verify 82",
      "live_command": "kray verify 82 --live"
    },
    {
      "id": 83,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -c 1",
      "title": "Single-Shot Surgical Capture (-c 1) with Immediate Auto-Detach",
      "symptom": "Capture exactly 1 matching kernel event on a live production server and detach in <1ms.",
      "command": "kray verify 83",
      "live_command": "kray verify 83 --live"
    },
    {
      "id": 84,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -d 1",
      "title": "1-Second Time-Boxed Emergency Production Sampling Window (-d 1)",
      "symptom": "Guarantee tracer_daemon detaches all kprobes/uprobes after exactly 1 second.",
      "command": "kray verify 84",
      "live_command": "kray verify 84 --live"
    },
    {
      "id": 85,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -m 100",
      "title": "100-Microsecond Spike Threshold Filter (-m 100) on Full Stack",
      "symptom": "Filter out sub-100us L2/L3/L4 fast events so only slow L6/L7 stages appear.",
      "command": "kray verify 85",
      "live_command": "kray verify 85 --live"
    },
    {
      "id": 86,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "Guard -m 800",
      "title": "800-Microsecond Extreme Outlier Filter (-m 800) on Native Code",
      "symptom": "Isolate only the heaviest L7 native execution spikes exceeding 800us.",
      "command": "kray verify 86",
      "live_command": "kray verify 86 --live"
    },
    {
      "id": 87,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "FinOps L2",
      "title": "FinOps Network Interface Tax Assessment (-L 2 Verdict)",
      "symptom": "Prove L2 NIC driver processing takes <50us so upgrading NIC bandwidth is unnecessary.",
      "command": "kray verify 87",
      "live_command": "kray verify 87 --live"
    },
    {
      "id": 88,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "FinOps L3",
      "title": "FinOps IP Routing & Firewall Tax Assessment (-L 3 Verdict)",
      "symptom": "Quantify L3 IP routing latency in microseconds via automated exit summary.",
      "command": "kray verify 88",
      "live_command": "kray verify 88 --live"
    },
    {
      "id": 89,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "FinOps L6",
      "title": "FinOps Thread Pool & Lock Contention Tax Assessment (-L 6 Verdict)",
      "symptom": "Quantify OS scheduling and futex overhead before buying larger multi-core VMs.",
      "command": "kray verify 89",
      "live_command": "kray verify 89 --live"
    },
    {
      "id": 90,
      "domain": "Domain 9: Security, FinOps & Production Guardrails",
      "layer": "VM Status",
      "title": "Target VM Pre-Flight Kernel BTF, Clang/LLVM & bpftool Readiness Audit",
      "symptom": "Verify target VM kernel version, /sys/kernel/btf/vmlinux size, and core count before triage.",
      "command": "kray verify 90",
      "live_command": "kray verify 90 --live"
    },
    {
      "id": 91,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Chaos Drop",
      "title": "Chaos Engineering: Simulated Kernel kfree_skb Packet Drop Diagnosis",
      "symptom": "Inject simulated sk_buff kernel packet drops and verify AI root-cause detection.",
      "command": "kray verify 91",
      "live_command": "kray verify 91 --live"
    },
    {
      "id": 92,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "AIOps Diff",
      "title": "Before vs After sysctl Tuning Differential Comparison (--compare)",
      "symptom": "Compare pre-patch overflow telemetry against post-patch telemetry to prove latency reduction.",
      "command": "kray verify 92",
      "live_command": "kray verify 92 --live"
    },
    {
      "id": 93,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Port Scan",
      "title": "Live Kernel Listening Socket Discovery (--discover-ports)",
      "symptom": "Automatically discover active TCP listening ports before attaching eBPF probes.",
      "command": "kray verify 93",
      "live_command": "kray verify 93 --live"
    },
    {
      "id": 94,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "L4 Filter",
      "title": "Agent Layer-Scoped TCP Transport Analysis (--net-layer l4 --proto tcp)",
      "symptom": "Run kray agent scoped specifically to L4 TCP transport events.",
      "command": "kray verify 94",
      "live_command": "kray verify 94 --live"
    },
    {
      "id": 95,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "L7 Filter",
      "title": "Agent Layer-Scoped L7 Compute ALU Analysis (--net-layer l7)",
      "symptom": "Run kray agent scoped to L7 userspace compute and off-CPU preemption.",
      "command": "kray verify 95",
      "live_command": "kray verify 95 --live"
    },
    {
      "id": 96,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "ARM64 Barrier",
      "title": "Empirical Proof: ARM64 Weak Memory Ordering Defense (dmb ishld) & BTF Maps",
      "symptom": "Verify ARM64 hardware barrier instructions and defensive BPF maps on Rocky Linux 9.8.",
      "command": "kray verify 96",
      "live_command": "kray verify 96 --live"
    },
    {
      "id": 97,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "ELF Audit",
      "title": "Empirical Proof: ELF .symtab & .dynsym Symbol Resolution & EX_DATAERR Guard",
      "symptom": "Verify libelf auto-resolution of C++ mangled and stripped .so symbols on Target VM.",
      "command": "kray verify 97",
      "live_command": "kray verify 97 --live"
    },
    {
      "id": 98,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Hook Guard",
      "title": "Empirical Proof: Selective Layer Hook Isolation (-L 4 bypasses 6 L6 Sched/Futex hooks out of 48 attached / 54 BPF programs)",
      "symptom": "Verify that -L 4 skips attaching the 6 high-frequency L6 scheduler/futex hooks.",
      "command": "kray verify 98",
      "live_command": "kray verify 98 --live"
    },
    {
      "id": 99,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Verdict Cap",
      "title": "Empirical Proof: Exact Event Cap (-c 3) & Post-Capture Bottleneck Verdict",
      "symptom": "Verify that -c 3 emits exactly 3 stdout lines and prints the [VERDICT] summary on stderr.",
      "command": "kray verify 99",
      "live_command": "kray verify 99 --live"
    },
    {
      "id": 100,
      "domain": "Domain 10: CI/CD, Chaos Engineering & Empirical Proofs",
      "layer": "Full Cert",
      "title": "Master 7-Layer Wire-to-Code End-to-End Production Certification Trace",
      "symptom": "Final end-to-end verification across L2 XDP/TC, L3 IP, L4 TCP, L5 Socket/Mem, L6 Sched, and L7 Uprobe.",
      "command": "kray verify 100",
      "live_command": "kray verify 100 --live"
    }
  ],
  "learning_docs": [
    {
      "id": "01_theory_why_and_ebpf_primitives",
      "order": 1,
      "part": "theory",
      "part_label": "Part 1 · 이론적 토대",
      "title": "[이론 01] 왜 유령 지연이 생기는가: eBPF 핵심 원리와 `kray` 설계 경계",
      "summary": "파트 구분: Part 1 · 이론적 토대 (1/4장) — 먼저 \"왜 커널 계측이 필요한지, eBPF가 어떻게 안전하게 동작하는지, `kray v2.0.3`이 어디까지 구현했고 어디서 선을 그었는지\"를 정리합니다. 직접 명령을 따라 치고 싶다면 [Part 2 따라치기 05장](05_handson_setup_doctor_and_offline.md)으로 바로 이동할 수 있습니다.",
      "headings": [
        "1. 문제의 출발점 (Why): 애플리케이션 시계는 왜 패킷보다 늦게 켜지는가?",
        "2. Extended Berkeley Packet Filter (eBPF) 핵심 원리 7선",
        "3. 정직한 구현 경계: 지금 되는 것(`v2.0.3`) vs 의도적 비목표"
      ],
      "path": "docs/learning/01_theory_why_and_ebpf_primitives.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/01_theory_why_and_ebpf_primitives.md",
      "markdown": "# [이론 01] 왜 유령 지연이 생기는가: eBPF 핵심 원리와 `kray` 설계 경계\n\n> **파트 구분**: **Part 1 · 이론적 토대 (1/4장)** — 먼저 \"왜 커널 계측이 필요한지, eBPF가 어떻게 안전하게 동작하는지, `kray v2.0.3`이 어디까지 구현했고 어디서 선을 그었는지\"를 정리합니다. 직접 명령을 따라 치고 싶다면 [Part 2 따라치기 05장](05_handson_setup_doctor_and_offline.md)으로 바로 이동할 수 있습니다.\n>\n> **정본 코드 기준**: `v2.0.3` (`GPL-2.0-only`) · 커널 `6`개 모듈 `54`개 프로그램 · `24`개 커널 맵 · `22`종 핵심(`30`종 카탈로그) 오프라인 프로토콜 해부기 · `100`대 검증 랩.\n> **다음 장**: [[이론 02] L2~L7 커널 물리 경로와 64바이트 이벤트 규격](02_theory_l2_to_l7_and_64b_abi.md)\n\n---\n\n## 1. 문제의 출발점 (Why): 애플리케이션 시계는 왜 패킷보다 늦게 켜지는가?\n\nJava Netty, Go `netpoll`, Node.js `libuv`, Python `asyncio`, Rust Tokio와 상용 애플리케이션 성능 모니터링(Application Performance Monitoring) 도구는 코드 내부 함수의 실행 시간은 잘 측정합니다. 하지만 **애플리케이션의 시계는 패킷이 네트워크 인터페이스 카드(Network Interface Card)에 도착한 순간 켜지지 않고, 스레드가 `read()`·`recvmsg()` 시스템 호출로 커널 소켓 수신 버퍼에서 바이트를 꺼낸 뒤에야 켜집니다.**\n\n그 결과 실무에서 *\"클라이언트는 100ms가 걸렸는데 서버 로그는 2ms만 찍히는\"* **유령 지연(Phantom Latency)** 이 4가지 물리 사각지대에서 발생합니다.\n\n| 사각지대 | 애플리케이션 로그·성능 모니터링의 시야 | 리눅스 커널 내부에서 `kray`가 실측하는 물리 사건 |\n| :--- | :--- | :--- |\n| **1. 수신 사각지대 (Ingress)** | `epoll_pwait()`가 깨어나 `read()`를 부른 시점부터 기록 | 패킷은 이미 수십 ms 전 NIC([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136))와 TCP 스택([`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L20))에 도착했으나, 가비지 컬렉션 멈춤·이벤트 루프 포화로 소켓 수신 버퍼(`sk_rcvbuf`)에 방치됨 |\n| **2. 스레드 전달·스케줄러 대기** | 워커 풀에 작업을 넘기면 곧장 실행되는 것처럼 보임 | Fast Userspace Mutex (`futex`) 락 대기([`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L16)), 64슬롯 스레드 핸드오프, 중앙처리장치 실행 대기열(`sched_waking` ➔ `sched_switch`) 대기와 코어 이주가 누적됨 |\n| **3. 실행 중 비실행 착시 (Off-CPU)** | 함수 벽시계 시간이 30ms여서 연산 로직이 느리다고 오판 | 실제 연산(`On-CPU`)은 1ms이고 나머지 29ms는 페이지 폴트([`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L298)), 블록 I/O([`block_rq_complete`](../../progs/tracer_l5_syscall.bpf.c#L852)), 또는 스케줄러 선점(`acc_off_cpu_ns`)으로 소모됨 |\n| **4. 송신 완료 착각 (Egress)** | `send()`/`write()`가 0.1ms에 반환되면 전송 완료로 오인 | 커널 송신 버퍼([`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390))로 복사만 끝났을 뿐, 실제 패킷은 커널 내부에서 드롭([`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L479))되거나 재전송([`tcp_retransmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L394))되고 있음 |\n\n---\n\n## 2. Extended Berkeley Packet Filter (eBPF) 핵심 원리 7선\n\n| # | 핵심 원리 | 왜 필요한가 / 어떻게 동작하는가 | `kray` 실제 코드 근거 |\n| :-: | :--- | :--- | :--- |\n| **1** | **커널 공간 안전 실행** | 커널 모듈(`.ko`)과 달리 커널 패닉 위험 없이 검증된 바이트코드를 커널 이벤트 지점에 실시간 부착·탈착합니다. | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) |\n| **2** | **정적 검증기(Verifier) & 실시간 기계어 컴파일러(JIT)** | 적재 전 모든 분기 경로·패킷 경계·`512`바이트 스택 상한을 정적 검증한 뒤 `x86_64`/`aarch64` 네이티브 기계어로 번역합니다. | [`zero_ctx_map`](../../progs/kray_maps.h#L23), [`kray/cli/doctor.py`](../../kray/cli/doctor.py) |\n| **3** | **BPF Type Format (BTF) & CO-RE** | 커널 `/sys/kernel/btf/vmlinux` 구조체 메타데이터를 읽어 커널 버전(`5.14` 백포트 vs `7.0`)마다 다른 필드 오프셋을 로드 시점에 자동 재배치합니다. | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) |\n| **4** | **4종 커널 맵 (`24`개)** | `LRU_HASH`(12개 · 용량 도달 시 자동 퇴거), `PERCPU_ARRAY`(7개 · 코어별 무잠금 집계 및 스택 회피), `ARRAY`(4개 · 설정·통계), `RINGBUF`(1개 · 기본 `4 MiB` 순서 보존 전송)으로 역할을 나눕니다. | [`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L47) |\n| **5** | **5대 커널·유저 훅 유형** | 드라이버 고속 수신(`XDP`, `-i` 지정 시), 정적 안정 지점(`Tracepoint`), 임의 커널 함수(`Kprobe`/`Kretprobe`), 사용자 공간 네이티브 함수(`Uprobe`/`Uretprobe`)를 계층별로 선택합니다. | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) ~ [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) |\n| **6** | **단일 `req_id` 상관 & Always-On 집계** | 수신 시 채번한 64비트 `req_id`를 전 계층으로 전파하되, 정상 요청은 커널 내 `7×32` `log2` 히스토그램에만 누적(`94~98%` 억제)하고 꼬리 이상치만 역추적 방출합니다. | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) |\n| **7** | **이원화 경량 배포 (Dual-Plane)** | 대상 리눅스 서버에 컴파일러 없이 실행되는 `musl -static` 정적 C 데몬(`kray-daemon`, `~1.9 MiB`, 공유 라이브러리 `0`개)과 외부 의존성 `0`개 `Python 3.9+` 제어 평면(`kray`)을 분리합니다. | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c), [`bin/kray`](../../bin/kray) |\n\n---\n\n## 3. 정직한 구현 경계: 지금 되는 것(`v2.0.3`) vs 의도적 비목표\n\n이론 문서와 실제 코드를 혼동하지 않도록 현재 `v2.0.3`의 구현 경계를 명확히 구분합니다.\n\n| 구분 | 항목 | 상태 (`v2.0.3`) | 근거 문서 |\n| :--- | :--- | :---: | :--- |\n| **실제 구현 (검증 완료)** | L2~L7 단일 `req_id` 추적 (`54`개 프로그램 · `24`개 맵), Always-On `7×32` 히스토그램, Tail Exemplar 역추적, Keep-Alive 분할 쓰기, `SKB_DROP_REASON_QUEUE_PURGE` 필터, `L7 App Processing Gap` 분리, `AArch64` `.eh_frame` 안전 Uprobe | **구현 · 실커널 통과** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) |\n| **실커널 검증 범위** | `Rocky Linux 9.8 aarch64` (`5.14` 백포트), `Ubuntu 24.04` (`Linux 7.0`). (`Alpine 3.21`/`Debian 12`/`Rocky 9` 컨테이너는 호스트 커널 공유 환경의 설치·변조 차단 검증) | **검증 완료** | [SLA 벤치마크](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md) |\n| **오프라인 기능** | `kray proto`: `22`종 핵심(`30`종 카탈로그) 통신 프로토콜(HTTP/1.1, HTTP/2+gRPC, TLS 1.3, DNS, Redis 등) 와이어 바이트 해부 (macOS/Linux 공통) | **구현 · 22/22 통과** | [`kray/proto/catalog.py`](../../kray/proto/catalog.py) |\n| **의도적 비목표 (`Limit`)** | `rx_sk` 백포트 없는 바닐라 Linux `5.8~6.10` 커널, 비특권 컨테이너 내부 단독 적재, 커널 eBPF 내 HTTP/2 단일 소켓 `Stream ID` 다중화 분리, `M:N` 사용자 코루틴(Go `runtime.g`, Tokio, JVM Virtual Thread) 내부 코루틴 ID 추적, TLS 평문 복호화 자동 Uprobe | **미구현 (명시적 경계)** | [ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md), [ADR-02 제안서](../specifications/05_adr_phase1_mn_multiplex_and_tail_stack.md) |"
    },
    {
      "id": "02_theory_l2_to_l7_and_64b_abi",
      "order": 2,
      "part": "theory",
      "part_label": "Part 1 · 이론적 토대",
      "title": "[이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 ABI 정본",
      "summary": "파트 구분: Part 1 · 이론적 토대 (2/4장) — 패킷 1개가 NIC 수신(`L2`)부터 커널 스택(`L3~L6`), 사용자 함수(`L7`), 송신 완료(`Egress`)까지 흐를 때 `kray`의 `54`개 BPF 프로그램과 `24`개 맵이 단일 `req_id`를 유지하는 물리 메커니즘과 64바이트 바이너리 규격을 정본 코드와 1:1 대조합니다.",
      "headings": [
        "1. 6개 커널 마이크로 모듈 (`54`개 프로그램 · `24`개 맵) 전체 지도",
        "2. 실행 문맥 경계를 건너는 단일 `req_id` 6단계 인계 사슬",
        "3. 64바이트 고정 바이너리 ABI 정본 (`struct kray_event_t`)",
        "4. L5 소켓 체류 vs L7 앱 처리 구간 귀속 분리 원리"
      ],
      "path": "docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/02_theory_l2_to_l7_and_64b_abi.md",
      "markdown": "# [이론 02] L2~L7 커널 물리 경로, 문맥 인계 및 64바이트 ABI 정본\n\n> **파트 구분**: **Part 1 · 이론적 토대 (2/4장)** — 패킷 1개가 NIC 수신(`L2`)부터 커널 스택(`L3~L6`), 사용자 함수(`L7`), 송신 완료(`Egress`)까지 흐를 때 `kray`의 `54`개 BPF 프로그램과 `24`개 맵이 단일 `req_id`를 유지하는 물리 메커니즘과 64바이트 바이너리 규격을 정본 코드와 1:1 대조합니다.\n>\n> **이전 장**: [[이론 01] 유령 지연과 eBPF 원리](01_theory_why_and_ebpf_primitives.md) · **다음 장**: [[이론 03] Always-On 히스토그램과 Tail Exemplar 역추적](03_theory_always_on_and_sla.md)\n\n---\n\n## 1. 6개 커널 마이크로 모듈 (`54`개 프로그램 · `24`개 맵) 전체 지도\n\n| 계층 | 커널 소스 모듈 | 프로그램 수 | 핵심 훅 (`SEC` / `TRACEPOINT_PROBE`) | 핵심 상관 맵 |\n| :--- | :--- | :---: | :--- | :--- |\n| **`L2` 데이터링크** | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | `4` | `xdp`, `tp/net/netif_receive_skb`, `tp/net/net_dev_queue`, `tp/net/net_dev_xmit` | `ingress_flow_map`, `skb_egress_map` |\n| **`L3` 네트워크** | [`progs/tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | `6` | `kprobe/ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | `ingress_flow_map`, `ipv6_addr_map`, `skb_egress_map` |\n| **`L4` 전송 계층** | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | `14` | `tcp_v4_rcv`, `tcp_v6_rcv`, `__tcp_transmit_skb`, `udp_*`, `unix_stream_*`, `tp/sock/inet_sock_set_state`, `tp/tcp/tcp_retransmit_skb`, `tp/skb/kfree_skb` | `ingress_flow_map`, `egress_flow_map`, `sock_role_map` |\n| **`L4.5`·`L5` 소켓·시스콜** | [`progs/tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | `21` | `tcp_recvmsg`/`tcp_sendmsg` 진입·복귀, `skb_copy_datagram_iter`, `handle_mm_fault`, `epoll_pwait`/`read`/`write`, `block_rq_insert`/`issue`/`complete` | `active_ctx_map`, `sock_req_map`, `inflight_bio_map` |\n| **`L6` 스케줄러·락** | [`progs/tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | `6` | `sys_enter_futex`, `sys_exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` | `pending_handoff_map`, `zero_ring_map`, `active_ctx_map` |\n| **`L7` 유저 함수** | [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | `3` | `trace_uprobe_entry`, `trace_uprobe_ret_insn` (`AArch64`), `trace_uprobe_return` (`x86_64`) | `active_ctx_map`, `uprobe_rate_limit_map` |\n\n---\n\n## 2. 실행 문맥 경계를 건너는 단일 `req_id` 6단계 인계 사슬\n\nSoftIRQ 인터럽트 문맥에서는 `bpf_get_current_pid_tgid()`가 대상 애플리케이션을 가리키지 않으므로, 실행 문맥이 바뀔 때마다 아래 5개 상관 맵으로 키를 인계합니다([실행 문맥 경계 상세](../kernel_architecture/03_execution_context_boundaries.md)).\n\n```text\n[SoftIRQ 수신 문맥 — current PID 신뢰 금지]\n  1) L2 xdp_ingress_filter (-i 지정 시) 또는 netif_receive_skb (기본 tracepoint-only)\n       └─▶ 4-튜플 flow_key_t로 ingress_flow_map[flow_key] = { req_id, xdp_ts } 생성\n  2) L3 ip_rcv / ipv6_rcv  ➔  L4 tcp_v4_rcv / tcp_v6_rcv\n       └─▶ ingress_flow_map[flow_key] 조회 -> L2->L3, L3->L4 지연 계산 및 tcp_rcv_ts 기록\n       └─▶ 패킷 드롭 시 kfree_skb가 reason(QUEUE_PURGE 정상 종료 제외)과 req_id를 귀속\n\n[프로세스 문맥 합류점 — 여기서부터 current PID/TID 유효]\n  3) L4.5/L5 consume_tcp_recvmsg_ingress (tcp_recvmsg)\n       └─▶ dwell_ns = now - tcp_rcv_ts 산출 (소켓 수신 버퍼 sk_rcvbuf 체류 시간)\n       └─▶ active_ctx_map[tid] 및 sock_req_map[(u64)sk]에 req_id 바인딩\n       └─▶ Keep-Alive 다음 요청 도착 시 이전 req_exemplar_map[old_rid] 정리\n\n[스레드 풀 전달 및 CPU 스케줄링]\n  4) L6 sys_enter/exit_futex · sched_waking · sched_wakeup · sched_switch\n       └─▶ 64-슬롯 무잠금 FIFO 링(pending_handoff_map[tgid]) 및 sched_waking O(1) 직접 전파\n       └─▶ sched_waking은 16바이트 comm 비교로 kray-daemon/tracer_daemon 자기 깨움을 제외\n\n[사용자 공간 실행 & 송신 인과 완결]\n  5) L7 Uprobe (-b -s 지정 시) 또는 L7 앱 처리 구간 (-b -s 미지정 시)\n       └─▶ Uprobe 지정: 16단계 Shadow Stack에서 wall_ns - delta_off_cpu_ns = 순수 On-CPU 분리\n       └─▶ Uprobe 미지정: kprobe__tcp_sendmsg 진입에서 recv->send 간격을 슬롯 8(L7 App Processing Gap)로 분리\n  6) Egress 동기 송신: kprobe/tcp_sendmsg -> __tcp_transmit_skb -> ip_output -> net_dev_queue -> net_dev_xmit -> kretprobe/tcp_sendmsg\n       └─▶ 물리 커널 인과 불변식: net_dev_xmit은 항상 kretprobe__tcp_sendmsg보다 먼저 발생\n       └─▶ skb_egress_map[(u64)skb]로 물리 NIC 송신 완료까지 req_id 유지\n```\n\n---\n\n## 3. 64바이트 고정 바이너리 ABI 정본 (`struct kray_event_t`)\n\n커널 BPF 링버퍼(`events`)에서 사용자 공간 데몬(`kray-daemon`)으로 전달되는 모든 이벤트는 [`struct kray_event_t`](../../progs/kray_abi.h#L172-L189) (`sizeof == 64`, C ↔ Python `ctypes` 1:1 패킹 일치) 단일 구조체를 사용합니다.\n\n| 바이트 오프셋 | 필드명 (`C` 타입) | 정본 의미 (`progs/kray_abi.h`) |\n| :---: | :--- | :--- |\n| `0..7` | `req_id` (`u64`) | L2~L7·Egress 전 구간을 관통하는 64비트 상관 요청 식별자 |\n| `8..15` | `ip` (`u64`) | L7 명령어 포인터(IP) 또는 패킷 길이·드롭 사유(`skb_drop_reason`)·`futex`/CPU 패킹 메타데이터 |\n| `16..23` | `timestamp` (`u64`) | `bpf_ktime_get_ns()` 단조 나노초 타임스탬프 |\n| `24..31` | `duration_ns` (`u64`) | 계층 구간 지연, `sk_rcvbuf dwell_ns`, `runqlat`, 블록 I/O, 또는 함수 실행 시간(ns) |\n| `32..35` | `pid` (`u32`) | 프로세스 ID (`tgid`) |\n| `36..39` | `tid` (`u32`) | 커널 스레드 ID (`tid`) |\n| `40..43` | `parent_tid` (`u32`) | 핸드오프 시 깨워 준 원본 스레드 ID (`waker_tid`, 없으면 `0`) |\n| `44..47` | `src_ip` (`u32`) | 출발지 IPv4(네트워크 바이트 순서) 또는 충돌 회피 IPv6 해시 키(`ipv6_addr_map` 역조회) |\n| `48..51` | `dst_ip` (`u32`) | 목적지 IPv4(네트워크 바이트 순서) 또는 IPv6 해시 키 |\n| `52..53` | `src_port` (`u16`) | 출발지 포트(호스트 바이트 순서) |\n| `54..55` | `dst_port` (`u16`) | 목적지 포트(호스트 바이트 순서) |\n| `56` | `layer_type` (`u8`) | `enum kray_layer_e` (`1` Ingress NIC, `2` Kernel Net, `3` User Entry, `4` User Func, `5` User Exit, `6` Egress NIC) |\n| `57` | `is_return` (`u8`) | `0`: 진입/단발 이벤트, `1`: 함수 복귀(`uprobe` ret / `uretprobe`) |\n| `58` | `call_depth` (`u8`) | `layer_type == 4`일 때 Uprobe 호출 깊이(`0..15`), 그 외 [`enum kray_osi_layer_e`](../../progs/kray_abi.h#L136-L144) 코드 (`2..8`) |\n| `59` | `flags` (`u8`) | [`enum kray_flags_e`](../../progs/kray_abi.h#L146-L160) 비트마스크 (`HANDOFF`, `RST`/`STRIPPED`, `RETRANS`, `SKB_DROP`, `SYN/ACK/PSH/FIN`) |\n| `60..63` | `drop_count` (`u32`) | 링버퍼 오버런 누적 드롭 카운터 스냅샷 |\n\n---\n\n## 4. L5 소켓 체류 vs L7 앱 처리 구간 귀속 분리 원리\n\nUprobe(`-b <bin> -s <sym>`)를 붙이지 않은 상태에서 느린 Node.js·Python·Java 서버를 추적할 때, 두 시간 구간을 반드시 갈라내야 합니다:\n\n1. **`L5 (Socket sk_rcvbuf Dwell & Copy)`**: 패킷이 TCP 스택에 도착한 시각(`tcp_rcv_ts`)부터 앱 스레드가 `tcp_recvmsg`로 꺼낼 때까지 커널 버퍼에 방치된 시간 (`consume_tcp_recvmsg_ingress`).\n2. **`L7 (App Processing Gap: recv->send)`**: 앱이 요청을 꺼낸 뒤 비즈니스 로직·외부 대기·수면을 거쳐 `tcp_sendmsg`로 응답을 쓰기 시작할 때까지 걸린 시간 (`LAYER_USER_EXIT`, `is_return == 0`).\n\n[`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (슬롯 `8`)과 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L492)는 이 둘을 별도 행으로 집계하고, Always-On 히스토그램([`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41))에서도 `L7_APP` 슬롯(`6U`)으로 분리하여 느린 애플리케이션 로직이 소켓 버퍼(`L5`) 병목으로 오인되지 않게 합니다."
    },
    {
      "id": "03_theory_always_on_and_sla",
      "order": 3,
      "part": "theory",
      "part_label": "Part 1 · 이론적 토대",
      "title": "[이론 03] Always-On 커널 내 히스토그램, Tail Exemplar 역추적 및 SLA 모델",
      "summary": "파트 구분: Part 1 · 이론적 토대 (3/4장) — 프로덕션 트래픽에서 관측자 효과 없이 전 계층 분포를 집계하고 꼬리 지연·패킷 드롭의 앞선 원인 구간까지 복원하는 2단 커널 엔진과 메모리·CPU 오버헤드 경계를 설명합니다.",
      "headings": [
        "1. 왜 전수 스트리밍과 사용자 공간 필터링은 한계가 있는가?",
        "2. Always-On 2단 커널 내 엔진 원리 ([`progs/kray_always_on.h`](../../progs/kray_always_on.h))",
        "3. 소형 컨테이너 메모리 가드 (`cgroup v2`) 및 실커널 SLA 성적표",
        "4. 대가 및 한계 (Trade-off & Limit)"
      ],
      "path": "docs/learning/03_theory_always_on_and_sla.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/03_theory_always_on_and_sla.md",
      "markdown": "# [이론 03] Always-On 커널 내 히스토그램, Tail Exemplar 역추적 및 SLA 모델\n\n> **파트 구분**: **Part 1 · 이론적 토대 (3/4장)** — 프로덕션 트래픽에서 관측자 효과 없이 전 계층 분포를 집계하고 꼬리 지연·패킷 드롭의 앞선 원인 구간까지 복원하는 2단 커널 엔진과 메모리·CPU 오버헤드 경계를 설명합니다.\n>\n> **이전 장**: [[이론 02] L2~L7 물리 경로와 64B ABI](02_theory_l2_to_l7_and_64b_abi.md) · **다음 장**: [[이론 04] Verifier · ARM64 하드닝과 실커널 8대 포스트모템](04_theory_verifier_arm64_and_postmortems.md)\n\n---\n\n## 1. 왜 전수 스트리밍과 사용자 공간 필터링은 한계가 있는가?\n\n1. **전수 스트리밍의 관측자 효과**: 요청 1건당 `20~25`개의 `64`바이트 이벤트를 링버퍼로 올리면 초당 수만 요청 환경에서 데몬 포맷팅 CPU와 링버퍼 오버런이 급증합니다.\n2. **사용자 공간 사후 필터링의 인과 단절**: 사용자 공간에서 `duration_ns >= 10ms`인 홉만 출력하면, 느린 요청의 빠른 앞선 홉(`L2 6µs`, `L4 22µs`, `L5 256µs`)이 버려져 전체 인과 사슬을 복원할 수 없습니다.\n\n---\n\n## 2. Always-On 2단 커널 내 엔진 원리 ([`progs/kray_always_on.h`](../../progs/kray_always_on.h))\n\n`--always-on` 모드는 [`progs/kray_maps.h`](../../progs/kray_maps.h#L41-L46)의 6개 전용 맵으로 아래 2단계를 커널 내부에서 처리합니다.\n\n### Stage 1 — 7계층 × 32버킷 무잠금 `log2(µs)` 히스토그램\n- [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41)가 이벤트를 7개 슬롯(`0: L2_XDP`, `1: L3_IP`, `2: L4_TCP`, `3: L4.5_SOCKET`, `4: L5_SYSCALL`, `5: L6_SCHED`, `6: L7_APP`)에 매핑합니다.\n- [`kray_latency_bucket`](../../progs/kray_always_on.h#L30)이 지연을 32개 `log2(µs)` 버킷(`b[0] = <1µs`, `b[k] = [2^(k-1), 2^k)µs`)으로 변환해 `BPF_PERCPU_ARRAY`인 [`layer_hist_map`](../../progs/kray_maps.h#L43)에 코어별 락 없이 누적합니다.\n- 정상 고속 요청은 여기서 즉시 반환해 **링버퍼 전송 `0`바이트**(통제 실험 억제율 `95.49%`, 실사용 Keep-Alive 시나리오 `85.1%`)를 달성합니다.\n\n### Stage 2 — Tail Exemplar 6계층 인과 역추적 (Backfill)\n- 정상 경로에서도 요청의 6개 인그레스 스냅샷과 최초 인그레스 4-튜플 방향을 [`req_exemplar_map`](../../progs/kray_maps.h#L44)에 기록해 둡니다.\n- 단일 홉 또는 요청 누적 지연이 임계치(`-m`, 기본 `10,000µs = 10ms`)를 넘거나, 지연이 `0ms`라도 `FLAG_SKB_DROP` / `FLAG_TCP_RETRANSMIT` / `FLAG_TCP_RST`가 발생한 순간 [`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L99)가 보관된 앞선 인그레스 홉들을 인과 순서대로 한꺼번에 링버퍼로 방출합니다.\n- **Keep-Alive 분할 쓰기(Split-Write) 수명 규칙**: 송신 이벤트는 인그레스 4-튜플과 인그레스 `stage_mask`를 덮어쓰지 않으며, 미트리거 `req_exemplar_map[req_id]`는 후속 분할 쓰기가 끝날 때까지 유지되다가 다음 요청의 [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180)에서 안전하게 정리됩니다.\n- 종료 시 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L645)이 전 코어의 `layer_hist_map`을 합산해 `p50` · `p95` · `p99` · `p999` · `max` 및 억제율을 출력합니다.\n\n---\n\n## 3. 소형 컨테이너 메모리 가드 (`cgroup v2`) 및 실커널 SLA 성적표\n\n- **링버퍼 및 LRU 자동 축소**: 기본 링버퍼는 `4 MiB`([`KRAY_RINGBUF_DEFAULT_MB`](../../daemon/daemon_types.h#L100), `--ringbuf-mb 1..256` 조절)이며, [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c#L448)가 컨테이너 가용 메모리 `< 64 MiB`를 감지하면 적재 전 링버퍼를 `<= 2 MiB` (기본 `1 MiB`)로, 8개 `BPF_LRU_HASH` 맵(`req_exemplar_map` 포함)을 `2,048` 엔트리로 자동 축소합니다(`MemoryMax=96M` `0 ENOMEM` 검증).\n- **실커널 SLA 실측치 ([SLA 보고서](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md), Rocky Linux 9.8 `4 vCPU` aarch64)**:\n  - 정격 `1,000 RPS` 전체 54 BPF 프로그램 CPU 점유율: **`2.209%`** (`< 3.0%` 기준 통과)\n  - 커널 잠금 메모리(`bytes_memlock`): **`21.21 MiB`**\n  - 동시 `128` 블로킹 소켓 `kretprobe nmissed`: **`0`**\n  - 통제 실험 `250` 고속 + `5`회 `50ms` 스파이크: 링버퍼 이벤트 `95.18%` 감소(커널 억제 `95.49%`), 스파이크 `5/5 (100%)` 포착.\n\n---\n\n## 4. 대가 및 한계 (Trade-off & Limit)\n\n- **히스토그램 버킷 해상도**: `log2(µs)` 버킷은 고정 메모리와 `O(1)` 연산을 얻는 대신 버킷 경계 간 선형 보간 오차를 가집니다. 정밀 나노초 값은 임계치 초과 시 방출된 `Tail Exemplar` 이벤트로 확인합니다.\n- **LRU 퇴거 경계**: `req_exemplar_map`은 기본 `8,192` 엔트리(저메모리 `2,048` 엔트리)이므로 동시 인플라이트 요청이 이를 크게 초과하면 오래된 미완료 요청의 백필 스냅샷이 조기 퇴거될 수 있습니다."
    },
    {
      "id": "04_theory_verifier_arm64_and_postmortems",
      "order": 4,
      "part": "theory",
      "part_label": "Part 1 · 이론적 토대",
      "title": "[이론 04] Verifier 안전 규칙, ARM64 하드닝 및 실커널 8대 결함 포스트모템",
      "summary": "파트 구분: Part 1 · 이론적 토대 (4/4장 · 이론 완결) — 리눅스 커널 검증기 제약, `AArch64` 아키텍처 특유 위험, 그리고 모의 서버가 아닌 실제 커널·실제 앱 추적 과정에서 적발해 코드로 해결한 8대 결함을 정리합니다. 다음 장부터는 복사해 그대로 실행하는 Part 2 따라치기 실습이 이어집니다.",
      "headings": [
        "1. 커널 검증기(Verifier) 4대 안전 규칙 (`-Wframe-larger-than=320 -Wall -Werror`)",
        "2. ARM64(`aarch64`) 및 RHEL/Rocky 9.8 전용 하드닝 4선",
        "3. 실커널·실사용 테스트에서 적발해 수정한 8대 결함 포스트모템",
        "4. 심층 원전 문서 연결 (5대 기술 기둥)"
      ],
      "path": "docs/learning/04_theory_verifier_arm64_and_postmortems.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/04_theory_verifier_arm64_and_postmortems.md",
      "markdown": "# [이론 04] Verifier 안전 규칙, ARM64 하드닝 및 실커널 8대 결함 포스트모템\n\n> **파트 구분**: **Part 1 · 이론적 토대 (4/4장 · 이론 완결)** — 리눅스 커널 검증기 제약, `AArch64` 아키텍처 특유 위험, 그리고 모의 서버가 아닌 실제 커널·실제 앱 추적 과정에서 적발해 코드로 해결한 8대 결함을 정리합니다. 다음 장부터는 복사해 그대로 실행하는 **Part 2 따라치기 실습**이 이어집니다.\n>\n> **이전 장**: [[이론 03] Always-On 히스토그램과 SLA](03_theory_always_on_and_sla.md) · **다음 장**: [[따라치기 05] 환경 준비 · 사전 진단 · 오프라인 해부](05_handson_setup_doctor_and_offline.md)\n\n---\n\n## 1. 커널 검증기(Verifier) 4대 안전 규칙 (`-Wframe-larger-than=320 -Wall -Werror`)\n\n1. **512B(빌드 강제 `320`B) 스택 한도 회피**: 대형 상태 구조체는 스택에 두지 않고 [`zero_ctx_map`](../../progs/kray_maps.h#L23), `zero_ring_map`, `zero_exemplar_map` (`BPF_PERCPU_ARRAY`) 템플릿을 조회해 초기화합니다.\n2. **직접 패킷 접근 경계 증명**: [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136)에서 Ethernet/VLAN/IP/TCP 헤더 접근마다 `(void *)(hdr + 1) > data_end`를 증명합니다.\n3. **고정 상한 유계 루프 및 안전한 커널 읽기**: IPv6 확장 헤더 탐색과 64슬롯 링 스캔에 상수 상한을 두고 `bpf_probe_read_kernel()`로 임의 포인터를 안전하게 읽습니다.\n4. **재귀 진입 방지 (`kprobe_recursion_guard`)**: Per-CPU 깊이 카운터(`>= 4` 시 조기 반환)로 중첩 kprobe 무한 재귀를 차단합니다.\n\n---\n\n## 2. ARM64(`aarch64`) 및 RHEL/Rocky 9.8 전용 하드닝 4선\n\n| 영역 | 물리적 위험 | `kray` 실제 구현 해법 |\n| :--- | :--- | :--- |\n| **AArch64 약한 메모리 순서** | Load/Store 재배치로 링버퍼 소비 측 메타데이터 읽기 순서 역전 가능 | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L274)에 `__atomic_thread_fence(__ATOMIC_ACQUIRE)` (`dmb ishld`) 배치 |\n| **AArch64 C++ 예외 언와인딩 충돌** | 일반 `uretprobe`가 Link Register(`X30`)를 `[uprobes]` 트램펄린으로 치환해 C++ 예외 시 `SIGABRT` 유발 | [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)가 `.eh_frame` FDE 경계에서 하드웨어 `RET`/`RETAA`/`RETAB` 오프셋을 스캔해 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260) 직접 부착 |\n| **`kretprobe` 풀 고갈 (`nmissed`)** | 기본 `maxactive` 부족으로 동시 128 소켓에서 54건 누락 | [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159) 풀 여유 확보로 실커널 `nmissed == 0` 달성 |\n| **다중 훅 `synchronize_rcu` 탈착 지연** | `54`개 프로브 일괄 로드 시 불필요한 계층까지 검증·탈착 지연(8~14초) 발생 | 계층 격리(`-L`) 시 적재 전 [`bpf_program__set_autoload`](../../daemon/tracer_daemon.c#L514)로 불필요 훅의 로드 자체를 생략 |\n\n---\n\n## 3. 실커널·실사용 테스트에서 적발해 수정한 8대 결함 포스트모템\n\n모의 테스트(`mock_server`)만으로는 보이지 않았으나, 실제 Node.js · Python · 네이티브 C 서버를 Rocky Linux 9.8 실커널에 올려 적발·수정한 실제 결함 목록입니다.\n\n| # | 실사용에서 관찰된 증상 | 근본 원인 | 적용한 수정 (정본 코드) |\n| :-: | :--- | :--- | :--- |\n| **1** | 정상 TCP 종료마다 `SKB Drops > 0` 거짓 드롭 보고 | 정상 소켓 종료 시 수신 큐 비움 경로가 `kfree_skb`에 `SKB_DROP_REASON_QUEUE_PURGE`(`97`)를 전달함 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L654): CO-RE enum 조회로 `QUEUE_PURGE`만 정밀 제외 (`NETFILTER_DROP` 등 실제 드롭은 유지) |\n| **2** | Uprobe 없이 느린 앱 추적 시 `L5 (Socket sk_rcvbuf)`가 병목으로 오판됨 | `tcp_sendmsg` 진입의 `recv→send` 처리 간격을 L5 통계 슬롯과 L4.5 히스토그램에 합산함 | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (`L7 App Processing Gap`) 및 [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41) `L7_APP` 슬롯(`6U`)으로 분리 |\n| **3** | Always-On에서 Keep-Alive 분할 쓰기 4-튜플 반전 및 백필 누락 | 송신 이벤트가 인그레스 4-튜플·`stage_mask`를 덮어쓰고 첫 쓰기 종료 시 엔트리를 조기 삭제함 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) 인그레스 방향 보존 + [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180) 다음 요청 시 구 엔트리 정리 |\n| **4** | `bpf_ringbuf_submit()`이 `kray-daemon`을 깨울 때 `req_id`가 데몬으로 오염됨 | `sched_waking`이 `comm` 앞 4바이트만 비교하고 데몬 제외 가드가 없었음 | [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L176): 16바이트 `comm` 전체 비교 및 `kray-daemon`/`tracer_daemon` 제외 |\n| **5** | `-i <iface>` 없이 실행했는데 배너에 `Interface: auto/lo` 허위 출력 | 미지정 시 기본 문자열을 `auto/lo`로 하드코딩함 | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352): `Interface: none (tracepoint-only; pass -i <dev> for XDP)`로 사실대로 표시 |\n| **6** | 프로덕션 `kray trace`에 `--proto`/`-u` 데모 플래그를 넘겨도 무시됨 | 프로덕션 vs `--demo` 플래그 경계 검증 부재 | [`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195): `EX_USAGE (64)` 실패 닫힘 차단 |\n| **7** | `kray agent --mode live`가 원격에서 데모 플래그·없는 `mock_server` 경로 전달 | 라이브 모드가 시뮬레이터용 인자와 로컬 `/proc` 경로를 공유함 | [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py): 실커널 유효 인자만 전달하고 원격 `/proc/<pid>/maps`를 SSH로 수집 |\n| **8** | 8슬롯 핸드오프 링이 20+ 동시 워커 버스트에서 75% 유실·교착 | 만료 슬롯에서 `read_idx`를 전진시키지 않고 8슬롯이 즉시 포화됨 | [`pending_handoff_map`](../../progs/kray_maps.h#L24): 64슬롯 확장 및 원자적 CAS `read_idx` 전진 |\n\n---\n\n## 4. 심층 원전 문서 연결 (5대 기술 기둥)\n\n- [Pillar 1 · 프로토콜 RFC · 64B ABI · ADR-01](../specifications/02_telemetry_contracts_and_w3c.md)\n- [Pillar 2 · `sk_buff` · TCP 호출 그래프 · 실행 문맥 · RHEL 9.8 드롭 사유](../kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md)\n- [Pillar 3 · Verifier · RingBuf 동시성 · RCU 탈착 프루닝](../ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md)\n- [Pillar 4 · ELF/DWARF · AArch64 `.eh_frame` 예외 안전 Uprobe](../runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md)\n- [Pillar 5 · 실커널 BPF CPU% · 잠금 메모리 · Zero-Drop SLA 성적표](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)"
    },
    {
      "id": "05_handson_setup_doctor_and_offline",
      "order": 5,
      "part": "handson",
      "part_label": "Part 2 · 따라치기 실습",
      "title": "[따라치기 05] 환경 준비, 설치, 커널 진단(`doctor`) 및 오프라인 프로토콜 해부",
      "summary": "파트 구분: Part 2 · 따라치기 실습 (1/2장) — 내 컴퓨터 환경(Track A 리눅스 직접 vs Track B macOS + 원격 리눅스 가상머신)을 선택해 `kray`를 설치하고, 커널 준비 상태 진단(`doctor`), 오프라인 프로토콜 해부(`proto`), 프로덕션 실패 닫힘 가드레일(`EX_USAGE 64`)까지 막힘 없이 위에서 아래로 순서대로 따라 합니다.",
      "headings": [
        "0. 먼저 내 실행 트랙을 고르세요",
        "Step 1. `kray` 설치 및 버전·라이선스 확인 (Track A · B 공통)",
        "Step 2. (Track B macOS 사용자만) UTM Rocky Linux 9.8 가상머신(`ebpf-vm`) 연결 준비",
        "Step 3. 커널 사전 환경 진단 (`kray doctor`)",
        "Step 4. 오프라인 `22`종 핵심(`30`종 카탈로그) 통신 프로토콜 해부 (`kray proto`)",
        "Step 5. 프로덕션 실패 닫힘(Fail-Closed) 계약 확인 (`EX_USAGE 64`)"
      ],
      "path": "docs/learning/05_handson_setup_doctor_and_offline.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/05_handson_setup_doctor_and_offline.md",
      "markdown": "# [따라치기 05] 환경 준비, 설치, 커널 진단(`doctor`) 및 오프라인 프로토콜 해부\n\n> **파트 구분**: **Part 2 · 따라치기 실습 (1/2장)** — 내 컴퓨터 환경(Track A 리눅스 직접 vs Track B macOS + 원격 리눅스 가상머신)을 선택해 `kray`를 설치하고, 커널 준비 상태 진단(`doctor`), 오프라인 프로토콜 해부(`proto`), 프로덕션 실패 닫힘 가드레일(`EX_USAGE 64`)까지 **막힘 없이 위에서 아래로 순서대로** 따라 합니다.\n>\n> **이전 장**: [[이론 04] Verifier · ARM64 · 포스트모템](04_theory_verifier_arm64_and_postmortems.md) · **다음 장**: [[따라치기 06] 비모의 실커널 3대 추적 실습 및 100대 랩](06_handson_live_kernel_and_labs.md)\n\n---\n\n## 0. 먼저 내 실행 트랙을 고르세요\n\neBPF 바이트코드 적재는 리눅스 커널 전용입니다. 아래 두 트랙 중 본인 환경에 맞는 쪽을 선택해 끝까지 일관되게 따라 하세요.\n\n| 트랙 | 본인 환경 | 커널 계측 실행 방식 | 사전 준비물 |\n| :--- | :--- | :--- | :--- |\n| **Track A (리눅스 직접)** | 업스트림 `Linux 6.11+` 또는 RHEL/Rocky/Alma 9 (`5.14` 백포트) 리눅스 머신 | 로컬에서 `sudo kray ...` 직접 실행 | `sudo` (또는 `CAP_BPF`+`CAP_PERFMON`+`CAP_NET_ADMIN`), `Python 3.9+`, `curl`, `jq` |\n| **Track B (macOS 원격)** | macOS (Apple Silicon / Intel) + 원격 리눅스 서버 또는 로컬 UTM Rocky Linux 9.8 VM(`ebpf-vm`) | macOS에서 `kray --host ebpf-vm ...` 실행 | `Python 3.9+`, `jq`, SSH 접속 가능한 리눅스 호스트(`ebpf-vm`) |\n\n---\n\n## Step 1. `kray` 설치 및 버전·라이선스 확인 (Track A · B 공통)\n\n### [1-A] 바이너리 원격 설치 (소스 저장소 없이 즉시 설치)\n```bash\n# 서명 태그 v2.0.3 고정 설치 (SHA-256 검증 + Linux musl 정적 kray-daemon 포함)\ncurl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.3/install.sh | sh -s -- --version v2.0.3\nexport PATH=\"$HOME/.local/bin:$PATH\"\n```\n\n### [1-B] 또는 클론한 저장소에서 로컬 설치 (저장소 작업자)\n```bash\n./install.sh --user\nexport PATH=\"$HOME/.local/bin:$PATH\"\n```\n\n### [확인] 버전 및 라이선스 출력 확인\n```bash\nkray --version\n```\n- **정상 기대 출력**:\n  ```text\n  kray 2.0.3 (eBPF Wire-to-Code Tracer)\n  License: GPL-2.0-only (BPF kernel programs: GPL-2.0)\n  Runtime: Python 3.9+ stdlib CLI + CO-RE eBPF Always-On Engine (24 BPF maps)\n  ```\n- **막혔을 때**: `command not found: kray`가 나오면 `export PATH=\"$HOME/.local/bin:$PATH\"`를 현재 셸에 적용한 뒤 다시 실행하세요.\n\n---\n\n## Step 2. (Track B macOS 사용자만) UTM Rocky Linux 9.8 가상머신(`ebpf-vm`) 연결 준비\n\n이미 `ssh ebpf-vm 'uname -r'`가 비밀번호 없이 동작한다면 **Step 3**으로 바로 건너뛰세요.\n\n1. **UTM 및 Rocky Linux 9.8 설치 요약** (전체 세부 절차는 [COMPLETE_LEARNING_REFERENCE.md Book II](../COMPLETE_LEARNING_REFERENCE.md) 참조):\n   - macOS에 UTM(`Apple Virtualization.framework`) 설치 후 `Rocky-9.8-aarch64-minimal.iso`로 가상머신(`4 vCPU`, `4 GiB RAM`, 공유 네트워크)을 생성합니다.\n   - 가상머신 내부에서 `sudo` 비밀번호 생략(실습 전용) 및 `kray` + `kray-daemon` 설치를 완료합니다.\n2. **macOS `~/.ssh/config`에 호스트 별칭 `ebpf-vm` 등록 후 연결 확인**:\n   ```bash\n   ssh -o BatchMode=yes ebpf-vm 'uname -r && command -v kray kray-daemon node python3 gcc curl'\n   ```\n   - **정상 기대 출력**: `5.14.0-687.10.1.el9_8.0.1.aarch64` 및 6개 바이너리 경로가 오류 없이 출력됩니다.\n\n---\n\n## Step 3. 커널 사전 환경 진단 (`kray doctor`)\n\n### Track A (리눅스 호스트에서 실행)\n```bash\nkray doctor\n```\n\n### Track B (macOS에서 원격 리눅스 `ebpf-vm` 진단)\n```bash\nkray doctor --host ebpf-vm\n```\n\n- **정상 기대 출력 (Track B 기준)**:\n  ```text\n  kray doctor v2.0.3 (remote-linux) -> ebpf-vm\n    [OK] ssh_connect      ebpf-vm (5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64)\n    [OK] kernel_btf       /sys/kernel/btf/vmlinux\n    [OK] bpf_jit          bpf_jit_enable=1\n    [OK] tracefs          /sys/kernel/tracing\n    [OK] privileges       root or passwordless sudo\n    [OK] kray_daemon      ~/.local/bin/kray-daemon\n  Status: READY\n  ```\n- **기계 판독용 JSON 출력 확인**:\n  ```bash\n  kray doctor --host ebpf-vm --json | jq '{status, checks: (.checks | length)}'\n  ```\n- **막혔을 때**:\n  - `kernel_btf`가 `FAIL`이면 `CONFIG_DEBUG_INFO_BTF=y` 커널이 아닙니다(`Linux 6.11+` 또는 RHEL/Rocky 9 필요).\n  - `kray_daemon`이 `FAIL`이면 대상 리눅스 서버에 Step 1의 `install.sh`를 실행하거나 `--daemon /경로/kray-daemon`을 지정하세요.\n\n---\n\n## Step 4. 오프라인 `22`종 핵심(`30`종 카탈로그) 통신 프로토콜 해부 (`kray proto`)\n\n이 단계는 리눅스 커널이나 `sudo` 권한이 전혀 필요 없으므로 macOS와 리눅스 어디서나 즉시 실행됩니다.\n\n```bash\n# 1) 핵심 22종 프로토콜 목록을 표준 JSON 파이프로 조회\nkray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}'\n\n# 2) RFC 9113 HTTP/2 9바이트 이진 프레임 헤더 + gRPC 페이로드 16진수 해부\nkray proto inspect http2\n\n# 3) RFC 8446 TLS 1.3 ClientHello 레코드 해부\nkray proto inspect tls\n\n# 4) 22종 전체 디섹터 자가 검증 실행\nkray proto test\n```\n\n- **정상 기대 출력 판정**:\n  - `kray proto list --json`에서 `\"verdict\": \"PASS\"`, `\"total\": 22`.\n  - `kray proto inspect http2`에서 `Connection Preface : PRI * HTTP/2.0`, `Frame Type : HEADERS (0x01)`, `gRPC DATA Frame` 출력.\n  - `kray proto test` 마지막 줄에 `Summary: 22/22 PASSED (100% VERIFIED)`.\n\n---\n\n## Step 5. 프로덕션 실패 닫힘(Fail-Closed) 계약 확인 (`EX_USAGE 64`)\n\n프로덕션 `kray trace` 모드에 랩/데모 전용 옵션(`--proto`, `-u/--url`, `--no-autostart`)을 잘못 전달하면 조용히 무시하지 않고 POSIX `EX_USAGE (64)`로 즉시 차단하는지 확인합니다([`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195)).\n\n```bash\nkray trace -p 8080 --proto tcp; printf 'exit_code=%s\\n' \"$?\"\n```\n\n- **정상 기대 출력**:\n  ```text\n  Error: Option '--proto tcp' is not supported by kray-daemon in direct trace mode. Pass '--demo' for the built-in lab workflow, or filter protocols via 'kray agent --proto ...'.\n  exit_code=64\n  ```\n\n여기까지 모두 `READY` / `PASS` / `exit_code=64`를 확인했다면 준비가 끝났습니다. 이제 [[따라치기 06] 비모의 실커널 3대 추적 실습 및 100대 랩](06_handson_live_kernel_and_labs.md)으로 넘어가 실제 Node.js · 네이티브 C · Python 서버를 띄우고 커널 텔레메트리를 실측합니다."
    },
    {
      "id": "06_handson_live_kernel_and_labs",
      "order": 6,
      "part": "handson",
      "part_label": "Part 2 · 따라치기 실습",
      "title": "[따라치기 06] 비모의(Non-Mock) 실커널 3대 추적 실습, 자동 E2E 게이트 및 100대 랩",
      "summary": "파트 구분: Part 2 · 따라치기 실습 (2/2장 · 실습 완결) — 모의 서버(`mock_server`) 없이 실제 Node.js · 즉석 컴파일한 C 바이너리 · 실제 Python 서버를 직접 띄우고 호출해 커널 지연을 실측한 뒤 깨끗하게 정리합니다.",
      "headings": [
        "실습 1. 실제 Node.js Keep-Alive 분할 쓰기 + Always-On 히스토그램 (포트 `18201`)",
        "실습 2. 즉석 컴파일 C 바이너리 `L7` Uprobe `On-CPU` vs `L6 Off-CPU` 분리 (포트 `18202`)",
        "실습 3. 실제 Python HTTP 서버 대상 `kray agent --mode live` 자동 진단 및 대시보드 (포트 `18203`)",
        "실습 4. 5단계 비모의(Non-Mock) 실사용 자동 E2E 게이트 한 번에 돌리기",
        "실습 5. 100대 실무 검증 랩(`kray verify`) · 네이티브 C 셀프테스트 · 프레임워크 해석표"
      ],
      "path": "docs/learning/06_handson_live_kernel_and_labs.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/06_handson_live_kernel_and_labs.md",
      "markdown": "# [따라치기 06] 비모의(Non-Mock) 실커널 3대 추적 실습, 자동 E2E 게이트 및 100대 랩\n\n> **파트 구분**: **Part 2 · 따라치기 실습 (2/2장 · 실습 완결)** — 모의 서버(`mock_server`) 없이 **실제 Node.js · 즉석 컴파일한 C 바이너리 · 실제 Python 서버**를 직접 띄우고 호출해 커널 지연을 실측한 뒤 깨끗하게 정리합니다.\n>\n> **선행 조건**: [[따라치기 05] 환경 준비 · `kray doctor`](05_handson_setup_doctor_and_offline.md)에서 `Status: READY`를 확인한 상태.\n> **전체 목차**: [문서 허브 (`docs/README.md`)](../README.md)\n\n---\n\n## 실습 1. 실제 Node.js Keep-Alive 분할 쓰기 + Always-On 히스토그램 (포트 `18201`)\n\n> **무엇을 확인하는가**: `-b/-s` Uprobe 없이 실제 Node.js `HTTP/1.1` 서버(정상 `/fast` + `35ms` 지연 `/slow`)를 추적했을 때,\n> 1) 정상 TCP 종료에서 `SKB Drops: 0`이 유지되고,\n> 2) 느린 앱 처리 시간이 `L5`가 아닌 **`L7 (App Processing Gap: recv->send)`** 으로 정확히 분리되며,\n> 3) Always-On 7계층 `log2` 히스토그램이 정상 이벤트를 억제하고 꼬리 지연만 역추적 방출하는지 직접 눈으로 확인합니다.\n\n### Track B (macOS에서 원격 `ebpf-vm` 1회 실행 — 복사해 그대로 실행)\n*(저장소 루트에서 실행합니다. [`scripts/showcase_workload.py`](../../scripts/showcase_workload.py)가 실제 Node.js 서버를 띄우고 `kray-daemon` 준비 완료 시점에 맞춰 실제 `curl` Keep-Alive 요청을 보냅니다.)*\n```bash\n# 1) 실제 Node.js Keep-Alive 분할 쓰기 서버 기동 및 커널 준비 연동 curl 예약\npython3 scripts/showcase_workload.py start-node --host ebpf-vm --port 18201\n\n# 2) Always-On 상시 관측 실행 (10ms 초과 꼬리 지연만 역추적 방출)\nkray --host ebpf-vm trace --always-on -p 18201 -m 10000 -d 4\n\n# 3) 실습 종료 후 원격 Node.js 서버 및 임시 파일 정리\npython3 scripts/showcase_workload.py stop-node --host ebpf-vm --port 18201\n```\n\n### Track A (리눅스 호스트 로컬 직접 실행 — 터미널 2개 사용)\n```bash\n# [터미널 1] 실제 Node.js HTTP/1.1 Keep-Alive 분할 쓰기 서버 실행\nnode -e \"\nconst http = require('http');\nhttp.createServer((req, res) => {\n  const delay = req.url.includes('slow') ? 35 : 0;\n  setTimeout(() => {\n    res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'keep-alive' });\n    res.write('chunk1-');\n    setTimeout(() => res.end('chunk2-ok\\n'), 2);\n  }, delay);\n}).listen(18201, '127.0.0.1', () => console.log('NODE_READY 18201'));\n\"\n```\n```bash\n# [터미널 2] Always-On 추적 시작 후 1.5초 뒤 실제 Keep-Alive 요청 전송\n(sleep 1.5; curl -sS --http1.1 http://127.0.0.1:18201/fast http://127.0.0.1:18201/slow >/dev/null) &\nsudo kray trace --always-on -p 18201 -m 10000 -d 4\n# 종료 후 [터미널 1]에서 Ctrl-C로 Node.js 서버 종료\n```\n\n### 정상 기대 출력 및 해석\n- 배너에 `Interface: none (tracepoint-only; pass -i <dev> for XDP)`가 표시됩니다(`-i` 미지정 기본 동작).\n- 요약표에 `SKB Drops: 0 | TCP Retransmits: 0 | RingBuf Drops: 0`이 출력됩니다.\n- 요약표에 `L5 (Socket sk_rcvbuf Dwell & Copy)`와 **`L7 (App Processing Gap: recv->send)`** 이 분리되어 표시되며, 하단 `[KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]`에 `L2_DATALINK`~`L7_APP` 7개 계층과 억제율(`Suppressed: ...%`)이 출력됩니다.\n\n---\n\n## 실습 2. 즉석 컴파일 C 바이너리 `L7` Uprobe `On-CPU` vs `L6 Off-CPU` 분리 (포트 `18202`)\n\n> **무엇을 확인하는가**: `real_app_compute()` 함수가 내부에서 CPU 루프(`~1ms` On-CPU)와 `usleep(14000)`(`~14ms` Off-CPU 수면)을 모두 실행할 때, `kray`가 ELF `.symtab`에서 함수 오프셋을 자동 해석해 **동일한 `req_id`로 `L6 Off-CPU (~14ms)`와 `L7 순수 On-CPU (~0.6~1.5ms)`를 분리**해 내는지 JSON Lines(`-j`)로 확인합니다.\n\n### Track B (macOS에서 원격 `ebpf-vm` 실행 — 복사해 그대로 실행)\n```bash\n# 1) 원격 ebpf-vm에 /tmp/kray_vhs_c_app.c 작성·컴파일·서버 기동 및 curl 예약\npython3 scripts/showcase_workload.py start-c --host ebpf-vm --port 18202\n\n# 2) 네이티브 L7 Uprobe(-b -s) 부착 및 JSONL 파이프 필터링\nkray --host ebpf-vm trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 \\\n  | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'\n\n# 3) 원격 C 서버 프로세스 및 /tmp 바이너리 정리\npython3 scripts/showcase_workload.py stop-c --host ebpf-vm --port 18202\n```\n\n### 정상 기대 출력 및 해석\n```json\n{\"req_id\":\"0xee626687795a\",\"osi\":7,\"is_ret\":0,\"ms\":0}\n{\"req_id\":\"0xee626687795a\",\"osi\":6,\"is_ret\":0,\"ms\":13.85}\n{\"req_id\":\"0xee626687795a\",\"osi\":7,\"is_ret\":1,\"ms\":1.3}\n```\n- **같은 `req_id` (`0xee626687795a`)** 안에서:\n  - `osi: 7, is_ret: 0`: `real_app_compute()` 진입.\n  - `osi: 6, ms: 13.85`: `usleep(14000)`으로 인한 스케줄러 수면(`Off-CPU`).\n  - `osi: 7, is_ret: 1, ms: 1.3`: 전체 벽시계 시간(`~15ms`)에서 `Off-CPU`를 차감한 **순수 `On-CPU` ALU 연산 시간**.\n\n---\n\n## 실습 3. 실제 Python HTTP 서버 대상 `kray agent --mode live` 자동 진단 및 대시보드 (포트 `18203`)\n\n> **무엇을 확인하는가**: `kray agent --mode live`가 실커널 텔레메트리와 원격 `/proc/<pid>/maps`를 수집해 7계층 병목 진단 JSON(`ai.json`)과 SVG 계층 필터가 내장된 HTML 대시보드(`dash.html`)를 생성하는지 확인합니다.\n\n### Track B (macOS에서 원격 `ebpf-vm` 실행 — 복사해 그대로 실행)\n```bash\n# 1) 산출물 폴더 생성 및 실제 Python HTTP 서버 기동\nmkdir -p /tmp/kray_live_lab\npython3 scripts/showcase_workload.py start-py --host ebpf-vm --port 18203\n\n# 2) 실커널 캡처 -> 진단 JSON + HTML 대시보드 생성\nKRAY_HOST=ebpf-vm kray agent --mode live --port 18203 --iface lo \\\n  --out /tmp/kray_live_lab/trace \\\n  --ai-report /tmp/kray_live_lab/ai.json \\\n  --html-out /tmp/kray_live_lab/dash.html\n\n# 3) 생성된 기계 판독용 병목 진단 JSON 핵심 필드 확인\njq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_live_lab/ai.json\n\n# 4) 정리 (대시보드 /tmp/kray_live_lab/dash.html 을 브라우저로 열어본 뒤 삭제)\npython3 scripts/showcase_workload.py stop-py --host ebpf-vm --port 18203\nrm -rf /tmp/kray_live_lab\n```\n\n- **정상 기대 출력**: `total_rtt_ms > 0`, `drop_count: 0`, `hops >= 4`, `bottleneck.primary_suspect` 및 `root_cause`가 채워진 JSON이 출력되고 `/tmp/kray_live_lab/dash.html`이 생성됩니다.\n\n---\n\n## 실습 4. 5단계 비모의(Non-Mock) 실사용 자동 E2E 게이트 한 번에 돌리기\n\n위 실습 1~3과 CLI 계약·커널 잔류 누수 `0`건 점검까지 한 번에 자동 검증하려면 [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py)를 실행합니다.\n\n```bash\npython3 scripts/verify_real_usage_e2e.py --host ebpf-vm\n```\n- **정상 기대 출력**: 5개 게이트(`doctor`, `node_keepalive_splitwrite`, `python_http_agent_live`, `native_c_uprobe`, `cli_contract_and_zero_leaks`) 전부 `passed: true` 및 종료 코드 `0`.\n\n---\n\n## 실습 5. 100대 실무 검증 랩(`kray verify`) · 네이티브 C 셀프테스트 · 프레임워크 해석표\n\n### 100대 검증 랩 & 7계층 C 셀프테스트 명령\n```bash\n# 100대 실무 핸즈온 랩 목록 조회 (오프라인)\nkray verify list\nkray verify incidents\nkray verify 1                  # 랩 #1 (L4.5 sk_rcvbuf 체류 가설) 브리핑 조회\n\n# 원격 VM 라이브 커널 시나리오 검증 (1..100)\nkray verify 11 --live\n\n# 대상 리눅스 커널의 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트\nssh ebpf-vm 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'\n\n# 커널에 로드된 BPF 프로그램·맵 직접 관찰 (eBPF 심화 학습용)\nssh ebpf-vm 'sudo bpftool prog show | head -n 20'\nssh ebpf-vm 'sudo bpftool map show | head -n 20'\n```\n\n### Java Spring · Python FastAPI · Node.js 실무 출력 해석표\n\n| `kray` 관측 계층 | 커널 물리 사건 | Java Spring (`Tomcat`/`Netty`) | Python FastAPI · Node.js |\n| :--- | :--- | :--- | :--- |\n| **`L2 ~ L4`** | NIC 수신 · IP/TCP 드롭·재전송 | JVM 도달 전 병목: `accept-count` 백로그 포화, 넷필터 드롭, MTU 단편화 | `--backlog` 포화, 방화벽 드롭(`NETFILTER_DROP`), TCP 재전송 |\n| **`L4.5` 소켓 큐** | `sk_rcvbuf` 체류 (`dwell_ns`) | JVM Stop-the-World 가비지 컬렉션 멈춤, 워커 스레드 풀 고갈 | 이벤트 루프 내 동기 블로킹 호출로 `read()` 지연 |\n| **`L5` 시스콜·메모리·I/O** | 복사 · 페이지 폴트 · 블록 I/O | 대용량 직렬화 페이지 폴트, 동기 `fsync` 로그 파일 스톨 | 대용량 버퍼 페이지 폴트, 동기 디스크 I/O |\n| **`L6` 스케줄러·락** | `futex` 대기 · `runqlat` · 이주 | 커넥션 풀 대기, `ReentrantLock` 경합, `cgroup v2 cpu.max` 스로틀링 | Python 전역 인터프리터 락(`GIL`) 경합, 워커 풀 핸드오프 지연 |\n| **`L7` 앱 구간 / Uprobe** | `recv→send` 처리 간격 / 네이티브 `On-CPU` | JNI/네이티브(`.so`) 연산 또는 `-b/-s` 미지정 시 `L7 App Processing Gap` | C 확장(`.so`) 연산 분리 또는 순수 애플리케이션 로직 지연 확인 |"
    }
  ],
  "reference_pillars": [
    {
      "id": "specifications",
      "badge": "Pillar 1 · 규격 · ADR",
      "title": "프로토콜 RFC · 텔레메트리 계약 · 아키텍처 결정 기록",
      "path": "docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md",
      "summary": "64바이트 바이너리 ABI, W3C Trace Context, IANA 포트 매트릭스, ADR-01 Always-On 로드맵 및 명시적 비목표 경계.",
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
      "title": "eBPF Verifier 제약 · 링버퍼 동시성 · RCU 탈착 프루닝",
      "path": "docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md",
      "summary": "512바이트 스택 회피, bpf_program__set_autoload 프루닝, 64슬롯 무잠금 핸드오프 링, 충돌 회피 IPv6 해시.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md"
    },
    {
      "id": "runtime-abi",
      "badge": "Pillar 4 · 사용자 공간 ABI",
      "title": "ELF/DWARF 심볼 해석 · ARM64 .eh_frame 예외 안전 Uprobe",
      "path": "docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md",
      "summary": ".symtab/.dynsym 자동 오프셋 해석, AArch64 RET/RETAA/RETAB 명령어 스캔, 비동기 코루틴 경계 분석.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md"
    },
    {
      "id": "audit-sla",
      "badge": "Pillar 5 · 실측 감사 · SLA",
      "title": "실커널 BPF CPU% · 잠금 메모리 · Open-Loop Zero-Drop SLA 성적표",
      "path": "docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md",
      "summary": "1,000 RPS 정격 2.209% BPF CPU, 21.21 MiB memlock, kretprobe nmissed=0, ABABAB 교차 지터 실측 보고서.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md"
    },
    {
      "id": "complete-archive",
      "badge": "10권 마스터 아카이브",
      "title": "통합 10권 학습·명세·포스트모템 레퍼런스 (Book I~X)",
      "path": "docs/COMPLETE_LEARNING_REFERENCE.md",
      "summary": "최신 v2.0.3 동기화 Book I부터 UTM 설치(Book II), TLPI/POSIX CLI(Book VI), 8대 실패 조건(Book VIII), 원전 감사 기록(Book X)까지 수록.",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/COMPLETE_LEARNING_REFERENCE.md"
    }
  ]
};
