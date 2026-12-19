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
      "command": "kray --host ebpf-vm trace --always-on -p 18201 -m 10000 -d 4",
      "followup_command": "kray --host ebpf-vm trace --always-on -p 18201 -m 10000 -d 4 -j",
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
      "command": "kray --host ebpf-vm trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000))'",
      "followup_command": "sudo kray trace -L 7 -p 8080 -b /usr/local/bin/app -s handle_request -j",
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
      "command": "KRAY_HOST=ebpf-vm kray agent --mode live --port 18203 --iface lo --out /tmp/kray_vhs_agent/trace --ai-report /tmp/kray_vhs_agent/ai.json --html-out /tmp/kray_vhs_agent/dash.html",
      "followup_command": "jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_vhs_agent/ai.json",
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
      "id": "01_ebpf_fundamentals_and_design_intent",
      "order": 1,
      "title": "01. Extended Berkeley Packet Filter (eBPF) 핵심 원리와 `kray` 제작 의도",
      "summary": "대상 독자: 애플리케이션 로그는 빠른데 실제 응답이 느린 \"유령 지연(Phantom Latency)\"의 원인을 리눅스 커널 수준에서 파악하고, `kray` (`ebpf-wire-to-code-tracer` `v2.0.3`)를 사용하며 Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF) 핵심 원리를 체계적으로 익히려는 개발자·운영자.",
      "headings": [
        "1. 왜 필요한가 (Why · 문제와 제작 의도)",
        "2. 어떻게 동작하는가 (How · 이원화 경량 아키텍처와 eBPF 핵심 개념 7선)",
        "3. 무엇으로 확인하는가 (Verify · 실측 및 회귀 판정 기준)",
        "4. 어디까지이고 대가·한계는 무엇인가 (Limit & Trade-off)"
      ],
      "path": "docs/learning/01_ebpf_fundamentals_and_design_intent.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/01_ebpf_fundamentals_and_design_intent.md",
      "markdown": "# 01. Extended Berkeley Packet Filter (eBPF) 핵심 원리와 `kray` 제작 의도\n\n> **대상 독자**: 애플리케이션 로그는 빠른데 실제 응답이 느린 \"유령 지연(Phantom Latency)\"의 원인을 리눅스 커널 수준에서 파악하고, `kray` (`ebpf-wire-to-code-tracer` `v2.0.3`)를 사용하며 Extended Berkeley Packet Filter (확장 버클리 패킷 필터, eBPF) 핵심 원리를 체계적으로 익히려는 개발자·운영자.\n>\n> **정본 코드 기준**: `v2.0.3` (`GPL-2.0-only`) · 커널 6개 모듈 `54`개 프로그램 · `24`개 커널 맵 · `22`종 핵심(`30`종 전체 카탈로그) 프로토콜 해부기 · `100`대 실무 검증 랩.\n> **관련 문서**: [학습 목차 (`docs/README.md`)](../README.md) · [다음 장: L2~L7 전 구간 커널 해부](02_wire_to_code_l2_to_l7_anatomy.md)\n\n---\n\n## 1. 왜 필요한가 (Why · 문제와 제작 의도)\n\n현대 언어 런타임(Java Netty, Go `netpoll`, Node.js `libuv`, Python `asyncio`, Rust Tokio)과 상용 애플리케이션 성능 모니터링(Application Performance Monitoring) 도구는 코드 내부 함수의 실행 시간은 잘 기록합니다. 그러나 **애플리케이션의 시계는 패킷이 네트워크 인터페이스 카드(Network Interface Card)에 도착한 순간 켜지지 않고, 애플리케이션 스레드가 `read()`·`recvmsg()` 시스템 호출로 커널 소켓 수신 버퍼에서 바이트를 꺼낸 뒤에야 켜집니다.**\n\n그 결과 실무에서 *\"클라이언트는 100ms가 걸렸는데 서버 로그는 2ms만 찍히는\"* 유령 지연이 네 가지 구조적 사각지대에서 발생합니다.\n\n| 사각지대 | 애플리케이션 로그·성능 모니터링의 시야 | `kray`가 커널 내부에서 나노초로 실측하는 물리 사건 |\n| :--- | :--- | :--- |\n| **1. 수신 사각지대 (Ingress Blindness)** | `epoll_pwait()`가 깨어나 `read()`를 호출한 시각부터 측정 | 패킷은 이미 네트워크 인터페이스 카드([`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136))와 Transmission Control Protocol 스택([`kprobe__tcp_v4_rcv`](../../progs/tracer_l4_tcp.bpf.c#L20))에 도착했으나, 가비지 컬렉션 멈춤이나 이벤트 루프 포화로 커널 소켓 수신 버퍼(`sk_rcvbuf`)에 방치됨 |\n| **2. 스레드 전달·스케줄러 대기** | 스레드 풀에 작업을 넘기면 곧장 실행되는 것처럼 보임 | Fast Userspace Mutex (`futex`) 락 경합([`sys_enter_futex`](../../progs/tracer_l6_sched.bpf.c#L16)), 64슬롯 핸드오프, 중앙처리장치 실행 대기열(`sched_waking` ➔ `sched_switch`) 대기와 코어 이주 비용이 누적됨 |\n| **3. 실행 중 비실행 착시 (Off-CPU)** | 특정 함수 벽시계 시간이 30ms여서 알고리즘이 느리다고 오판 | 실제 연산(`On-CPU`)은 1ms이고 나머지 29ms는 페이지 폴트([`kprobe__handle_mm_fault`](../../progs/tracer_l5_syscall.bpf.c#L298)), 블록 입출력([`block_rq_complete`](../../progs/tracer_l5_syscall.bpf.c#L852)), 또는 스케줄러 선점(`acc_off_cpu_ns`)으로 소모됨 |\n| **4. 송신 완료 착각 (Egress Blindness)** | `send()`/`write()`가 0.1ms 만에 반환되면 전송 완료로 오인 | 사용자 버퍼에서 커널 송신 버퍼([`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390))로 복사만 끝났을 뿐, 패킷은 커널 내부에서 드롭([`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L479))되거나 재전송([`tcp_retransmit_skb`](../../progs/tracer_l4_tcp.bpf.c#L394))되고 있음 |\n\n`kray`의 제작 의도는 이 네 사각지대를 **단일 64비트 요청 식별자(`req_id`)** 로 관통해, 패킷 도착부터 커널 스택·스케줄러·사용자 공간 코드 실행·응답 송신 완료까지 어느 계층이 진짜 병목인지 나노초 실측 근거로 판정하는 것입니다.\n\n---\n\n## 2. 어떻게 동작하는가 (How · 이원화 경량 아키텍처와 eBPF 핵심 개념 7선)\n\n### 2.1 이원화 경량 아키텍처 (Dual-Plane Architecture)\n\n`kray`는 커널 적재 엔진과 운영 명령줄 인터페이스를 엄격히 분리합니다.\n\n1. **커널 데이터 평면 (`kray-daemon`, C + `libbpf` 정적 링크)**:\n   - 커널 모듈 소스 [`progs/`](../../progs/) (`6`개 마이크로 모듈 · `54`개 프로그램 · `24`개 맵)를 Compile Once – Run Everywhere (한 번 컴파일해 여러 커널에서 실행, CO-RE) 바이트코드 스켈레톤으로 내장합니다.\n   - Alpine Linux 3.21 `musl -static` 환경에서 완전 정적 링크(`~1.9 MiB`, 공유 라이브러리 의존성 `0`개)하므로 대상 리눅스 서버에 `clang`, `gcc`, `libbpf-devel`이 전혀 없어도 바로 실행됩니다.\n2. **운영 제어 평면 (`kray` / `krayctl`, 외부 의존성 `0`개 `Python 3.9+` 표준 라이브러리)**:\n   - 진입점 [`bin/kray`](../../bin/kray)와 패키지 [`kray/`](../../kray/)가 리눅스 로컬 실행, macOS에서 원격 Secure Shell (`SSH`) 스트리밍, 사전 진단(`doctor`), `22`종 핵심(`30`종 전체 카탈로그) 프로토콜 비트 해부(`proto`), 인공지능 진단·HyperText Markup Language 대시보드(`agent`), 오픈루프 서비스 수준 협약 벤치마크(`bench`), `100`대 검증 랩(`verify`)을 통합 제공합니다.\n\n### 2.2 `kray`를 쓰며 자연스럽게 익히는 eBPF 핵심 개념 7선\n\n| # | 핵심 개념 | 원리와 역할 | `kray` 실제 코드 위치 |\n| :-: | :--- | :--- | :--- |\n| **1** | **커널 공간 vs 사용자 공간** | 커널 소스를 고치거나 커널 모듈(`.ko`)을 올리지 않고, 안전성이 검증된 바이트코드를 커널 이벤트 지점에 실시간 부착·탈착합니다. | [`progs/tracer_kernel.c`](../../progs/tracer_kernel.c) |\n| **2** | **커널 검증기 (Verifier) & 실시간 컴파일러 (JIT)** | 적재 전 모든 분기 경로·메모리 경계·`512`바이트 스택 상한을 정적 검증한 뒤 `x86_64`/`aarch64` 기계어로 번역합니다. 큰 구조체는 `BPF_PERCPU_ARRAY` 0-초기화 템플릿을 꺼내 씁니다. | [`zero_ctx_map`](../../progs/kray_maps.h#L23), [`kray/cli/doctor.py`](../../kray/cli/doctor.py) |\n| **3** | **BPF Type Format (BTF) & CO-RE** | 커널 `/sys/kernel/btf/vmlinux` 구조체 메타데이터를 읽어 커널 버전(`5.14` 백포트 vs `7.0`)마다 다른 필드 오프셋을 로드 시점에 자동 재배치합니다. | [`progs/kray_bpf_core_compat.h`](../../progs/kray_bpf_core_compat.h) |\n| **4** | **4종 커널 맵 (`24`개 맵)** | `LRU_HASH`(12개 · 용량 도달 시 자동 퇴거), `PERCPU_ARRAY`(7개 · 코어별 무잠금 카운터 및 스택 회피), `ARRAY`(4개 · 전역 설정·통계), `RINGBUF`(1개 · 기본 `4 MiB` 다중 생산자-단일 소비자 순서 보존 전송)으로 역할을 나눕니다. | [`progs/kray_maps.h`](../../progs/kray_maps.h#L20-L47) |\n| **5** | **5대 커널·유저 훅 유형** | 고속 패킷 진입(`XDP`, `-i <장치>` 지정 시), 안정적 정적 이벤트(`Tracepoint`), 임의 커널 함수(`Kprobe`/`Kretprobe`), 사용자 공간 네이티브 함수(`Uprobe`/`Uretprobe`)를 계층별로 선택합니다. | [`progs/tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) ~ [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) |\n| **6** | **단일 `req_id` 상관 & Always-On 집계** | 수신 시 채번한 64비트 `req_id`를 `flow_key` ➔ `sock *` ➔ `tid` ➔ 64슬롯 링 ➔ `skb *`로 전파합니다. `--always-on` 모드는 정상 패킷을 커널 내 7계층×32버킷 `log2` 히스토그램에만 누적해 링버퍼 전송량을 `94~98%` 줄이고 꼬리 지연·이상치만 방출합니다. | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) |\n| **7** | **정확한 병목 귀속 분리** | `-b`/`-s` 사용자 공간 함수 프로브 없이 실행하더라도, 소켓 수신 대기(`sk_rcvbuf dwell_ns`, L5)와 수신 이후 송신까지의 애플리케이션 처리 구간(`recv→send`, L7)을 분리해 거짓 L5 판정을 차단합니다. | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97), [`daemon_formatter.h`](../../daemon/daemon_formatter.h#L492) |\n\n---\n\n## 3. 무엇으로 확인하는가 (Verify · 실측 및 회귀 판정 기준)\n\n`kray`는 모의 시뮬레이션만으로 통과를 선언하지 않고 실제 리눅스 커널에서 아래 검증 게이트로 동작을 확인합니다.\n\n1. **사전 커널 환경 진단**: `kray doctor` (또는 macOS에서 `kray doctor --host ebpf-vm`)로 `/sys/kernel/btf/vmlinux`, `bpf_jit_enable=1`, `tracefs`, `kray-daemon` 준비 상태를 확인합니다.\n2. **네이티브 커널 검증기 셀프테스트**: 대상 리눅스 호스트에서 `sudo ./test_progs all`로 7개 계층 BPF 프로그램 검증기 적재·맵 공유·`cgroup v2` 축소를 `7/7 PASS`로 확인합니다.\n3. **비모의(Non-Mock) 실사용 종단간 검증**: [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py)가 실제 Node.js `HTTP/1.1` Keep-Alive 분할 쓰기 서버, 실제 Python HyperText Transfer Protocol 서버, 새로 컴파일한 C 네이티브 바이너리 대상 Uprobe를 Rocky Linux 9.8 실커널에 올려 5단계 게이트와 0건 커널 누수를 확인합니다.\n\n---\n\n## 4. 어디까지이고 대가·한계는 무엇인가 (Limit & Trade-off)\n\n정직한 운영 경계를 코드와 문서에 동일하게 못 박아 둡니다.\n\n- **커널 요구 조건**: 현재 `progs/tracer_l4_tcp.bpf.c`는 `bpf_get_attach_cookie()`(Linux 5.15+), `skb:kfree_skb` `reason`(Linux 5.17+), `rx_sk`(Linux 6.11+)를 참조합니다. 따라서 **업스트림 `Linux 6.11+`** 또는 **해당 필드가 백포트된 RHEL/Rocky/Alma 9 (`5.14`)** 커널에서 동작하며, `rx_sk` 백포트가 없는 바닐라 `Linux 5.8~6.10` 커널은 적재가 불가합니다.\n- **검증된 환경의 구분**:\n  - **실커널 검증 완료**: `Rocky Linux 9.8 aarch64` (`5.14` 백포트), `Ubuntu 24.04` (`Linux 7.0`).\n  - **배포판 컨테이너 설치·무결성 검증**: `Alpine 3.21`, `Debian 12`, `Rocky 9` (호스트 커널 공유 컨테이너에서 바이너리 정적 실행·변조 차단 검증).\n  - **macOS (`arm64` · `x86_64`)**: 원격 `--host` Secure Shell 제어, 오프라인 `22`종 핵심(`30`종 카탈로그) 프로토콜 해부, 대시보드 생성을 수행하며 커널 적재는 리눅스 전용입니다.\n- **의도적 비지원 경계**:\n  - `-i <iface>`를 생략하면 기본은 **트레이스포인트 전용 모드(`Interface: none (tracepoint-only; pass -i <dev> for XDP)`)** 로 동작하며, `L2 XDP` 드라이버 직후 타임스탬프가 필요할 때만 `-i <iface>`를 명시합니다.\n  - 단일 Transmission Control Protocol 연결 위 다중 스트림 인터리빙(HTTP/2 · gRPC Multiplexing)과 동일 운영체제 스레드(`tid`) 위에서 사용자 공간 코루틴을 교체하는 M:N 런타임(Go `runtime.g`, Tokio, JVM Virtual Thread)의 내부 코루틴 식별자는 현 단계에서 의도적으로 제외했습니다([ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md) 참조)."
    },
    {
      "id": "02_wire_to_code_l2_to_l7_anatomy",
      "order": 2,
      "title": "02. Wire-to-Code L2~L7 커널 물리 경로와 64바이트 이벤트 규격 해부",
      "summary": "학습 목표: 패킷 1개가 네트워크 인터페이스 카드(`L2`)에서 커널 스택(`L3~L6`)과 사용자 공간 함수(`L7`)를 거쳐 응답 송신(`Egress`)까지 흐를 때, `kray`의 `6`개 eBPF 마이크로 모듈(`54`개 프로그램)과 `24`개 커널 맵이 단일 `req_id`를 어떻게 유지·연결하는지 실제 코드 줄 단위로 이해합니다.",
      "headings": [
        "1. 전체 계층 훅·소스 모듈·맵 지도 (`54`개 BPF 프로그램 · `24`개 맵)",
        "2. 단일 64비트 `req_id`가 커널 경계를 건너는 6단계 전파 사슬",
        "3. 계층별 핵심 구현 원리와 최근 실커널 교정 사항",
        "4. 64바이트 고정 바이너리 규격 (`struct kray_event_t`)"
      ],
      "path": "docs/learning/02_wire_to_code_l2_to_l7_anatomy.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/02_wire_to_code_l2_to_l7_anatomy.md",
      "markdown": "# 02. Wire-to-Code L2~L7 커널 물리 경로와 64바이트 이벤트 규격 해부\n\n> **학습 목표**: 패킷 1개가 네트워크 인터페이스 카드(`L2`)에서 커널 스택(`L3~L6`)과 사용자 공간 함수(`L7`)를 거쳐 응답 송신(`Egress`)까지 흐를 때, `kray`의 `6`개 eBPF 마이크로 모듈(`54`개 프로그램)과 `24`개 커널 맵이 단일 `req_id`를 어떻게 유지·연결하는지 실제 코드 줄 단위로 이해합니다.\n>\n> **이전 장**: [01. eBPF 핵심 원리와 제작 의도](01_ebpf_fundamentals_and_design_intent.md) · **다음 장**: [03. Always-On 히스토그램과 Tail Exemplar 역추적](03_always_on_histogram_and_backfill.md)\n\n---\n\n## 1. 전체 계층 훅·소스 모듈·맵 지도 (`54`개 BPF 프로그램 · `24`개 맵)\n\n| 계층 | 커널 소스 모듈 | 프로그램 수 | 핵심 부착 지점 (`SEC` / `TRACEPOINT_PROBE`) | 측정 지표 및 핵심 커널 맵 | 단독 격리 명령 |\n| :--- | :--- | :---: | :--- | :--- | :--- |\n| **`L2` 데이터링크** | [`tracer_l2_xdp.bpf.c`](../../progs/tracer_l2_xdp.bpf.c) | `4` | `xdp`, `tp/net/netif_receive_skb`, `net_dev_queue`, `net_dev_xmit` | 가상 근거리 통신망(`802.1Q`/`802.1ad`) 언래핑, `req_id` 최초 채번, 송신 큐 지연 (`ingress_flow_map`, `skb_egress_map`) | `sudo kray trace -L 2 -i lo -p 8080` |\n| **`L3` 네트워크** | [`tracer_l3_ip.bpf.c`](../../progs/tracer_l3_ip.bpf.c) | `6` | `kprobe/ip_rcv`, `ipv6_rcv`, `ip_output`, `ip6_output`, `icmp_rcv`, `arp_rcv` | IPv4/IPv6 라우팅·넷필터 지연, IPv6 확장 헤더 고정 언롤링, 단편화 감지 | `sudo kray trace -L 3 -p 8080` |\n| **`L4` 전송 계층** | [`tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c) | `14` | `tcp_v4_rcv`, `tcp_v6_rcv`, `__tcp_transmit_skb`, `udp_rcv`, `unix_stream_*`, `tp/sock/inet_sock_set_state`, `tp/tcp/tcp_retransmit_skb`, `tp/skb/kfree_skb` | TCP 상태 전이, 요청별 패킷 드롭 사유(`reason`, 정상 소켓 종료 `QUEUE_PURGE` 필터링), 재전송 귀속 | `sudo kray trace -L 4 -p 8080` |\n| **`L4.5`·`L5` 소켓·시스콜** | [`tracer_l5_syscall.bpf.c`](../../progs/tracer_l5_syscall.bpf.c) | `21` | `tcp_recvmsg`/`tcp_sendmsg` 진입·복귀, `skb_copy_datagram_iter`, `handle_mm_fault`, `epoll_pwait`/`read`/`write`, `block_rq_insert`/`issue`/`complete` | 소켓 수신 버퍼 체류(`sk_rcvbuf dwell_ns`), 복사 바이트, 페이지 폴트, 블록 입출력, 송신 버퍼 역압 (`sock_req_map`, `active_ctx_map`, `inflight_bio_map`) | `sudo kray trace -L 5 -p 8080` |\n| **`L6` 스케줄러·락** | [`tracer_l6_sched.bpf.c`](../../progs/tracer_l6_sched.bpf.c) | `6` | `sys_enter_futex`, `sys_exit_futex`, `sched_process_fork`, `sched_waking`, `sched_wakeup`, `sched_switch` | `futex` 락 대기, 64슬롯 무잠금 스레드 핸드오프(`pending_handoff_map`), 런큐 대기(`runqlat`), 코어 이주, `Off-CPU` 누적 | `sudo kray trace -L 6 -p 8080` |\n| **`L7` 유저 함수** | [`tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c) | `3` | `uprobe` (`trace_uprobe_entry`), `uprobe` (`trace_uprobe_ret_insn`), `uretprobe` (`trace_uprobe_return`) | 16단계 그림자 호출 스택, `On-CPU` vs `Off-CPU` 분리, 초당 10,000회 적응형 속도 제한 (`uprobe_rate_limit_map`) | `sudo kray trace -L 7 -p 8080 -b <bin> -s <sym>` |\n\n---\n\n## 2. 단일 64비트 `req_id`가 커널 경계를 건너는 6단계 전파 사슬\n\n서로 다른 실행 문맥(소프트웨어 인터럽트 `SoftIRQ` vs 프로세스 문맥)에서는 `bpf_get_current_pid_tgid()`를 그대로 믿을 수 없습니다. `kray`는 실행 문맥이 바뀔 때마다 아래 5개 상관 맵을 다리 삼아 `req_id`를 전달합니다.\n\n```text\n[SoftIRQ 수신 문맥]\n  1) L2 xdp_ingress_filter / netif_receive_skb\n       └─▶ 4-튜플 키로 ingress_flow_map[flow_key] = { req_id, xdp_ts } 기록\n  2) L3 ip_rcv / ipv6_rcv  ➔  L4 tcp_v4_rcv / tcp_v6_rcv\n       └─▶ ingress_flow_map[flow_key] 조회 · L2->L3, L3->L4 지연 계산 및 tcp_rcv_ts 갱신\n\n[프로세스 문맥 전환점]\n  3) L4.5/L5 consume_tcp_recvmsg_ingress (tcp_recvmsg)\n       └─▶ dwell_ns = now - tcp_rcv_ts 계산 (소켓 수신 버퍼 체류 시간!)\n       └─▶ active_ctx_map[tid] = { req_id, 4-tuple, last_stage_ts } 바인딩\n       └─▶ sock_req_map[(u64)sk] = { req_id } 바인딩 (Keep-Alive 다음 요청 시 이전 req_exemplar 정리)\n\n[워커 스레드 풀 핸드오프]\n  4) L6 sys_enter_futex / sched_waking ➔ sched_switch\n       └─▶ pending_handoff_map[tgid] (64-슬롯 무잠금 FIFO 링) 및 sched_waking O(1) 직접 전파\n       └─▶ 단, kray-daemon/tracer_daemon 깨움은 16바이트 comm 비교로 제외하여 자기 관측 오염 차단\n\n[사용자 공간 실행 & 송신 완결]\n  5) L7 Uprobe (-b -s 지정 시) 또는 recv->send 앱 처리 구간 (Uprobe 미지정 시)\n       └─▶ Uprobe: 16-슬롯 Shadow Stack에서 wall_ns - delta_off_cpu_ns = 순수 On-CPU 분리\n       └─▶ 앱 처리 구간: kprobe__tcp_sendmsg에서 now - last_stage_ts를 L7 App Gap(슬롯 8)으로 별도 집계\n  6) Egress: tcp_sendmsg ➔ __tcp_transmit_skb ➔ ip_output ➔ net_dev_queue ➔ net_dev_xmit\n       └─▶ skb_egress_map[(u64)skb]와 egress_flow_map으로 물리 송신 완료까지 req_id 유지\n```\n\n---\n\n## 3. 계층별 핵심 구현 원리와 최근 실커널 교정 사항\n\n### 3.1 L2 데이터링크 — 선택적 `XDP`와 트레이스포인트 기본 모드\n- [`xdp_ingress_filter`](../../progs/tracer_l2_xdp.bpf.c#L136)는 드라이버 링버퍼 직후 `sk_buff` 할당 전에 도착 시각을 찍습니다.\n- 다만 프로덕션 서버에서 `-i <iface>`를 지정하지 않고 실행할 때 임의의 인터페이스를 건드리지 않도록 [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352)는 **`Interface: none (tracepoint-only; pass -i <dev> for XDP)`** 로 동작합니다. 이때는 [`netif_receive_skb`](../../progs/tracer_l2_xdp.bpf.c#L338) 트레이스포인트가 `L2` 진입 채번을 맡습니다.\n- `-i <iface>`를 명시했을 때 가상 네트워크 인터페이스 카드나 루프백(`lo`)이 네이티브 드라이버 `XDP`를 지원하지 않으면 [`XDP_FLAGS_SKB_MODE`](../../daemon/tracer_daemon.c#L658) (Generic 모드)로 자동 폴백합니다.\n\n### 3.2 L4 전송 계층 — 진짜 패킷 드롭과 정상 소켓 종료의 구별\n- [`kfree_skb`](../../progs/tracer_l4_tcp.bpf.c#L479) 트레이스포인트는 커널이 `sk_buff`를 해제할 때마다 발화하며 `args->reason`에 `enum skb_drop_reason` 값을 담습니다.\n- 정상 소비(`SKB_NOT_DROPPED_YET = 0`, `SKB_CONSUMED = 1`, `NOT_SPECIFIED = 2`) 외에도, 리눅스 커널은 정상적인 TCP 연결 종료 시 수신 큐에 남은 잔여 버퍼를 비우며 **`SKB_DROP_REASON_QUEUE_PURGE`** (Rocky Linux 9.8에서 값 `97`)를 호출합니다.\n- [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L654)는 `bpf_core_enum_value_exists()` / `bpf_core_enum_value()` Compile Once – Run Everywhere (CO-RE) 조회로 `SKB_DROP_REASON_QUEUE_PURGE`를 커널 버전 독립적으로 필터링해, 정상 종료에서는 `SKB Drops: 0`을 유지하면서 실제 방화벽 차단(`SKB_DROP_REASON_NETFILTER_DROP = 11`)이나 버퍼 초과 드롭은 100% 포착합니다.\n\n### 3.3 L5 소켓 수신 vs L7 애플리케이션 처리 구간 분리\n- [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180)는 패킷이 커널 소켓 수신 버퍼(`sk_rcvbuf`)에서 애플리케이션 스레드로 꺼내지기까지 기다린 시간(`dwell_ns`)을 `L5:SOCKET_RECV`로 기록합니다.\n- 반면 애플리케이션이 요청을 읽은 뒤 응답을 쓰기까지(`recv` ➔ `send`) 소요된 시간은 [`kprobe__tcp_sendmsg`](../../progs/tracer_l5_syscall.bpf.c#L390) 진입 시 `LAYER_USER_EXIT` (`is_return == 0`)로 측정됩니다.\n- 과거에는 이 구간을 `L5` 통계 슬롯에 합산해, Uprobe(`-b -s`) 없이 느린 Node.js·Python 서버를 추적할 때 커널 소켓 버퍼(`L5`)가 느린 것처럼 오인하는 문제가 있었습니다. 현재 [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (슬롯 `8`)과 [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L492)는 이 구간을 **`L7 (App Processing Gap: recv->send)`** 으로 엄격히 분리 집계합니다.\n\n### 3.4 L6 스케줄러 — 자기 관측(`kray-daemon`) 깨움 오염 차단\n- 커널 프로브가 `bpf_ringbuf_submit()`을 호출하면 커널은 링버퍼를 기다리던 `kray-daemon` 프로세스를 깨우며 `sched_waking` 트레이스포인트가 발화합니다.\n- [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L176)은 대상 태스크의 16바이트 프로세스 이름(`comm`)을 `bpf_probe_read_kernel()`로 읽어 2회 `u64` 비교로 `kray-daemon`·`tracer_daemon`을 명시 제외함으로써, 데몬 자신의 깨움이 애플리케이션의 `req_id`를 가로채지 못하도록 보호합니다.\n\n---\n\n## 4. 64바이트 고정 바이너리 규격 (`struct kray_event_t`)\n\n커널 링버퍼(`events`)에서 사용자 공간 데몬(`kray-daemon`)으로 전달되는 모든 이벤트는 [`struct kray_event_t`](../../progs/kray_abi.h#L12) (`64`바이트 캐시라인 정렬 구조체) 단일 형식을 따릅니다.\n\n| 바이트 오프셋 | 필드명 (`C` 타입) | 의미 |\n| :---: | :--- | :--- |\n| `0..7` | `req_id` (`u64`) | L2~L7·Egress 전 구간을 관통하는 단일 64비트 요청 식별자 |\n| `8..15` | `seq_id` (`u64`) | 이벤트 순서 번호 (사용자 공간 단조 증가 검사용) |\n| `16..23` | `timestamp` (`u64`) | `bpf_ktime_get_ns()` 단조 나노초 타임스탬프 |\n| `24..31` | `duration_ns` (`u64`) | 구간 지연 시간, `dwell_ns`, `runqlat`, 블록 I/O, 또는 함수 실행 시간(ns) |\n| `32..35` | `pid` (`u32`) | 프로세스 스레드 그룹 식별자 (`tgid`) |\n| `36..39` | `tid` (`u32`) | 커널 스레드 식별자 (`tid`) |\n| `40..43` | `parent_tid` (`u32`) | 핸드오프 시 깨워 준 원본 스레드 식별자 (`waker_tid`) |\n| `44..47` | `src_ip` (`u32`) | 출발지 IPv4 주소 또는 충돌 회피 IPv6 해시 키 (`ipv6_addr_map` 역조회) |\n| `48..51` | `dst_ip` (`u32`) | 목적지 IPv4 주소 또는 IPv6 해시 키 |\n| `52..55` | `src_port` / `dst_port` (`u16` × 2) | 호스트 바이트 순서 출발지/목적지 포트 번호 |\n| `56..58` | `layer_type`, `call_depth`, `is_return` (`u8` × 3) | 계층 코드(`L2..L7`), Uprobe 호출 깊이, 진입(`0`)/복귀(`1`) 구분 |\n| `59` | `flags` (`u8`) | [`enum kray_flags_e`](../../progs/kray_abi.h#L146): `SYN/FIN/RST/RETRANS/DROP/HANDOFF/OFF_CPU` 비트마스크 |\n| `60..63` | `cpu_id`, `proto_or_reason` 등 (`u8` × 4) | 실행 코어 번호 및 프로토콜/`skb_drop_reason` 부가 코드 |"
    },
    {
      "id": "03_always_on_histogram_and_backfill",
      "order": 3,
      "title": "03. Always-On 커널 내 히스토그램과 꼬리 지연 역추적(Tail Exemplar Backfill)",
      "summary": "학습 목표: 초당 수만 요청이 흐르는 프로덕션 서버에서 관측자 효과(Observer Effect) 없이 전 계층 지연 분포를 상시 집계하고, 임계치 초과·드롭·재전송 요청만 앞선 인그레스 원인 구간까지 복원해 사용자 공간으로 올리는 2단 엔진의 설계와 검증 원리를 이해합니다.",
      "headings": [
        "1. 왜 필요한가 (Why · 전수 스트리밍의 대역폭 한계)",
        "2. 어떻게 동작하는가 (How · 2단 커널 내 집계 + 인과 역추적)",
        "3. 무엇으로 확인하는가 (Verify · 실커널 실측 성적표)",
        "4. 어디까지이고 대가·한계는 무엇인가 (Limit & Trade-off)"
      ],
      "path": "docs/learning/03_always_on_histogram_and_backfill.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/03_always_on_histogram_and_backfill.md",
      "markdown": "# 03. Always-On 커널 내 히스토그램과 꼬리 지연 역추적(Tail Exemplar Backfill)\n\n> **학습 목표**: 초당 수만 요청이 흐르는 프로덕션 서버에서 관측자 효과(Observer Effect) 없이 전 계층 지연 분포를 상시 집계하고, 임계치 초과·드롭·재전송 요청만 앞선 인그레스 원인 구간까지 복원해 사용자 공간으로 올리는 2단 엔진의 설계와 검증 원리를 이해합니다.\n>\n> **이전 장**: [02. L2~L7 커널 물리 경로 해부](02_wire_to_code_l2_to_l7_anatomy.md) · **다음 장**: [04. 실무 프로덕션 CLI 매뉴얼과 비모의 검증](04_production_cli_and_live_workflow.md)\n\n---\n\n## 1. 왜 필요한가 (Why · 전수 스트리밍의 대역폭 한계)\n\n전수 스트리밍 모드(`--always-on` 미사용)에서는 요청 1건당 L2~L7·Egress에 걸쳐 `20~25`개의 `64`바이트 이벤트가 BPF 링버퍼로 전송됩니다. 초당 `10,000`요청이 유입되면 초당 `200,000`건 이상의 이벤트를 사용자 공간 데몬이 깨어나서 읽고 포맷팅해야 하며, 다음 두 문제가 동시에 발생합니다.\n\n1. **관측자 효과와 링버퍼 유실**: 정상적인 `0.3ms` 고속 요청까지 모두 사용자 공간으로 복사하면 트레이서 자체가 CPU를 소모하고 링버퍼가 넘칩니다.\n2. **사용자 공간 사후 필터링의 인과 파편화**: 단순히 사용자 공간에서 `duration_ns >= 10ms`인 홉만 출력하면, `50ms` 느린 요청의 빠른 앞선 홉(`L2 4us`, `L4 12us`, `L5 25us`)이 버려져 전체 인과 체인을 복원할 수 없습니다.\n\n---\n\n## 2. 어떻게 동작하는가 (How · 2단 커널 내 집계 + 인과 역추적)\n\n`kray trace --always-on`은 [`progs/kray_maps.h`](../../progs/kray_maps.h#L41-L46)의 6개 상시 전용 맵과 [`kray_always_on_handle`](../../progs/kray_always_on.h#L152) 함수로 **2단계 필터링**을 커널 안에서 끝냅니다.\n\n### 2.1 Stage 1 — 무잠금 커널 내 7계층 × 32버킷 `log2(µs)` 히스토그램\n\n모든 계층의 [`emit_kray_event`](../../progs/kray_always_on.h#L296)가 호출되면, 링버퍼에 쓰기 전에 먼저 다음을 `O(1)`로 실행합니다.\n\n1. **계층 슬롯 매핑 ([`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41))**:\n   - 슬롯 `0`: `L2_XDP`\n   - 슬롯 `1`: `L3_IP`\n   - 슬롯 `2`: `L4_TCP`\n   - 슬롯 `3`: `L4.5_SOCKET` (순수 소켓 수신 버퍼 `sk_rcvbuf` 체류)\n   - 슬롯 `4`: `L5_SYSCALL` (시스템 콜·복사·페이지 폴트·블록 입출력)\n   - 슬롯 `5`: `L6_SCHED` (`futex`·핸드오프·런큐 대기)\n   - 슬롯 `6`: `L7_APP` (네이티브 Uprobe **및** `LAYER_USER_EXIT` `is_return == 0` 애플리케이션 `recv→send` 처리 구간 — `L4.5_SOCKET`을 오염시키지 않음!)\n2. **로그2 버킷 누적 ([`kray_latency_bucket`](../../progs/kray_always_on.h#L30))**:\n   - 나노초 지연을 마이크로초로 변환해 `BPF_PERCPU_ARRAY`인 [`layer_hist_map`](../../progs/kray_maps.h#L43) (`7 × 32` 버킷, `b[0] = <1µs`, `b[k] = [2^(k-1), 2^k)µs`)에 코어별 락 없이 누적합니다.\n3. **정상 요청 즉시 억제**:\n   - 임계치(`-m`, `--always-on` 기본 `10,000µs = 10ms`) 미만이고 이상 플래그(`DROP` · `RETRANS` · `RST`)가 없으면 **링버퍼 전송 `0`바이트**로 즉시 반환합니다(실측 전송량 `94~98%` 억제).\n\n### 2.2 Stage 2 — 꼬리 지연·이상치 역추적 (`Tail Exemplar Backfill`)\n\n정상 경로에서도 요청의 핵심 인그레스 스냅샷(6개 구간: L2, L3, L4, L4.5 소켓 체류, L6 스케줄러, L7)과 최초 인그레스 4-튜플 방향을 `BPF_LRU_HASH`인 [`req_exemplar_map`](../../progs/kray_maps.h#L44)에 가볍게 기록해 둡니다.\n\n- **트리거 조건**:\n  1. 단일 계층 지연 또는 요청 누적 지연이 `-m` 임계치를 초과하거나,\n  2. 지연이 `0ms`라도 패킷 드롭(`FLAG_SKB_DROP`), TCP 재전송(`FLAG_TCP_RETRANSMIT`), 또는 `RST`(`FLAG_TCP_RST`)가 발생한 순간!\n- **역추적 방출 ([`kray_emit_backfill_stage`](../../progs/kray_always_on.h#L99))**:\n  - 트리거가 걸리는 즉시 `req_exemplar_map[req_id]`에 보관해 두었던 앞선 인그레스 홉들을 역순이 아닌 인과 순서대로 링버퍼에 한꺼번에 방출(Backfill)한 뒤 현재 트리거 이벤트를 이어서 보냅니다.\n- **실커널 Keep-Alive 분할 쓰기(Split-Write) 보호**:\n  - Node.js·Nginx 같은 실제 HTTP/1.1 서버는 응답 헤더와 본문을 `tcp_sendmsg` 여러 번으로 나누어 씁니다.\n  - 송신(Egress) 이벤트는 인그레스 4-튜플 방향과 인그레스 `stage_mask`를 덮어쓰지 않으며, 트리거되지 않은 `req_exemplar_map[req_id]`는 같은 요청의 후속 분할 쓰기가 완료될 때까지 유지되고, 다음 Keep-Alive 요청이 `consume_tcp_recvmsg_ingress`에 도착할 때 안전하게 정리됩니다.\n\n### 2.3 소형 컨테이너 메모리 가드 (`cgroup v2`)\n\n- 기본 링버퍼 크기는 `4 MiB`([`KRAY_RINGBUF_DEFAULT_MB`](../../daemon/daemon_types.h#L100), `--ringbuf-mb 1..256` 조절 가능)입니다.\n- [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c#L448)가 컨테이너 가용 메모리 `< 64 MiB`를 감지하면 커널 적재 전 `libbpf` 맵 크기 조정 API로 링버퍼를 `<= 2 MiB` (기본 `1 MiB`)로, 8개 `BPF_LRU_HASH` 맵(`req_exemplar_map` 포함)을 `2,048` 엔트리로 자동 축소해 메모리 부족(`ENOMEM`) 없이 기동합니다.\n\n### 2.4 종료 시 백분위수 복원\n\n캡처가 끝나면 [`print_always_on_kernel_histogram`](../../daemon/daemon_formatter.h#L645)이 `bpf_map_lookup_elem()`으로 모든 CPU 코어의 `layer_hist_map` 버킷을 합산해 `p50` · `p95` · `p99` · `p999` · `max`와 커널 링버퍼 억제율(`suppression_pct`)을 텍스트 또는 기계 판독용 JSON (`-j`)으로 출력합니다.\n\n---\n\n## 3. 무엇으로 확인하는가 (Verify · 실커널 실측 성적표)\n\n1. **억제율 및 100% 꼬리 스파이크 포착 ([ADR-01](../specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md))**:\n   - Rocky Linux 9.8 `aarch64` 실커널에서 `250` 고속 요청(`p50 = 0.28ms`) + `5`회 `50ms` 지연 주입 통제 실험 결과:\n     - 전수 스트리밍 `6,433`건 ➔ `--always-on -m 25000` `310`건 (**링버퍼 이벤트 `95.18%` 감소**, 커널 억제율 `95.49%`).\n     - 주입된 `50ms` 스파이크 **`5/5 (100%)`** 포착 및 6계층 인과 백필 복원.\n     - `-m 50000` 환경에서도 `iptables INPUT DROP`(`reason = 11`, `0ms << 50ms`) 이상치 즉시 우회 포착.\n2. **소형 컨테이너 무결성**: `MemoryMax=96M` `cgroup v2` 슬라이스에서 `0 ENOMEM` 기동 검증 완료.\n3. **오픈루프 서비스 수준 협약 벤치마크 ([SLA 벤치마크 보고서](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md))**:\n   - `1,000 RPS` 정격 부하에서 54개 BPF 프로그램 전체 CPU 점유율 **`2.209%`** (`< 3.0%` 목표 통과), 커널 잠금 메모리 `21.21 MiB`, `kretprobe nmissed == 0`, 링버퍼 드롭 `0`건.\n\n---\n\n## 4. 어디까지이고 대가·한계는 무엇인가 (Limit & Trade-off)\n\n- **버킷 해상도 대가**: 32구간 `log2(µs)` 히스토그램은 고정 메모리와 `O(1)` 연산을 얻는 대신 버킷 상·하한 사이(예: `16~32ms`)의 정밀 보간 오차를 감수합니다. 정확한 나노초 실측값은 임계치를 넘겨 방출된 `Tail Exemplar` 이벤트에서 확인합니다.\n- **LRU 맵 용량 경계**: `req_exemplar_map`은 기본 `8,192` 엔트리(저메모리 컨테이너에서 `2,048` 엔트리)이므로 동시 인플라이트 요청이 이를 크게 초과하면 가장 오래된 미완료 요청의 백필 스냅샷이 조기 퇴거될 수 있습니다(히스토그램 누적과 트리거 이벤트 자체는 유지됩니다)."
    },
    {
      "id": "04_production_cli_and_live_workflow",
      "order": 4,
      "title": "04. 실무 프로덕션 명령줄 매뉴얼과 비모의(Non-Mock) 검증 워크플로우",
      "summary": "학습 목표: `kray`의 모든 프로덕션 명령어(`doctor`, `trace`, `agent`, `proto`, `bench`, `verify`), 프로덕션 vs `--demo` 실패 닫힘(Fail-Closed) 계약, 그리고 실제 Node.js·Python·C 서버를 대상으로 커널 텔레메트리를 녹화·검증하는 워크플로우를 익힙니다.",
      "headings": [
        "1. 핵심 프로덕션 명령어 일람 (`kray` / `krayctl`)",
        "2. 프로덕션 vs `--demo` 실패 닫힘(Fail-Closed) 경계",
        "3. 실전 운영 레시피 4선",
        "4. 비모의(Non-Mock) 실사용 종단간(E2E) + VHS 녹화 검증 게이트"
      ],
      "path": "docs/learning/04_production_cli_and_live_workflow.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/04_production_cli_and_live_workflow.md",
      "markdown": "# 04. 실무 프로덕션 명령줄 매뉴얼과 비모의(Non-Mock) 검증 워크플로우\n\n> **학습 목표**: `kray`의 모든 프로덕션 명령어(`doctor`, `trace`, `agent`, `proto`, `bench`, `verify`), 프로덕션 vs `--demo` 실패 닫힘(Fail-Closed) 계약, 그리고 실제 Node.js·Python·C 서버를 대상으로 커널 텔레메트리를 녹화·검증하는 워크플로우를 익힙니다.\n>\n> **이전 장**: [03. Always-On 히스토그램과 역추적](03_always_on_histogram_and_backfill.md) · **다음 장**: [05. ARM64 · Verifier · 실커널 장애 포스트모템](05_arm64_verifier_and_production_postmortems.md)\n\n---\n\n## 1. 핵심 프로덕션 명령어 일람 (`kray` / `krayctl`)\n\n진입점 [`bin/kray`](../../bin/kray)와 도움말 모듈 [`kray/cli/kray_help.py`](../../kray/cli/kray_help.py)가 정의하는 공식 명령 체계입니다.\n\n| 명령어 | 실행 위치 | 역할 및 출력 계약 | 대표 실행 예시 |\n| :--- | :---: | :--- | :--- |\n| **`kray doctor`** | Linux · macOS(`--host`) | `/sys/kernel/btf/vmlinux`, `bpf_jit_enable`, `tracefs`, 권한, `kray-daemon` 준비 여부 진단 (`--json` 기계 판독 지원) | `kray doctor --host ebpf-vm --json` |\n| **`kray trace`** | Linux · macOS(`--host`) | L2~L7 실커널 계측 (`--always-on`, `-p`, `-t`, `-L`, `-i`, `-b`, `-s`, `-m`, `-d`, `-c`, `--ringbuf-mb`, `-j` JSONL) | `sudo kray trace --always-on -p 8080 -m 10000 -d 10` |\n| **`kray agent`** | Linux · macOS(원격) | 실커널 캡처(`--mode live`) 또는 시뮬레이션(`--mode simulate`) 기반 7계층 병목 진단 JSON, Graphviz SVG, HTML 대시보드, MCP/REST 게이트웨이 | `kray agent --mode live --port 8080 --ai-report /tmp/ai.json --html-out /tmp/dash.html` |\n| **`kray proto`** | Linux · macOS(오프라인) | `22`종 핵심(`30`종 카탈로그) 통신 프로토콜 및 IEEE 802 프레임 비트 해부 (`list`, `ports`, `ieee`, `test`, `inspect`) | `kray proto inspect http2` |\n| **`kray bench`** | Linux · macOS(`--remote`) | `bpf_stats_enabled` 훅별 CPU%, `bpftool` 잠금 메모리, `kretprobe nmissed`, 오픈루프 Zero-Drop SLA 벤치마크 | `kray bench --remote` |\n| **`kray verify`** | Linux · macOS(원격) | `100`대 실무 I/O·커널 검증 랩 브리핑(`verify <id>`) 및 원격 실커널 라이브 실행(`--live`) | `kray verify 11 --live` |\n| **`kray selftest`** | Linux | 7계층 네이티브 C BPF 검증기·맵 공유 셀프테스트(`test_progs`) | `sudo kray selftest all` |\n\n---\n\n## 2. 프로덕션 vs `--demo` 실패 닫힘(Fail-Closed) 경계\n\n운영 환경에서 실수로 랩 전용 옵션을 넘겼을 때 묵살하지 않고 즉시 오류로 차단하는 것이 [`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195)의 계약입니다.\n\n- **프로덕션 기본 모드 (`kray trace ...`)**:\n  - 저장소 소스나 `mock_server` 없이 설치된 `kray-daemon`만으로 실제 대상 포트/프로세스(`-p`, `-t`)를 추적합니다.\n  - 데모 전용 플래그(`--proto`, `-u/--url`, `--no-autostart`)를 프로덕션 모드에 전달하면 **`EX_USAGE` (종료 코드 `64`)** 로 즉시 실패하고 `--demo` 전환 안내를 표준 오류(`stderr`)에 출력합니다.\n  - `-i <iface>`를 생략하면 임의 인터페이스를 건드리지 않는 트레이스포인트 전용 모드(`Interface: none (tracepoint-only; pass -i <dev> for XDP)`)로 실행됩니다.\n  - `-b <binary> -s <symbol>`을 생략하면 네이티브 Uprobe를 부착하지 않으며, 대신 `recv→send` 애플리케이션 처리 시간을 `L7 (App Processing Gap: recv->send)`로 분리 집계합니다.\n- **데모·랩 모드 (`kray trace --demo ...`)**:\n  - 로컬/원격 저장소의 `mock_server`를 자동 기동해 학습용 7계층 트래픽을 재현할 때만 명시적으로 `--demo`를 붙입니다.\n\n---\n\n## 3. 실전 운영 레시피 4선\n\n### 레시피 1 — 원격 리눅스 서버 상시 관측 + 기계 판독 JSON 파이프\n```bash\n# macOS 운영 단말에서 원격 리눅스 서버(SSH ControlMaster)의 10ms 초과 꼬리 지연과 커널 히스토그램 추출\nkray --host ebpf-vm trace --always-on -p 8080 -m 10000 -d 10 -j | jq -c 'select(.type == \"kernel_histogram\" or .osi >= 4)'\n```\n\n### 레시피 2 — 네이티브 C/C++/Rust 바이너리 L7 Uprobe `On-CPU` / `Off-CPU` 분리\n```bash\n# .symtab 또는 스트립된 공유 라이브러리(.so) .dynsym에서 함수명을 자동 오프셋 해석\nsudo kray trace -p 8080 -b /usr/local/bin/api_server -s handle_request -d 5 -j\n```\n\n### 레시피 3 — 실제 Python/Node.js 서버 대상 `kray agent --mode live` 자동 진단 및 대시보드\n```bash\n# 실제 서버 포트(18190)에서 실커널 캡처 -> /proc/<pid>/maps 원격 심볼화 -> ai_diagnosis.json & trace_dashboard.html 생성\nkray agent --mode live --port 18190 --iface lo --out /tmp/live_diag/trace --ai-report /tmp/live_diag/ai_diagnosis.json --html-out /tmp/live_diag/trace_dashboard.html\n```\n- 구현 위치: [`run_agent_cli`](../../kray/cli/agent_cli.py#L205), [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py).\n- 라이브 모드에서 `--binary`를 명시하지 않으면 `mock_server` Uprobe를 억지로 부착하지 않으며, 대시보드([`kray/render/dashboard_html.py`](../../kray/render/dashboard_html.py))의 SVG 계층 필터와 HTTP 전용 Bearer 인증이 일관되게 동작합니다.\n\n### 레시피 4 — 오프라인 `22`종 핵심(`30`종 카탈로그) 프로토콜 비트 해부\n```bash\nkray proto list --json | jq '{total: .summary.total, sample: [.items[:5][] | {id, name, osi}]}'\nkray proto inspect http2\nkray proto inspect tls\nkray proto test\n```\n- 단일 정본 레지스트리: [`_PROTOCOL_SPECS`](../../kray/proto/catalog.py#L114), [`PROTOCOLS_CATALOG`](../../kray/proto/catalog.py#L104).\n\n---\n\n## 4. 비모의(Non-Mock) 실사용 종단간(E2E) + VHS 녹화 검증 게이트\n\n문서·유닛테스트·모의 서버만 통과하고 실제 서비스에서 깨지는 회귀를 원천 차단하기 위해, [`scripts/verify_real_usage_e2e.py`](../../scripts/verify_real_usage_e2e.py)가 5단계 비모의 게이트를 실커널(`ebpf-vm`)에서 자동 검증합니다.\n\n| 게이트 | 검증 대상 (모의 서버 `mock_server` 0% 사용) | 판정 기준 (Verify) |\n| :---: | :--- | :--- |\n| **Gate 1** | [`_gate_1_doctor`](../../scripts/verify_real_usage_e2e.py#L182): `kray doctor --host ebpf-vm --json` | 커널 BTF, BPF JIT, tracefs, `kray-daemon` 모두 `READY` |\n| **Gate 2** | [`_gate_2_node_keepalive_splitwrite`](../../scripts/verify_real_usage_e2e.py#L197): 실제 Node.js HTTP/1.1 Keep-Alive 분할 쓰기 + 35ms 지연 | `SKB Drops: 0`, `L7 (App Processing Gap: recv->send)` 정확 귀속, 6계층 역추적 및 7계층 히스토그램 복원 |\n| **Gate 3** | [`_gate_3_python_http_agent_live`](../../scripts/verify_real_usage_e2e.py#L247): 실제 Python `http.server` + `kray agent --mode live` | `ai_diagnosis.json` 7계층 매트릭스 생성, `trace_dashboard.html` 생성, `mock_server` 미참조 |\n| **Gate 4** | [`_gate_4_native_c_uprobe`](../../scripts/verify_real_usage_e2e.py#L305): 즉석 컴파일한 네이티브 C 바이너리 + `-b -s real_app_compute` Uprobe | `osi: 7` Uprobe 이벤트에서 `On-CPU` 연산과 `Off-CPU` 수면 시간을 단일 `req_id`로 분리 |\n| **Gate 5** | [`_gate_5_cli_contract_and_zero_leaks`](../../scripts/verify_real_usage_e2e.py#L380): CLI 계약 + 커널 잔류 누수 점검 | 프로덕션 데모 플래그 `EX_USAGE(64)` 거부, 종료 후 잔류 `kray-daemon`·`kray_rp_*`·XDP 링크 `0`건 |\n\n```bash\n# 전체 5단계 비모의 실사용 게이트 및 VHS 터미널 녹화 실행\npython3 scripts/verify_real_usage_e2e.py --host ebpf-vm\n```"
    },
    {
      "id": "05_arm64_verifier_and_production_postmortems",
      "order": 5,
      "title": "05. eBPF 검증기(Verifier), ARM64 하드닝 및 실커널 장애 포스트모템",
      "summary": "학습 목표: 리눅스 커널 eBPF Verifier 제약(512바이트 스택·경계 증명·유계 루프), AArch64 약한 메모리 순서 및 예외 안전 Uprobe, 그리고 실제 운영·실커널 테스트에서 적발해 수정한 8대 핵심 버그의 근본 원인과 재발 방지 설계를 익힙니다.",
      "headings": [
        "1. eBPF Verifier 통과를 위한 4대 커널 코딩 규칙",
        "2. ARM64(`aarch64`) 및 RHEL 9.8 커널 전용 하드닝",
        "3. 실커널·실사용 테스트에서 적발해 수정한 8대 핵심 버그 포스트모템",
        "4. 심층 참조 문서"
      ],
      "path": "docs/learning/05_arm64_verifier_and_production_postmortems.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/05_arm64_verifier_and_production_postmortems.md",
      "markdown": "# 05. eBPF 검증기(Verifier), ARM64 하드닝 및 실커널 장애 포스트모템\n\n> **학습 목표**: 리눅스 커널 eBPF Verifier 제약(512바이트 스택·경계 증명·유계 루프), AArch64 약한 메모리 순서 및 예외 안전 Uprobe, 그리고 실제 운영·실커널 테스트에서 적발해 수정한 8대 핵심 버그의 근본 원인과 재발 방지 설계를 익힙니다.\n>\n> **이전 장**: [04. 실무 프로덕션 CLI 매뉴얼과 비모의 검증](04_production_cli_and_live_workflow.md) · **다음 장**: [06. UTM Rocky Linux 9.8 실습 환경과 100대 랩](06_linux_lab_setup_and_100_scenarios.md)\n\n---\n\n## 1. eBPF Verifier 통과를 위한 4대 커널 코딩 규칙\n\n`kray`의 모든 커널 C 소스는 `-Wframe-larger-than=320 -Wall -Werror` 0경고로 컴파일되며, Linux 5.14(`Rocky 9.8`) 및 Linux 7.0(`Ubuntu 24.04`) Verifier를 모두 통과해야 합니다.\n\n1. **512바이트 스택 한도 회피 (`BPF_PERCPU_ARRAY` 0-초기화 템플릿)**:\n   - 커널 BPF 스택 최대치는 `MAX_BPF_STACK = 512`바이트이며, `kray`는 인라인 함수 합성 여유를 위해 `320`바이트로 더 엄격히 제한합니다.\n   - `struct tid_ctx_t`, `struct handoff_ring_t`, `struct kray_req_exemplar_t` 같은 대형 구조체는 스택에 지역 변수로 두지 않고 [`zero_ctx_map`](../../progs/kray_maps.h#L23), `zero_ring_map`, `zero_exemplar_map`의 Per-CPU 슬롯을 조회해 초기화합니다.\n2. **직접 패킷 접근 경계 증명 (`data + offset > data_end`)**:\n   - `XDP`에서 Ethernet/VLAN/IP/TCP 헤더를 읽을 때마다 포인터 연산 직후 `if ((void *)(hdr + 1) > data_end) return XDP_PASS;`로 경계를 증명해야 Verifier가 통과시킵니다.\n3. **고정 상한 유계 루프와 커널 메모리 읽기**:\n   - IPv6 확장 헤더 탐색과 64슬롯 핸드오프 링 스캔은 컴파일 타임 상수 상한을 가지며, 임의 커널 포인터 역참조 대신 `bpf_probe_read_kernel()`로 안전하게 읽습니다.\n4. **재귀 진입 방지 (`kprobe_recursion_guard`)**:\n   - 중첩 kprobe 호출에 의한 무한 재귀나 스택 고갈을 막기 위해 Per-CPU 깊이 카운터(`>= 4` 시 조기 반환)를 둡니다.\n\n---\n\n## 2. ARM64(`aarch64`) 및 RHEL 9.8 커널 전용 하드닝\n\n| 하드닝 영역 | 문제 원인 | 구현 해법 및 근거 코드 |\n| :--- | :--- | :--- |\n| **AArch64 약한 메모리 순서** | `x86_64`와 달리 `ARM64`는 Load/Store 재배치가 허용되어 링버퍼 소비 측에서 메타데이터 순서가 어긋날 수 있음 | [`daemon/daemon_formatter.h`](../../daemon/daemon_formatter.h#L274)에 `__atomic_thread_fence(__ATOMIC_ACQUIRE)` (`dmb ishld` 기계어 생성) 배치 |\n| **AArch64 예외 안전 리턴 Uprobe** | 일반 `uretprobe`는 Link Register 반환 주소를 트램펄린으로 바꿔 C++ 예외 언와인딩 시 `SIGABRT` 충돌 유발 가능 | [`scan_aarch64_ret_offsets`](../../daemon/daemon_elf_ehframe.h#L638)가 `.eh_frame` FDE에서 함수 경계를 복원하고 실제 `RET`/`RETAA`/`RETAB` 명령어 오프셋에 [`trace_uprobe_ret_insn`](../../progs/tracer_l7_uprobe.bpf.c#L260) 직접 부착 |\n| **`kretprobe` 인스턴스 풀 고갈 (`nmissed`)** | 기본 `maxactive` 값이 작아 동시 블로킹 `tcp_recvmsg` 128개에서 `54`건 누락 발생 | [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159)에서 충분한 풀 여유를 확보해 실커널 `nmissed == 0` 달성 |\n| **다중 프로브 `synchronize_rcu` 탈착 지연** | `54`개 프로브를 일괄 로드하면 불필요한 계층까지 Verifier·RCU 탈착 비용(8~15초) 발생 | 계층 격리(`-L`) 시 적재 전 [`bpf_program__set_autoload`](../../daemon/tracer_daemon.c#L514)로 불필요 훅의 로드·검증·탈착 자체를 생략 |\n\n---\n\n## 3. 실커널·실사용 테스트에서 적발해 수정한 8대 핵심 버그 포스트모템\n\n아래 8건은 모의 테스트(`mock_server`)에서는 보이지 않았거나 축소 재현에서 적발되어 실커널 코드까지 교정한 실제 결함입니다.\n\n| # | 증상 (실사용에서 관찰된 문제) | 근본 원인 | 적용한 수정 (정본 코드) |\n| :-: | :--- | :--- | :--- |\n| **1** | 정상 TCP 종료마다 `SKB Drops > 0` 거짓 패킷 드롭 보고 | 커널이 정상 종료 시 소켓 수신 큐를 비우며 `kfree_skb`에 `SKB_DROP_REASON_QUEUE_PURGE`(`97`)를 전달함 | [`progs/tracer_l4_tcp.bpf.c`](../../progs/tracer_l4_tcp.bpf.c#L643-L654): CO-RE enum 조회로 `QUEUE_PURGE`만 정밀 필터링 (`NETFILTER_DROP` 등 실제 드롭은 유지) |\n| **2** | Uprobe 없이 느린 Node.js/Python 앱 추적 시 병목이 `L5 (Socket sk_rcvbuf)`로 오판됨 | `tcp_sendmsg` 진입 시 `recv→send` 처리 간격(`LAYER_USER_EXIT`)을 L5 통계 슬롯과 L4.5 히스토그램에 합산함 | [`KRAY_STAT_SLOT_APP_GAP`](../../daemon/daemon_types.h#L97) (`L7 (App Processing Gap: recv->send)`) 및 [`kray_hist_layer_idx`](../../progs/kray_always_on.h#L41) `L7_APP` 슬롯(`6U`)으로 분리 |\n| **3** | Always-On 모드에서 Keep-Alive 분할 쓰기 응답의 4-튜플 방향이 뒤집히거나 인그레스 백필이 누락됨 | 송신(Egress) 이벤트가 `req_exemplar_map`의 인그레스 4-튜플·`stage_mask`를 덮어쓰고 첫 쓰기 종료 시 엔트리를 조기 삭제함 | [`kray_always_on_handle`](../../progs/kray_always_on.h#L152)에서 인그레스 4-튜플 보존·송신 스테이지 분리, [`consume_tcp_recvmsg_ingress`](../../progs/tracer_l5_syscall.bpf.c#L180)에서 다음 Keep-Alive 요청 시 구 엔트리 정리 |\n| **4** | `bpf_ringbuf_submit()`이 `kray-daemon`을 깨울 때 `sched_waking`이 애플리케이션 `req_id`를 데몬으로 오염시킴 | `comm` 앞 4바이트만 비교하고 `kray-daemon`/`tracer_daemon` 제외 가드가 누락됨 | [`sched_waking`](../../progs/tracer_l6_sched.bpf.c#L155-L176)에서 16바이트 `comm` 전체 비교 및 데몬 자기 깨움 제외 |\n| **5** | `-i <iface>` 없이 실행했는데 배너에 `Interface: auto/lo`라고 허위 표시됨 | 인터페이스 미지정 시 기본 문자열을 `auto/lo`로 하드코딩함 | [`daemon/tracer_daemon.c`](../../daemon/tracer_daemon.c#L352): `Interface: none (tracepoint-only; pass -i <dev> for XDP)`로 사실대로 표시 |\n| **6** | 프로덕션 `kray trace`에 `--proto`/`-u` 데모 플래그를 넘겨도 조용히 무시됨 | 프로덕션/데모 플래그 경계 검사가 없었음 | [`_reject_demo_only_flags_in_prod`](../../kray/cli/kray_trace.py#L195)가 `EX_USAGE (64)`로 실패 닫힘 차단 |\n| **7** | `kray agent --mode live`가 원격 VM에서 잘못된 데몬 플래그와 없는 `mock_server` 경로를 전달함 | 라이브 모드가 데모 시뮬레이터용 인자 목록과 로컬 `/proc` 경로를 공유함 | [`kray/runtime/remote_vm_capture.py`](../../kray/runtime/remote_vm_capture.py): 실커널 유효 인자(`-j -p -i -d`)만 전달하고 원격 `/proc/<pid>/maps`를 SSH로 수집 |\n| **8** | 8슬롯 핸드오프 링이 20+ 동시 워커 버스트에서 75% 유실 및 헤드오브라인 교착 발생 | 만료 슬롯에서 `read_idx`를 전진시키지 않고 8슬롯이 소규모 버스트에 포화됨 | [`pending_handoff_map`](../../progs/kray_maps.h#L24) 64슬롯 확장 및 원자적 CAS `read_idx` 전진 적용 |\n\n---\n\n## 4. 심층 참조 문서\n\n- [RHEL 9.8 `kfree_skb` 드롭 사유·소켓 역할·스트리밍 송신 규격](../kernel_architecture/05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md)\n- [RHEL 9.8 `synchronize_rcu` 탈착 지연·Autoload 프루닝·64슬롯 핸드오프](../ebpf_internals/03_rhel9_multi_attach_rcu_and_lockless_handoff.md)\n- [AArch64 `.eh_frame` 예외 안전 Uprobe 명세](../runtime_abi/03_aarch64_unwind_safe_uprobes_and_eh_frame.md)\n- [BPF CPU% · 메모리 · Zero-Drop SLA 벤치마크 성적표](../audit_and_verification/03_bpf_profiling_and_zero_drop_sla_benchmark.md)"
    },
    {
      "id": "06_linux_lab_setup_and_100_scenarios",
      "order": 6,
      "title": "06. macOS + UTM Rocky Linux 9.8 실습 환경 구축과 100대 실무 검증 랩",
      "summary": "학습 목표: macOS 워크스테이션에서 UTM (`Apple Virtualization.framework`) 기반 Rocky Linux 9.8 `aarch64` 가상머신을 구성하고, 리눅스 커널 소스코드를 대조하며, 7계층 C 셀프테스트·`22`종 핵심(`30`종 카탈로그) 프로토콜 해부·`100`대 실무 검증 랩을 직접 실행합니다.",
      "headings": [
        "1. 타겟 리눅스 가상머신 환경 명세 (`ebpf-vm`)",
        "2. 5대 핵심 가설 검증 시나리오 (`kray verify 1..5`)",
        "3. 100대 실무 핸즈온 랩 · 7계층 C 셀프테스트 · 22/30 프로토콜 실습",
        "4. 백엔드 프레임워크별 실무 해석 가이드 (Java Spring · Python FastAPI · Node.js)"
      ],
      "path": "docs/learning/06_linux_lab_setup_and_100_scenarios.md",
      "github_url": "https://github.com/coralstay/ebpf-wire-to-code-tracer/blob/main/docs/learning/06_linux_lab_setup_and_100_scenarios.md",
      "markdown": "# 06. macOS + UTM Rocky Linux 9.8 실습 환경 구축과 100대 실무 검증 랩\n\n> **학습 목표**: macOS 워크스테이션에서 UTM (`Apple Virtualization.framework`) 기반 Rocky Linux 9.8 `aarch64` 가상머신을 구성하고, 리눅스 커널 소스코드를 대조하며, 7계층 C 셀프테스트·`22`종 핵심(`30`종 카탈로그) 프로토콜 해부·`100`대 실무 검증 랩을 직접 실행합니다.\n>\n> **이전 장**: [05. ARM64 · Verifier · 실커널 장애 포스트모템](05_arm64_verifier_and_production_postmortems.md) · **전체 목차**: [문서 허브 (`docs/README.md`)](../README.md)\n\n---\n\n## 1. 타겟 리눅스 가상머신 환경 명세 (`ebpf-vm`)\n\nmacOS 커널은 리눅스 eBPF 바이트코드를 직접 실행할 수 없으므로, Apple Silicon Mac에서는 경량 리눅스 가상머신(`ebpf-vm`)을 실행하고 macOS 터미널의 `kray --host ebpf-vm ...` 명령으로 원격 제어합니다.\n\n| 구성 요소 | 실측 검증 사양 | 비고 |\n| :--- | :--- | :--- |\n| **하이퍼바이저** | UTM (`Apple Virtualization.framework`) | `utmctl list` / `utmctl start`로 터미널 제어 가능 |\n| **게스트 운영체제** | Rocky Linux 9.8 (`Rocky-9.8-aarch64-minimal.iso`) | `4 vCPU`, `4.54 GiB RAM`, 공유 네트워크 |\n| **실측 리눅스 커널** | `5.14.0-687.10.1.el9_8.0.1.aarch64` | RHEL 9 백포트(`BTF`, `bpf_get_attach_cookie`, `kfree_skb reason/rx_sk`) 포함 |\n| **커널 소스 패키지** | `kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm` | `net/ipv4/tcp_ipv4.c`, `kernel/sched/core.c` 등 실제 훅 함수 구현 대조용 |\n\n### 환경 점검 및 `bpftool` 직접 관찰 치트시트\n```bash\n# 1) macOS에서 원격 가상머신 커널 준비 상태(BTF · JIT · tracefs · kray-daemon) 확인\nkray doctor --host ebpf-vm\n\n# 2) 가상머신 내부에서 로드된 eBPF 프로그램·JIT 기계어·맵 실시간 관찰\nssh ebpf-vm 'sudo bpftool prog show | head -n 20'\nssh ebpf-vm 'sudo bpftool map show | head -n 20'\n```\n\n---\n\n## 2. 5대 핵심 가설 검증 시나리오 (`kray verify 1..5`)\n\n단순 기능 확인을 넘어 *\"애플리케이션 로그는 못 보지만 커널은 증명할 수 있는 5가지 질문\"* 을 단계별로 실습합니다.\n\n| # | 핵심 검증 질문 | 커널 계측 지표 | 실행 명령어 |\n| :-: | :--- | :--- | :--- |\n| **1** | 코드가 느린가, 아니면 가비지 컬렉션/이벤트 루프 포화로 `sk_rcvbuf`에 패킷이 방치됐는가? | `tcp_recvmsg` − `tcp_v4_rcv` = `dwell_ns` (`L5:SOCKET_RECV`) | `kray verify 1` / `kray verify 1 --live` |\n| **2** | 이벤트 루프(`epoll`)에서 워커 스레드 풀로 넘길 때 `futex`와 런큐 대기 비용은 얼마인가? | `pending_handoff_map`(64슬롯) + `futex` + `runqlat` + 코어 이주 (`L6`) | `kray verify 2` / `kray verify 2 --live` |\n| **3** | 함수 벽시계 시간 30ms 중 순수 `On-CPU` 연산과 스케줄러 선점(`Off-CPU`) 비율은? | 16-슬롯 Shadow Stack `wall_ns − delta_off_cpu_ns` (`L7 Uprobe`) | `kray verify 3` / `kray verify 3 --live` |\n| **4** | 대용량 입출력 지연의 원인이 메모리 복사, 페이지 폴트, 디스크 블록 I/O 중 무엇인가? | `skb_copy_datagram_iter` + `handle_mm_fault` + `block_rq_complete` (`L5`) | `kray verify 4` / `kray verify 4 --live` |\n| **5** | `send()`는 0.1ms에 끝났는데 타임아웃이 날 때, 어느 요청이 어느 사유로 드롭·재전송됐는가? | `skb_egress_map` + `kfree_skb(reason)` + `tcp_retransmit_skb` (`L4`) | `kray verify 5` / `kray verify 5 --live` |\n\n---\n\n## 3. 100대 실무 핸즈온 랩 · 7계층 C 셀프테스트 · 22/30 프로토콜 실습\n\n100대 검증 랩 카탈로그는 [`kray/catalog_100.py`](../../kray/catalog_100.py)와 [`kray/verify_scenarios.py`](../../kray/verify_scenarios.py)에, 원격 배치 실행기는 [`kray/cli/remote_verify_ops.py`](../../kray/cli/remote_verify_ops.py)에 구현되어 있습니다.\n\n```bash\n# 1) 100대 실무 핸즈온 랩 목록 조회 (11대 핵심 활용 + 실무 장애 20선 inc1..inc20 + 심화 69선)\nkray verify list\nkray verify incidents\nkray verify 11 --live          # 원격 VM 라이브 커널 시나리오 검증\n\n# 2) 리눅스 호스트 네이티브 C BPF 검증기·맵 공유 7계층 셀프테스트\nssh ebpf-vm 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all'\n\n# 3) 오프라인 22종 핵심(30종 카탈로그) 통신 프로토콜 와이어 프레임 해부\nkray proto list\nkray proto ports\nkray proto ieee\nkray proto inspect http2\nkray proto test\n```\n\n---\n\n## 4. 백엔드 프레임워크별 실무 해석 가이드 (Java Spring · Python FastAPI · Node.js)\n\n| `kray` 관측 계층 | 커널 물리 사건 | Java Spring (`Tomcat` / `Netty`) | Python FastAPI (`Uvicorn`) · Node.js |\n| :--- | :--- | :--- | :--- |\n| **`L2 ~ L4`** | NIC 수신 · IP/TCP 드롭·재전송 | JVM 도달 전 병목: `accept-count` 백로그 포화, 넷필터 드롭, MTU 단편화 | `--backlog` 포화, 방화벽 드롭(`NETFILTER_DROP`), TCP 재전송 |\n| **`L4.5` 소켓 큐** | `sk_rcvbuf` 체류 (`dwell_ns`) | JVM Stop-the-World 가비지 컬렉션 멈춤, 워커 스레드 풀 고갈 | 이벤트 루프 내 동기 블로킹 함수 호출로 `read()` 지연 |\n| **`L5` 시스콜·메모리·I/O** | 복사 · 페이지 폴트 · 블록 I/O | 대용량 JSON 직렬화 페이지 폴트, 동기 `fsync` 로그 파일 스톨 | 대용량 페이로드 메모리 폴트, 동기 디스크 쓰기 |\n| **`L6` 스케줄러·락** | `futex` 대기 · `runqlat` · 이주 | 커넥션 풀 대기, `ReentrantLock` 경합, `cgroup v2 cpu.max` 스로틀링 | Python 전역 인터프리터 락(`GIL`) 경합(`futex`), 워커 풀 핸드오프 지연 |\n| **`L7` 앱 구간 / Uprobe** | `recv→send` 처리 간격 / 네이티브 함수 `On-CPU` | JNI/네이티브(`.so`) 연산 또는 `-b/-s` 미지정 시 `L7 App Processing Gap` | C 확장(`.so`) 연산 분리 또는 순수 애플리케이션 로직 지연 구간 확인 |\n\n> 상세 UTM 설치 명령과 10권 원전 아카이브는 [통합 10권 레퍼런스 아카이브 (`docs/COMPLETE_LEARNING_REFERENCE.md`)](../COMPLETE_LEARNING_REFERENCE.md)의 `[Book II]` 및 `[Book V]`~`[Book X]`에서 확인할 수 있습니다."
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
