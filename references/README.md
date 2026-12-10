# Project References & Engineering Specifications Master Catalog

This directory contains the foundational specifications, kernel subsystem architecture models, eBPF safety rules, runtime ABI contracts, and empirical verification audits for the **eBPF Wire-to-Code 7-Layer Tracer**.

---

## 1. Directory Structure & Document Navigation

```
references/
├── README.md                                    # This Master Catalog Index
│
├── specifications/                              # [Pillar 1] Protocols & Telemetry Standards
│   ├── 01_protocol_rfcs_and_framing.md          # L4/L7 RFCs (RFC 9293 TCP, RFC 9112 HTTP/1.1, RFC 9113 HTTP/2, RFC 8446 TLS)
│   ├── 02_telemetry_contracts_and_w3c.md        # W3C Trace Context, 3-tier lifecycle separation, binary event schema
│   ├── 03_iana_assigned_numbers_matrix.md      # IANA Port & Protocol Registries (constant resolution)
│   └── 04_adr_track_c_always_on_roadmap_and_boundaries.md # ADR-01: Track C Always-On Histogram & SLA Roadmap + Non-Goals
│
├── kernel_architecture/                         # [Pillar 2] Linux Kernel Physical Execution Models
│   ├── 01_skb_lifecycle_and_memory.md          # SKB linear headlen vs non-linear frags, GSO/GRO offloads
│   ├── 02_tcp_call_graph_and_execution.md      # Synchronous TX path (tcp_sendmsg -> net_dev_xmit) & causal ordering
│   ├── 03_execution_context_boundaries.md      # Process Context vs SoftIRQ Context & Socket reverse-lookup rules
│   ├── 04_scheduler_and_lock_contention.md     # Runqueue latency (sched_switch), Futex wait/wake & CPU migration
│   └── 05_rhel9_drop_reasons_socket_roles_and_streaming_tx.md # RHEL 9.8 kfree_skb reasons, server/client sk roles & multi-send TX
│
├── ebpf_internals/                              # [Pillar 3] eBPF Verifier & Memory Contracts
│   ├── 01_verifier_rules_and_limits.md         # Packet boundary proofs, bounded loops, 512B stack limits, BTF/CO-RE
│   ├── 02_ringbuf_and_concurrency.md           # BPF Ring Buffer zero-copy barriers (smp_mb), LRU eviction avoidance
│   └── 03_rhel9_multi_attach_rcu_and_lockless_handoff.md # synchronize_rcu detach latency, autoload pruning, 32+ slot handoff & IPv6 hash
│
├── runtime_abi/                                 # [Pillar 4] Userspace Code & Symbol Mapping
│   ├── 01_elf_dwarf_symbol_mapping.md          # ELF .symtab, .debug_line source reverse-mapping, System V vs Go ABI
│   ├── 02_async_coroutine_tracing.md           # Go Goroutine (runtime.g), Node.js libuv, Python asyncio interleaved traces
│   └── 03_aarch64_unwind_safe_uprobes_and_eh_frame.md # ARM64 C++ eh_frame vs uretprobe SIGABRT, RET/tail-call encodings & stripped FDE bounds
│
├── audit_and_verification/                      # [Pillar 5] Empirical Audits & Post-Mortems
│   ├── 01_live_ebpf_vs_harness_audit.md        # Live ebpf-vm trace (25 events) vs simulation harness comparison
│   └── 02_verification_history_and_postmortem.md# 4-round verification history & daemon_formatter bug analysis
│
├── experiment_archives/                         # [Pillar 6] Complete Dialogue, Debugging & Session Chronicles
│   ├── 00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md # Master chronicle connecting Genesis, Coding & Audits
│   ├── 01_genesis_book_reading_and_spec_design_log.md # Genesis session log (reading Brendan Gregg book & PROMPT_SPEC)
│   ├── 02_ebpf_implementation_and_debugging_history.md # Terminal "ebpf" 2,534-step coding and error chronicle (2026-11-11 Phase 1–4 snapshot; full session reached 5,097+ steps through Phase 9)
│   ├── 03_audit_session_full_dialogue_transcript.md   # Auditor session full dialogue and verification transcripts
│   ├── 04_zero_trust_redteam_and_test_pyramid_report.md # Phase 5–9 zero-trust red-team (Round 1~4) & D·A·B·C test pyramid report
│   └── raw_transcripts/                         # 2026-11-11 compact JSONL transcript snapshots (transcript.jsonl w/ truncated_fields)
│
└── [Existing External Reference Repositories & Guides]
    ├── BPF-성능-분석-도구.pdf                    # Brendan Gregg: BPF Performance Tools (Reference Book)
    ├── bcc-libbpf-tools/                       # Upstream BCC/libbpf reference tools implementation
    ├── bpf-core-and-verifier-guides/            # Kernel verifier internal guides & CO-RE migration
    ├── bpftrace/                               # High-level tracing language reference
    ├── coroot-node-agent/                      # eBPF-based metrics & tracing collector agent
    ├── grafana-beyla/                          # eBPF auto-instrumentation for HTTP/gRPC/OpenTelemetry
    ├── libbpf-bootstrap/                       # Scaffold templates for libbpf C/eBPF applications
    ├── rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/ # Kernel source tree matching test VM
    ├── upstream-kernel-bpf-docs/               # Official Linux Kernel BPF documentation
    └── xdp-tutorial/                           # XDP packet processing hands-on tutorial
```

---

## 2. Core Engineering Invariants to Enforce

1. **Protocol Framing Over Static Ports**: Never assume port 80/8080 is pure HTTP/1.1; validate payload boundaries against RFC 9112 / RFC 9113.
2. **Strict 3-Tier Lifecycle Separation**: Keep Connection State (SYN/FIN), Transaction State (HTTP req/resp), and Micro-Hooks (Kprobes/Sched) in separate telemetry layers.
3. **Physical Kernel Causality**: In TX paths, `net_dev_xmit` occurs *inside* `tcp_sendmsg`, strictly before `kretprobe__tcp_sendmsg` returns to user space.
4. **Context Safety**: Never trust `bpf_get_current_pid_tgid()` during SoftIRQ/NAPI RX paths; always perform a socket reverse-lookup.
