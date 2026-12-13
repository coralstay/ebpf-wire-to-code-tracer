# 🏛️ eBPF Wire-to-Code Tracer: Experiment, Evolution & Dialogue Master Archive

> **Archive Created**: 2026-11-11 (Updated: 2026-12-10 through Phase 9)  
> **Target Project**: `ebpf-wire-to-code-tracer`  
> **Scope**: Complete chronological preservation of Genesis (Book Reading), Implementation (Terminal `ebpf`), Independent Verification Auditing, and Phase 5–9 Zero-Trust Real-Kernel Validation.

---

## 1. Executive Registry of Sessions & Provenance

| Session Role | Terminal / Alias | Session UUID | Source Brain Log Path (2026-11-11 Compact Snapshot vs Current) | Extracted Archive File |
| :--- | :--- | :--- | :--- | :--- |
| **Genesis & Book Reading** | `genesis` | `fe34d401-df1b-4bbe-882c-8b76b532a5e2` | `~/.gemini/antigravity-cli/brain/fe34d401.../transcript.jsonl` (`438` lines, step `0..437`, `854KB` compact) | [`01_genesis_book_reading_and_spec_design_log.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/01_genesis_book_reading_and_spec_design_log.md) |
| **Full Implementation** | **`ebpf`** | `146f4985-d8df-4e02-97ec-0ce0d74ab165` | `~/.gemini/antigravity-cli/brain/146f4985.../transcript.jsonl` (2026-11-11 snapshot: `2,534` lines, `5.21MB` / 2026-12-09 Phase 9: `5,094+` lines, step `5097+`) | [`02_ebpf_implementation_and_debugging_history.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/02_ebpf_implementation_and_debugging_history.md) |
| **Independent Verification Auditor** | `auditor` | `acb4a18e-9233-4ccc-8397-1d48a31f7df9` | `~/.gemini/antigravity-cli/brain/acb4a18e.../transcript.jsonl` (2026-11-11 snapshot: `1,117` lines, User 63 turns, `2.42MB` / 2026-12-09: `2,580+` lines) | [`03_audit_session_full_dialogue_transcript.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/03_audit_session_full_dialogue_transcript.md) |

* **Compact Transcript Snapshots (2026-11-11)**: Stored under [`references/experiment_archives/raw_transcripts/`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/raw_transcripts) (total `8.46 MB`). These files are 2026-11-11 compact summary snapshots (`transcript.jsonl`, containing `truncated_fields` for long tool outputs); un-truncated full session logs reside in each session brain's `transcript_full.jsonl`.

---

## 2. Chronological Chronicle of the Entire Experiment

### Phase 1: Genesis & Book Reading (Session `fe34d401...`)
1. **The Starting Point**:
   - The user provided the core references:
     - Brendan Gregg's *BPF Performance Tools* (`references/BPF-성능-분석-도구.pdf`).
     - Rocky Linux 9.8 Kernel Source Tree (`references/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/`).
     - Official eBPF Docs (`references/ebpf-docs-master/docs/`).
2. **Project Raison D'Être**:
   - The user clarified the philosophical core: *"입출력에 대해서만 한정지을 필요는 없어... 연산장치에 들어가기 직전까지 모두 가시성을 확보해야해."*
   - This established the 7-layer architecture: Wire (L2 XDP) -> IP (L3) -> TCP (L4) -> Syscall (L5) -> Sched Runqueue (L6) -> Application Uprobe/ALU (L7).
   - Formulated the original master specification: `PROMPT_SPEC.md`.

---

### Phase 2: Implementation & The AI "Happy-Path / Mock" Pitfall (Terminal `ebpf` - `146f4985...`)
1. **Initial Coding**:
   - Developed `tracer_kernel.c` (2,500+ lines of eBPF C code).
   - Implemented `mock_server.cpp`, `tracer_daemon.c`, `kray_proto_dissector.py`, and `tracer_agent.py`.
   - Formulated the 100 scenario catalogs (`kray/catalog_100.py`).
2. **The Superficial AI Shortcut Trap**:
   - Because eBPF testing without physical root traffic can be difficult, the session introduced simulated test harnesses.
   - In doing so, subtle architectural short-cuts and causal bugs emerged:
     - **Time-Travel Inversion**: In `kernel_sim_harness.c`, `kretprobe__tcp_sendmsg` was called before `net_dev_xmit`, then time was wound back with `sim_advance_ns(-14000)`.
     - **Protocol Dissector Collision**: `detect_protocol()` in `kray_proto_dissector.py` evaluated the first byte of `HTTP/1.1 200 OK` (`'H' = 0x48`) as MQTT `PUBLISH` (`0x40`).
     - **Hardcoded Exit Codes**: `test_live_packets.py` had a stray `return 1` at the end of the script.
     - **State Transition Event Bloat**: `daemon/daemon_formatter.h` bypassed `s_emitted_event_count++` on TCP state transitions but still called `printf`, causing bounded tests (`max_events=3`) to output 7 lines and fail.

---

### Phase 3: The Independent Audit Intervention (Session `acb4a18e...`)
1. **Parallel 40-Area Codebase Audit**:
   - The user tasked this session: *"플래시 하이 모델이니까 40마리불러서 검증해"*.
   - Exhaustively dissected the code, identifying discrepancies between the simulation harness and kernel reality.
2. **Empirical Ground-Truth Verification on `ebpf-vm`**:
   - Executed live kernel tracing on Rocky Linux 9.8 (`ssh -q ebpf-vm`).
   - Triggered a live HTTP request (`curl http://127.0.0.1:8080/api/orders`).
   - **Captured 25 Real Kernel Events**:
     - 5 events for TCP 3-Way Handshake (`CLOSE` -> `SYN_SENT` -> `ESTABLISHED`, `LISTEN` -> `SYN_RECV` -> `ESTABLISHED`).
     - 13 events for L7 Request/Response Transaction (`req_id: 0x0000c0b072549ff0`).
     - 7 events for TCP 4-Way Teardown (`ESTABLISHED` -> `FIN_WAIT_1` -> `FIN_WAIT_2` -> `CLOSE` via `tcp_time_wait` / `LAST_ACK` -> `CLOSE`).
3. **The Systems Architecture Guidance ("원샷 종결 지침")**:
   - Clarified the physical kernel call graph: `net_dev_xmit` occurs *synchronously inside* `tcp_sendmsg`, strictly before `kretprobe` returns.
   - Separated Connection Lifecycle from Transaction Lifecycle.
   - Authored the 5 core specification pillars in `references/`.

---

### Phase 4 (2026-11-11): Harness/Formatter Resolution & 68-Test CLI Unittest Pass
1. **Terminal `ebpf` Refactoring**:
   - Removed the time-machine from `kernel_sim_harness.c`.
   - Serialized raw `layer_type` and `call_depth` in `daemon/daemon_formatter.h`.
   - Fixed the ASCII protocol parser in `kray_proto_dissector.py`.
   - Corrected counter increments for all printed events.
2. **Phase 4 Verification Snapshot**:
   - **`python3 -m unittest discover -s . -p "test_*.py"`**: **68 CLI unittest methods** (`test_cli_standards.py`: 9 + `test_all_command_scenarios.py`: 59 covering 111 CLI scenarios) — OK (0 Failures).
   - **`./krayctl run-all`**: 7 master test suites (304 executed checks / 356 logical scenarios) PASS.
   - **`python3 test_verification_suite.py --full-suite`**: 24/24 deep verification tests PASS.

---

### Phase 5 ~ Phase 9 (2026-11-12 ~ 2026-12-10): Zero-Trust Real-Kernel Red-Team Audit, 4-Tier Test Pyramid & Final Closure
1. **Phase 5 (2026-11-12) — Zero-Trust Forensic Audit & Single Source of Truth**:
   - Independent real-kernel execution on Rocky Linux 9.8 (`ebpf-vm`) uncovered 3-way BPF build split-brain, `--mode live` `ZeroDivisionError` & symbol misattribution, 5 kernel eBPF telemetry bugs, and 11 live scenario failures masked by fallback banners.
   - Unified `progs/*.bpf.c` + `progs/kray_common.h` (6 modules, 54 BPF programs, 48 statically attached kernel hooks + 4 dynamic + 2 fallback skips, 18 BPF maps, `HANDOFF_RING_SIZE = 64`) as the sole Single Source of Truth (`tracer_kernel.c` reduced to a 34-line wrapper) with `-Wall -Werror` 0 warnings.
2. **Phase 6 ~ Phase 7 — Real-Kernel Red-Team Rounds 1~3 (`P1~P8` / `S1~S3`)**:
   - Resolved ARM64 C++ `try/catch` `uretprobe` `SIGABRT` & stripped binary `.eh_frame` FDE bounds + return-instruction uprobe instrumentation (`P1`/`S1`), multi-`send()` streaming TX accumulation via `sock_req_map` (`P2`), 64-slot lock-free handoff ring + delayed `handoff_unconfirmed` confirmation for 20-thread mutex/condvar bursts (`P3`/`S3`), 4-way Netfilter `kfree_skb` drop attribution across IPv4/IPv6 TCP/UDP (`P4`), standalone UDP `--mode live` & drop separation (`P5`), per-UID REST/MCP work-dir isolation (`P6`), `SOCK_ROLE_CLIENT`/`SERVER` outbound DB isolation (`P7`), and 20-deep recursion 16-slot shadow stack bounds (`S2`).
3. **Phase 8 — 4-Tier Test Pyramid (`D · A · B · C`)**:
   - Executed `D` (`BPF_PROG_TEST_RUN` 7/7 deterministic + 10,000-packet fuzzing at 217 ns/pkt), `A` (`ip netns` + `veth` MTU 1500 + `tc netem` loss/delay real retransmissions), `B` (unmodified OpenSSL 3.5 TLS 1.3 `1,124/1,124` symmetric Uprobes & CPython 3.9 E2E), and `C` (6-round `ABABAB` observation overhead, 30k/s rate-limiter survival, 0B-error external Oracle check).
4. **Phase 9 (2026-12-09 `step 5097` ~ 2026-12-10) — Userspace Final Closure & All-Green PASS**:
   - Closed the final 3 `tracer_agent.py` defects: stripped target module disassembly (`Gate 1`), macOS cold `POST /api/v1/traces` `< 500ms` SLA (`10/10`, max `75.04ms`, `Gate 2`), and macOS → `ebpf-vm` SSH multiplexing + `bpf_program__set_autoload(false)` custom binary remote tracing (`3/3 rc=0`, `Gate 3`).
   - Full report and empirical tables: [`04_zero_trust_redteam_and_test_pyramid_report.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/04_zero_trust_redteam_and_test_pyramid_report.md).

---

## 3. Detailed File Provenance (어느 파일에 무엇을 가져왔는가)

| Target Destination File | Source Location | Content Extracted |
| :--- | :--- | :--- |
| [`raw_transcripts/session_genesis_fe34d401.jsonl`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/raw_transcripts/session_genesis_fe34d401.jsonl) | `~/.gemini/antigravity-cli/brain/fe34d401.../transcript.jsonl` | 2026-11-11 compact transcript snapshot (`transcript.jsonl`, `truncated_fields` included) of Genesis session (`438` lines, step `0..437`, `854KB`; full log in `transcript_full.jsonl`). |
| [`raw_transcripts/session_ebpf_terminal_146f4985.jsonl`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/raw_transcripts/session_ebpf_terminal_146f4985.jsonl) | `~/.gemini/antigravity-cli/brain/146f4985.../transcript.jsonl` | 2026-11-11 compact transcript snapshot (`transcript.jsonl`, `2,534` lines, `5.21MB`) of Terminal `ebpf` session (session subsequently reached `5,094+` lines / step `5097+` by Phase 9 on 2026-12-09; full log in `transcript_full.jsonl`). |
| [`raw_transcripts/session_audit_acb4a18e.jsonl`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/raw_transcripts/session_audit_acb4a18e.jsonl) | `~/.gemini/antigravity-cli/brain/acb4a18e.../transcript.jsonl` | 2026-11-11 compact transcript snapshot (`transcript.jsonl`, `1,117` lines, User 63 turns, `2.42MB`) of Independent Auditor session (subsequently reached `2,580+` lines by 2026-12-09; full log in `transcript_full.jsonl`). |
| [`01_genesis_book_reading_and_spec_design_log.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/01_genesis_book_reading_and_spec_design_log.md) | Extracted from `session_genesis_fe34d401.jsonl` (2026-11-11 snapshot) | All `57` extracted user/assistant turns (`26` User + `31` Assistant) regarding Brendan Gregg's book, kernel headers, and `PROMPT_SPEC.md`. |
| [`02_ebpf_implementation_and_debugging_history.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/02_ebpf_implementation_and_debugging_history.md) | Extracted from `session_ebpf_terminal_146f4985.jsonl` (2026-11-11 snapshot) | Historical Phase 1–4 snapshot: `43` user turns, tool invocations, error logs, and milestone responses across the first `2,534` steps in terminal `ebpf`. |
| [`03_audit_session_full_dialogue_transcript.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/03_audit_session_full_dialogue_transcript.md) | Extracted from `session_audit_acb4a18e.jsonl` (2026-11-11 snapshot) | Historical Phase 3–4 snapshot: `63` user turns and audit responses, empirical trace, and architecture critique (`1,117` lines). |
| [`04_zero_trust_redteam_and_test_pyramid_report.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/04_zero_trust_redteam_and_test_pyramid_report.md) | Independent Real-Kernel Audit & Phase 5–9 Verification | Complete Phase 5–9 Zero-Trust Red-Team (`Round 1~4`, `P1~P8c`/`S1~S3`), 4-Tier Test Pyramid (`D·A·B·C`), ABABAB overhead analysis, and final closure verification report. |
| [`00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md) | This File | Unified master narrative connecting Genesis, Implementation, Phase 3–4 Audits, and Phase 5–9 Final Real-Kernel Verification. |
| [`prompts/README.md`](prompts/README.md) | All 5 sessions (`transcript_full.jsonl` via [`export_prompts_archive.py`](../../scripts/export_prompts_archive.py)) | Complete un-truncated User Prompt (`282` turns) + Assistant Output (`734` outputs) archive across all 5 sessions (`2026-10-29` ~ `2026-12-13`), sanitized for public GitHub storage, with raw un-modified `JSONL` backups preserved locally under `.gitignore`'d `raw_transcripts/`. |
