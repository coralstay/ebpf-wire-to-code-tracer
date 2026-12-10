# Verification History & Root-Cause Post-Mortems

> **Auditor**: Independent Systems Verification Auditor  
> **Target Codebase**: `ebpf-wire-to-code-tracer`  

---

## 1. Executive Summary of Audit Rounds

> **Scope Note (2026-11-06 Initial Harness & Formatter Verification — Phase 3–4)**: The `Round 1~4` rounds below document the initial 2026-11-06 simulation-harness causality and formatter counter audits (Phase 3–4), distinct from the later Phase 5–9 real-kernel Zero-Trust Red-Team `Round 1~4` and `D·A·B·C` Test Pyramid documented in [`04_zero_trust_redteam_and_test_pyramid_report.md`](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/experiment_archives/04_zero_trust_redteam_and_test_pyramid_report.md). In Round 4 below, `python3 -m unittest discover -s . -p "test_*.py"` (`68 tests`) covered the CLI/command wrapper `unittest` suites (`test_cli_standards.py`: 9 methods + `test_all_command_scenarios.py`: 59 methods covering 111 CLI scenarios).

| Round | Focus | Issues Identified | Resolution | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Round 1** | Baseline Harness vs Live eBPF | Synthetic numbers only in harness; live VM revealed 25 distinct kernel events. | Expanded harness to model full 3-phase lifecycle. | **PASS** |
| **Round 2** | Causality & Ordering | Harness emitted `kretprobe__tcp_sendmsg` before `net_dev_xmit`, inverting TX causality. | Moved `kretprobe` after `net_dev_xmit` to reflect real kernel stack. | **PASS** |
| **Round 3** | Formatter Counter Bug | `daemon_formatter.h` bypassed `s_emitted_event_count++` on TCP state transitions but printed them anyway, breaking `max_events` bounded verdicts (`STDOUT_LINES=7` vs `3`). | Fixed `s_emitted_event_count++` on all events; added layer/depth checks. | **PASS** |
| **Round 4** | CLI Unittest Regression | CLI/command wrapper test suite (`python3 -m unittest discover -s . -p "test_*.py"`). | Ran 68 CLI unittest methods (`9` in `test_cli_standards.py` + `59` in `test_all_command_scenarios.py`). | **100% PASS** (0 failures) |

---

## 2. Root-Cause Post-Mortem: `test_scen_108` Bounded Verdict Failure

### 2.1 Symptom
```text
AssertionError: 'STDOUT_LINES=3' not found in 'RC=0\nSTDOUT_LINES=7\n...'
```

### 2.2 Root Cause Analysis
In `daemon/daemon_formatter.h`:
```c
// Broken Logic:
if (is_tcp_state_transition) {
    // Skipped s_emitted_event_count++
} else {
    s_emitted_event_count++;
}
// But below, printf() was called for ALL events regardless:
printf("%s ...\n", line);
```
When `config.max_events = 3` was requested:
1. Four TCP state transition events were received and printed, but the counter remained `0`.
2. Three transaction events were received and printed, bringing counter to `3`.
3. The daemon finally exited, having printed **7 lines total**.

### 2.3 Permanent Resolution
Increment `s_emitted_event_count++` unconditionally whenever any line is emitted to stdout. Once `s_emitted_event_count == config.max_events`, exit immediately.
Result: `test_scen_108` and the entire 68-test suite now pass with zero errors.
