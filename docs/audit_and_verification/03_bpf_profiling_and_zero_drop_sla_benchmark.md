# Linux Standard BPF Profiling & Open-Loop Zero-Drop SLA Benchmark Scorecard (`DRAFT-2`)

> **Measured Timestamp (UTC)**: `2026-12-23T08:12:38Z`  
> **Target Real Kernel**: `5.14.0-687.10.1.el9_8.0.1.aarch64` (`aarch64`, `4 vCPU`, `4.54 GiB RAM`, `bpf_jit_enable=1`)  
> **Toolchain**: `bpftool v7.5.0` (`using libbpf v1.5`), `clang version 21.1.8 {RESF 21.1.8-2.el9}`, `Python 3.9.25`  
> **Reproducible Harness**: [runner.py](../../kray/sla/runner.py) (`kray bench`) | **Raw JSON**: [bpf_sla_benchmark_report.json](../../docs/audit_and_verification/bpf_sla_benchmark_report.json) | **ADR**: [04_adr_track_c_always_on_roadmap_and_boundaries.md](../../docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md)

---

## 1. Executive SLA Verdict (실커널 판정 요약)

| SLA Dimension | Standard / Metric | Target / Gate | Measured Result (`ebpf-wire-to-code-tracer-v2-0-0-rocky9-8`) | Status |
| :--- | :--- | :---: | :--- | :---: |
| **BPF Runtime CPU (Rated SLA)** | `kernel.bpf_stats_enabled=1` (`53` progs @ `1000 RPS`) | `< 3.0%` | **`2.485%`** (4-core total) / `9.938%` (1-core equiv.) | PASS |
| **BPF Runtime CPU (Full 7L `mock_server`)** | `kernel.bpf_stats_enabled=1` (`53` progs @ `150.1 RPS`) | `< 3.0%` | **`0.511%`** (4-core total) / `2.044%` (1-core equiv.) | PASS |
| **Kernel Locked Memory (`bytes_memlock`)** | `bpftool -j map show` + `prog show` (`4 MiB` RingBuf) | `<< 256 MiB` | **`23.08 MiB`** (`25` maps `22.15 MiB` + `53` progs `0.93 MiB`; RingBuf `4.03 MiB`) | PASS |
| **Daemon Userspace Memory** | `/proc/<pid>/status` (`VmRSS` / `VmSize`) | Low footprint | **`12.83 MiB` RSS** (`13136 kB` RSS / `14792 kB` VmSize) | PASS |
| **`kretprobe` Pool Exhaustion (`nmissed`)** | `128` concurrent blocking `tcp_recvmsg` sockets | `nmissed == 0` | Before fix: **`54` missed** (`maxactive=10`); After [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h) (`r2048`): **`0` missed** (`entry==ret==256`) | PASS |
| **Open-Loop Zero-Drop RPS Ceiling** | `drop_cnt_map[0] == 0` (`4 MiB` RingBuf) | Empirical max | **`8000 RPS`** max zero-drop (Rated SLA tier: **`1000 RPS`**, ABABAB drops: **`0`**) | PASS |
| **ABABAB Tail Latency (`Δp99.9`)** | Open-Loop Coordinated Omission Corrected (`6` rounds) | Measured | Intended OFF `10.490 ms` ➔ ON `8.846 ms` (**`-1.644 ms`**, `-15.67%`); Service `p99.9` `+10.61%` | PASS |
| **IETF RFC 5481 PDV (`p99` / `p99.9`)** | `latency_i - min(latency)` (ABABAB median) | Measured | `p99`: `2.608` ➔ `3.122 ms` (`+0.514 ms`); `p99.9`: `10.389` ➔ `8.699 ms` | PASS |
| **Post-Run Kernel Hygiene** | `sysctl -n kernel.bpf_stats_enabled` & `kprobe_events` | `0` & empty | `kernel.bpf_stats_enabled = 0`, leftover `kprobe_events = 0` | PASS |

---

## 2. Pillar 1 — Linux Standard BPF Runtime, Memory & Verifier Profiling

- **Collector**: [`run_pillar1_bpf_profiling`](../../kray/sla/pillars.py) driving `mock_server --fast-storage {/compute?input=normal, Connection: close}` (`53` loaded, `34` active, `5.02s`, `750` requests, `ringbuf_drops = 0`).
- **Verifier & JIT Footprint**: `veristat_available=False`, **`99,514` total xlated BPF insns** (`796,112 B`), **`467,208 B` ARM64 JIT**, **`970,752 B` prog memlock**.

### 2.1 Per-Hook Runtime Cost — Full 7-Layer `mock_server` Workload (Sorted by `Δrun_time_ns`)

| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | CPU% (4-core) | `xlated` Insns | `jited` (B) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `tracepoint__sock__inet_sock_set_state` | `tracepoint` | `7,500` | `29,228,621` | **`3897.2`** | `0.1456%` | `2,890` | `13,600` |
| `trace_uprobe_ret_insn` | `kprobe` | `750` | `10,375,837` | **`13834.5`** | `0.0517%` | `3,357` | `15,520` |
| `tracepoint__sched__sched_switch` | `tracepoint` | `15,254` | `8,531,709` | **`559.3`** | `0.0425%` | `2,660` | `12,232` |
| `tracepoint__net__netif_receive_skb` | `tracepoint` | `7,546` | `6,264,647` | **`830.2`** | `0.0312%` | `3,619` | `16,904` |
| `kprobe__tcp_recvmsg` | `kprobe` | `2,250` | `5,767,799` | **`2563.5`** | `0.0287%` | `3,270` | `15,584` |
| `tracepoint__sched__sched_wakeup` | `tracepoint` | `7,934` | `4,953,877` | **`624.4`** | `0.0247%` | `20` | `200` |
| `kprobe__ip_output` | `kprobe` | `7,546` | `4,603,231` | **`610.0`** | `0.0229%` | `3,026` | `14,208` |
| `kprobe__tcp_v4_rcv` | `kprobe` | `7,546` | `3,727,819` | **`494.0`** | `0.0186%` | `3,464` | `16,152` |
| `xdp_ingress_filter` | `xdp` | `7,546` | `3,679,533` | **`487.6`** | `0.0183%` | `3,900` | `18,024` |
| `tracepoint__syscalls__sys_enter_write` | `tracepoint` | `22,108` | `3,139,747` | **`142.0`** | `0.0156%` | `22` | `232` |
| `kprobe__ip_rcv` | `kprobe` | `7,546` | `2,799,630` | **`371.0`** | `0.0139%` | `2,897` | `13,400` |
| `tracepoint__sched__sched_waking` | `tracepoint` | `6,113` | `2,325,196` | **`380.4`** | `0.0116%` | `301` | `1,768` |
| `kprobe____tcp_transmit_skb` | `kprobe` | `6,796` | `1,997,864` | **`294.0`** | `0.0099%` | `2,932` | `13,688` |
| `kprobe__tcp_sendmsg` | `kprobe` | `1,500` | `1,931,484` | **`1287.7`** | `0.0096%` | `3,155` | `14,792` |
| `tracepoint__syscalls__sys_enter_read` | `tracepoint` | `21,147` | `1,519,295` | **`71.8`** | `0.0076%` | `79` | `560` |
| `kretprobe__tcp_sendmsg` | `kprobe` | `1,500` | `1,420,064` | **`946.7`** | `0.0071%` | `3,202` | `14,776` |
| `tracepoint__net__net_dev_queue` | `tracepoint` | `7,546` | `1,369,461` | **`181.5`** | `0.0068%` | `2,594` | `11,912` |
| `tracepoint__syscalls__sys_exit_epoll_pwait` | `tracepoint` | `4,249` | `1,204,854` | **`283.6`** | `0.0060%` | `44` | `336` |
| `tracepoint__net__net_dev_xmit` | `tracepoint` | `7,546` | `1,156,897` | **`153.3`** | `0.0058%` | `2,641` | `12,184` |
| `kretprobe__skb_copy_datagram_iter` | `kprobe` | `2,694` | `1,071,770` | **`397.8`** | `0.0053%` | `3,494` | `16,264` |

### 2.2 Per-Hook Runtime Cost — High-RPS Rated SLA Workload (`1000 RPS`, `5.03s`, Top 15 Hooks)

| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | CPU% (4-core) | CPU% (1-core) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `tracepoint__net__netif_receive_skb` | `tracepoint` | `10,064` | `118,196,075` | **`11744.4`** | `0.5880%` | `2.3519%` |
| `kretprobe__skb_copy_datagram_iter` | `kprobe` | `10,444` | `58,832,494` | **`5633.1`** | `0.2927%` | `1.1707%` |
| `kprobe__tcp_sendmsg` | `kprobe` | `10,000` | `23,460,936` | **`2346.1`** | `0.1167%` | `0.4668%` |
| `kprobe__ip_output` | `kprobe` | `10,064` | `19,906,693` | **`1978.0`** | `0.0990%` | `0.3961%` |
| `tracepoint__sched__sched_wakeup` | `tracepoint` | `26,481` | `19,122,216` | **`722.1`** | `0.0951%` | `0.3805%` |
| `tracepoint__sched__sched_switch` | `tracepoint` | `52,884` | `16,397,472` | **`310.1`** | `0.0816%` | `0.3263%` |
| `kretprobe__tcp_sendmsg` | `kprobe` | `10,000` | `15,264,268` | **`1526.4`** | `0.0759%` | `0.3037%` |
| `trace_uprobe_entry` | `kprobe` | `5,000` | `13,524,937` | **`2705.0`** | `0.0673%` | `0.2691%` |
| `xdp_ingress_filter` | `xdp` | `10,064` | `13,076,434` | **`1299.3`** | `0.0651%` | `0.2602%` |
| `tracepoint__syscalls__sys_enter_write` | `tracepoint` | `76,154` | `12,422,706` | **`163.1`** | `0.0618%` | `0.2472%` |
| `kprobe____tcp_transmit_skb` | `kprobe` | `10,056` | `11,317,612` | **`1125.5`** | `0.0563%` | `0.2252%` |
| `trace_uprobe_ret_insn` | `kprobe` | `5,000` | `11,181,575` | **`2236.3`** | `0.0556%` | `0.2225%` |
| `kprobe__tcp_v4_rcv` | `kprobe` | `10,064` | `10,852,443` | **`1078.3`** | `0.0540%` | `0.2159%` |
| `kprobe__tcp_recvmsg` | `kprobe` | `10,008` | `10,107,395` | **`1009.9`** | `0.0503%` | `0.2011%` |
| `tracepoint__sched__sched_waking` | `tracepoint` | `21,446` | `9,363,937` | **`436.6`** | `0.0466%` | `0.1863%` |

### 2.3 Kernel BPF Map Locked Memory Breakdown (`bpftool -j map show`, `DRAFT-1` `4 MiB` RingBuf)

[`BPF_RINGBUF_OUTPUT`](../../progs/kray_common.h) configured at `4 MiB` (scaled down under [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c); total `25` maps = **`22.15 MiB`**).

| Kernel Map Name (`15`-char truncated) | Type | `max_entries` | `bytes_memlock` (B) | `bytes_memlock` (MiB) |
| :--- | :--- | ---: | ---: | ---: |
| `__bpf_map_activ` | `lru_hash` | `8,192` | `7,275,520` | `6.938` |
| `__bpf_rb_events` | `ringbuf` | `4,194,304` | `4,223,256` | `4.028` |
| `__bpf_map_pendi` | `lru_hash` | `1,024` | `3,228,672` | `3.079` |
| `__bpf_map_req_e` | `lru_hash` | `8,192` | `1,377,280` | `1.313` |
| `__bpf_map_ingre` | `lru_hash` | `8,192` | `1,311,744` | `1.251` |
| `__bpf_map_egres` | `lru_hash` | `8,192` | `1,311,744` | `1.251` |
| `__bpf_map_sock_` | `lru_hash` | `8,192` | `918,528` | `0.876` |
| `__bpf_map_skb_e` | `lru_hash` | `8,192` | `721,920` | `0.688` |
| `__bpf_map_flow_` | `lru_hash` | `8,192` | `721,920` | `0.688` |
| `__bpf_map_req_m` | `lru_hash` | `8,192` | `656,384` | `0.626` |
| `__bpf_map_sock_` | `lru_hash` | `8,192` | `656,384` | `0.626` |
| `__bpf_map_infli` | `lru_hash` | `4,096` | `427,008` | `0.407` |
| `__bpf_map_ipv6_` | `lru_hash` | `4,096` | `361,472` | `0.345` |
| `__bpf_map_zero_` | `percpu_array` | `1` | `12,592` | `0.012` |
| `tracer_.kconfig` | `array` | `1` | `8,192` | `0.008` |
| `__bpf_map_layer` | `percpu_array` | `7` | `8,160` | `0.008` |
| `__bpf_map_zero_` | `percpu_array` | `1` | `3,536` | `0.003` |
| `__bpf_map_alway` | `percpu_array` | `1` | `1,328` | `0.001` |
| `__bpf_map_zero_` | `percpu_array` | `1` | `656` | `0.001` |
| `__bpf_map_alway` | `percpu_array` | `1` | `400` | `0.000` |
| `__bpf_map_kprob` | `percpu_array` | `1` | `304` | `0.000` |
| `__bpf_map_runti` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_uprob` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_alway` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_drop_` | `array` | `1` | `272` | `0.000` |

---

## 3. Pillar 2 — High-Concurrency Blocking Socket `kretprobe` Instance Pool (`nmissed`) Audit

- **Collector**: [`run_pillar2_kretprobe_nmissed_audit`](../../kray/sla/pillars.py) — pre-fix `64` sockets missed **`54` returns** (`maxactive=10`).
- **Remediation**: [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h) invoked from [`tracer_daemon.c`](../../daemon/tracer_daemon.c) registers tracefs `kprobe_events` with explicit `r2048:`.

### 3.1 Post-Fix Empirical Verification (`kprobe_profile` + `bpftool` Entry/Return Parity)

| Concurrent Blocking Sockets | Configured `maxactive` | `kprobe_profile` `Δnmissed` (All 7 Probes) | `tcp_recvmsg` Entry / Return (`bpftool`) | `tcp_sendmsg` Entry / Return (`bpftool`) | Post-Exit `kprobe_events` Leftovers |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **`64`** (`64/64` OK) | `r2048` | **`0`** | `128` / `128` (diff `0`) | `128` / `128` (diff `0`) | `0` |
| **`128`** (`128/128` OK) | `r2048` | **`0`** | `256` / `256` (diff `0`) | `256` / `256` (diff `0`) | `0` |

---

## 4. Pillar 3 — Open-Loop (Coordinated Omission Corrected) Zero-Drop RPS & ABABAB `Δp99.9`

- **Methodology ([`run_pillar3_openloop_sla`](../../kray/sla/pillars.py))**: Open-loop C pacer against [`drop_cnt_map`](../../progs/kray_common.h).

### 4.1 Stepped Open-Loop Zero-Drop RPS Sweep (`4 MiB` RingBuf, All 53 BPF Hooks Attached)

| Target RPS | Achieved RPS | `p50` (ms) | `p99` (ms) | `p99.9` (ms) | RFC 5481 PDV `p99` (ms) | BPF CPU% (4-core) | BPF CPU% (1-core) | `drop_cnt_map` | RSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `500` | `500.2` | `0.704` | `2.273` | `7.441` | `2.092` | `1.394%` | `5.574%` | **`0`** | `12.76` |
| `1,000` | `1,000.1` | `0.510` | `2.797` | `6.656` | `2.622` | `2.471%` | `9.886%` | **`0`** | `12.77` |
| `1,500` | `1,500.1` | `0.418` | `7.924` | `18.046` | `7.845` | `3.601%` | `14.402%` | **`0`** | `12.81` |
| `2,000` | `1,999.8` | `0.385` | `22.197` | `57.989` | `22.149` | `4.027%` | `16.110%` | **`0`** | `12.76` |
| `3,000` | `3,000.1` | `0.283` | `1.690` | `7.818` | `1.634` | `4.342%` | `17.368%` | **`0`** | `12.92` |
| `4,000` | `3,999.9` | `0.233` | `3.869` | `12.131` | `3.809` | `4.492%` | `17.969%` | **`0`** | `12.79` |
| `6,000` | `5,999.7` | `0.236` | `15.775` | `24.492` | `15.748` | `6.431%` | `25.725%` | **`0`** | `12.92` |
| `8,000` | `7,999.9` | `0.169` | `0.230` | `0.326` | `0.150` | `5.003%` | `20.012%` | **`0`** | `12.76` |

- **Maximum Zero-Drop RPS**: **`8,000 RPS`** (`drop_cnt_map == 0`, `errors == 0`, `dropped_samples == 0`).  
- **Rated SLA Tier Selected for ABABAB**: **`1,000 RPS`**.

### 4.2 6-Round Interleaved `ABABAB` Comparison at `1,000 RPS` (`OFF, ON, OFF, ON, OFF, ON`, Warmup Discarded)

| Metric (Open-Loop Coordinated Omission Corrected) | `OFF` Median (3 rounds) | `ON` Median (3 rounds) | `Δ` Absolute (ms) | `Δ` Relative (%) |
| :--- | ---: | ---: | ---: | ---: |
| Intended Latency `p50` | `0.543` | `0.526` | **`-0.017`** | `-3.11%` |
| Intended Latency `p95` | `1.384` | `1.468` | **`+0.084`** | `+6.05%` |
| Intended Latency `p99` | `2.708` | `3.269` | **`+0.560`** | `+20.69%` |
| Intended Latency `p99.9` | `10.490` | `8.846` | **`-1.644`** | `-15.67%` |
| Service Latency `p50` | `0.115` | `0.218` | **`+0.104`** | `+90.57%` |
| Service Latency `p99` | `1.021` | `1.620` | **`+0.599`** | `+58.67%` |
| Service Latency `p99.9` | `4.311` | `4.768` | **`+0.458`** | `+10.61%` |
| IETF RFC 5481 PDV `p50` (`lat - min`) | `0.443` | `0.380` | **`-0.063`** | `-14.14%` |
| IETF RFC 5481 PDV `p99` (`lat - min`) | `2.608` | `3.122` | **`+0.514`** | `+19.73%` |
| IETF RFC 5481 PDV `p99.9` (`lat - min`) | `10.389` | `8.699` | **`-1.690`** | `-16.27%` |
| IETF RFC 3393 / RFC 5481 IPDV Mean (`|lat_i - lat_{i-1}|`) | `0.363` | `0.328` | **`-0.035`** | `-9.71%` |
| IETF RFC 3393 / RFC 5481 IPDV `p99` (`|lat_i - lat_{i-1}|`) | `1.692` | `1.761` | **`+0.069`** | `+4.08%` |

#### Per-Round Raw `ABABAB` Telemetry

| Round | Mode | Requests | Achieved RPS | `p50` (ms) | `p99` (ms) | `p99.9` (ms) | RFC 5481 PDV `p99` (ms) | RFC 3393 IPDV `p99` (ms) | BPF CPU% (4-core) | RingBuf Drops |
| :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `R1` | **`OFF`** | `5,000` | `1,000.0` | `0.634` | `7.803` | `18.061` | `7.754` | `2.878` | `0.000%` | `0` |
| `R2` | **`ON`** | `5,000` | `1,000.1` | `0.551` | `3.269` | `8.846` | `3.122` | `1.761` | `2.676%` | `0` |
| `R3` | **`OFF`** | `5,000` | `1,000.1` | `0.543` | `2.708` | `10.490` | `2.608` | `1.692` | `0.000%` | `0` |
| `R4` | **`ON`** | `5,000` | `1,000.1` | `0.526` | `5.848` | `13.610` | `5.702` | `2.018` | `2.746%` | `0` |
| `R5` | **`OFF`** | `5,000` | `1,000.1` | `0.501` | `1.714` | `5.017` | `1.564` | `1.232` | `0.000%` | `0` |
| `R6` | **`ON`** | `5,000` | `1,000.0` | `0.443` | `1.423` | `2.826` | `1.240` | `0.980` | `2.032%` | `0` |

---

## 5. Reproducibility, Cleanup Guarantee & Scope Boundaries

1. **Reproduce on `ebpf-wire-to-code-tracer-v2-0-0-rocky9-8` from macOS host**: `kray bench --remote`
2. **Kernel Hygiene Proof**: Pre-run `kernel.bpf_stats_enabled = 0` ➔ restored post-run **`0`**.
3. **Explicit Limits**: Measurements are captured on a 4-vCPU ARM64 host (`5.14.0-687.10.1.el9_8.0.1.aarch64`, loopback `XDP_FLAGS_SKB_MODE`).
