# Linux Standard BPF Profiling & Open-Loop Zero-Drop SLA Benchmark Scorecard (`DRAFT-2`)

> **Measured Timestamp (UTC)**: `2026-12-29T07:30:56Z`  
> **Target Real Kernel**: `5.14.0-687.10.1.el9_8.0.1.aarch64` (`aarch64`, `4 vCPU`, `4.54 GiB RAM`, `bpf_jit_enable=1`)  
> **Toolchain**: `bpftool v7.5.0` (`using libbpf v1.5`), `clang version 21.1.8 {RESF 21.1.8-2.el9}`, `Python 3.9.25`  
> **Reproducible Harness**: [runner.py](../../kray/sla/runner.py) (`kray bench`) | **Raw JSON**: [bpf_sla_benchmark_report.json](../../docs/audit_and_verification/bpf_sla_benchmark_report.json) | **ADR**: [04_adr_track_c_always_on_roadmap_and_boundaries.md](../../docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md)

---

## 1. Executive SLA Verdict (실커널 판정 요약)

| SLA Dimension | Standard / Metric | Target / Gate | Measured Result (`ebpf-wire-to-code-tracer-v2-0-0-rocky9-8`) | Status |
| :--- | :--- | :---: | :--- | :---: |
| **BPF Runtime CPU (Rated SLA)** | `kernel.bpf_stats_enabled=1` (`53` progs @ `500 RPS`) | `< 3.0%` | **`1.435%`** (4-core total) / `5.742%` (1-core equiv.) | PASS |
| **BPF Runtime CPU (Full 7L `mock_server`)** | `kernel.bpf_stats_enabled=1` (`53` progs @ `149.2 RPS`) | `< 3.0%` | **`1.288%`** (4-core total) / `5.154%` (1-core equiv.) | PASS |
| **Kernel Locked Memory (`bytes_memlock`)** | `bpftool -j map show` + `prog show` (`4 MiB` RingBuf) | `<< 256 MiB` | **`25.99 MiB`** (`29` maps `25.40 MiB` + `53` progs `0.58 MiB`; RingBuf `4.03 MiB`) | PASS |
| **Daemon Userspace Memory** | `/proc/<pid>/status` (`VmRSS` / `VmSize`) | Low footprint | **`15.18 MiB` RSS** (`15544 kB` RSS / `17172 kB` VmSize) | PASS |
| **`kretprobe` Pool Exhaustion (`nmissed`)** | `128` concurrent blocking `tcp_recvmsg` sockets | `nmissed == 0` | Before fix: **`54` missed** (`maxactive=10`); After [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.c) (`r2048`): **`0` missed** (`entry==ret==256`) | PASS |
| **Open-Loop Zero-Drop RPS Ceiling** | `drop_cnt_map[0] == 0` (`4 MiB` RingBuf) | Empirical max | **`8000 RPS`** max zero-drop (Rated SLA tier: **`500 RPS`**, ABABAB drops: **`0`**) | PASS |
| **ABABAB Tail Latency (`Δp99.9`)** | Open-Loop Coordinated Omission Corrected (`6` rounds) | Measured | Intended OFF `22.041 ms` ➔ ON `22.223 ms` (**`+0.183 ms`**, `+0.83%`); Service `p99.9` `-22.01%` | PASS |
| **IETF RFC 5481 PDV (`p99` / `p99.9`)** | `latency_i - min(latency)` (ABABAB median) | Measured | `p99`: `6.094` ➔ `6.514 ms` (`+0.420 ms`); `p99.9`: `21.904` ➔ `22.101 ms` | PASS |
| **Post-Run Kernel Hygiene** | `sysctl -n kernel.bpf_stats_enabled` & `kprobe_events` | `0` & empty | `kernel.bpf_stats_enabled = 0`, leftover `kprobe_events = 0` | PASS |

---

## 2. Pillar 1 — Linux Standard BPF Runtime, Memory & Verifier Profiling

- **Collector**: [`run_pillar1_bpf_profiling`](../../kray/sla/pillars.py) driving `mock_server --fast-storage {/compute?input=normal, Connection: close}` (`53` loaded, `34` active, `5.09s`, `750` requests, `ringbuf_drops = 0`).
- **Verifier & JIT Footprint**: `veristat_available=False`, **`57,022` total xlated BPF insns** (`456,176 B`), **`300,824 B` ARM64 JIT**, **`610,304 B` prog memlock**.

### 2.1 Per-Hook Runtime Cost — Full 7-Layer `mock_server` Workload (Sorted by `Δrun_time_ns`)

| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | CPU% (4-core) | `xlated` Insns | `jited` (B) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `tracepoint__sock__inet_sock_set_state` | `tracepoint` | `7,500` | `88,682,215` | **`11824.3`** | `0.4360%` | `1,406` | `7,608` |
| `tracepoint__net__net_dev_xmit` | `tracepoint` | `7,717` | `20,248,779` | **`2623.9`** | `0.0995%` | `1,048` | `5,640` |
| `tracepoint__sched__sched_switch` | `tracepoint` | `14,341` | `12,191,220` | **`850.1`** | `0.0599%` | `1,079` | `5,760` |
| `xdp_ingress_filter` | `xdp` | `7,717` | `11,954,499` | **`1549.1`** | `0.0588%` | `3,687` | `17,416` |
| `kprobe__tcp_v4_rcv` | `kprobe` | `7,717` | `11,915,434` | **`1544.0`** | `0.0586%` | `1,623` | `8,464` |
| `kprobe____tcp_transmit_skb` | `kprobe` | `6,967` | `9,380,701` | **`1346.5`** | `0.0461%` | `1,339` | `7,168` |
| `tracepoint__sched__sched_wakeup` | `tracepoint` | `7,329` | `9,350,099` | **`1275.8`** | `0.0460%` | `20` | `200` |
| `tracepoint__sched__sched_waking` | `tracepoint` | `4,227` | `9,264,460` | **`2191.7`** | `0.0455%` | `302` | `1,776` |
| `kprobe__tcp_recvmsg` | `kprobe` | `2,250` | `9,250,460` | **`4111.3`** | `0.0455%` | `2,337` | `12,584` |
| `tracepoint__net__netif_receive_skb` | `tracepoint` | `7,719` | `9,243,019` | **`1197.4`** | `0.0454%` | `2,404` | `12,248` |
| `kprobe__ip_output` | `kprobe` | `7,717` | `9,026,703` | **`1169.7`** | `0.0444%` | `1,773` | `9,336` |
| `kprobe__tcp_sendmsg` | `kprobe` | `1,500` | `8,678,753` | **`5785.8`** | `0.0427%` | `2,102` | `10,976` |
| `kprobe__ip_rcv` | `kprobe` | `7,717` | `8,632,009` | **`1118.6`** | `0.0424%` | `1,366` | `7,144` |
| `tracepoint__net__net_dev_queue` | `tracepoint` | `7,717` | `6,671,697` | **`864.5`** | `0.0328%` | `1,004` | `5,384` |
| `tracepoint__syscalls__sys_exit_futex` | `tracepoint` | `2,601` | `6,383,108` | **`2454.1`** | `0.0314%` | `387` | `2,208` |
| `kretprobe__tcp_sendmsg` | `kprobe` | `1,500` | `3,608,661` | **`2405.8`** | `0.0177%` | `1,491` | `8,008` |
| `tracepoint__syscalls__sys_enter_futex` | `tracepoint` | `2,602` | `3,459,247` | **`1329.5`** | `0.0170%` | `272` | `1,704` |
| `trace_uprobe_entry` | `kprobe` | `750` | `2,746,421` | **`3661.9`** | `0.0135%` | `1,428` | `7,600` |
| `tracepoint__syscalls__sys_enter_read` | `tracepoint` | `21,227` | `2,736,446` | **`128.9`** | `0.0135%` | `81` | `568` |
| `kretprobe__skb_copy_datagram_iter` | `kprobe` | `2,695` | `2,580,685` | **`957.6`** | `0.0127%` | `2,127` | `11,384` |

### 2.2 Per-Hook Runtime Cost — High-RPS Rated SLA Workload (`500 RPS`, `5.03s`, Top 15 Hooks)

| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | CPU% (4-core) | CPU% (1-core) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `tracepoint__net__net_dev_xmit` | `tracepoint` | `5,066` | `55,511,474` | **`10957.6`** | `0.2758%` | `1.1033%` |
| `kretprobe__skb_copy_datagram_iter` | `kprobe` | `5,445` | `22,720,648` | **`4172.8`** | `0.1129%` | `0.4516%` |
| `tracepoint__net__netif_receive_skb` | `tracepoint` | `5,066` | `19,278,762` | **`3805.5`** | `0.0958%` | `0.3832%` |
| `kprobe__tcp_recvmsg` | `kprobe` | `5,009` | `16,673,305` | **`3328.7`** | `0.0828%` | `0.3314%` |
| `kprobe__tcp_sendmsg` | `kprobe` | `5,001` | `12,362,216` | **`2471.9`** | `0.0614%` | `0.2457%` |
| `kprobe__ip_output` | `kprobe` | `5,066` | `10,215,170` | **`2016.4`** | `0.0508%` | `0.2030%` |
| `tracepoint__sched__sched_wakeup` | `tracepoint` | `10,958` | `8,973,115` | **`818.9`** | `0.0446%` | `0.1783%` |
| `xdp_ingress_filter` | `xdp` | `5,064` | `8,933,461` | **`1764.1`** | `0.0444%` | `0.1776%` |
| `kretprobe__tcp_sendmsg` | `kprobe` | `5,001` | `8,424,530` | **`1684.6`** | `0.0419%` | `0.1674%` |
| `tracepoint__sched__sched_waking` | `tracepoint` | `8,587` | `7,223,643` | **`841.2`** | `0.0359%` | `0.1436%` |
| `kprobe__tcp_v4_rcv` | `kprobe` | `5,066` | `6,908,377` | **`1363.7`** | `0.0343%` | `0.1373%` |
| `tracepoint__sched__sched_switch` | `tracepoint` | `21,744` | `5,993,847` | **`275.7`** | `0.0298%` | `0.1191%` |
| `kprobe____tcp_transmit_skb` | `kprobe` | `5,058` | `4,772,249` | **`943.5`** | `0.0237%` | `0.0949%` |
| `kprobe__ip_rcv` | `kprobe` | `5,064` | `4,451,771` | **`879.1`** | `0.0221%` | `0.0885%` |
| `trace_uprobe_entry` | `kprobe` | `2,500` | `4,191,443` | **`1676.6`** | `0.0208%` | `0.0833%` |

### 2.3 Kernel BPF Map Locked Memory Breakdown (`bpftool -j map show`, `DRAFT-1` `4 MiB` RingBuf)

[`BPF_RINGBUF_OUTPUT`](../../progs/kray_common.h) configured at `4 MiB` (scaled down under [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c); total `29` maps = **`25.40 MiB`**).

| Kernel Map Name (`15`-char truncated) | Type | `max_entries` | `bytes_memlock` (B) | `bytes_memlock` (MiB) |
| :--- | :--- | ---: | ---: | ---: |
| `__bpf_map_activ` | `lru_hash` | `8,192` | `7,341,056` | `7.001` |
| `__bpf_rb_events` | `ringbuf` | `4,194,304` | `4,223,256` | `4.028` |
| `__bpf_map_pendi` | `lru_hash` | `1,024` | `3,228,672` | `3.079` |
| `__bpf_map_req_e` | `lru_hash` | `8,192` | `1,377,280` | `1.313` |
| `__bpf_map_ingre` | `lru_hash` | `8,192` | `1,311,744` | `1.251` |
| `__bpf_map_egres` | `lru_hash` | `8,192` | `1,311,744` | `1.251` |
| `__bpf_rb_pkt_ev` | `ringbuf` | `1,048,576` | `1,065,240` | `1.016` |
| `__bpf_map_sock_` | `lru_hash` | `8,192` | `918,528` | `0.876` |
| `__bpf_map_tid_i` | `lru_hash` | `8,192` | `852,992` | `0.813` |
| `__bpf_map_req_a` | `lru_hash` | `8,192` | `852,992` | `0.813` |
| `__bpf_map_skb_e` | `lru_hash` | `8,192` | `721,920` | `0.688` |
| `__bpf_map_flow_` | `lru_hash` | `8,192` | `721,920` | `0.688` |
| `__bpf_map_req_m` | `lru_hash` | `8,192` | `656,384` | `0.626` |
| `__bpf_map_sock_` | `lru_hash` | `8,192` | `656,384` | `0.626` |
| `__bpf_map_user_` | `stack_trace` | `2,048` | `573,728` | `0.547` |
| `__bpf_map_infli` | `lru_hash` | `4,096` | `427,008` | `0.407` |
| `__bpf_map_ipv6_` | `lru_hash` | `4,096` | `361,472` | `0.345` |
| `__bpf_map_zero_` | `percpu_array` | `1` | `12,592` | `0.012` |
| `tracer_.kconfig` | `array` | `1` | `8,192` | `0.008` |
| `__bpf_map_layer` | `percpu_array` | `7` | `8,160` | `0.008` |
| `__bpf_map_zero_` | `percpu_array` | `1` | `3,568` | `0.003` |
| `__bpf_map_alway` | `percpu_array` | `1` | `1,328` | `0.001` |
| `__bpf_map_zero_` | `percpu_array` | `1` | `656` | `0.001` |
| `__bpf_map_alway` | `percpu_array` | `1` | `432` | `0.000` |
| `__bpf_map_kprob` | `percpu_array` | `1` | `304` | `0.000` |
| `__bpf_map_runti` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_uprob` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_alway` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_drop_` | `array` | `1` | `272` | `0.000` |

---

## 3. Pillar 2 — High-Concurrency Blocking Socket `kretprobe` Instance Pool (`nmissed`) Audit

- **Collector**: [`run_pillar2_kretprobe_nmissed_audit`](../../kray/sla/pillars.py) — pre-fix `64` sockets missed **`54` returns** (`maxactive=10`).
- **Remediation**: [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.c) invoked from [`tracer_daemon.c`](../../daemon/tracer_daemon.c) registers tracefs `kprobe_events` with explicit `r2048:`.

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
| `500` | `500.1` | `1.231` | `9.558` | `16.269` | `9.379` | `1.950%` | `7.800%` | **`0`** | `15.30` |
| `1,000` | `993.7` | `0.776` | `12.665` | `21.544` | `12.492` | `5.431%` | `21.722%` | **`0`** | `15.16` |
| `1,500` | `1,495.1` | `0.577` | `8.429` | `12.743` | `8.347` | `6.641%` | `26.562%` | **`0`** | `15.22` |
| `2,000` | `1,998.2` | `0.439` | `4.108` | `7.942` | `4.013` | `2.840%` | `11.360%` | **`0`** | `15.16` |
| `3,000` | `2,997.2` | `0.324` | `4.428` | `20.649` | `4.331` | `2.885%` | `11.538%` | **`0`** | `15.16` |
| `4,000` | `3,981.0` | `0.334` | `26.599` | `72.236` | `26.560` | `6.610%` | `26.440%` | **`0`** | `15.17` |
| `6,000` | `5,991.1` | `0.279` | `8.955` | `16.326` | `8.915` | `6.899%` | `27.597%` | **`0`** | `15.14` |
| `8,000` | `7,938.5` | `0.308` | `11.021` | `17.909` | `10.990` | `10.315%` | `41.258%` | **`0`** | `15.25` |

- **Maximum Zero-Drop RPS**: **`8,000 RPS`** (`drop_cnt_map == 0`, `errors == 0`, `dropped_samples == 0`).  
- **Rated SLA Tier Selected for ABABAB**: **`500 RPS`**.

### 4.2 6-Round Interleaved `ABABAB` Comparison at `500 RPS` (`OFF, ON, OFF, ON, OFF, ON`, Warmup Discarded)

| Metric (Open-Loop Coordinated Omission Corrected) | `OFF` Median (3 rounds) | `ON` Median (3 rounds) | `Δ` Absolute (ms) | `Δ` Relative (%) |
| :--- | ---: | ---: | ---: | ---: |
| Intended Latency `p50` | `1.251` | `1.075` | **`-0.175`** | `-14.03%` |
| Intended Latency `p95` | `3.127` | `2.914` | **`-0.213`** | `-6.80%` |
| Intended Latency `p99` | `6.209` | `6.637` | **`+0.428`** | `+6.90%` |
| Intended Latency `p99.9` | `22.041` | `22.223` | **`+0.183`** | `+0.83%` |
| Service Latency `p50` | `0.135` | `0.233` | **`+0.098`** | `+72.87%` |
| Service Latency `p95` | `0.623` | `0.723` | **`+0.100`** | `+16.11%` |
| Service Latency `p99` | `4.109` | `2.325` | **`-1.784`** | `-43.42%` |
| Service Latency `p99.9` | `8.728` | `6.806` | **`-1.921`** | `-22.01%` |
| IETF RFC 5481 PDV `p50` (`lat - min`) | `1.135` | `0.952` | **`-0.183`** | `-16.13%` |
| IETF RFC 5481 PDV `p99` (`lat - min`) | `6.094` | `6.514` | **`+0.420`** | `+6.90%` |
| IETF RFC 5481 PDV `p99.9` (`lat - min`) | `21.904` | `22.101` | **`+0.197`** | `+0.90%` |
| IETF RFC 3393 / RFC 5481 IPDV Mean (`|lat_i - lat_{i-1}|`) | `0.939` | `0.790` | **`-0.148`** | `-15.80%` |
| IETF RFC 3393 / RFC 5481 IPDV `p99` (`|lat_i - lat_{i-1}|`) | `4.912` | `4.008` | **`-0.904`** | `-18.40%` |

#### Per-Round Raw `ABABAB` Telemetry

| Round | Mode | Requests | Achieved RPS | `p50` (ms) | `p99` (ms) | `p99.9` (ms) | RFC 5481 PDV `p99` (ms) | RFC 3393 IPDV `p99` (ms) | BPF CPU% (4-core) | RingBuf Drops |
| :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `R1` | **`OFF`** | `2,500` | `496.8` | `1.254` | `6.064` | `22.041` | `5.927` | `4.520` | `0.000%` | `0` |
| `R2` | **`ON`** | `2,500` | `477.1` | `1.218` | `9.616` | `22.419` | `9.413` | `7.615` | `2.127%` | `0` |
| `R3` | **`OFF`** | `2,500` | `498.6` | `1.202` | `7.416` | `23.225` | `7.349` | `5.361` | `0.000%` | `0` |
| `R4` | **`ON`** | `2,500` | `500.0` | `0.933` | `4.031` | `6.481` | `3.885` | `2.785` | `1.057%` | `0` |
| `R5` | **`OFF`** | `2,500` | `497.8` | `1.251` | `6.209` | `13.500` | `6.094` | `4.912` | `0.000%` | `0` |
| `R6` | **`ON`** | `2,500` | `500.0` | `1.075` | `6.637` | `22.223` | `6.514` | `4.008` | `1.123%` | `0` |

---

## 5. Reproducibility, Cleanup Guarantee & Scope Boundaries

1. **Reproduce on `ebpf-wire-to-code-tracer-v2-0-0-rocky9-8` from macOS host**: `kray bench --remote`
2. **Kernel Hygiene Proof**: Pre-run `kernel.bpf_stats_enabled = 0` ➔ restored post-run **`0`**.
3. **Explicit Limits**: Measurements are captured on a 4-vCPU ARM64 host (`5.14.0-687.10.1.el9_8.0.1.aarch64`, loopback `XDP_FLAGS_SKB_MODE`).
