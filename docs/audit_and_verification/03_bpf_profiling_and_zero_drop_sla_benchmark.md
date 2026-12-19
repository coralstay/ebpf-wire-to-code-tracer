# Linux Standard BPF Profiling & Open-Loop Zero-Drop SLA Benchmark Scorecard (`DRAFT-2`)

> **Measured Timestamp (UTC)**: `2026-12-11T06:40:16Z`  
> **Target Real Kernel**: `5.14.0-687.10.1.el9_8.0.1.aarch64` (`aarch64`, `4 vCPU`, `4.54 GiB RAM`, `bpf_jit_enable=1`)  
> **Toolchain**: `bpftool v7.5.0` (`using libbpf v1.5`), `clang version 21.1.8 (RESF 21.1.8-2.el9)`, `Python 3.9.25`  
> **Reproducible Harness**: [runner.py](../../kray/sla/runner.py) | **Raw JSON**: [bpf_sla_benchmark_report.json](../../docs/audit_and_verification/bpf_sla_benchmark_report.json) | **ADR**: [04_adr_track_c_always_on_roadmap_and_boundaries.md](../../docs/specifications/04_adr_track_c_always_on_roadmap_and_boundaries.md)

---

## 1. Executive SLA Verdict (실커널 판정 요약)

| SLA Dimension | Standard / Metric | Target / Gate | Measured Result (`ebpf-wire-to-code-tracer`) | Status |
| :--- | :--- | :---: | :--- | :---: |
| **BPF Runtime CPU (Rated SLA)** | `kernel.bpf_stats_enabled=1` (`54` progs @ `1000 RPS`) | `< 3.0%` | **`2.209%`** (4-core total) / `8.835%` (1-core equiv.) | PASS |
| **BPF Runtime CPU (Full 7L `mock_server`)** | `kernel.bpf_stats_enabled=1` (`54` progs @ `150.1 RPS`) | `< 3.0%` | **`0.886%`** (4-core total) / `3.546%` (1-core equiv.) | PASS |
| **Kernel Locked Memory (`bytes_memlock`)** | `bpftool -j map show` + `prog show` (`4 MiB` RingBuf) | `<< 256 MiB` | **`21.21 MiB`** (`18` maps `20.82 MiB` + `54` progs `0.39 MiB`; RingBuf `4.03 MiB`) | PASS |
| **Daemon Userspace Memory** | `/proc/<pid>/status` (`VmRSS` / `VmSize`) | Low footprint | **`11.82 MiB` RSS** (`12108 kB` RSS / `13628 kB` VmSize) | PASS |
| **`kretprobe` Pool Exhaustion (`nmissed`)** | `64` & `128` concurrent blocking `tcp_recvmsg` sockets | `nmissed == 0` | Before fix (`@64`): **`54` missed** (`maxactive=10`); After [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159-L222) (`r2048`): **`0` missed** (`@64: 128/128`, `@128: entry==ret==256`) | PASS |
| **Open-Loop Zero-Drop RPS Ceiling** | `drop_cnt_map[0] == 0` (`4 MiB` default RingBuf) | Empirical max | **`8000 RPS`** max zero-drop (Rated SLA tier: **`1000 RPS`**, ABABAB drops: **`0`**) | PASS |
| **ABABAB Tail Latency (`Δp99.9`)** | Open-Loop Coordinated Omission Corrected (`6` rounds, `N=3 vs 3`) | Overhead measured | Intended `3.957 -> 6.856 ms` (`+73.25%`); Service `2.442 -> 5.000 ms` (**`+104.78%`**, `2x` overhead) | MEASURED (Overhead Warning) |
| **IETF RFC 5481 PDV (`p99` / `p99.9`)** | `latency_i - min(latency)` (ABABAB median) | Overhead measured | `p99`: `1.923` ➔ `2.489 ms` (`+0.566 ms`); `p99.9`: `3.835` ➔ `6.674 ms` (`+74.03%`) | MEASURED (Overhead Warning) |
| **Post-Run Kernel Hygiene** | `sysctl -n kernel.bpf_stats_enabled` & `kprobe_events` | `0` & empty | `kernel.bpf_stats_enabled = 0`, leftover `kprobe_events = 0` | PASS |

---

## 2. Pillar 1 — Linux Standard BPF Runtime, Memory & Verifier Profiling

- **Collector**: [`run_pillar1_bpf_profiling`](../../kray/sla/pillars.py#L131-L168) driving `mock_server --fast-storage (/compute?input=normal, Connection: close)` with full 7-layer attachment (`-i lo -b ./mock_server -s execute_storage_query`, `54` loaded BPF programs, `35` active during the `5.02s` window, `750` HTTP requests, `ringbuf_drops = 0`).
- **Verifier & JIT Footprint**: Rocky Linux 9.8 default repositories do not ship `veristat` (`veristat_available=False`); exact kernel Verifier post-rewrite instruction counts (`bytes_xlated / 8`) and ARM64 JIT machine-code sizes (`bytes_jited`) are extracted directly from `bpftool -j prog show` across all `54` live-verified programs: **`33,560` total xlated BPF insns** (`268,480 B`), **`179,984 B` ARM64 JIT**, **`413,696 B` prog memlock**.

### 2.1 Per-Hook Runtime Cost — Full 7-Layer `mock_server` Workload (Sorted by `Δrun_time_ns`)

| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | CPU% (4-core) | `xlated` Insns | `jited` (B) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `tracepoint__sock__inet_sock_set_state` | `tracepoint` | `7,500` | `50,731,961` | **`6764.3`** | `0.2525%` | `541` | `2,928` |
| `tracepoint__net__netif_receive_skb` | `tracepoint` | `8,000` | `13,623,125` | **`1702.9`** | `0.0678%` | `1,048` | `5,280` |
| `tracepoint__sched__sched_switch` | `tracepoint` | `18,450` | `12,981,846` | **`703.6`** | `0.0646%` | `296` | `1,488` |
| `trace_uprobe_ret_insn` | `kprobe` | `750` | `9,485,406` | **`12647.2`** | `0.0472%` | `635` | `3,088` |
| `kprobe__tcp_recvmsg` | `kprobe` | `2,250` | `9,158,940` | **`4070.6`** | `0.0456%` | `852` | `4,480` |
| `kprobe__ip_output` | `kprobe` | `8,000` | `7,155,441` | **`894.4`** | `0.0356%` | `688` | `3,584` |
| `kprobe__tcp_v4_rcv` | `kprobe` | `8,000` | `7,082,619` | **`885.3`** | `0.0353%` | `879` | `4,432` |
| `tracepoint__sched__sched_wakeup` | `tracepoint` | `9,368` | `6,618,197` | **`706.5`** | `0.0329%` | `20` | `200` |
| `kretprobe__tcp_sendmsg` | `kprobe` | `1,500` | `6,329,509` | **`4219.7`** | `0.0315%` | `1,609` | `9,080` |
| `tracepoint__sched__sched_waking` | `tracepoint` | `6,802` | `5,804,048` | **`853.3`** | `0.0289%` | `2,106` | `11,960` |
| `xdp_ingress_filter` | `xdp` | `8,000` | `5,768,220` | **`721.0`** | `0.0287%` | `1,210` | `5,888` |
| `kprobe__tcp_sendmsg` | `kprobe` | `1,500` | `5,593,844` | **`3729.2`** | `0.0278%` | `769` | `3,960` |
| `kprobe__ip_rcv` | `kprobe` | `8,000` | `3,899,676` | **`487.5`** | `0.0194%` | `566` | `2,808` |
| `kprobe____tcp_transmit_skb` | `kprobe` | `7,250` | `3,668,728` | **`506.0`** | `0.0183%` | `582` | `3,016` |
| `tracepoint__syscalls__sys_enter_write` | `tracepoint` | `24,576` | `3,576,619` | **`145.5`** | `0.0178%` | `20` | `216` |
| `tracepoint__skb__skb_copy_datagram_iovec` | `tracepoint` | `2,694` | `3,085,726` | **`1145.4`** | `0.0154%` | `27` | `256` |
| `tracepoint__syscalls__sys_enter_read` | `tracepoint` | `21,386` | `2,724,131` | **`127.4`** | `0.0136%` | `79` | `560` |
| `tracepoint__syscalls__sys_enter_futex` | `tracepoint` | `2,487` | `2,506,648` | **`1007.9`** | `0.0125%` | `241` | `1,464` |
| `tracepoint__skb__kfree_skb` | `tracepoint` | `1,250` | `2,303,372` | **`1842.7`** | `0.0115%` | `1,668` | `8,336` |
| `tracepoint__net__net_dev_xmit` | `tracepoint` | `8,000` | `2,220,004` | **`277.5`** | `0.0111%` | `288` | `1,480` |

### 2.2 Per-Hook Runtime Cost — High-RPS Rated SLA Workload (`1000 RPS`, `5.04s`, Top 15 Hooks)

| BPF Program | Type | `Δrun_cnt` | `Δrun_time_ns` | `avg_run_ns` | CPU% (4-core) | CPU% (1-core) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `tracepoint__net__netif_receive_skb` | `tracepoint` | `10,064` | `109,731,610` | **`10903.4`** | `0.5447%` | `2.1788%` |
| `kretprobe__skb_copy_datagram_iter` | `kprobe` | `10,444` | `60,681,325` | **`5810.2`** | `0.3012%` | `1.2049%` |
| `tracepoint__sched__sched_switch` | `tracepoint` | `54,787` | `47,398,900` | **`865.1`** | `0.2353%` | `0.9411%` |
| `kretprobe__tcp_sendmsg` | `kprobe` | `10,000` | `27,134,649` | **`2713.5`** | `0.1347%` | `0.5388%` |
| `kprobe__tcp_sendmsg` | `kprobe` | `10,000` | `24,948,838` | **`2494.9`** | `0.1238%` | `0.4954%` |
| `tracepoint__sched__sched_wakeup` | `tracepoint` | `27,526` | `22,586,507` | **`820.5`** | `0.1121%` | `0.4485%` |
| `kprobe__ip_output` | `kprobe` | `10,064` | `21,277,409` | **`2114.2`** | `0.1056%` | `0.4225%` |
| `trace_uprobe_entry` | `kprobe` | `5,000` | `16,737,345` | **`3347.5`** | `0.0831%` | `0.3323%` |
| `tracepoint__syscalls__sys_enter_write` | `tracepoint` | `82,053` | `14,406,463` | **`175.6`** | `0.0715%` | `0.2860%` |
| `kprobe__tcp_v4_rcv` | `kprobe` | `10,064` | `13,965,250` | **`1387.6`** | `0.0693%` | `0.2773%` |
| `xdp_ingress_filter` | `xdp` | `10,064` | `12,887,624` | **`1280.6`** | `0.0640%` | `0.2559%` |
| `tracepoint__sched__sched_waking` | `tracepoint` | `24,243` | `12,654,040` | **`522.0`** | `0.0628%` | `0.2513%` |
| `kprobe____tcp_transmit_skb` | `kprobe` | `10,056` | `12,304,264` | **`1223.6`** | `0.0611%` | `0.2443%` |
| `kprobe__ip_rcv` | `kprobe` | `10,064` | `9,919,954` | **`985.7`** | `0.0492%` | `0.1970%` |
| `kprobe__tcp_recvmsg` | `kprobe` | `10,008` | `9,439,849` | **`943.2`** | `0.0469%` | `0.1874%` |

### 2.3 Kernel BPF Map Locked Memory Breakdown (`bpftool -j map show`, `DRAFT-1` `4 MiB` Default RingBuf)

Compared to the pre-`DRAFT-1` fixed `256 MiB` RingBuf (`1 << 16` pages), [`BPF_RINGBUF_OUTPUT`](../../progs/kray_maps.h#L34) now defaults to `4 MiB` (`1 << 10` pages, dynamically scaled down to `<= 2 MiB` under [`s_cgroup_low_headroom`](../../daemon/tracer_daemon.c#L448-L490)), bringing total locked kernel map memory across the `18` baseline BPF maps measured in `DRAFT-2` (`24` maps total after `DRAFT-3` added 6 Always-On maps) to **`20.82 MiB`** (`21,831,816 B`).

| Kernel Map Name (`15`-char truncated) | Type | `max_entries` | `bytes_memlock` (B) | `bytes_memlock` (MiB) |
| :--- | :--- | ---: | ---: | ---: |
| `__bpf_map_activ` | `lru_hash` | `8,192` | `7,275,520` | `6.938` |
| `__bpf_rb_events` | `ringbuf` | `4,194,304` | `4,223,256` | `4.028` |
| `__bpf_map_pendi` | `lru_hash` | `1,024` | `3,228,672` | `3.079` |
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
| `__bpf_map_zero_` | `percpu_array` | `1` | `3,536` | `0.003` |
| `__bpf_map_kprob` | `percpu_array` | `1` | `304` | `0.000` |
| `__bpf_map_runti` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_uprob` | `array` | `1` | `280` | `0.000` |
| `__bpf_map_drop_` | `array` | `1` | `272` | `0.000` |

---

## 3. Pillar 2 — High-Concurrency Blocking Socket `kretprobe` Instance Pool (`nmissed`) Audit

### 3.1 Root-Cause Discovery on Rocky Linux 9.8 (`5.14.0-687.10.1.el9_8`)

- When `libbpf` attaches `SEC("kretprobe/tcp_recvmsg")` via default perf-event mode (`bpf_program__attach`), Linux 5.14's `create_local_trace_kprobe()` passes `maxactive = 0`, causing `register_kretprobe()` (`kernel/kprobes.c:2191`) to allocate only **`max(10, 2 * NR_CPUS) = 10` instances** on a 4-vCPU VM.
- Under our [`run_pillar2_kretprobe_nmissed_audit`](../../kray/sla/pillars.py#L382-L412) `64`-socket blocking `tcp_recvmsg` burst (all `64` server threads blocked inside `sk_wait_data()` simultaneously), the pre-fix daemon recorded `kprobe__tcp_recvmsg Δrun_cnt = 128` vs `kretprobe__tcp_recvmsg Δrun_cnt = 74` — proving **`54` silent return drops** (`64 - 10 = 54`).
- **Remediation Implemented**: [`kray_attach_kernel_program`](../../daemon/daemon_sweeper.h#L159-L222) (invoked from [`tracer_daemon.c`](../../daemon/tracer_daemon.c#L598-L626)) registers every `kretprobe/*` through tracefs `kprobe_events` with explicit **`r2048:`** (`r256:` under `s_cgroup_low_headroom`), attaches via `perf_event_open(PERF_TYPE_TRACEPOINT, id)` + `bpf_program__attach_perf_event()`, prunes any dead-PID stale events on startup, and removes all `kray_rp_<pid>_*` entries cleanly on detach (falling back transparently to `bpf_program__attach()` if tracefs is unavailable).

### 3.2 Post-Fix Empirical Verification (`kprobe_profile` + `bpftool` Entry/Return Parity)

| Concurrent Blocking Sockets | Configured `maxactive` | `kprobe_profile` `Δnmissed` (All 7 Probes) | `tcp_recvmsg` Entry / Return (`bpftool`) | `tcp_sendmsg` Entry / Return (`bpftool`) | Post-Exit `kprobe_events` Leftovers |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **`64`** (`64/64` OK) | `r2048` | **`0`** | `128` / `128` (diff `0`) | `128` / `128` (diff `0`) | `0` |
| **`128`** (`128/128` OK) | `r2048` | **`0`** | `256` / `256` (diff `0`) | `256` / `256` (diff `0`) | `0` |

---

## 4. Pillar 3 — Open-Loop (Coordinated Omission Corrected) Zero-Drop RPS & ABABAB `Δp99.9`

- **Methodology ([`run_pillar3_openloop_sla`](../../kray/sla/pillars.py#L550-L586))**: Zero-sleep C HTTP/1.1 keep-alive target (`kray_bench_handle_request` L7 Uprobe) driven by a C open-loop pacer (`clock_nanosleep(TIMER_ABSTIME)`) computing `intended_latency = done_ns - scheduled_arrival_ns` (eliminating Coordinated Omission) alongside `service_latency = done_ns - actual_send_ns`. RingBuf drops are read directly from the kernel atomic counter [`drop_cnt_map`](../../progs/kray_maps.h#L35) via `bpftool map dump`.

### 4.1 Stepped Open-Loop Zero-Drop RPS Sweep (`4 MiB` Default RingBuf, All 54 BPF Hooks Attached)

| Target RPS | Achieved RPS | `p50` (ms) | `p99` (ms) | `p99.9` (ms) | RFC 5481 PDV `p99` (ms) | BPF CPU% (4-core) | BPF CPU% (1-core) | `drop_cnt_map` | RSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `500` | `500.1` | `0.701` | `6.327` | `14.611` | `6.149` | `1.478%` | `5.912%` | **`0`** | `11.76` |
| `1,000` | `1,000.1` | `0.480` | `4.786` | `10.620` | `4.615` | `2.259%` | `9.036%` | **`0`** | `11.88` |
| `1,500` | `1,500.1` | `0.415` | `4.212` | `9.387` | `4.095` | `3.029%` | `12.115%` | **`0`** | `11.89` |
| `2,000` | `2,000.1` | `0.346` | `2.357` | `6.244` | `2.232` | `3.508%` | `14.032%` | **`0`** | `11.86` |
| `3,000` | `2,999.8` | `0.258` | `17.625` | `48.785` | `17.524` | `4.033%` | `16.132%` | **`0`** | `11.77` |
| `4,000` | `3,999.9` | `0.183` | `0.379` | `0.993` | `0.313` | `3.007%` | `12.029%` | **`0`** | `11.89` |
| `6,000` | `5,997.5` | `0.180` | `2.851` | `11.517` | `2.797` | `4.848%` | `19.392%` | **`0`** | `11.86` |
| `8,000` | `7,999.9` | `0.174` | `0.248` | `0.375` | `0.168` | `5.298%` | `21.190%` | **`0`** | `11.76` |

- **Maximum Zero-Drop RPS**: **`8,000 RPS`** (`drop_cnt_map == 0`, `errors == 0`).  
- **Rated SLA Tier Selected for ABABAB**: **`1,000 RPS`** (`drop_cnt_map == 0`, BPF CPU `< 3.0%` SLA envelope).

### 4.2 6-Round Interleaved `ABABAB` Comparison at `1,000 RPS` (`OFF, ON, OFF, ON, OFF, ON`, Warmup Discarded)

| Metric (Open-Loop Coordinated Omission Corrected) | `OFF` Median (3 rounds) | `ON` Median (3 rounds) | `Δ` Absolute (ms) | `Δ` Relative (%) |
| :--- | ---: | ---: | ---: | ---: |
| Intended Latency `p50` | `0.525` | `0.483` | **`-0.042`** | `-7.94%` |
| Intended Latency `p95` | `1.392` | `1.130` | **`-0.261`** | `-18.78%` |
| Intended Latency `p99` | `2.046` | `2.634` | **`+0.588`** | `+28.75%` |
| Intended Latency `p99.9` | `3.957` | `6.856` | **`+2.899`** | `+73.25%` |
| Service Latency `p50` | `0.108` | `0.196` | **`+0.088`** | `+81.50%` |
| Service Latency `p99` | `0.563` | `1.115` | **`+0.552`** | `+98.05%` |
| Service Latency `p99.9` | `2.442` | `5.000` | **`+2.558`** | `+104.78%` |
| IETF RFC 5481 PDV `p50` (`lat - min`) | `0.403` | `0.332` | **`-0.070`** | `-17.48%` |
| IETF RFC 5481 PDV `p99` (`lat - min`) | `1.923` | `2.489` | **`+0.566`** | `+29.42%` |
| IETF RFC 5481 PDV `p99.9` (`lat - min`) | `3.835` | `6.674` | **`+2.839`** | `+74.03%` |
| IETF RFC 3393 / RFC 5481 IPDV Mean (`|lat_i - lat_{i-1}|`) | `0.376` | `0.251` | **`-0.126`** | `-33.39%` *(VM C-state artifact)* |
| IETF RFC 3393 / RFC 5481 IPDV `p99` (`|lat_i - lat_{i-1}|`) | `1.511` | `1.264` | **`-0.247`** | `-16.32%` *(VM C-state artifact)* |

> **Statistical Power & Virtual-Machine Jitter Caveats (`EBPF-02`, audited 2026-12-19)**:
> 1. **Service Latency Overhead**: Attaching all 54 BPF hooks increased pure service latency by `+81.50%` (`p50`), `+98.05%` (`p99`), and `+104.78%` (`p99.9`, >2x). This is recorded as `MEASURED (Overhead Warning)`, not a latency `PASS`.
> 2. **Insufficient Sample Power (`N=3 vs 3`)**: With only 3 rounds per condition (`OFF` vs `ON`), exact two-sided nonparametric permutation/rank-sum tests have a minimum achievable p-value of `2 / C(6,3) = 0.10 > 0.05`; statistical significance at `alpha = 0.05` cannot be established without `>= 5` rounds per arm. Additionally, `R5 OFF` contains a `34.210 ms` outlier (~9x the other OFF rounds).
> 3. **VM CPU C-State Wakeup Artifact**: The non-monotonic latency drop in §4.1 (`p99.9`: `14.611 ms` @ `500 RPS`, `48.785 ms` @ `3,000 RPS` -> `0.375 ms` @ `8,000 RPS`) and the apparent `-33.39%` IPDV improvement under BPF `ON` are classic virtual-machine CPU sleep-state wakeup artifacts (higher CPU load prevents idle C-state transitions).
> 4. **Standard Attribution Fix**: IP Packet Delay Variation (`IPDV`, `|lat_i - lat_{i-1}|`) is defined by **IETF RFC 3393** (and contextualized in **RFC 5481**), not RFC 8239 (Data Center Switch Benchmarking Methodology).

#### Per-Round Raw `ABABAB` Telemetry

| Round | Mode | Requests | Achieved RPS | `p50` (ms) | `p99` (ms) | `p99.9` (ms) | RFC 5481 PDV `p99` (ms) | RFC 3393 IPDV `p99` (ms) | BPF CPU% (4-core) | RingBuf Drops |
| :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `R1` | **`OFF`** | `5,000` | `999.8` | `0.525` | `2.046` | `3.957` | `1.923` | `1.511` | `0.000%` | `0` |
| `R2` | **`ON`** | `5,000` | `1,000.1` | `0.477` | `2.634` | `8.712` | `2.489` | `1.264` | `2.097%` | `0` |
| `R3` | **`OFF`** | `5,000` | `1,000.1` | `0.511` | `1.884` | `3.630` | `1.734` | `1.359` | `0.000%` | `0` |
| `R4` | **`ON`** | `5,000` | `1,000.1` | `0.483` | `2.442` | `5.782` | `2.352` | `1.145` | `2.176%` | `0` |
| `R5` | **`OFF`** | `5,000` | `999.6` | `0.552` | `8.436` | `34.210` | `8.345` | `1.686` | `0.000%` | `0` |
| `R6` | **`ON`** | `5,000` | `1,000.1` | `0.505` | `3.276` | `6.856` | `3.095` | `1.755` | `2.353%` | `0` |

---

## 5. Reproducibility, Cleanup Guarantee & Scope Boundaries

1. **Reproduce on `ebpf-wire-to-code-tracer` virtual machine from macOS host**:
   ```bash
   kray bench --remote
   # or directly via module: python3 -m kray.sla.runner --remote
   ```
2. **Kernel Hygiene Proof**:
   - Pre-run `kernel.bpf_stats_enabled = 0` ➔ enabled (`1`) only inside measurement scope ➔ restored in `finally:` ➔ verified post-run **`kernel.bpf_stats_enabled = 0`**.
   - Temporary C benchmark binaries live exclusively inside `tempfile.TemporaryDirectory` and are deleted automatically on exit; all `kray_rp_<pid>_*` tracefs kretprobes are removed cleanly on daemon detach.
3. **Explicit Limits & Interpretation**:
   - Measurements are captured on a 4-vCPU ARM64 VM loopback interface (`XDP_FLAGS_SKB_MODE`, generic SKB path) where client, server, and `tracer_daemon` share the same 4 vCPUs; multi-core bare-metal hosts with native driver XDP exhibit higher absolute Zero-Drop RPS.
   - Even at Zero-Drop RPS, full per-event RingBuf streaming consumes userspace formatting CPU on every normal request — which `DRAFT-3` (`--always-on` in-kernel `BPF_PERCPU_ARRAY` `log2` latency histograms + Tail Exemplar backfill, shipped in `v2.0.4`) directly solves by suppressing **100% (`0 B`)** of normal fast requests below threshold (`95.49%` overall suppression in the controlled `250 fast + 5 slow` benchmark; `84.4%–91.5%` in small 5-request live runtime demos depending on the fast-to-slow ratio).
   - **Auto-Renderer Schema Compatibility Note**: `kray/sla/scorecard_renderer.py` retains the backward-compatible `rfc8239_ipdv_*` JSON schema keys, umbrella header anchor `progs/kray_common.h`, and `ababab_status = PASS` (0 errors / 0 drops gate) tested by `tests/test_unit_transport_and_sla.py`; the manual `EBPF-02` audit caveats above (RFC 3393 / RFC 5481 IPDV attribution, `progs/kray_maps.h` map anchors, and `MEASURED (Overhead Warning)` for the `+104.78%` Service `p99.9` delta) supersede raw auto-rendered defaults in this verified report.
