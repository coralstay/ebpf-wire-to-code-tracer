/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * tracer_kernel.c — Unified Single-Source-of-Truth Composite eBPF Kernel Wrapper
 * ==============================================================================
 * Target Architecture: Rocky Linux 9.8 (5.14.0-687.10.1.el9_8.0.1.aarch64)
 *
 * All kernel structures, BPF maps, inline helpers, and 54 eBPF programs
 * (48 statically attached + 6 dynamic/fallback) across L2..L7 are maintained in a single canonical location under `progs/`:
 *   - [progs/kray_common.h](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/kray_common.h)
 *   - [progs/tracer_l2_xdp.bpf.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l2_xdp.bpf.c)
 *   - [progs/tracer_l3_ip.bpf.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l3_ip.bpf.c)
 *   - [progs/tracer_l4_tcp.bpf.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l4_tcp.bpf.c)
 *   - [progs/tracer_l5_syscall.bpf.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l5_syscall.bpf.c)
 *   - [progs/tracer_l6_sched.bpf.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l6_sched.bpf.c)
 *   - [progs/tracer_l7_uprobe.bpf.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/progs/tracer_l7_uprobe.bpf.c)
 *
 * This guarantees 100% identical compilation across:
 *   1. `progs/tracer_*.bpf.o` & `bpftool gen object tracer_kernel_bpf.o`
 *   2. `tracer_daemon` & `test_progs` (`tracer_kernel.skel.h`)
 *   3. `libtracer_kernel_sim` (`kernel_sim_harness.c` under `KRAY_USER_SIM`)
 * ==============================================================================
 */

#include "progs/kray_common.h"
#include "progs/kray_abi.h"

#ifndef KRAY_USER_DAEMON
#include "progs/kray_maps.h"
#include "progs/kray_always_on.h"
#include "progs/tracer_l2_xdp.bpf.c"
#include "progs/tracer_l3_ip.bpf.c"
#include "progs/tracer_l4_tcp.bpf.c"
#include "progs/tracer_l5_syscall.bpf.c"
#include "progs/tracer_l6_sched.bpf.c"
#include "progs/tracer_l7_uprobe.bpf.c"
#endif /* !KRAY_USER_DAEMON */
