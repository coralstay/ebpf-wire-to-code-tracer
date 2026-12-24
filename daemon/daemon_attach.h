/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_attach.h — BPF Program Autoload, Kernel/XDP Attach & Teardown
 * ==============================================================================
 * Public C17 header; implementation lives in daemon/daemon_attach.c.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_ATTACH_H
#define KRAY_DAEMON_ATTACH_H

#include "daemon/daemon_types.h"
#include "daemon/daemon_sweeper.h"
#include "daemon/daemon_uprobe.h"

enum { KRAY_MAX_PROG_LINKS = 64U };

struct kray_daemon_state {
    struct tracer_kernel_bpf *skel;
    struct bpf_link *prog_links[KRAY_MAX_PROG_LINKS];
    int prog_link_cnt;
    struct kray_kretprobe_registry kret_reg;
    struct bpf_link *xdp_link;
    int xdp_generic_ifindex;
    struct kray_uprobe_links uprobes;
    char pinned_cfg_path[256];
    bool cfg_map_pinned;
    char pinned_ao_cfg_path[256];
    bool ao_cfg_map_pinned;
    struct ring_buffer *rb;
};

void apply_bpf_autoload_filters(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    size_t uprobe_offset_cnt,
    int *out_skipped_sched);
int write_initial_bpf_configs(
    const struct kray_daemon_ctx *daemon_ctx, struct tracer_kernel_bpf *skel);
void attach_kernel_programs(
    const struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st, int *out_attached);
void attach_optional_xdp(
    const struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st);
int attach_optional_uprobes(
    const struct kray_daemon_ctx *daemon_ctx,
    struct kray_daemon_state *st,
    const uint64_t *offsets,
    size_t offset_cnt);
void cleanup_daemon_state(
    const struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st);

#endif /* KRAY_DAEMON_ATTACH_H */
