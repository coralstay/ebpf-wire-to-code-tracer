/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_sweeper.h — Orphan Flow TTL Sweeper, XDP Guard & r2048 Kretprobes
 * ==============================================================================
 * Public C17 header; implementation lives in daemon/daemon_sweeper.c.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_SWEEPER_H
#define KRAY_DAEMON_SWEEPER_H

#include "daemon/daemon_types.h"

enum {
    KRAY_KRETPROBE_MAXACTIVE_DEFAULT = 2048U,
    KRAY_KRETPROBE_MAXACTIVE_LOWMEM  = 256U,
    KRAY_MAX_KRETPROBE_EVENTS        = 32,
    KRAY_FLOW_SWEEP_MAX_ITERS        = 16384U,
};

struct kray_kretprobe_registry {
    char tracefs_root[64];
    char ev_names[KRAY_MAX_KRETPROBE_EVENTS][80];
    int count;
};

void flush_orphan_xdp(const struct kray_daemon_ctx *daemon_ctx, int ifindex);
void sweep_stale_flows(
    const struct kray_daemon_ctx *daemon_ctx, int flow_map_fd, uint64_t max_age_ns);
void kray_init_kretprobe_registry(struct kray_kretprobe_registry *reg);
struct bpf_link *kray_attach_kernel_program(
    struct bpf_program *prog,
    const char *sec,
    struct kray_kretprobe_registry *reg,
    uint32_t maxactive);
void kray_cleanup_kretprobe_registry(
    const struct kray_daemon_ctx *daemon_ctx, struct kray_kretprobe_registry *reg);

#endif /* KRAY_DAEMON_SWEEPER_H */
