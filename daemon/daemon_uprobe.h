/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_uprobe.h — ELF Uprobe Offset Resolution & Attachment Interface
 * ==============================================================================
 * Public C17 header; implementation lives in daemon/daemon_uprobe.c.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_UPROBE_H
#define KRAY_DAEMON_UPROBE_H

#include "daemon/daemon_types.h"

enum {
    KRAY_MAX_UPROBE_ENTRIES = 64U,
    KRAY_MAX_UPROBE_RETS    = 512U,
};

struct kray_uprobe_links {
    struct bpf_link *entry_links[KRAY_MAX_UPROBE_ENTRIES];
    struct bpf_link *ret_links[KRAY_MAX_UPROBE_RETS];
    size_t entry_cnt;
    size_t ret_cnt;
};

int resolve_target_uprobe_offsets(
    struct kray_daemon_ctx *daemon_ctx,
    uint64_t *uprobe_offsets,
    size_t max_offsets,
    size_t *out_cnt);
int attach_uprobe_set(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    struct kray_uprobe_links *uprobes,
    const uint64_t *offsets,
    size_t offset_cnt);
void cleanup_uprobe_links(struct kray_uprobe_links *uprobes);

#endif /* KRAY_DAEMON_UPROBE_H */
