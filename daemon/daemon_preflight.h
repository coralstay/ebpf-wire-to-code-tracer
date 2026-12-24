/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_preflight.h — Privilege, Kernel BTF & Cgroups v2 Preflight API
 * ==============================================================================
 * Public C17 header; implementation lives in daemon/daemon_preflight.c.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_PREFLIGHT_H
#define KRAY_DAEMON_PREFLIGHT_H

#include "daemon/daemon_types.h"

int check_system_prerequisites(struct kray_daemon_ctx *daemon_ctx);
bool has_ebpf_capabilities(void);
bool inspect_cgroup_v2_memory_limit(
    uint64_t *out_max_bytes, uint64_t *out_cur_bytes, uint64_t *out_headroom_bytes);

#endif /* KRAY_DAEMON_PREFLIGHT_H */
