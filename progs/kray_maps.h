/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_maps.h — 28 Shared BPF Map Declarations & Core Guard Helpers
 * ==============================================================================
 * Kernel / KRAY_USER_SIM only (omitted when KRAY_USER_DAEMON is defined).
 * Declares all 28 BPF maps in one Single Source of Truth, plus recursion and
 * runtime pause/packet-capture/stack-capture flag checks, then includes:
 *   - progs/kray_pkt_sample.h   : Opt-in 200B wire/payload packet previews
 *   - progs/kray_sock_handoff.h : Filters, socket 4-tuple & 64-slot handoff ring
 *   - progs/kray_async_meta.h   : ADR-02 Phase 1 M:N guard & tail user stacks
 * ==============================================================================
 */
#ifndef PROGS_KRAY_MAPS_H
#define PROGS_KRAY_MAPS_H

#include "kray_abi.h"

#ifndef KRAY_USER_DAEMON
#ifndef KRAY_COMMON_MAPS_DECLARED
#define KRAY_COMMON_MAPS_DECLARED

BPF_ARRAY(runtime_config_map, struct kray_runtime_cfg_t, 1);
BPF_LRU_HASH(ingress_flow_map, struct flow_key_t, struct flow_state_t, 8192);
BPF_LRU_HASH(active_ctx_map, u32, struct tid_ctx_t, 8192);
BPF_PERCPU_ARRAY(zero_ctx_map, struct tid_ctx_t, 1);
BPF_LRU_HASH(pending_handoff_map, u32, struct handoff_ring_t, 1024);
BPF_PERCPU_ARRAY(zero_ring_map, struct handoff_ring_t, 1);
BPF_LRU_HASH(egress_flow_map, struct flow_key_t, struct flow_state_t, 8192);
BPF_LRU_HASH(skb_egress_map, u64, struct flow_key_t, 8192);
BPF_LRU_HASH(inflight_bio_map, struct bio_key_t, struct bio_state_t, 4096);
BPF_LRU_HASH(ipv6_addr_map, u32, struct kray_ipv6_addr_t, 4096);
BPF_LRU_HASH(req_meta_map, u64, struct kray_flow_meta_t, 8192);
BPF_LRU_HASH(flow_meta_map, struct kray_flow_tuple_t, struct kray_flow_meta_t, 8192);
BPF_LRU_HASH(sock_req_map, u64, struct sock_req_state_t, 8192);
BPF_LRU_HASH(sock_role_map, u64, u8, 8192);
BPF_RINGBUF_OUTPUT(events, 1 << 10); /* 4 MiB default (1024 * 4096 B) for 64B kray_event_t; override via --ringbuf-mb */
BPF_RINGBUF_OUTPUT(pkt_events, 1 << 8); /* 1 MiB default (256 * 4096 B) for opt-in 200B kray_pkt_sample_t (-P) */
BPF_ARRAY(drop_cnt_map, u64, 1);
BPF_ARRAY(uprobe_rate_limit_map, struct uprobe_rate_limiter_t, 1);
BPF_PERCPU_ARRAY(kprobe_recursion_guard, u32, 1);

#ifndef KRAY_ALWAYS_ON_MAPS_DECLARED
#define KRAY_ALWAYS_ON_MAPS_DECLARED
BPF_ARRAY(always_on_cfg_map, struct kray_always_on_cfg_t, 1);
BPF_PERCPU_ARRAY(always_on_stats_map, struct kray_always_on_stats_t, 1);
BPF_PERCPU_ARRAY(layer_hist_map, struct kray_layer_hist_t, KRAY_HIST_LAYERS);
BPF_LRU_HASH(req_exemplar_map, u64, struct kray_req_exemplar_t, 8192);
BPF_PERCPU_ARRAY(zero_exemplar_map, struct kray_req_exemplar_t, 1);
BPF_PERCPU_ARRAY(always_on_scratch_map, struct kray_always_on_scratch_t, 1);
#endif /* KRAY_ALWAYS_ON_MAPS_DECLARED */

#ifndef KRAY_ASYNC_MAPS_DECLARED
#define KRAY_ASYNC_MAPS_DECLARED
BPF_LRU_HASH(tid_inflight_map, u32, struct tid_inflight_t, 8192);
BPF_LRU_HASH(req_async_meta_map, u64, struct kray_async_meta_t, 8192);
BPF_STACK_TRACE(user_stack_map, 2048);
#endif /* KRAY_ASYNC_MAPS_DECLARED */

/* Forward declarations (core guard & runtime flag predicates) */
static __always_inline int kprobe_enter_guard(void);
static __always_inline void kprobe_exit_guard(void);
static __always_inline u64 kray_safe_delta_ns(u64 now, u64 prev);
static __always_inline bool is_capture_paused(void);
static __always_inline bool is_packet_capture_enabled(void);
static __always_inline bool is_stack_capture_enabled(void);

static __always_inline int kprobe_enter_guard(void)
{
    u32 zero = 0;
    u32 *val = kprobe_recursion_guard.lookup(&zero);
    if (!val)
        return 0;
    if (*val >= 4)
        return -1;
    (*val)++;
    return 0;
}

static __always_inline void kprobe_exit_guard(void)
{
    u32 zero = 0;
    u32 *val = kprobe_recursion_guard.lookup(&zero);
    if (val && *val > 0)
        (*val)--;
}

static __always_inline u64 kray_safe_delta_ns(u64 now, u64 prev)
{
    return (prev != 0ULL && now > prev) ? (now - prev) : 0ULL;
}

static __always_inline bool is_capture_paused(void)
{
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    return (cfg != NULL && cfg->capture_enabled == 0 && cfg->config_epoch > 0);
}

static __always_inline bool is_packet_capture_enabled(void)
{
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    return (cfg != NULL && cfg->config_epoch > 0 &&
            (cfg->filter_flags & KRAY_FILTER_CAPTURE_PACKETS) != 0);
}

static __always_inline bool is_stack_capture_enabled(void)
{
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    return (cfg != NULL && cfg->config_epoch > 0 &&
            (cfg->filter_flags & KRAY_FILTER_CAPTURE_STACK) != 0);
}

#include "kray_pkt_sample.h"
#include "kray_sock_handoff.h"
#include "kray_async_meta.h"

#endif /* KRAY_COMMON_MAPS_DECLARED */
#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_MAPS_H */
