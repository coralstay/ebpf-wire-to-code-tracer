/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l6_sched_helpers.h — Layer 6 Futex, Wakeup Handoff & Runqueue Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Supports futex wait/wake decoding, worker handoff ring claim/init, and
 * sched_switch runqueue/off-CPU telemetry emission.
 * ==============================================================================
 */
#ifndef PROGS_L6_SCHED_HELPERS_H
#define PROGS_L6_SCHED_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline bool is_futex_wait_cmd(u32 cmd);
static __always_inline bool is_futex_wake_cmd(u32 cmd);
static __always_inline void futex_record_wait_enter(u32 tgid, u32 tid);
static __always_inline bool l6_init_handoff_tid_ctx(
    u32 tgid, u32 tid, u32 parent_tid, u32 origin_tid,
    const struct handoff_slot_t *slot, u64 wakeup_ts, u64 now, u64 saved_futex_ts, u64 cmp_start_ts);
static __always_inline bool sched_waking_is_valid_target(
    const struct tid_ctx_t *wctx, const struct tid_ctx_t *existing_tctx, const char *args_comm);
static __always_inline bool sched_waking_select_slot(
    u32 tgid, u32 target_tid, u64 now, struct tid_ctx_t *wctx,
    struct handoff_slot_t *out_slot, u64 *out_cmp_start_ts);
static __always_inline void clear_waker_handoff_ctx(struct tid_ctx_t *wctx);
static __always_inline void sched_switch_emit_resume(
    struct tid_ctx_t *nctx, u32 next_tid, u64 now);

static __always_inline bool is_futex_wait_cmd(u32 cmd)
{
    return cmd == 0 || cmd == 6 || cmd == 9 || cmd == 11 || cmd == 13;
}

static __always_inline bool is_futex_wake_cmd(u32 cmd)
{
    return cmd == 1 || cmd == 3 || cmd == 4 || cmd == 5 || cmd == 7 || cmd == 10 || cmd == 12;
}

static __always_inline void futex_record_wait_enter(u32 tgid, u32 tid)
{
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx) {
        const u32 target_pid = get_target_pid();
        if (target_pid != 0) {
            if (tgid != target_pid)
                return;
        } else if (!pending_handoff_map.lookup(&tgid)) {
            /* In port-only mode, only allocate for processes that have published handoffs. */
            return;
        }
        u32 zero_idx = 0;
        struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
        if (!zero_template)
            return;
        active_ctx_map.update(&tid, zero_template);
        tctx = active_ctx_map.lookup(&tid);
        if (tctx) {
            tctx->pid = tgid;
            tctx->tid = tid;
        }
    }
    if (tctx)
        tctx->futex_enter_ts = bpf_ktime_get_ns();
}

static __always_inline bool l6_init_handoff_tid_ctx(
    u32 tgid, u32 tid, u32 parent_tid, u32 origin_tid,
    const struct handoff_slot_t *slot, u64 wakeup_ts, u64 now, u64 saved_futex_ts, u64 cmp_start_ts)
{
    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return false;
    active_ctx_map.update(&tid, zero_template);
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx)
        return false;

    if (saved_futex_ts != 0 && cmp_start_ts != 0 && saved_futex_ts < cmp_start_ts)
        saved_futex_ts = 0;
    tctx->req_id              = slot->req_id;
    tctx->req_start_ts        = slot->req_start_ts ? slot->req_start_ts : now;
    tctx->last_stage_ts       = now;
    tctx->futex_enter_ts      = saved_futex_ts;
    tctx->wakeup_ts           = wakeup_ts;
    tctx->pid                 = tgid;
    tctx->tid                 = tid;
    tctx->parent_tid          = parent_tid;
    tctx->origin_tid          = origin_tid;
    tctx->saddr               = slot->saddr;
    tctx->daddr               = slot->daddr;
    tctx->sport               = slot->sport;
    tctx->dport               = slot->dport;
    tctx->prev_cpu_id         = slot->prev_cpu_id;
    tctx->flow_proto          = slot->flow_proto;
    tctx->flow_family         = slot->flow_family;
    tctx->handoff_state       = 2;
    tctx->handoff_unconfirmed = 1;
    tctx->flags               = FLAG_THREAD_HANDOFF;
    return true;
}

static __always_inline bool sched_waking_is_valid_target(
    const struct tid_ctx_t *wctx, const struct tid_ctx_t *existing_tctx, const char *args_comm)
{
    if (existing_tctx &&
        ((existing_tctx->req_id != 0 && existing_tctx->in_target_sendmsg != 2) ||
         existing_tctx->call_depth > 0))
        return false;
    char waker_comm[16] = {0};
    char target_comm[16] = {0};
    bpf_get_current_comm(&waker_comm, sizeof(waker_comm));
    bpf_probe_read_kernel(target_comm, sizeof(target_comm), args_comm);
    u64 w0 = 0, w1 = 0, t0 = 0, t1 = 0;
    __builtin_memcpy(&w0, waker_comm, 8);
    __builtin_memcpy(&w1, waker_comm + 8, 8);
    __builtin_memcpy(&t0, target_comm, 8);
    __builtin_memcpy(&t1, target_comm + 8, 8);
    /* "kray-dae" / "tracer_d" little-endian prefixes */
    if (t0 == 0x6561642d7961726bULL || t0 == 0x645f726563617274ULL)
        return false;
    const bool same_tgid = (existing_tctx && existing_tctx->pid == wctx->pid);
    const bool same_comm = (waker_comm[0] != 0 && w0 == t0 && w1 == t1);
    return same_tgid || same_comm;
}

static __always_inline bool sched_waking_select_slot(
    u32 tgid, u32 target_tid, u64 now, struct tid_ctx_t *wctx,
    struct handoff_slot_t *out_slot, u64 *out_cmp_start_ts)
{
    out_slot->req_id       = wctx->req_id;
    out_slot->req_start_ts = wctx->req_start_ts;
    out_slot->saddr        = wctx->saddr;
    out_slot->daddr        = wctx->daddr;
    out_slot->sport        = wctx->sport;
    out_slot->dport        = wctx->dport;
    out_slot->prev_cpu_id  = (u8)bpf_get_smp_processor_id();
    out_slot->flow_proto   = wctx->flow_proto;
    out_slot->flow_family  = wctx->flow_family;
    *out_cmp_start_ts      = wctx->req_start_ts ? wctx->req_start_ts : wctx->copy_enter_ts;

    struct handoff_slot_t claimed = {0};
    if (claim_handoff_slot(tgid, target_tid, now, true, &claimed)) {
        out_slot->req_id = claimed.req_id;
        if (claimed.req_start_ts != 0) {
            out_slot->req_start_ts = claimed.req_start_ts;
            *out_cmp_start_ts      = claimed.req_start_ts;
        }
        out_slot->saddr       = claimed.saddr;
        out_slot->daddr       = claimed.daddr;
        out_slot->sport       = claimed.sport;
        out_slot->dport       = claimed.dport;
        out_slot->prev_cpu_id = claimed.prev_cpu_id;
        if (claimed.flow_proto != 0)  out_slot->flow_proto  = claimed.flow_proto;
        if (claimed.flow_family != 0) out_slot->flow_family = claimed.flow_family;
        if (claimed.req_id == wctx->req_id)
            clear_waker_handoff_ctx(wctx);
        return true;
    }
    if (wctx->handoff_state == 2)
        return false;
    clear_waker_handoff_ctx(wctx);
    return true;
}

static __always_inline void clear_waker_handoff_ctx(struct tid_ctx_t *wctx)
{
    wctx->req_id           = 0;
    wctx->handoff_state    = 2;
    wctx->wakeup_ts        = 0;
    wctx->off_cpu_enter_ts = 0;
    wctx->futex_enter_ts   = 0;
}

static __always_inline void sched_switch_emit_resume(
    struct tid_ctx_t *nctx, u32 next_tid, u64 now)
{
    const u8 cur_cpu = (u8)bpf_get_smp_processor_id();
    nctx->target_cpu_id = cur_cpu;

    const u64 runq_ns = kray_safe_delta_ns(now, nctx->wakeup_ts);
    const u64 total_off_cpu_ns = (nctx->off_cpu_enter_ts != 0 && now > nctx->off_cpu_enter_ts)
                                     ? (now - nctx->off_cpu_enter_ts)
                                     : runq_ns;
    u64 lock_wait_ns = 0;
    if (nctx->futex_enter_ts && nctx->wakeup_ts > nctx->futex_enter_ts &&
        (nctx->req_start_ts == 0 || nctx->futex_enter_ts >= nctx->req_start_ts)) {
        lock_wait_ns = nctx->wakeup_ts - nctx->futex_enter_ts;
    }

    nctx->acc_off_cpu_ns += total_off_cpu_ns;
    const u64 emit_dur = (nctx->call_depth == 0) ? runq_ns : total_off_cpu_ns;
    const u64 capped_lock = (lock_wait_ns > 0xFFFFFFFFULL) ? 0xFFFFFFFFULL : lock_wait_ns;
    const u64 encoded_ip = (capped_lock << 16) | (((u64)nctx->prev_cpu_id & 0xffU) << 8) | ((u64)cur_cpu & 0xffU);

    nctx->off_cpu_enter_ts = 0;
    nctx->wakeup_ts        = 0;
    nctx->futex_enter_ts   = 0;
    emit_kray_event(
        nctx->req_id, encoded_ip, now, emit_dur,
        nctx->pid, next_tid, nctx->parent_tid,
        nctx->saddr, nctx->daddr, nctx->sport, nctx->dport,
        LAYER_USER_ENTRY, 0, OSI_L6_PRE_COMPUTE, nctx->flags);
}

#endif /* PROGS_L6_SCHED_HELPERS_H */
