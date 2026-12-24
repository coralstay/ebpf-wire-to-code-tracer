/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l7_uprobe_helpers.h — Layer 7 Uprobe Shadow Stack & Rate-Limit Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Manages the 16-slot per-TID shadow stack, unwind-safe BPF cookie matching,
 * 10,000 calls/sec storm throttling, and off-CPU subtraction for L7 durations.
 * ==============================================================================
 */
#ifndef PROGS_L7_UPROBE_HELPERS_H
#define PROGS_L7_UPROBE_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline u64 kray_get_attach_cookie(struct pt_regs *ctx);
static __always_inline struct tid_ctx_t *uprobe_resolve_entry_ctx(
    struct pt_regs *ctx, u32 tgid, u32 tid, u64 now);
static __always_inline bool uprobe_entry_should_throttle(u64 now);
static __always_inline int handle_uprobe_return_common(struct pt_regs *ctx, u64 match_cookie);
static __always_inline struct tid_ctx_t *uprobe_alloc_zero_ctx(u32 tid);
static __always_inline bool uprobe_handle_throttled_return(
    struct tid_ctx_t *tctx, u32 tid, u64 now, u64 match_cookie);
static __always_inline bool uprobe_pop_return_depth(
    struct pt_regs *ctx, struct tid_ctx_t *tctx, u64 now, u64 match_cookie, u8 *out_raw_depth);
static __always_inline bool uprobe_match_cookie_slot(
    struct tid_ctx_t *tctx, u64 match_cookie, bool clear_deferred, u8 *out_depth);

static __always_inline u64 kray_get_attach_cookie(struct pt_regs *ctx)
{
#if defined(KRAY_BPF_CORE) && defined(__bpf__)
    if (bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_get_attach_cookie))
        return bpf_get_attach_cookie(ctx);
    return 0ULL;
#elif defined(KRAY_BPF_CORE) || defined(KRAY_USER_SIM)
    return bpf_get_attach_cookie(ctx);
#else
    (void)ctx;
    return 0ULL;
#endif
}

static __always_inline struct tid_ctx_t *uprobe_resolve_entry_ctx(
    struct pt_regs *ctx, u32 tgid, u32 tid, u64 now)
{
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx && tctx->req_id != 0 && tctx->in_target_sendmsg == 2) {
        const u64 cur_sp = PT_REGS_SP(ctx);
        if (tctx->fn_sp[0] != 0 && cur_sp >= tctx->fn_sp[0]) {
            tctx->req_id               = 0;
            tctx->call_depth           = 0;
            tctx->in_target_sendmsg    = 0;
            tctx->handoff_state        = 0;
            tctx->deferred_uprobe_mask = 0;
        }
    }
    if (tctx && tctx->req_id != 0) {
        if (tctx->handoff_state == 1) {
            retire_handoff_slot(tgid, tctx->req_id);
            tctx->handoff_state = 0;
        }
        return tctx;
    }

    u64 saved_futex_ts = tctx ? tctx->futex_enter_ts : 0;
    struct handoff_slot_t claimed = {0};
    if (claim_handoff_slot(tgid, tid, now, false, &claimed)) {
        tctx = uprobe_alloc_zero_ctx(tid);
        if (!tctx)
            return NULL;
        const u64 req_t0 = claimed.req_start_ts;
        if (saved_futex_ts != 0 && req_t0 != 0 && saved_futex_ts < req_t0)
            saved_futex_ts = 0;
        tctx->req_id              = claimed.req_id;
        tctx->req_start_ts        = req_t0 ? req_t0 : now;
        tctx->last_stage_ts       = now;
        tctx->futex_enter_ts      = saved_futex_ts;
        tctx->wakeup_ts           = claimed.wakeup_ts;
        tctx->pid                 = tgid;
        tctx->tid                 = tid;
        tctx->parent_tid          = claimed.waker_tid;
        tctx->origin_tid          = claimed.waker_tid;
        tctx->saddr               = claimed.saddr;
        tctx->daddr               = claimed.daddr;
        tctx->sport               = claimed.sport;
        tctx->dport               = claimed.dport;
        tctx->prev_cpu_id         = claimed.prev_cpu_id;
        tctx->flow_proto          = claimed.flow_proto;
        tctx->flow_family         = claimed.flow_family;
        tctx->handoff_state       = 2;
        tctx->handoff_unconfirmed = 1;
        tctx->flags              |= FLAG_THREAD_HANDOFF;
        return tctx;
    }
    if (!tctx) {
        tctx = uprobe_alloc_zero_ctx(tid);
        if (!tctx)
            return NULL;
        tctx->pid        = tgid;
        tctx->tid        = tid;
        tctx->origin_tid = tid;
    }
    return tctx;
}

static __always_inline bool uprobe_entry_should_throttle(u64 now)
{
    u32 zero_rate_idx = 0;
    struct uprobe_rate_limiter_t *rate_limiter = uprobe_rate_limit_map.lookup(&zero_rate_idx);
    if (!rate_limiter)
        return false;
    const u64 win_start = rate_limiter->window_start_ns;
    if (now >= win_start && now - win_start >= 1000000000ULL) {
        rate_limiter->window_start_ns = now;
        (void)__sync_lock_test_and_set(&rate_limiter->call_count, 1U);
        (void)__sync_lock_test_and_set(&rate_limiter->throttle_active, 0U);
        return false;
    }
    const u32 calls = __sync_fetch_and_add(&rate_limiter->call_count, 1U) + 1U;
    if (calls > 10000U) {
        (void)__sync_lock_test_and_set(&rate_limiter->throttle_active, 1U);
        return true;
    }
    return false;
}

static __always_inline int handle_uprobe_return_common(struct pt_regs *ctx, u64 match_cookie)
{
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->call_depth == 0)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    if (uprobe_handle_throttled_return(tctx, tid, now, match_cookie))
        return 0;

    u8 raw_depth = 0;
    if (!uprobe_pop_return_depth(ctx, tctx, now, match_cookie, &raw_depth))
        return 0;

    tctx->last_stage_ts = now;
    if (raw_depth >= MAX_CALL_DEPTH)
        return 0;

    u32 slot = raw_depth;
    asm volatile("" : "+r"(slot));
    slot &= (MAX_CALL_DEPTH - 1U);
    const u32 slot_bit = (1U << slot);
    const bool was_deferred = (tctx->deferred_uprobe_mask & slot_bit) != 0;
    tctx->deferred_uprobe_mask &= ~slot_bit;
    if (tctx->req_id == 0)
        return 0;

    const u64 orig_ip = tctx->fn_entry_ip[slot];
    if (orig_ip == 0) {
        if (tctx->call_depth == 0 && tctx->in_target_sendmsg == 2)
            active_ctx_map.delete(&tid);
        return 0;
    }

    const u64 saved_ts = tctx->fn_entry_ts[slot];
    const u64 wall_dur = kray_safe_delta_ns(now, saved_ts);
    const u64 off_cpu_delta = (tctx->acc_off_cpu_ns >= tctx->fn_off_cpu_snap[slot])
                                  ? (tctx->acc_off_cpu_ns - tctx->fn_off_cpu_snap[slot])
                                  : 0ULL;
    const u64 fn_dur = (wall_dur > off_cpu_delta) ? (wall_dur - off_cpu_delta) : 0ULL;

    if (was_deferred) {
        emit_kray_event(
            tctx->req_id, orig_ip, saved_ts ? saved_ts : now, 0ULL,
            tgid, tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_FUNC, 0, raw_depth, tctx->flags);
    }
    emit_kray_event(
        tctx->req_id, orig_ip, now, fn_dur,
        tgid, tid, tctx->parent_tid,
        tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
        LAYER_USER_FUNC, 1, raw_depth, tctx->flags);
    kray_maybe_capture_user_stack(ctx, tctx->req_id, tgid, tid, OSI_L7_APP, fn_dur, tctx->flags);
    if (tctx->call_depth == 0 && tctx->in_target_sendmsg == 2)
        active_ctx_map.delete(&tid);
    return 0;
}

static __always_inline struct tid_ctx_t *uprobe_alloc_zero_ctx(u32 tid)
{
    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return NULL;
    active_ctx_map.update(&tid, zero_template);
    return active_ctx_map.lookup(&tid);
}

static __always_inline bool uprobe_handle_throttled_return(
    struct tid_ctx_t *tctx, u32 tid, u64 now, u64 match_cookie)
{
    u32 zero_rate_idx = 0;
    struct uprobe_rate_limiter_t *rate_limiter = uprobe_rate_limit_map.lookup(&zero_rate_idx);
    if (!rate_limiter || !rate_limiter->throttle_active)
        return false;
    const u64 win_start = rate_limiter->window_start_ns;
    if (now >= win_start && now - win_start >= 1000000000ULL) {
        rate_limiter->window_start_ns = now;
        (void)__sync_lock_test_and_set(&rate_limiter->call_count, 0U);
        (void)__sync_lock_test_and_set(&rate_limiter->throttle_active, 0U);
        return false;
    }
    if (match_cookie != 0 && tctx->call_depth <= MAX_CALL_DEPTH) {
        if (!uprobe_match_cookie_slot(tctx, match_cookie, true, NULL))
            return true;
    } else {
        if (tctx->call_depth <= MAX_CALL_DEPTH) {
            const u32 popped_slot = (u32)(tctx->call_depth - 1U) & (MAX_CALL_DEPTH - 1U);
            tctx->deferred_uprobe_mask &= ~(1U << popped_slot);
        }
        tctx->call_depth--;
    }
    tctx->last_stage_ts = now;
    if (tctx->call_depth == 0 && tctx->in_target_sendmsg == 2)
        active_ctx_map.delete(&tid);
    return true;
}

static __always_inline bool uprobe_pop_return_depth(
    struct pt_regs *ctx, struct tid_ctx_t *tctx, u64 now, u64 match_cookie, u8 *out_raw_depth)
{
    if (tctx->call_depth > MAX_CALL_DEPTH) {
        const u64 cur_sp = match_cookie ? PT_REGS_SP(ctx) : 0ULL;
        const u64 sp15 = tctx->fn_sp[MAX_CALL_DEPTH - 1U];
        if (match_cookie == 0 || sp15 == 0 || cur_sp < sp15) {
            tctx->call_depth--;
            tctx->last_stage_ts = now;
            return false;
        }
    }
    if (match_cookie != 0)
        return uprobe_match_cookie_slot(tctx, match_cookie, false, out_raw_depth);
    tctx->call_depth--;
    *out_raw_depth = tctx->call_depth;
    return true;
}

static __always_inline bool uprobe_match_cookie_slot(
    struct tid_ctx_t *tctx, u64 match_cookie, bool clear_deferred, u8 *out_depth)
{
    const u8 cur_d = (tctx->call_depth <= MAX_CALL_DEPTH) ? tctx->call_depth : (u8)MAX_CALL_DEPTH;
#ifdef __clang__
#pragma unroll
#endif
    for (int i = MAX_CALL_DEPTH - 1; i >= 0; i--) {
        if ((u8)i < cur_d && tctx->fn_cookie[i] == match_cookie) {
            tctx->call_depth = (u8)i;
            if (clear_deferred)
                tctx->deferred_uprobe_mask &= ~((1U << cur_d) - (1U << (u32)i));
            if (out_depth)
                *out_depth = (u8)i;
            return true;
        }
    }
    return false;
}

#endif /* PROGS_L7_UPROBE_HELPERS_H */
