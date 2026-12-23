/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l7_uprobe.bpf.c — Layer 7 User Function Call Tree & ALU Shadow Stack
 * ==============================================================================
 * Upstream References & Hardware Architecture:
 *   - Libbpf-bootstrap Uprobe Pattern: ref/oss/oss_libbpf_bootstrap/examples/c/uprobe.bpf.c
 *   - BCC Uprobe Helpers: ref/oss/oss_bcc/libbpf-tools/uprobe_helpers.c
 *   - Brendan Gregg, "BPF Performance Tools", Chapter 12 (Application Probing & Symbolication)
 *   - ARM64 Hardware Uprobe Execution: README.md
 *     * ARM64 BRK #0x005 (UPROBES_BRK_IMM; KPROBES_BRK_IMM is 0x004) trapping vs x86 INT3 (0xCC)
 *     * 16-Slot Per-TID Shadow Stack inside active_ctx_map (512B BPF stack overflow immunity)
 *     * Uretprobe Trampoline ([uprobes]) Return IP Restoration
 * ==============================================================================
 */

#include "kray_common.h"

static __always_inline struct tid_ctx_t *uprobe_alloc_zero_ctx(u32 tid)
{
    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return NULL;
    active_ctx_map.update(&tid, zero_template);
    return active_ctx_map.lookup(&tid);
}

static __always_inline struct tid_ctx_t *uprobe_resolve_entry_ctx(
    struct pt_regs *ctx, u32 tgid, u32 tid, u64 now)
{
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx && tctx->req_id != 0 && tctx->in_target_sendmsg == 2) {
        u64 cur_sp = PT_REGS_SP(ctx);
        if (tctx->fn_sp[0] != 0 && cur_sp >= tctx->fn_sp[0]) {
            tctx->req_id = 0;
            tctx->call_depth = 0;
            tctx->in_target_sendmsg = 0;
            tctx->handoff_state = 0;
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
    struct handoff_slot_t claimed = {};
    if (claim_handoff_slot(tgid, tid, now, false, &claimed)) {
        tctx = uprobe_alloc_zero_ctx(tid);
        if (!tctx)
            return NULL;
        u64 req_t0 = claimed.req_start_ts;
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
    u64 win_start = rate_limiter->window_start_ns;
    if (now >= win_start && now - win_start >= 1000000000ULL) {
        rate_limiter->window_start_ns = now;
        (void)__sync_lock_test_and_set(&rate_limiter->call_count, 1U);
        (void)__sync_lock_test_and_set(&rate_limiter->throttle_active, 0U);
        return false;
    }
    u32 calls = __sync_fetch_and_add(&rate_limiter->call_count, 1U) + 1U;
    if (calls > 10000U) {
        (void)__sync_lock_test_and_set(&rate_limiter->throttle_active, 1U);
        return true;
    }
    return false;
}

SEC("uprobe")
int trace_uprobe_entry(struct pt_regs *ctx)
{
    if (is_capture_paused())
        return 0;
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    u64 now = bpf_ktime_get_ns();
    struct tid_ctx_t *tctx = uprobe_resolve_entry_ctx(ctx, tgid, tid, now);
    if (!tctx)
        return 0;

    u64 entry_ip = PT_REGS_IP(ctx);
    u64 entry_sp = PT_REGS_SP(ctx);
#ifdef KRAY_BPF_CORE
    u64 entry_cookie = bpf_get_attach_cookie(ctx);
#else
    u64 entry_cookie = 0ULL;
#endif
    u8 raw_depth = tctx->call_depth;
    bool throttle_uprobe = uprobe_entry_should_throttle(now);

    if (raw_depth < MAX_CALL_DEPTH) {
        u32 slot = raw_depth;
        asm volatile("" : "+r"(slot));
        slot &= (MAX_CALL_DEPTH - 1);
        tctx->fn_entry_ip[slot]     = entry_ip;
        tctx->fn_entry_ts[slot]     = now;
        tctx->fn_off_cpu_snap[slot] = tctx->acc_off_cpu_ns;
        tctx->fn_cookie[slot]       = entry_cookie;
        tctx->fn_sp[slot]           = entry_sp;
    }
    if (tctx->call_depth < 255)
        tctx->call_depth++;

    if (throttle_uprobe || raw_depth >= MAX_CALL_DEPTH || entry_ip == 0)
        return 0;
    if (tctx->req_id != 0 && !tctx->handoff_unconfirmed) {
        emit_kray_event(
            tctx->req_id, entry_ip, now, 0ULL,
            tgid, tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_FUNC, 0, raw_depth, tctx->flags);
    } else {
        tctx->deferred_uprobe_mask |= (1U << (raw_depth & (MAX_CALL_DEPTH - 1)));
    }
    return 0;
}

static __always_inline bool uprobe_match_cookie_slot(
    struct tid_ctx_t *tctx, u64 match_cookie, bool clear_deferred, u8 *out_depth)
{
    u8 cur_d = (tctx->call_depth <= MAX_CALL_DEPTH) ? tctx->call_depth : (u8)MAX_CALL_DEPTH;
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

static __always_inline bool uprobe_handle_throttled_return(
    struct tid_ctx_t *tctx, u32 tid, u64 now, u64 match_cookie)
{
    u32 zero_rate_idx = 0;
    struct uprobe_rate_limiter_t *rate_limiter = uprobe_rate_limit_map.lookup(&zero_rate_idx);
    if (!rate_limiter || !rate_limiter->throttle_active)
        return false;
    u64 win_start = rate_limiter->window_start_ns;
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
            u32 popped_slot = (u32)(tctx->call_depth - 1) & (MAX_CALL_DEPTH - 1);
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
        u64 cur_sp = match_cookie ? PT_REGS_SP(ctx) : 0ULL;
        u64 sp15 = tctx->fn_sp[MAX_CALL_DEPTH - 1];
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

static __always_inline int handle_uprobe_return_common(struct pt_regs *ctx, u64 match_cookie)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->call_depth == 0)
        return 0;

    u64 now = bpf_ktime_get_ns();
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
    slot &= (MAX_CALL_DEPTH - 1);
    u32 slot_bit = (1U << slot);
    bool was_deferred = (tctx->deferred_uprobe_mask & slot_bit) != 0;
    tctx->deferred_uprobe_mask &= ~slot_bit;
    if (tctx->req_id == 0)
        return 0;

    u64 orig_ip = tctx->fn_entry_ip[slot];
    if (orig_ip == 0) {
        if (tctx->call_depth == 0 && tctx->in_target_sendmsg == 2)
            active_ctx_map.delete(&tid);
        return 0;
    }

    u64 saved_ts = tctx->fn_entry_ts[slot];
    u64 wall_dur = kray_safe_delta_ns(now, saved_ts);
    u64 off_cpu_delta = (tctx->acc_off_cpu_ns >= tctx->fn_off_cpu_snap[slot])
                            ? (tctx->acc_off_cpu_ns - tctx->fn_off_cpu_snap[slot])
                            : 0ULL;
    u64 fn_dur = (wall_dur > off_cpu_delta) ? (wall_dur - off_cpu_delta) : 0ULL;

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
    if (tctx->call_depth == 0 && tctx->in_target_sendmsg == 2)
        active_ctx_map.delete(&tid);
    return 0;
}

SEC("uprobe")
int trace_uprobe_ret_insn(struct pt_regs *ctx)
{
#ifdef KRAY_BPF_CORE
    u64 match_cookie = bpf_get_attach_cookie(ctx);
#else
    u64 match_cookie = 0ULL;
#endif
    return handle_uprobe_return_common(ctx, match_cookie);
}

SEC("uretprobe")
int trace_uprobe_return(struct pt_regs *ctx)
{
    return handle_uprobe_return_common(ctx, 0ULL);
}
