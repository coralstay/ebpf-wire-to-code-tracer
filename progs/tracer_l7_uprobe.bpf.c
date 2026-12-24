/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l7_uprobe.bpf.c — Layer 7 User Function Call Tree Uprobe Hooks
 * ==============================================================================
 * Modern C17 top-down eBPF module (3 BPF hooks):
 *   1. SEC("uprobe")    trace_uprobe_entry
 *   2. SEC("uprobe")    trace_uprobe_ret_insn (AArch64 C++ unwind-safe RET hook)
 *   3. SEC("uretprobe") trace_uprobe_return
 *
 * Supporting 16-slot shadow stack & rate-limiter helpers live in:
 *   - progs/l7_uprobe_helpers.h
 * ==============================================================================
 */

#include "l7_uprobe_helpers.h"

SEC("uprobe")
int trace_uprobe_entry(struct pt_regs *ctx)
{
    if (is_capture_paused())
        return 0;
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    const u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    struct tid_ctx_t *tctx = uprobe_resolve_entry_ctx(ctx, tgid, tid, now);
    if (!tctx)
        return 0;

    const u64 entry_ip = PT_REGS_IP(ctx);
    const u64 entry_sp = PT_REGS_SP(ctx);
#ifdef KRAY_BPF_CORE
    const u64 entry_cookie = bpf_get_attach_cookie(ctx);
#else
    const u64 entry_cookie = 0ULL;
#endif
    const u8 raw_depth = tctx->call_depth;
    const bool throttle_uprobe = uprobe_entry_should_throttle(now);

    if (raw_depth < MAX_CALL_DEPTH) {
        u32 slot = raw_depth;
        asm volatile("" : "+r"(slot));
        slot &= (MAX_CALL_DEPTH - 1U);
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
        tctx->deferred_uprobe_mask |= (1U << (raw_depth & (MAX_CALL_DEPTH - 1U)));
    }
    return 0;
}

SEC("uprobe")
int trace_uprobe_ret_insn(struct pt_regs *ctx)
{
#ifdef KRAY_BPF_CORE
    const u64 match_cookie = bpf_get_attach_cookie(ctx);
#else
    const u64 match_cookie = 0ULL;
#endif
    return handle_uprobe_return_common(ctx, match_cookie);
}

SEC("uretprobe")
int trace_uprobe_return(struct pt_regs *ctx)
{
    return handle_uprobe_return_common(ctx, 0ULL);
}
