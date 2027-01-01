/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l6_sched.bpf.c — Layer 6 Scheduler & Futex Pre-Compute Hooks
 * ==============================================================================
 * Modern C17 top-down eBPF module (6 BPF hooks):
 *   1. TRACEPOINT_PROBE(syscalls, sys_enter_futex)
 *   2. TRACEPOINT_PROBE(syscalls, sys_exit_futex)
 *   3. TRACEPOINT_PROBE(sched, sched_process_fork)
 *   4. TRACEPOINT_PROBE(sched, sched_waking)
 *   5. TRACEPOINT_PROBE(sched, sched_wakeup)
 *   6. TRACEPOINT_PROBE(sched, sched_switch)
 *
 * Supporting helpers live in progs/l6_sched_helpers.h.
 * ==============================================================================
 */

#include "l6_sched_helpers.h"

TRACEPOINT_PROBE(syscalls, sys_enter_futex)
{
#ifdef KRAY_BPF_CORE
    const u32 cmd = ((u32)args->args[1]) & 0x7fU;
#else
    const u32 raw_op = args->op ? (u32)args->op : (u32)args->args[1];
    const u32 cmd = raw_op & 0x7fU;
#endif
    if (is_futex_wait_cmd(cmd)) {
        const u64 pid_tgid = bpf_get_current_pid_tgid();
        futex_record_wait_enter((u32)(pid_tgid >> 32), (u32)pid_tgid);
    } else if (is_futex_wake_cmd(cmd)) {
        const u64 pid_tgid = bpf_get_current_pid_tgid();
        const u32 tgid = (u32)(pid_tgid >> 32);
        const u32 tid  = (u32)pid_tgid;
        struct tid_ctx_t *wctx = active_ctx_map.lookup(&tid);
        if (wctx && wctx->req_id != 0 && wctx->call_depth == 0 &&
            wctx->parent_tid == 0 && wctx->handoff_state == 0) {
            const u64 now = bpf_ktime_get_ns();
            publish_handoff_slot_ex(
                tgid, wctx->req_id, now,
                wctx->req_start_ts ? wctx->req_start_ts : now,
                tid,
                wctx->saddr, wctx->daddr, wctx->sport, wctx->dport,
                (u8)bpf_get_smp_processor_id(),
                wctx->flow_proto, wctx->flow_family);
            wctx->handoff_state = 1;
        }
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_futex)
{
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    const u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (args->ret < 0 && args->ret != -11) {
        if (tctx)
            tctx->futex_enter_ts = 0;
        return 0;
    }

    if (tctx && ((tctx->req_id != 0 && tctx->in_target_sendmsg != 2) || tctx->call_depth > 0)) {
        if (tctx->req_id != 0 && tctx->futex_enter_ts != 0) {
            const u64 futex_dur = kray_safe_delta_ns(bpf_ktime_get_ns(), tctx->futex_enter_ts);
            kray_maybe_capture_user_stack(args, tctx->req_id, tgid, tid, OSI_L6_PRE_COMPUTE, futex_dur, tctx->flags);
        }
        return 0;
    }

    const u64 saved_futex_ts = tctx ? tctx->futex_enter_ts : 0;
    const u64 now = bpf_ktime_get_ns();
    struct handoff_slot_t claimed = {0};
    if (claim_handoff_slot(tgid, tid, now, false, &claimed)) {
        (void)l6_init_handoff_tid_ctx(
            tgid, tid, claimed.waker_tid, claimed.waker_tid,
            &claimed, claimed.wakeup_ts, now, saved_futex_ts, claimed.req_start_ts);
    }
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_fork)
{
    const u32 parent_tid = (u32)args->parent_pid;
    const u32 child_tid  = (u32)args->child_pid;

    struct tid_ctx_t *pctx = active_ctx_map.lookup(&parent_tid);
    if (!pctx || pctx->req_id == 0)
        return 0;

    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return 0;

    active_ctx_map.update(&child_tid, zero_template);
    struct tid_ctx_t *cctx = active_ctx_map.lookup(&child_tid);
    if (cctx) {
        cctx->req_id        = pctx->req_id;
        cctx->req_start_ts  = pctx->req_start_ts;
        cctx->last_stage_ts = pctx->last_stage_ts ? pctx->last_stage_ts : bpf_ktime_get_ns();
        cctx->pid           = pctx->pid;
        cctx->tid           = child_tid;
        cctx->parent_tid    = parent_tid;
        cctx->origin_tid    = pctx->origin_tid ? pctx->origin_tid : parent_tid;
        cctx->saddr         = pctx->saddr;
        cctx->daddr         = pctx->daddr;
        cctx->sport         = pctx->sport;
        cctx->dport         = pctx->dport;
        cctx->flow_proto    = pctx->flow_proto;
        cctx->flow_family   = pctx->flow_family;
        cctx->flags         = pctx->flags | FLAG_THREAD_HANDOFF;
    }
    return 0;
}

TRACEPOINT_PROBE(sched, sched_waking)
{
    const u64 pid_tgid   = bpf_get_current_pid_tgid();
    const u32 tgid       = (u32)(pid_tgid >> 32);
    const u32 waker_tid  = (u32)pid_tgid;
    const u32 target_tid = (u32)args->pid;

    struct tid_ctx_t *wctx = active_ctx_map.lookup(&waker_tid);
    if (!wctx || wctx->req_id == 0 || waker_tid == target_tid ||
        wctx->in_target_sendmsg != 0 || wctx->call_depth != 0 || wctx->parent_tid != 0)
        return 0;

    struct tid_ctx_t *existing_tctx = active_ctx_map.lookup(&target_tid);
    if (!sched_waking_is_valid_target(wctx, existing_tctx, args->comm))
        return 0;
    const u64 saved_futex_ts = existing_tctx ? existing_tctx->futex_enter_ts : 0;

    const u64 now = bpf_ktime_get_ns();
    struct handoff_slot_t slot = {0};
    u64 cmp_start_ts = 0;
    if (!sched_waking_select_slot(tgid, target_tid, now, wctx, &slot, &cmp_start_ts))
        return 0;

    (void)l6_init_handoff_tid_ctx(
        tgid, target_tid, waker_tid, wctx->origin_tid ? wctx->origin_tid : waker_tid,
        &slot, now, now, saved_futex_ts, cmp_start_ts);
    return 0;
}

TRACEPOINT_PROBE(sched, sched_wakeup)
{
    const u32 target_tid = (u32)args->pid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&target_tid);
    if (tctx && tctx->req_id != 0)
        tctx->wakeup_ts = bpf_ktime_get_ns();
    return 0;
}

TRACEPOINT_PROBE(sched, sched_switch)
{
    const u32 prev_tid = (u32)args->prev_pid;
    const u32 next_tid = (u32)args->next_pid;

    struct tid_ctx_t *pctx = active_ctx_map.lookup(&prev_tid);
    struct tid_ctx_t *nctx = active_ctx_map.lookup(&next_tid);
    const bool track_prev = (pctx != NULL && pctx->req_id != 0);
    const bool track_next = (nctx != NULL && nctx->req_id != 0 &&
                             !(nctx->in_target_sendmsg != 0 && nctx->call_depth == 0) &&
                             (nctx->wakeup_ts != 0 || nctx->off_cpu_enter_ts != 0));
    if (!track_prev && !track_next)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    if (track_prev) {
        pctx->off_cpu_enter_ts = now;
        pctx->prev_cpu_id      = (u8)bpf_get_smp_processor_id();
    }
    if (track_next)
        sched_switch_emit_resume(nctx, next_tid, now);
    return 0;
}
