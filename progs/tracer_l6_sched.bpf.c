/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l6_sched.bpf.c — Layer 6 Scheduler & Futex PreCompute Gate
 * ==============================================================================
 * Upstream References & Performance Standards:
 *   - BCC Libbpf Tools: ref/oss/oss_bcc/libbpf-tools/runqlat.bpf.c, ref/oss/oss_bcc/libbpf-tools/wakeuptime.bpf.c
 *   - Brendan Gregg, "BPF Performance Tools", Chapter 6 (CPUs / Scheduler Latency & Wakeups)
 *   - Kernel Scheduler Subsystem: ref/local/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/
 *   - 64-Slot Lock-Free FIFO Ring Handoff (HANDOFF_RING_SIZE = 64): README.md
 * ==============================================================================
 */

#include "kray_common.h"

static __always_inline bool is_futex_wait_cmd(u32 cmd)
{
    return cmd == 0 || cmd == 6 || cmd == 9 || cmd == 11 || cmd == 13;
}

static __always_inline bool is_futex_wake_cmd(u32 cmd)
{
    return cmd == 1 || cmd == 3 || cmd == 4 || cmd == 5 || cmd == 7 || cmd == 10 || cmd == 12;
}

static __always_inline void futex_record_wait_enter(u32 tgid, u32 tid, u64 now)
{
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx) {
        u32 target_pid = get_target_pid();
        if (target_pid != 0 && tgid != target_pid)
            return;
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
        tctx->futex_enter_ts = now;
}

TRACEPOINT_PROBE(syscalls, sys_enter_futex)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u64 now  = bpf_ktime_get_ns();

#ifdef KRAY_BPF_CORE
    u32 cmd = ((u32)args->args[1]) & 0x7f;
#else
    u32 raw_op = args->op ? (u32)args->op : (u32)args->args[1];
    u32 cmd = raw_op & 0x7f;
#endif

    if (is_futex_wait_cmd(cmd)) {
        futex_record_wait_enter(tgid, tid, now);
    } else if (is_futex_wake_cmd(cmd)) {
        struct tid_ctx_t *wctx = active_ctx_map.lookup(&tid);
        if (wctx && wctx->req_id != 0 && wctx->call_depth == 0 &&
            wctx->parent_tid == 0 && wctx->handoff_state == 0) {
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
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (args->ret < 0 && args->ret != -11) {
        if (tctx)
            tctx->futex_enter_ts = 0;
        return 0;
    }

    if (tctx && ((tctx->req_id != 0 && tctx->in_target_sendmsg != 2) || tctx->call_depth > 0))
        return 0;

    u64 saved_futex_ts = tctx ? tctx->futex_enter_ts : 0;
    u64 now = bpf_ktime_get_ns();
    struct handoff_slot_t claimed = {};
    if (claim_handoff_slot(tgid, tid, now, false, &claimed)) {
        u32 zero_idx = 0;
        struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
        if (!zero_template)
            return 0;
        active_ctx_map.update(&tid, zero_template);
        tctx = active_ctx_map.lookup(&tid);
        if (tctx) {
            u64 req_t0 = claimed.req_start_ts;
            if (saved_futex_ts != 0 && req_t0 != 0 && saved_futex_ts < req_t0)
                saved_futex_ts = 0;
            tctx->req_id         = claimed.req_id;
            tctx->req_start_ts   = req_t0 ? req_t0 : now;
            tctx->last_stage_ts  = now;
            tctx->futex_enter_ts = saved_futex_ts;
            tctx->wakeup_ts      = claimed.wakeup_ts;
            tctx->pid            = tgid;
            tctx->tid            = tid;
            tctx->parent_tid     = claimed.waker_tid;
            tctx->origin_tid     = claimed.waker_tid;
            tctx->saddr          = claimed.saddr;
            tctx->daddr          = claimed.daddr;
            tctx->sport          = claimed.sport;
            tctx->dport          = claimed.dport;
            tctx->prev_cpu_id    = claimed.prev_cpu_id;
            tctx->flow_proto     = claimed.flow_proto;
            tctx->flow_family    = claimed.flow_family;
            tctx->handoff_state  = 2;
            tctx->handoff_unconfirmed = 1;
            tctx->flags         |= FLAG_THREAD_HANDOFF;
        }
    }
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_fork)
{
    u32 parent_tid = (u32)args->parent_pid;
    u32 child_tid  = (u32)args->child_pid;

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
        cctx->tid          = child_tid;
        cctx->parent_tid   = parent_tid;
        cctx->origin_tid   = pctx->origin_tid ? pctx->origin_tid : parent_tid;
        cctx->saddr        = pctx->saddr;
        cctx->daddr        = pctx->daddr;
        cctx->sport        = pctx->sport;
        cctx->dport        = pctx->dport;
        cctx->flow_proto   = pctx->flow_proto;
        cctx->flow_family  = pctx->flow_family;
        cctx->flags        = pctx->flags | FLAG_THREAD_HANDOFF;
    }
    return 0;
}

static __always_inline bool sched_waking_is_valid_target(
    const struct tid_ctx_t *wctx, const struct tid_ctx_t *existing_tctx, const char *args_comm)
{
    if (existing_tctx &&
        ((existing_tctx->req_id != 0 && existing_tctx->in_target_sendmsg != 2) ||
         existing_tctx->call_depth > 0))
        return false;
    char waker_comm[16] = {};
    char target_comm[16] = {};
    bpf_get_current_comm(&waker_comm, sizeof(waker_comm));
    bpf_probe_read_kernel(target_comm, sizeof(target_comm), args_comm);
    u64 w0 = 0, w1 = 0, t0 = 0, t1 = 0;
    __builtin_memcpy(&w0, waker_comm, 8);
    __builtin_memcpy(&w1, waker_comm + 8, 8);
    __builtin_memcpy(&t0, target_comm, 8);
    __builtin_memcpy(&t1, target_comm + 8, 8);
    /* "kray-dae" (0x6561642d7961726bULL) / "tracer_d" (0x645f726563617274ULL) in little-endian */
    if (t0 == 0x6561642d7961726bULL || t0 == 0x645f726563617274ULL)
        return false;
    bool same_tgid = (existing_tctx && existing_tctx->pid == wctx->pid);
    bool same_comm = (waker_comm[0] != 0 && w0 == t0 && w1 == t1);
    return same_tgid || same_comm;
}

static __always_inline void clear_waker_handoff_ctx(struct tid_ctx_t *wctx)
{
    wctx->req_id           = 0;
    wctx->handoff_state    = 2;
    wctx->wakeup_ts        = 0;
    wctx->off_cpu_enter_ts = 0;
    wctx->futex_enter_ts   = 0;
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

    struct handoff_slot_t claimed = {};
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

TRACEPOINT_PROBE(sched, sched_waking)
{
    u64 pid_tgid   = bpf_get_current_pid_tgid();
    u32 tgid       = (u32)(pid_tgid >> 32);
    u32 waker_tid  = (u32)pid_tgid;
    u32 target_tid = (u32)args->pid;

    struct tid_ctx_t *wctx = active_ctx_map.lookup(&waker_tid);
    if (!wctx || wctx->req_id == 0 || waker_tid == target_tid ||
        wctx->in_target_sendmsg != 0 || wctx->call_depth != 0 || wctx->parent_tid != 0)
        return 0;

    struct tid_ctx_t *existing_tctx = active_ctx_map.lookup(&target_tid);
    if (!sched_waking_is_valid_target(wctx, existing_tctx, args->comm))
        return 0;
    u64 saved_futex_ts = existing_tctx ? existing_tctx->futex_enter_ts : 0;

    u64 now = bpf_ktime_get_ns();
    struct handoff_slot_t slot = {};
    u64 cmp_start_ts = 0;
    if (!sched_waking_select_slot(tgid, target_tid, now, wctx, &slot, &cmp_start_ts))
        return 0;

    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return 0;
    active_ctx_map.update(&target_tid, zero_template);
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&target_tid);
    if (!tctx)
        return 0;

    if (saved_futex_ts != 0 && cmp_start_ts != 0 && saved_futex_ts < cmp_start_ts)
        saved_futex_ts = 0;
    tctx->req_id              = slot.req_id;
    tctx->req_start_ts        = slot.req_start_ts ? slot.req_start_ts : now;
    tctx->last_stage_ts       = now;
    tctx->futex_enter_ts      = saved_futex_ts;
    tctx->wakeup_ts           = now;
    tctx->pid                 = tgid;
    tctx->tid                 = target_tid;
    tctx->parent_tid          = waker_tid;
    tctx->origin_tid          = wctx->origin_tid ? wctx->origin_tid : waker_tid;
    tctx->saddr               = slot.saddr;
    tctx->daddr               = slot.daddr;
    tctx->sport               = slot.sport;
    tctx->dport               = slot.dport;
    tctx->prev_cpu_id         = slot.prev_cpu_id;
    tctx->flow_proto          = slot.flow_proto;
    tctx->flow_family         = slot.flow_family;
    tctx->handoff_state       = 2;
    tctx->handoff_unconfirmed = 1;
    tctx->flags               = FLAG_THREAD_HANDOFF;
    return 0;
}

TRACEPOINT_PROBE(sched, sched_wakeup)
{
    u32 target_tid = (u32)args->pid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&target_tid);
    if (tctx && tctx->req_id != 0)
        tctx->wakeup_ts = bpf_ktime_get_ns();
    return 0;
}

static __always_inline void sched_switch_emit_resume(
    struct tid_ctx_t *nctx, u32 next_tid, u64 now)
{
    u8 cur_cpu = (u8)bpf_get_smp_processor_id();
    nctx->target_cpu_id = cur_cpu;

    u64 runq_ns = kray_safe_delta_ns(now, nctx->wakeup_ts);
    u64 total_off_cpu_ns = (nctx->off_cpu_enter_ts != 0 && now > nctx->off_cpu_enter_ts)
                               ? (now - nctx->off_cpu_enter_ts)
                               : runq_ns;
    u64 lock_wait_ns = 0;
    if (nctx->futex_enter_ts && nctx->wakeup_ts > nctx->futex_enter_ts &&
        (nctx->req_start_ts == 0 || nctx->futex_enter_ts >= nctx->req_start_ts)) {
        lock_wait_ns = nctx->wakeup_ts - nctx->futex_enter_ts;
    }

    nctx->acc_off_cpu_ns += total_off_cpu_ns;
    u64 emit_dur = (nctx->call_depth == 0) ? runq_ns : total_off_cpu_ns;
    u64 capped_lock = (lock_wait_ns > 0xFFFFFFFFULL) ? 0xFFFFFFFFULL : lock_wait_ns;
    u64 encoded_ip = (capped_lock << 16) | (((u64)nctx->prev_cpu_id & 0xff) << 8) | ((u64)cur_cpu & 0xff);

    nctx->off_cpu_enter_ts = 0;
    nctx->wakeup_ts        = 0;
    nctx->futex_enter_ts   = 0;
    emit_kray_event(
        nctx->req_id, encoded_ip, now, emit_dur,
        nctx->pid, next_tid, nctx->parent_tid,
        nctx->saddr, nctx->daddr, nctx->sport, nctx->dport,
        LAYER_USER_ENTRY, 0, OSI_L6_PRE_COMPUTE, nctx->flags);
}

TRACEPOINT_PROBE(sched, sched_switch)
{
    u32 prev_tid = (u32)args->prev_pid;
    u32 next_tid = (u32)args->next_pid;
    u64 now      = bpf_ktime_get_ns();

    struct tid_ctx_t *pctx = active_ctx_map.lookup(&prev_tid);
    if (pctx && pctx->req_id != 0) {
        pctx->off_cpu_enter_ts = now;
        pctx->prev_cpu_id      = (u8)bpf_get_smp_processor_id();
    }

    struct tid_ctx_t *nctx = active_ctx_map.lookup(&next_tid);
    if (nctx && nctx->req_id != 0 && !(nctx->in_target_sendmsg != 0 && nctx->call_depth == 0) &&
        (nctx->wakeup_ts != 0 || nctx->off_cpu_enter_ts != 0)) {
        sched_switch_emit_resume(nctx, next_tid, now);
    }
    return 0;
}
