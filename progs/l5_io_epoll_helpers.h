/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l5_io_epoll_helpers.h — Layer 5 Epoll Multiplexing & Block I/O Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Shared static __always_inline handlers for sys_enter/exit_epoll_{p,}wait
 * (eliminating illegal cross-section BPF program calls) and block I/O tracking.
 * ==============================================================================
 */
#ifndef PROGS_L5_IO_EPOLL_HELPERS_H
#define PROGS_L5_IO_EPOLL_HELPERS_H

#include "l5_recv_helpers.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline int handle_epoll_enter(void);
static __always_inline int handle_epoll_exit(long ret_val);
static __always_inline int handle_block_rq_insert_common(u32 dev, u64 sector, u32 nr_sector);
static __always_inline int handle_block_rq_issue_common(u32 dev, u64 sector, u32 nr_sector);
static __always_inline int handle_block_rq_complete_common(u32 dev, u64 sector, u32 nr_sector);
static __always_inline int handle_block_rq_complete_args(const void *raw_args);

static __always_inline int handle_epoll_enter(void)
{
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    const u64 now  = bpf_ktime_get_ns();

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx) {
        const u32 target_pid = get_target_pid();
        if (target_pid != 0 && tgid != target_pid)
            return 0;
        tctx = acquire_or_reset_tid_ctx(tid, NULL);
        if (tctx) {
            tctx->pid = tgid;
            tctx->tid = tid;
        }
    }
    if (tctx) {
        tctx->epoll_enter_ts = now;
        if (tctx->call_depth == 0) {
            tctx->req_id         = 0;
            tctx->wakeup_ts      = 0;
            tctx->futex_enter_ts = 0;
            tctx->handoff_state  = 0;
        }
    }
    return 0;
}

static __always_inline int handle_epoll_exit(long ret_val)
{
    const u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->epoll_enter_ts == 0)
        return 0;
    if (ret_val <= 0) {
        tctx->epoll_enter_ts  = 0;
        tctx->epoll_wait_ns   = 0;
        tctx->epoll_ready_rem = 0;
        return 0;
    }
    const u64 now = bpf_ktime_get_ns();
    tctx->epoll_wait_ns   = kray_safe_delta_ns(now, tctx->epoll_enter_ts);
    tctx->epoll_ready_rem = (u32)ret_val;
    tctx->epoll_enter_ts  = 0;
    return 0;
}

static __always_inline int handle_block_rq_insert_common(u32 dev, u64 sector, u32 nr_sector)
{
    const u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->req_id == 0)
        return 0;
    const struct bio_key_t bkey = { .dev = dev, .sector = sector };
    const struct bio_state_t bstate = {
        .issue_ts = bpf_ktime_get_ns(),
        .req_id   = tctx->req_id,
        .tid      = tid,
        .bytes    = nr_sector * 512U,
    };
    inflight_bio_map.update(&bkey, &bstate);
    return 0;
}

static __always_inline int handle_block_rq_issue_common(u32 dev, u64 sector, u32 nr_sector)
{
    const struct bio_key_t bkey = { .dev = dev, .sector = sector };
    struct bio_state_t *existing = inflight_bio_map.lookup(&bkey);
    if (existing) {
        existing->issue_ts = bpf_ktime_get_ns();
        return 0;
    }
    return handle_block_rq_insert_common(dev, sector, nr_sector);
}

static __always_inline int handle_block_rq_complete_common(u32 dev, u64 sector, u32 nr_sector)
{
    const struct bio_key_t bkey = { .dev = dev, .sector = sector };
    struct bio_state_t *bstate = inflight_bio_map.lookup(&bkey);
    if (!bstate)
        return 0;
    const u64 now = bpf_ktime_get_ns();
    const u64 bio_dur = kray_safe_delta_ns(now, bstate->issue_ts);
    const u64 bio_bytes = (u64)nr_sector * 512ULL;
    const u32 orig_tid = bstate->tid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&orig_tid);
    if (tctx) {
        tctx->acc_block_io_ns += bio_dur;
        const u64 encoded_ip = ((u64)tctx->page_faults << 32) | bio_bytes;
        emit_kray_event(
            bstate->req_id, encoded_ip, now, bio_dur,
            tctx->pid, orig_tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_ENTRY, 0, OSI_L5_SYSCALL_MEM, tctx->flags);
    }
    inflight_bio_map.delete(&bkey);
    return 0;
}

static __always_inline int handle_block_rq_complete_args(const void *raw_args)
{
    u32 dev = 0;
    u64 sector = 0;
    u32 nr_sector = 0;
#if defined(KRAY_BPF_CORE) && defined(__bpf__)
    if (bpf_core_type_exists(struct trace_event_raw_block_rq_completion___kray)) {
        const struct trace_event_raw_block_rq_completion___kray *ev = raw_args;
        dev       = BPF_CORE_READ(ev, dev);
        sector    = BPF_CORE_READ(ev, sector);
        nr_sector = BPF_CORE_READ(ev, nr_sector);
    } else if (bpf_core_type_exists(struct trace_event_raw_block_rq_complete___kray)) {
        const struct trace_event_raw_block_rq_complete___kray *ev = raw_args;
        dev       = BPF_CORE_READ(ev, dev);
        sector    = BPF_CORE_READ(ev, sector);
        nr_sector = BPF_CORE_READ(ev, nr_sector);
    }
#else
    const struct {
        u32 dev;
        u64 sector;
        u32 nr_sector;
    } *ev = raw_args;
    dev       = ev->dev;
    sector    = ev->sector;
    nr_sector = ev->nr_sector;
#endif
    return handle_block_rq_complete_common(dev, sector, nr_sector);
}

#endif /* PROGS_L5_IO_EPOLL_HELPERS_H */
