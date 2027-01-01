/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_always_on_backfill.h — Aligned Event Writer, Histogram & Backfill
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Provides naturally-aligned 64B event writes, per-CPU log2(us) histogram
 * bucketing, and causal stage backfill emission for Always-On exemplars.
 * ==============================================================================
 */
#ifndef PROGS_KRAY_ALWAYS_ON_BACKFILL_H
#define PROGS_KRAY_ALWAYS_ON_BACKFILL_H

#ifndef KRAY_USER_DAEMON

/* Naturally aligned 64-byte view identical to struct kray_event_t (zero padding).
 * Allows LLVM BPF codegen to emit native 64/32/16-bit stores into 8-byte-aligned
 * ringbuf and per-CPU map records instead of byte-by-byte shift stores. */
struct kray_event_aligned_t {
    u64 req_id;
    u64 ip;
    u64 timestamp;
    u64 duration_ns;
    u32 pid;
    u32 tid;
    u32 parent_tid;
    u32 src_ip;
    u32 dst_ip;
    u16 src_port;
    u16 dst_port;
    u8  layer_type;
    u8  is_return;
    u8  call_depth;
    u8  flags;
    u32 drop_count;
};
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct kray_event_aligned_t) == sizeof(struct kray_event_t),
               "kray_event_aligned_t size must match kray_event_t");
_Static_assert(__builtin_offsetof(struct kray_event_aligned_t, drop_count) ==
               __builtin_offsetof(struct kray_event_t, drop_count),
               "kray_event_aligned_t drop_count offset must match kray_event_t");
#endif

/* Forward declarations (top-down stepdown order) */
static __always_inline void kray_write_event_aligned(
    void *dst_raw, u64 req_id, u64 ip, u64 ts, u64 dur_ns,
    u32 pid, u32 tid, u32 parent_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 layer_type, u8 is_return, u8 call_depth, u8 flags, u32 drop_count);
static __always_inline int kray_ringbuf_emit_raw(const struct kray_event_aligned_t *src_raw);
static KRAY_NOINLINE void kray_always_on_record_hist(u32 layer_idx, u64 dur_ns);
static __always_inline u32 kray_hist_layer_idx(u8 layer_type, u8 call_depth, u8 is_return);
static __always_inline void kray_always_on_emit_all_backfills(
    u64 req_id, u64 ts, u32 layer_idx, bool is_user_exit,
    u64 prev_stage3_ns, u64 prev_stage6_ns,
    struct kray_req_exemplar_t *ex, struct kray_always_on_stats_t *st);
static __always_inline void kray_always_on_emit_one_backfill(
    u64 req_id, u64 ts, u32 stage_idx, u64 stage_dur, u8 smask,
    struct kray_req_exemplar_t *ex, struct kray_always_on_stats_t *st);
static KRAY_NOINLINE int kray_emit_backfill_stage(
    u64 req_id, u64 ts, u32 stage_idx, u64 stage_dur,
    const struct kray_req_exemplar_t *ex);
static __always_inline u32 kray_latency_bucket(u64 dur_ns);
static __always_inline u32 kray_log2_u64(u64 val);

static __always_inline void kray_write_event_aligned(
    void *dst_raw, u64 req_id, u64 ip, u64 ts, u64 dur_ns,
    u32 pid, u32 tid, u32 parent_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 layer_type, u8 is_return, u8 call_depth, u8 flags, u32 drop_count)
{
    struct kray_event_aligned_t *ev = (struct kray_event_aligned_t *)dst_raw;
    ev->req_id      = req_id;
    ev->ip          = ip;
    ev->timestamp   = ts;
    ev->duration_ns = dur_ns;
    ev->pid         = pid;
    ev->tid         = tid;
    ev->parent_tid  = parent_tid;
    ev->src_ip      = saddr;
    ev->dst_ip      = daddr;
    ev->src_port    = sport;
    ev->dst_port    = dport;
    ev->layer_type  = layer_type;
    ev->is_return   = is_return;
    ev->call_depth  = call_depth;
    ev->flags       = flags;
    ev->drop_count  = drop_count;
}

static __always_inline int kray_ringbuf_emit_raw(const struct kray_event_aligned_t *src_raw)
{
    u32 zero = 0;
    void *ev_raw = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev_raw) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return 0;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
    __builtin_memcpy(ev_raw, src_raw, sizeof(struct kray_event_t));
    ((struct kray_event_aligned_t *)ev_raw)->drop_count = cnt ? (u32)(*cnt) : 0U;
#ifdef KRAY_BPF_CORE
    /* Preceding backfill stages used BPF_RB_NO_WAKEUP, so force a single wakeup here. */
    events.ringbuf_submit(ev_raw, BPF_RB_FORCE_WAKEUP);
#else
    events.ringbuf_submit(ev_raw, 0);
#endif
    return 1;
}

static KRAY_NOINLINE void kray_always_on_record_hist(u32 layer_idx, u64 dur_ns)
{
    if (dur_ns == 0)
        return;
    struct kray_layer_hist_t *hist = layer_hist_map.lookup(&layer_idx);
    if (!hist)
        return;
    const u32 bucket = kray_latency_bucket(dur_ns) & (KRAY_HIST_BUCKETS - 1U);
    hist->buckets[bucket]++;
    hist->count++;
    hist->sum_ns += dur_ns;
    if (dur_ns > hist->max_ns)
        hist->max_ns = dur_ns;
}

static __always_inline u32 kray_hist_layer_idx(u8 layer_type, u8 call_depth, u8 is_return)
{
    if (layer_type == LAYER_USER_FUNC)
        return 6U;
    if (layer_type == LAYER_USER_EXIT && is_return == 0)
        return 6U;
    if (call_depth == OSI_L2_DATALINK)
        return 0U;
    if (call_depth == OSI_L3_IP)
        return 1U;
    if (call_depth == OSI_L4_TCP)
        return 2U;
    if (call_depth == OSI_L4_SOCKET)
        return 3U;
    if (call_depth == OSI_L5_SYSCALL_MEM)
        return 4U;
    if (call_depth == OSI_L6_PRE_COMPUTE)
        return 5U;
    if (call_depth == OSI_L7_APP)
        return 6U;
    if (layer_type == LAYER_INGRESS_NIC || layer_type == LAYER_EGRESS_NIC)
        return 0U;
    if (layer_type == LAYER_USER_ENTRY || layer_type == LAYER_USER_EXIT)
        return 3U;
    return 2U;
}

static __always_inline void kray_always_on_emit_all_backfills(
    u64 req_id, u64 ts, u32 layer_idx, bool is_user_exit,
    u64 prev_stage3_ns, u64 prev_stage6_ns,
    struct kray_req_exemplar_t *ex, struct kray_always_on_stats_t *st)
{
    const u8 smask = ex->stage_mask;
    if (layer_idx != 0)
        kray_always_on_emit_one_backfill(req_id, ts, 0, ex->stage_ns[0], smask, ex, st);
    if (layer_idx != 1)
        kray_always_on_emit_one_backfill(req_id, ts, 1, ex->stage_ns[1], smask, ex, st);
    if (layer_idx != 2)
        kray_always_on_emit_one_backfill(req_id, ts, 2, ex->stage_ns[2], smask, ex, st);
    if (layer_idx != 3 || is_user_exit) {
        const u64 s3_dur = (layer_idx == 3) ? prev_stage3_ns : ex->stage_ns[3];
        kray_always_on_emit_one_backfill(req_id, ts, 3, s3_dur, smask, ex, st);
    }
    if (layer_idx != 4)
        kray_always_on_emit_one_backfill(req_id, ts, 4, ex->stage_ns[4], smask, ex, st);
    if (layer_idx != 5)
        kray_always_on_emit_one_backfill(req_id, ts, 5, ex->stage_ns[5], smask, ex, st);
    if (layer_idx != 6 || (is_user_exit && ex->l7_ip != 0)) {
        const u64 s6_dur = (layer_idx == 6) ? prev_stage6_ns : ex->stage_ns[6];
        kray_always_on_emit_one_backfill(req_id, ts, 6, s6_dur, smask, ex, st);
    }
}

static __always_inline void kray_always_on_emit_one_backfill(
    u64 req_id, u64 ts, u32 stage_idx, u64 stage_dur, u8 smask,
    struct kray_req_exemplar_t *ex, struct kray_always_on_stats_t *st)
{
    if ((smask & (1U << stage_idx)) == 0)
        return;
    if (kray_emit_backfill_stage(req_id, ts, stage_idx, stage_dur, ex) && st)
        st->exemplar_emitted++;
}

static KRAY_NOINLINE int kray_emit_backfill_stage(
    u64 req_id, u64 ts, u32 stage_idx, u64 stage_dur,
    const struct kray_req_exemplar_t *ex)
{
    if (stage_dur == 0)
        return 0;
    u32 zero = 0;
    void *ev_raw = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev_raw) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return 0;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
    u8 ltype = LAYER_KERNEL_NET;
    u8 is_ret = 0;
    u8 cdepth = OSI_L4_TCP;
    u64 ip_val = 0;
    if (stage_idx == 0) {
        ltype = LAYER_INGRESS_NIC; cdepth = OSI_L2_DATALINK;
    } else if (stage_idx == 1) {
        ltype = LAYER_KERNEL_NET;  cdepth = OSI_L3_IP;
    } else if (stage_idx == 2) {
        ltype = LAYER_KERNEL_NET;  cdepth = OSI_L4_TCP;
    } else if (stage_idx == 3) {
        ltype = LAYER_USER_ENTRY;  cdepth = OSI_L4_SOCKET;
    } else if (stage_idx == 4) {
        ltype = LAYER_USER_ENTRY;  cdepth = OSI_L5_SYSCALL_MEM;
    } else if (stage_idx == 5) {
        ltype = LAYER_USER_ENTRY;  cdepth = OSI_L6_PRE_COMPUTE;
    } else {
        ltype = LAYER_USER_FUNC;   is_ret = 1; cdepth = 0; ip_val = ex->l7_ip;
    }
    kray_write_event_aligned(
        ev_raw, req_id, ip_val, ts, stage_dur,
        ex->pid, ex->tid, ex->parent_tid, ex->saddr, ex->daddr,
        ex->sport, ex->dport, ltype, is_ret, cdepth, 0, cnt ? (u32)(*cnt) : 0U);
#ifdef KRAY_BPF_CORE
    /* Suppress intermediate backfill wakeups; triggering event wakes epoll once. */
    events.ringbuf_submit(ev_raw, BPF_RB_NO_WAKEUP);
#else
    events.ringbuf_submit(ev_raw, 0);
#endif
    return 1;
}

static __always_inline u32 kray_latency_bucket(u64 dur_ns)
{
    const u64 dur_us = dur_ns / 1000ULL;
    if (dur_us == 0)
        return 0U;
    u32 bucket = kray_log2_u64(dur_us) + 1U;
    if (bucket >= KRAY_HIST_BUCKETS)
        bucket = KRAY_HIST_BUCKETS - 1U;
    return bucket;
}

static __always_inline u32 kray_log2_u64(u64 val)
{
    u32 result = 0;
    if (val >> 32) { val >>= 32; result += 32; }
    if (val >> 16) { val >>= 16; result += 16; }
    if (val >> 8)  { val >>= 8;  result += 8;  }
    if (val >> 4)  { val >>= 4;  result += 4;  }
    if (val >> 2)  { val >>= 2;  result += 2;  }
    if (val >> 1)  {             result += 1;  }
    return result;
}

#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_ALWAYS_ON_BACKFILL_H */
