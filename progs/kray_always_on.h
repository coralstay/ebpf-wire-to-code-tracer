/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_always_on.h — Always-On In-Kernel log2 Histogram & RingBuf Emission
 * ==============================================================================
 * Kernel / KRAY_USER_SIM only (omitted when KRAY_USER_DAEMON is defined).
 * Implements per-CPU log2(us) latency histograms, tail/anomaly exemplar gating,
 * causal stage backfill, and zero-copy RingBuffer telemetry submission.
 * ==============================================================================
 */
#ifndef PROGS_KRAY_ALWAYS_ON_H
#define PROGS_KRAY_ALWAYS_ON_H

#include "kray_maps.h"

#ifndef KRAY_USER_DAEMON

static __always_inline u32 kray_log2_u64(u64 v)
{
    u32 r = 0;
    if (v >> 32) { v >>= 32; r += 32; }
    if (v >> 16) { v >>= 16; r += 16; }
    if (v >> 8)  { v >>= 8;  r += 8;  }
    if (v >> 4)  { v >>= 4;  r += 4;  }
    if (v >> 2)  { v >>= 2;  r += 2;  }
    if (v >> 1)  {           r += 1;  }
    return r;
}

static __always_inline u32 kray_latency_bucket(u64 dur_ns)
{
    u64 dur_us = dur_ns / 1000ULL;
    if (dur_us == 0)
        return 0U;
    u32 b = kray_log2_u64(dur_us) + 1U;
    if (b >= KRAY_HIST_BUCKETS)
        b = KRAY_HIST_BUCKETS - 1U;
    return b;
}

static __always_inline u32 kray_hist_layer_idx(u8 layer_type, u8 call_depth, u8 is_return)
{
    if (layer_type == LAYER_USER_FUNC)
        return 6U; /* L7_APP (native Uprobe/Uretprobe) */
    if (layer_type == LAYER_USER_EXIT && is_return == 0)
        return 6U; /* L7_APP (userspace recvmsg -> sendmsg processing gap) */
    if (call_depth == OSI_L2_DATALINK)
        return 0U; /* L2_DATALINK */
    if (call_depth == OSI_L3_IP)
        return 1U; /* L3_IP */
    if (call_depth == OSI_L4_TCP)
        return 2U; /* L4_TRANSPORT */
    if (call_depth == OSI_L4_SOCKET)
        return 3U; /* L4.5_SOCKET (sk_rcvbuf dwell / sk_sndbuf send wait) */
    if (call_depth == OSI_L5_SYSCALL_MEM)
        return 4U; /* L5_SYSCALL */
    if (call_depth == OSI_L6_PRE_COMPUTE)
        return 5U; /* L6_SCHED */
    if (call_depth == OSI_L7_APP)
        return 6U; /* L7_APP */
    if (layer_type == LAYER_INGRESS_NIC || layer_type == LAYER_EGRESS_NIC)
        return 0U;
    if (layer_type == LAYER_USER_ENTRY || layer_type == LAYER_USER_EXIT)
        return 3U;
    return 2U;
}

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
    events.ringbuf_submit(ev_raw, 0);
    return 1;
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
    events.ringbuf_submit(ev_raw, 0);
    return 1;
}

static KRAY_NOINLINE void kray_always_on_record_hist(u32 layer_idx, u64 dur_ns)
{
    if (dur_ns == 0)
        return;
    struct kray_layer_hist_t *hist = layer_hist_map.lookup(&layer_idx);
    if (!hist)
        return;
    u32 b = kray_latency_bucket(dur_ns) & (KRAY_HIST_BUCKETS - 1U);
    hist->buckets[b]++;
    hist->count++;
    hist->sum_ns += dur_ns;
    if (dur_ns > hist->max_ns)
        hist->max_ns = dur_ns;
}

static __always_inline u8 kray_always_on_effective_flags(const struct kray_event_aligned_t *ev)
{
    u8 eff_flags = ev->flags;
    /* Bit 0x02 is FLAG_TCP_RST only on L2/L3/L4 network layers (on L7 it is FLAG_STRIPPED_SYMBOL) */
    if (ev->layer_type != LAYER_INGRESS_NIC &&
        ev->layer_type != LAYER_KERNEL_NET &&
        ev->layer_type != LAYER_EGRESS_NIC) {
        eff_flags &= (u8)(~FLAG_TCP_RST);
    }
    return eff_flags;
}

static __always_inline struct kray_req_exemplar_t *kray_always_on_get_exemplar(u64 req_id)
{
    if (req_id == 0)
        return NULL;
    struct kray_req_exemplar_t *ex = req_exemplar_map.lookup(&req_id);
    if (ex)
        return ex;
    u32 zero = 0;
    struct kray_req_exemplar_t *zex = zero_exemplar_map.lookup(&zero);
    if (!zex)
        return NULL;
#ifdef KRAY_BPF_CORE
    (void)bpf_map_update_elem(&__bpf_map_req_exemplar_map, &req_id, zex, BPF_NOEXIST);
#else
    req_exemplar_map.update(&req_id, zex);
#endif
    return req_exemplar_map.lookup(&req_id);
}

static __always_inline void kray_exemplar_add_stage(
    struct kray_req_exemplar_t *ex, u32 layer_idx, u64 dur_ns)
{
    switch (layer_idx) {
    case 0:  __sync_fetch_and_add(&ex->stage_ns[0], dur_ns); ex->stage_mask |= (1U << 0); break;
    case 1:  __sync_fetch_and_add(&ex->stage_ns[1], dur_ns); ex->stage_mask |= (1U << 1); break;
    case 2:  __sync_fetch_and_add(&ex->stage_ns[2], dur_ns); ex->stage_mask |= (1U << 2); break;
    case 3:  __sync_fetch_and_add(&ex->stage_ns[3], dur_ns); ex->stage_mask |= (1U << 3); break;
    case 4:  __sync_fetch_and_add(&ex->stage_ns[4], dur_ns); ex->stage_mask |= (1U << 4); break;
    case 5:  __sync_fetch_and_add(&ex->stage_ns[5], dur_ns); ex->stage_mask |= (1U << 5); break;
    default: __sync_fetch_and_add(&ex->stage_ns[6], dur_ns); ex->stage_mask |= (1U << 6); break;
    }
}

static __always_inline void kray_exemplar_update_meta(
    struct kray_req_exemplar_t *ex, const struct kray_event_aligned_t *ev,
    bool is_egress_ev, bool is_anomaly, u8 eff_flags)
{
    if (ev->layer_type == LAYER_USER_FUNC && ev->ip != 0)
        ex->l7_ip = ev->ip;
    if (ev->pid != 0)        ex->pid = ev->pid;
    if (ev->tid != 0)        ex->tid = ev->tid;
    if (ev->parent_tid != 0) ex->parent_tid = ev->parent_tid;
    /* Preserve ingress 4-tuple direction (client -> server) for causal backfill;
     * never let egress LAYER_USER_EXIT / LAYER_EGRESS_NIC populate ingress backfill tuple. */
    if (!is_egress_ev) {
        if (ev->src_ip != 0)   ex->saddr = ev->src_ip;
        if (ev->dst_ip != 0)   ex->daddr = ev->dst_ip;
        if (ev->src_port != 0) ex->sport = ev->src_port;
        if (ev->dst_port != 0) ex->dport = ev->dst_port;
    }
    if (is_anomaly)
        ex->anomaly_flags |= eff_flags;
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

static __always_inline void kray_always_on_emit_all_backfills(
    u64 req_id, u64 ts, u32 layer_idx, bool is_user_exit,
    u64 prev_stage3_ns, u64 prev_stage6_ns,
    struct kray_req_exemplar_t *ex, struct kray_always_on_stats_t *st)
{
    u8 smask = ex->stage_mask;
    if (layer_idx != 0)
        kray_always_on_emit_one_backfill(req_id, ts, 0, ex->stage_ns[0], smask, ex, st);
    if (layer_idx != 1)
        kray_always_on_emit_one_backfill(req_id, ts, 1, ex->stage_ns[1], smask, ex, st);
    if (layer_idx != 2)
        kray_always_on_emit_one_backfill(req_id, ts, 2, ex->stage_ns[2], smask, ex, st);
    if (layer_idx != 3 || is_user_exit) {
        u64 s3_dur = (layer_idx == 3) ? prev_stage3_ns : ex->stage_ns[3];
        kray_always_on_emit_one_backfill(req_id, ts, 3, s3_dur, smask, ex, st);
    }
    if (layer_idx != 4)
        kray_always_on_emit_one_backfill(req_id, ts, 4, ex->stage_ns[4], smask, ex, st);
    if (layer_idx != 5)
        kray_always_on_emit_one_backfill(req_id, ts, 5, ex->stage_ns[5], smask, ex, st);
    if (layer_idx != 6 || (is_user_exit && ex->l7_ip != 0)) {
        u64 s6_dur = (layer_idx == 6) ? prev_stage6_ns : ex->stage_ns[6];
        kray_always_on_emit_one_backfill(req_id, ts, 6, s6_dur, smask, ex, st);
    }
}

static __always_inline u64 kray_exemplar_total_ns(
    const struct kray_req_exemplar_t *ex, u64 dur_ns, bool is_egress_ev)
{
    if (!ex)
        return dur_ns;
    return ex->stage_ns[0] + ex->stage_ns[1] + ex->stage_ns[2] +
           ex->stage_ns[3] + ex->stage_ns[4] + ex->stage_ns[5] +
           ex->stage_ns[6] + (is_egress_ev ? dur_ns : 0ULL);
}

static __always_inline bool kray_always_on_should_emit(
    const struct kray_always_on_cfg_t *acfg, const struct kray_req_exemplar_t *ex,
    u64 dur_ns, bool is_egress_ev, bool is_anomaly)
{
    u64 total_req_ns = kray_exemplar_total_ns(ex, dur_ns, is_egress_ev);
    u64 thresh = acfg->min_latency_ns;
    bool is_tail_spike = (thresh > 0) && (dur_ns >= thresh || total_req_ns >= thresh);
    bool already_triggered = (ex != NULL && ex->triggered != 0);
    return is_anomaly || is_tail_spike || already_triggered;
}

static __always_inline void kray_always_on_emit_and_finalize(
    const struct kray_event_aligned_t *ev, struct kray_req_exemplar_t *ex,
    struct kray_always_on_stats_t *st, u32 layer_idx,
    u64 prev_stage3_ns, u64 prev_stage6_ns, bool is_anomaly)
{
    u64 req_id = ev->req_id;
    if (ex && __sync_val_compare_and_swap(&ex->triggered, 0U, 1U) == 0U) {
        kray_always_on_emit_all_backfills(
            req_id, ev->timestamp, layer_idx, (ev->layer_type == LAYER_USER_EXIT),
            prev_stage3_ns, prev_stage6_ns, ex, st);
    }

    if (kray_ringbuf_emit_raw(ev) && st) {
        st->exemplar_emitted++;
        if (is_anomaly)
            st->anomaly_emitted++;
    }

    if (ev->layer_type == LAYER_EGRESS_NIC && ev->is_return == 1 && req_id != 0)
        req_exemplar_map.delete(&req_id);
}

#ifdef KRAY_BPF_CORE
/* Global weak BPF subprogram so Linux 5.14 verifier verifies it once in isolation
 * instead of re-verifying per caller path across XDP/tracepoint/kprobe hooks. */
__attribute__((weak)) KRAY_NOINLINE int kray_always_on_handle(u32 slot)
#else
static KRAY_NOINLINE int kray_always_on_handle(u32 slot)
#endif
{
    u32 zero = 0;
    struct kray_always_on_cfg_t *acfg = always_on_cfg_map.lookup(&zero);
    struct kray_always_on_scratch_t *sc = always_on_scratch_map.lookup(&zero);
    if (!acfg || !sc)
        return 0;

    const struct kray_event_aligned_t *ev =
        (const struct kray_event_aligned_t *)(const void *)&sc->slots[slot & 3U];
    struct kray_always_on_stats_t *st = always_on_stats_map.lookup(&zero);
    if (st)
        st->total_observed++;

    u32 layer_idx = kray_hist_layer_idx(ev->layer_type, ev->call_depth, ev->is_return);
    if (layer_idx >= KRAY_HIST_LAYERS)
        layer_idx = 0U;

    u64 dur_ns = ev->duration_ns;
    kray_always_on_record_hist(layer_idx, dur_ns);

    u32 flag_mask = acfg->exemplar_flags_mask ? acfg->exemplar_flags_mask : KRAY_EXEMPLAR_FLAGS_DEFAULT;
    u8 eff_flags = kray_always_on_effective_flags(ev);
    bool is_anomaly = (((u32)eff_flags & flag_mask) != 0);

    u64 prev_stage3_ns = 0, prev_stage6_ns = 0;
    bool is_egress_ev = (ev->layer_type == LAYER_USER_EXIT || ev->layer_type == LAYER_EGRESS_NIC);
    struct kray_req_exemplar_t *ex = kray_always_on_get_exemplar(ev->req_id);
    if (ex) {
        prev_stage3_ns = ex->stage_ns[3];
        prev_stage6_ns = ex->stage_ns[6];
        if (!is_egress_ev)
            kray_exemplar_add_stage(ex, layer_idx, dur_ns);
        kray_exemplar_update_meta(ex, ev, is_egress_ev, is_anomaly, eff_flags);
    }

    if (!kray_always_on_should_emit(acfg, ex, dur_ns, is_egress_ev, is_anomaly)) {
        if (st)
            st->suppressed_events++;
        return 0;
    }

    kray_always_on_emit_and_finalize(
        ev, ex, st, layer_idx, prev_stage3_ns, prev_stage6_ns, is_anomaly);
    return 0;
}

static __always_inline void emit_kray_event(
    u64 req_id, u64 ip, u64 ts, u64 dur_ns,
    u32 pid, u32 tid, u32 parent_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 layer_type, u8 is_return, u8 call_depth, u8 flags)
{
    if (is_capture_paused())
        return;
    if (!is_event_allowed_by_filter_flags(layer_type, call_depth))
        return;
    u32 zero = 0;
    struct kray_always_on_cfg_t *acfg = always_on_cfg_map.lookup(&zero);
    if (acfg && acfg->enabled) {
        struct kray_always_on_scratch_t *sc = always_on_scratch_map.lookup(&zero);
        if (sc) {
            u32 slot = __sync_fetch_and_add(&sc->seq, 1) & 3U;
            kray_write_event_aligned(
                &sc->slots[slot], req_id, ip, ts, dur_ns,
                pid, tid, parent_tid, saddr, daddr, sport, dport,
                layer_type, is_return, call_depth, flags, 0U);
            (void)kray_always_on_handle(slot);
            return;
        }
    }
    void *ev_raw = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev_raw) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
    kray_write_event_aligned(
        ev_raw, req_id, ip, ts, dur_ns,
        pid, tid, parent_tid, saddr, daddr, sport, dport,
        layer_type, is_return, call_depth, flags, cnt ? (u32)(*cnt) : 0U);
    events.ringbuf_submit(ev_raw, 0);
}

#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_ALWAYS_ON_H */
