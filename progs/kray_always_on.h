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

static __always_inline int kray_ringbuf_emit_raw(const struct kray_event_t *src)
{
    u32 zero = 0;
    struct kray_event_t *ev = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return 0;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
    ev->req_id      = src->req_id;
    ev->ip          = src->ip;
    ev->timestamp   = src->timestamp;
    ev->duration_ns = src->duration_ns;
    ev->pid         = src->pid;
    ev->tid         = src->tid;
    ev->parent_tid  = src->parent_tid;
    ev->src_ip      = src->src_ip;
    ev->dst_ip      = src->dst_ip;
    ev->src_port    = src->src_port;
    ev->dst_port    = src->dst_port;
    ev->layer_type  = src->layer_type;
    ev->is_return   = src->is_return;
    ev->call_depth  = src->call_depth;
    ev->flags       = src->flags;
    ev->drop_count  = cnt ? (u32)(*cnt) : 0;
    events.ringbuf_submit(ev, 0);
    return 1;
}

static __always_inline int kray_emit_backfill_stage(
    u64 req_id, u64 ts, u32 stage_idx, u64 stage_dur, const struct kray_req_exemplar_t *ex)
{
    if (stage_dur == 0)
        return 0;
    u32 zero = 0;
    struct kray_event_t *ev = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev) {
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
    ev->req_id      = req_id;
    ev->ip          = ip_val;
    ev->timestamp   = ts;
    ev->duration_ns = stage_dur;
    ev->pid         = ex->pid;
    ev->tid         = ex->tid;
    ev->parent_tid  = ex->parent_tid;
    ev->src_ip      = ex->saddr;
    ev->dst_ip      = ex->daddr;
    ev->src_port    = ex->sport;
    ev->dst_port    = ex->dport;
    ev->layer_type  = ltype;
    ev->is_return   = is_ret;
    ev->call_depth  = cdepth;
    ev->flags       = 0;
    ev->drop_count  = cnt ? (u32)(*cnt) : 0;
    events.ringbuf_submit(ev, 0);
    return 1;
}

static KRAY_NOINLINE int kray_always_on_handle(u32 slot)
{
    u32 zero = 0;
    struct kray_always_on_cfg_t *acfg = always_on_cfg_map.lookup(&zero);
    struct kray_always_on_scratch_t *sc = always_on_scratch_map.lookup(&zero);
    if (!acfg || !sc)
        return 0;

    slot &= 3U;
    struct kray_event_t *ev = &sc->slots[slot];

    struct kray_always_on_stats_t *st = always_on_stats_map.lookup(&zero);
    if (st)
        st->total_observed++;

    u32 layer_idx = kray_hist_layer_idx(ev->layer_type, ev->call_depth, ev->is_return);
    if (layer_idx >= KRAY_HIST_LAYERS)
        layer_idx = 0U;

    u64 dur_ns = ev->duration_ns;
    if (dur_ns > 0) {
        struct kray_layer_hist_t *hist = layer_hist_map.lookup(&layer_idx);
        if (hist) {
            u32 b = kray_latency_bucket(dur_ns) & (KRAY_HIST_BUCKETS - 1U);
            hist->buckets[b]++;
            hist->count++;
            hist->sum_ns += dur_ns;
            if (dur_ns > hist->max_ns)
                hist->max_ns = dur_ns;
        }
    }

    u32 flag_mask = acfg->exemplar_flags_mask ? acfg->exemplar_flags_mask : KRAY_EXEMPLAR_FLAGS_DEFAULT;
    u8 eff_flags = ev->flags;
    /* Bit 0x02 is FLAG_TCP_RST only on L2/L3/L4 network layers (on L7 it is FLAG_STRIPPED_SYMBOL) */
    if (ev->layer_type != LAYER_INGRESS_NIC &&
        ev->layer_type != LAYER_KERNEL_NET &&
        ev->layer_type != LAYER_EGRESS_NIC) {
        eff_flags &= (u8)(~FLAG_TCP_RST);
    }
    bool is_anomaly = (((u32)eff_flags & flag_mask) != 0);

    u64 req_id = ev->req_id;
    u64 prev_stage3_ns = 0;
    u64 prev_stage6_ns = 0;
    bool is_egress_ev = (ev->layer_type == LAYER_USER_EXIT || ev->layer_type == LAYER_EGRESS_NIC);
    struct kray_req_exemplar_t *ex = NULL;
    if (req_id != 0) {
        ex = req_exemplar_map.lookup(&req_id);
        if (!ex) {
            struct kray_req_exemplar_t *zex = zero_exemplar_map.lookup(&zero);
            if (zex) {
#ifdef KRAY_BPF_CORE
                (void)bpf_map_update_elem(&__bpf_map_req_exemplar_map, &req_id, zex, BPF_NOEXIST);
#else
                req_exemplar_map.update(&req_id, zex);
#endif
                ex = req_exemplar_map.lookup(&req_id);
            }
        }
        if (ex) {
            prev_stage3_ns = ex->stage_ns[3];
            prev_stage6_ns = ex->stage_ns[6];
            if (!is_egress_ev) {
                if (layer_idx == 0)      { __sync_fetch_and_add(&ex->stage_ns[0], dur_ns); ex->stage_mask |= (1U << 0); }
                else if (layer_idx == 1) { __sync_fetch_and_add(&ex->stage_ns[1], dur_ns); ex->stage_mask |= (1U << 1); }
                else if (layer_idx == 2) { __sync_fetch_and_add(&ex->stage_ns[2], dur_ns); ex->stage_mask |= (1U << 2); }
                else if (layer_idx == 3) { __sync_fetch_and_add(&ex->stage_ns[3], dur_ns); ex->stage_mask |= (1U << 3); }
                else if (layer_idx == 4) { __sync_fetch_and_add(&ex->stage_ns[4], dur_ns); ex->stage_mask |= (1U << 4); }
                else if (layer_idx == 5) { __sync_fetch_and_add(&ex->stage_ns[5], dur_ns); ex->stage_mask |= (1U << 5); }
                else                     { __sync_fetch_and_add(&ex->stage_ns[6], dur_ns); ex->stage_mask |= (1U << 6); }
            }

            if (ev->layer_type == LAYER_USER_FUNC && ev->ip != 0)
                ex->l7_ip = ev->ip;
            if (ev->pid != 0)        ex->pid = ev->pid;
            if (ev->tid != 0)        ex->tid = ev->tid;
            if (ev->parent_tid != 0) ex->parent_tid = ev->parent_tid;
            /* Preserve ingress 4-tuple direction (client -> server) for causal backfill;
             * never let egress LAYER_USER_EXIT / LAYER_EGRESS_NIC populate ingress backfill tuple. */
            if (!is_egress_ev) {
                if (ev->src_ip != 0)     ex->saddr = ev->src_ip;
                if (ev->dst_ip != 0)     ex->daddr = ev->dst_ip;
                if (ev->src_port != 0)   ex->sport = ev->src_port;
                if (ev->dst_port != 0)   ex->dport = ev->dst_port;
            }
            if (is_anomaly)          ex->anomaly_flags |= eff_flags;
        }
    }

    u64 total_req_ns = dur_ns;
    if (ex) {
        total_req_ns = ex->stage_ns[0] + ex->stage_ns[1] + ex->stage_ns[2] +
                       ex->stage_ns[3] + ex->stage_ns[4] + ex->stage_ns[5] +
                       ex->stage_ns[6] + (is_egress_ev ? dur_ns : 0ULL);
    }
    u64 thresh = acfg->min_latency_ns;
    bool is_tail_spike = (thresh > 0) &&
                         (dur_ns >= thresh || total_req_ns >= thresh);
    bool already_triggered = (ex != NULL && ex->triggered != 0);
    bool is_final_egress = (ev->layer_type == LAYER_EGRESS_NIC && ev->is_return == 1 && req_id != 0);

    if (!is_anomaly && !is_tail_spike && !already_triggered) {
        if (st)
            st->suppressed_events++;
        /* Keep untriggered exemplar in LRU across split-write chunks; cleared on next Keep-Alive
         * request in consume_tcp_recvmsg_ingress() or evicted automatically by BPF_LRU_HASH. */
        return 0;
    }

    if (ex && __sync_val_compare_and_swap(&ex->triggered, 0U, 1U) == 0U) {
        u64 ts = ev->timestamp;
        u8 smask = ex->stage_mask;
        bool is_user_exit = (ev->layer_type == LAYER_USER_EXIT);
        if (layer_idx != 0 && (smask & (1U << 0)) && kray_emit_backfill_stage(req_id, ts, 0, ex->stage_ns[0], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 1 && (smask & (1U << 1)) && kray_emit_backfill_stage(req_id, ts, 1, ex->stage_ns[1], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 2 && (smask & (1U << 2)) && kray_emit_backfill_stage(req_id, ts, 2, ex->stage_ns[2], ex) && st)
            st->exemplar_emitted++;
        if ((layer_idx != 3 || is_user_exit) && (smask & (1U << 3))) {
            u64 s3_dur = (layer_idx == 3) ? prev_stage3_ns : ex->stage_ns[3];
            if (kray_emit_backfill_stage(req_id, ts, 3, s3_dur, ex) && st)
                st->exemplar_emitted++;
        }
        if (layer_idx != 4 && (smask & (1U << 4)) && kray_emit_backfill_stage(req_id, ts, 4, ex->stage_ns[4], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 5 && (smask & (1U << 5)) && kray_emit_backfill_stage(req_id, ts, 5, ex->stage_ns[5], ex) && st)
            st->exemplar_emitted++;
        if ((layer_idx != 6 || (is_user_exit && ex->l7_ip != 0)) && (smask & (1U << 6))) {
            u64 s6_dur = (layer_idx == 6) ? prev_stage6_ns : ex->stage_ns[6];
            if (kray_emit_backfill_stage(req_id, ts, 6, s6_dur, ex) && st)
                st->exemplar_emitted++;
        }
    }

    if (kray_ringbuf_emit_raw(ev) && st) {
        st->exemplar_emitted++;
        if (is_anomaly)
            st->anomaly_emitted++;
    }

    if (is_final_egress)
        req_exemplar_map.delete(&req_id);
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
            struct kray_event_t *sev = &sc->slots[slot];
            sev->req_id      = req_id;
            sev->ip          = ip;
            sev->timestamp   = ts;
            sev->duration_ns = dur_ns;
            sev->pid         = pid;
            sev->tid         = tid;
            sev->parent_tid  = parent_tid;
            sev->src_ip      = saddr;
            sev->dst_ip      = daddr;
            sev->src_port    = sport;
            sev->dst_port    = dport;
            sev->layer_type  = layer_type;
            sev->is_return   = is_return;
            sev->call_depth  = call_depth;
            sev->flags       = flags;
            sev->drop_count  = 0;
            (void)kray_always_on_handle(slot);
            return;
        }
    }
    struct kray_event_t *ev = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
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
    ev->drop_count  = cnt ? (u32)(*cnt) : 0;
    events.ringbuf_submit(ev, 0);
}

#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_ALWAYS_ON_H */
