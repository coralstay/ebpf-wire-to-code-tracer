/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_always_on.h — Always-On Gate Subprogram & RingBuf Event Emitter
 * ==============================================================================
 * Modern C17 kernel header (forward-declared top-down layout).
 * Entrypoints emit_kray_event() and weak global subprogram kray_always_on_handle()
 * sit at the top; exemplar helper primitives sit below.
 * ==============================================================================
 */
#ifndef PROGS_KRAY_ALWAYS_ON_H
#define PROGS_KRAY_ALWAYS_ON_H

#include "kray_maps.h"
#include "kray_always_on_backfill.h"

#ifndef KRAY_USER_DAEMON

/* Forward declarations (top-down stepdown order) */
#ifdef KRAY_BPF_CORE
__attribute__((weak)) KRAY_NOINLINE int kray_always_on_handle(u32 slot);
#else
static KRAY_NOINLINE int kray_always_on_handle(u32 slot);
#endif
static __always_inline u8 kray_always_on_effective_flags(const struct kray_event_aligned_t *ev);
static __always_inline struct kray_req_exemplar_t *kray_always_on_get_exemplar(u64 req_id);
static __always_inline void kray_exemplar_add_stage(
    struct kray_req_exemplar_t *ex, u32 layer_idx, u64 dur_ns);
static __always_inline void kray_exemplar_update_meta(
    struct kray_req_exemplar_t *ex, const struct kray_event_aligned_t *ev,
    bool is_egress_ev, bool is_anomaly, u8 eff_flags);
static __always_inline u64 kray_exemplar_total_ns(
    const struct kray_req_exemplar_t *ex, u64 dur_ns, bool is_egress_ev);
static __always_inline bool kray_always_on_should_emit(
    const struct kray_always_on_cfg_t *acfg, const struct kray_req_exemplar_t *ex,
    u64 dur_ns, bool is_egress_ev, bool is_anomaly);
static __always_inline void kray_always_on_emit_and_finalize(
    const struct kray_event_aligned_t *ev, struct kray_req_exemplar_t *ex,
    struct kray_always_on_stats_t *st, u32 layer_idx,
    u64 prev_stage3_ns, u64 prev_stage6_ns, bool is_anomaly);

static __always_inline u64 kray_ringbuf_submit_flags(
    u8 layer_type, u8 is_return, u8 flags, u64 req_id);

static __always_inline u64 kray_ringbuf_submit_flags(
    u8 layer_type, u8 is_return, u8 flags, u64 req_id)
{
#ifdef KRAY_BPF_CORE
    /* Suppress intermediate-hop irq_work self-IPI storms with BPF_RB_NO_WAKEUP.
     * Because intermediate records advance prod_pos > cons_pos, adaptive flags=0
     * will not wake epoll on the final hop; pass BPF_RB_FORCE_WAKEUP on request
     * completion (L2 Egress xmit), anomalies, or lifecycle events so userspace
     * drains immediately with zero drops. Daemon also drains on 10 ms poll timeout. */
    if ((layer_type == LAYER_EGRESS_NIC && is_return == 1) ||
        (flags & (FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT | FLAG_TCP_RST)) != 0 ||
        req_id == 0ULL)
        return BPF_RB_FORCE_WAKEUP;
    return BPF_RB_NO_WAKEUP;
#else
    (void)layer_type;
    (void)is_return;
    (void)flags;
    (void)req_id;
    return 0ULL;
#endif
}

static __always_inline void emit_kray_event(
    u64 req_id, u64 ip, u64 ts, u64 dur_ns,
    u32 pid, u32 tid, u32 parent_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 layer_type, u8 is_return, u8 call_depth, u8 flags)
{
    if (!is_event_captured_and_allowed(layer_type, call_depth))
        return;
    u32 zero = 0;
    struct kray_always_on_cfg_t *acfg = always_on_cfg_map.lookup(&zero);
    if (acfg && acfg->enabled) {
        struct kray_always_on_scratch_t *sc = always_on_scratch_map.lookup(&zero);
        if (sc) {
            const u32 slot = __sync_fetch_and_add(&sc->seq, 1) & 3U;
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
    events.ringbuf_submit(ev_raw, kray_ringbuf_submit_flags(layer_type, is_return, flags, req_id));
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

    const u64 dur_ns = ev->duration_ns;
    kray_always_on_record_hist(layer_idx, dur_ns);

    const u32 flag_mask = acfg->exemplar_flags_mask ? acfg->exemplar_flags_mask : KRAY_EXEMPLAR_FLAGS_DEFAULT;
    const u8 eff_flags = kray_always_on_effective_flags(ev);
    const bool is_anomaly = (((u32)eff_flags & flag_mask) != 0);

    u64 prev_stage3_ns = 0, prev_stage6_ns = 0;
    const bool is_egress_ev = (ev->layer_type == LAYER_USER_EXIT || ev->layer_type == LAYER_EGRESS_NIC);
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
    if (!is_egress_ev) {
        if (ev->src_ip != 0)   ex->saddr = ev->src_ip;
        if (ev->dst_ip != 0)   ex->daddr = ev->dst_ip;
        if (ev->src_port != 0) ex->sport = ev->src_port;
        if (ev->dst_port != 0) ex->dport = ev->dst_port;
    }
    if (is_anomaly)
        ex->anomaly_flags |= eff_flags;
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
    const u64 total_req_ns = kray_exemplar_total_ns(ex, dur_ns, is_egress_ev);
    const u64 thresh = acfg->min_latency_ns;
    const bool is_tail_spike = (thresh > 0) && (dur_ns >= thresh || total_req_ns >= thresh);
    const bool already_triggered = (ex != NULL && ex->triggered != 0);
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

#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_ALWAYS_ON_H */
