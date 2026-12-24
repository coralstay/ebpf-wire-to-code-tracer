/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_async_meta.h — ADR-02 Phase 1 M:N Attribution & Tail Stack Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Included by progs/kray_maps.h after all 27 BPF map declarations.
 * Implements:
 *   1. Idempotent per-TID server socket concurrency tracking (tid_inflight_map)
 *   2. Mutual MULTIPLEXED_TID escalation for concurrent sibling sockets
 *   3. Safe teardown on send completion and abrupt TCP_CLOSE (0 count leaks)
 *   4. Process-context-only tail/anomaly user stack capture (user_stack_map)
 * ==============================================================================
 */
#ifndef PROGS_KRAY_ASYNC_META_H
#define PROGS_KRAY_ASYNC_META_H

/* Forward declarations (top-down stepdown order) */
static __always_inline void kray_async_track_recv(u64 sk_key, u32 tid, u64 req_id, u64 now);
static __always_inline bool kray_async_track_send_complete(
    u64 sk_key, u32 tid, u64 *out_surviving_sk);
static __always_inline void kray_async_track_close(u64 sk_key);
static __always_inline void kray_maybe_capture_user_stack(
    void *ctx, u64 req_id, u32 tgid, u32 tid, u8 osi_layer, u64 dur_ns, u8 flags);
static __always_inline void kray_async_upsert_req_meta(
    u64 req_id, u64 sk_key, u16 inflight_socks, u8 mode);
static __always_inline void kray_async_escalate_sibling(u64 sibling_sk, u64 cur_req_id, u16 count);
static __always_inline u32 kray_async_add_sk_to_tid(
    u64 sk_key, u32 tid, u64 now, bool need_count, u64 *out_sib1, u64 *out_sib2);
static __always_inline bool kray_async_remove_sk_from_tid(
    u64 sk_key, u32 tid, u64 *out_surviving_sk, bool force_decrement);
static __always_inline u64 kray_async_stack_threshold_ns(void);
static __always_inline s32 kray_async_get_user_stackid(void *ctx);

static __always_inline void kray_async_track_recv(u64 sk_key, u32 tid, u64 req_id, u64 now)
{
    if (sk_key == 0 || tid == 0 || req_id == 0)
        return;

    struct sock_req_state_t *sreq = sock_req_map.lookup(&sk_key);
    const bool need_count = (!sreq || sreq->inflight_counted == 0U);
    if (sreq && need_count)
        sreq->inflight_counted = 1U;

    u64 sibling_primary = 0ULL;
    u64 sibling_secondary = 0ULL;
    const u32 count = kray_async_add_sk_to_tid(
        sk_key, tid, now, need_count, &sibling_primary, &sibling_secondary);

    const u16 count16 = (count > 0xFFFFU) ? 0xFFFFU : (u16)count;
    const u8 mode = (count > 1U) ? (u8)KRAY_ATTR_MULTIPLEXED_TID : (u8)KRAY_ATTR_EXACT_1_TO_1;
    kray_async_upsert_req_meta(req_id, sk_key, count16, mode);

    if (count > 1U) {
        if (sibling_primary != 0ULL && sibling_primary != sk_key)
            kray_async_escalate_sibling(sibling_primary, req_id, count16);
        if (sibling_secondary != 0ULL && sibling_secondary != sk_key)
            kray_async_escalate_sibling(sibling_secondary, req_id, count16);
    }
}

static __always_inline u32 kray_async_add_sk_to_tid(
    u64 sk_key, u32 tid, u64 now, bool need_count, u64 *out_sib1, u64 *out_sib2)
{
    struct tid_inflight_t *inf = tid_inflight_map.lookup(&tid);
    if (!inf) {
        const struct tid_inflight_t init_inf = {
            .primary_sk     = sk_key,
            .secondary_sk   = 0ULL,
            .last_update_ns = now,
            .count          = 1U,
            .pad            = 0U,
        };
        tid_inflight_map.update(&tid, &init_inf);
        return 1U;
    }
    const bool slotted = (inf->primary_sk == sk_key || inf->secondary_sk == sk_key);
    if (!slotted) {
        if (inf->primary_sk == 0ULL)
            inf->primary_sk = sk_key;
        else if (inf->secondary_sk == 0ULL)
            inf->secondary_sk = sk_key;
    }
    if (need_count && inf->count < 0xFFFFU)
        inf->count++;
    inf->last_update_ns = now;
    *out_sib1 = inf->primary_sk;
    *out_sib2 = inf->secondary_sk;
    return inf->count ? inf->count : 1U;
}

static __always_inline bool kray_async_track_send_complete(
    u64 sk_key, u32 tid, u64 *out_surviving_sk)
{
    if (out_surviving_sk)
        *out_surviving_sk = 0ULL;
    if (sk_key == 0ULL || tid == 0U)
        return false;
    struct sock_req_state_t *sreq = sock_req_map.lookup(&sk_key);
    if (sreq && sreq->inflight_counted == 0U) {
        struct tid_inflight_t *inf = tid_inflight_map.lookup(&tid);
        if (inf && inf->count > 0U) {
            if (out_surviving_sk)
                *out_surviving_sk = inf->primary_sk;
            return true;
        }
        return false;
    }
    if (sreq)
        sreq->inflight_counted = 0U;
    return kray_async_remove_sk_from_tid(sk_key, tid, out_surviving_sk, true);
}

static __always_inline void kray_async_track_close(u64 sk_key)
{
    if (sk_key == 0ULL)
        return;
    struct sock_req_state_t *sreq = sock_req_map.lookup(&sk_key);
    if (!sreq || sreq->inflight_counted == 0U)
        return;
    sreq->inflight_counted = 0U;
    const u32 owner_tid = sreq->origin_tid ? sreq->origin_tid : sreq->tid;
    if (owner_tid != 0U)
        (void)kray_async_remove_sk_from_tid(sk_key, owner_tid, NULL, true);
    else if (sreq->tid != 0U)
        (void)kray_async_remove_sk_from_tid(sk_key, sreq->tid, NULL, true);
}

static __always_inline void kray_maybe_capture_user_stack(
    void *ctx, u64 req_id, u32 tgid, u32 tid, u8 osi_layer, u64 dur_ns, u8 flags)
{
    if (!ctx || req_id == 0ULL || osi_layer < OSI_L4_SOCKET)
        return;
    const u64 thresh = kray_async_stack_threshold_ns();
    const bool is_anomaly = (flags & (FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT)) != 0;
    if (thresh == 0ULL)
        return;
    if (!is_anomaly && dur_ns < thresh)
        return;

    struct kray_async_meta_t *existing = req_async_meta_map.lookup(&req_id);
    if (existing && existing->user_stack_id >= 0 && dur_ns <= existing->stack_trigger_dur_ns)
        return;

    const s32 stack_id = kray_async_get_user_stackid(ctx);
    if (stack_id < 0) {
        u32 zero = 0U;
        struct kray_always_on_stats_t *st = always_on_stats_map.lookup(&zero);
        if (st)
            st->stack_capture_errors++;
        if (existing && existing->user_stack_id < 0)
            existing->user_stack_id = -1;
        return;
    }

    if (existing) {
        existing->user_stack_id        = stack_id;
        existing->stack_pid            = tgid;
        existing->stack_tid            = tid;
        existing->stack_trigger_layer  = osi_layer;
        existing->stack_trigger_dur_ns = dur_ns;
        return;
    }

    const struct kray_async_meta_t init_meta = {
        .user_stack_id        = stack_id,
        .stack_pid            = tgid,
        .stack_tid            = tid,
        .inflight_socks       = 1U,
        .attribution_mode     = (u8)KRAY_ATTR_EXACT_1_TO_1,
        .stack_trigger_layer  = osi_layer,
        .stack_trigger_dur_ns = dur_ns,
        .active_sk_ptr        = 0ULL,
    };
    req_async_meta_map.update(&req_id, &init_meta);
}

static __always_inline void kray_async_upsert_req_meta(
    u64 req_id, u64 sk_key, u16 inflight_socks, u8 mode)
{
    struct kray_async_meta_t *meta = req_async_meta_map.lookup(&req_id);
    if (meta) {
        if (inflight_socks > meta->inflight_socks)
            meta->inflight_socks = inflight_socks;
        if (mode == (u8)KRAY_ATTR_MULTIPLEXED_TID)
            meta->attribution_mode = mode;
        if (sk_key != 0ULL)
            meta->active_sk_ptr = sk_key;
        return;
    }
    const struct kray_async_meta_t fresh = {
        .user_stack_id        = -1,
        .stack_pid            = 0U,
        .stack_tid            = 0U,
        .inflight_socks       = inflight_socks,
        .attribution_mode     = mode,
        .stack_trigger_layer  = 0U,
        .stack_trigger_dur_ns = 0ULL,
        .active_sk_ptr        = sk_key,
    };
    req_async_meta_map.update(&req_id, &fresh);
}

static __always_inline void kray_async_escalate_sibling(
    u64 sibling_sk, u64 cur_req_id, u16 count)
{
    struct sock_req_state_t *sib = sock_req_map.lookup(&sibling_sk);
    if (!sib || sib->req_id == 0ULL || sib->req_id == cur_req_id)
        return;
    kray_async_upsert_req_meta(sib->req_id, sibling_sk, count, (u8)KRAY_ATTR_MULTIPLEXED_TID);
}

static __always_inline bool kray_async_remove_sk_from_tid(
    u64 sk_key, u32 tid, u64 *out_surviving_sk, bool force_decrement)
{
    struct tid_inflight_t *inf = tid_inflight_map.lookup(&tid);
    if (!inf)
        return false;

    bool removed = false;
    if (inf->primary_sk == sk_key) {
        inf->primary_sk   = inf->secondary_sk;
        inf->secondary_sk = 0ULL;
        removed = true;
    } else if (inf->secondary_sk == sk_key) {
        inf->secondary_sk = 0ULL;
        removed = true;
    }

    if ((removed || force_decrement) && inf->count > 0U)
        inf->count--;
    if (inf->count == 0U) {
        tid_inflight_map.delete(&tid);
        return false;
    }
    if (out_surviving_sk)
        *out_surviving_sk = inf->primary_sk;
    return true;
}

static __always_inline u64 kray_async_stack_threshold_ns(void)
{
    u32 zero = 0U;
    struct kray_always_on_cfg_t *ao_cfg = always_on_cfg_map.lookup(&zero);
    if (ao_cfg && ao_cfg->min_latency_ns > 0ULL)
        return ao_cfg->min_latency_ns;
    if (ao_cfg && ao_cfg->enabled != 0U)
        return 10000000ULL; /* Default 10 ms under --always-on */
    if (is_stack_capture_enabled())
        return 10000000ULL;
    return 0ULL;
}

static __always_inline s32 kray_async_get_user_stackid(void *ctx)
{
#ifdef KRAY_BPF_CORE
    return (s32)bpf_get_stackid(ctx, &__bpf_map_user_stack_map, BPF_F_USER_STACK | BPF_F_REUSE_STACKID);
#elif defined(KRAY_USER_SIM)
    return mock_bpf_get_stackid_user(ctx);
#else
    (void)ctx;
    return -1;
#endif
}

#endif /* PROGS_KRAY_ASYNC_META_H */
