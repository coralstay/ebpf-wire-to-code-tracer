/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l5_send_helpers.h — Layer 5 TCP Sendmsg Resolution & Teardown Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Resolves worker/socket context on tcp_sendmsg entry and deterministically
 * cleans up thread, handoff, and ingress flow state on tcp_sendmsg return.
 * ==============================================================================
 */
#ifndef PROGS_L5_SEND_HELPERS_H
#define PROGS_L5_SEND_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline struct tid_ctx_t *tcp_sendmsg_resolve_ctx(
    u64 sk_key, u16 local_port, u16 target_port, u32 tgid, u32 tid, u64 now);
static __always_inline void record_tcp_sendmsg_egress(
    struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size,
    struct tid_ctx_t *tctx, u32 tgid, u32 tid, u64 now);
static __always_inline void emit_tcp_sendmsg_completion_events(
    struct tid_ctx_t *tctx, u32 tgid, u32 tid, u64 now);
static __always_inline void cleanup_peer_tid_ctx(
    u32 peer_tid, u32 self_tid, u32 skip_tid, u64 completed_req_id);
static __always_inline void cleanup_completed_tcp_sendmsg(
    struct tid_ctx_t *tctx, u32 tgid, u32 tid);
static __always_inline void bind_tid_ctx_from_sock_req(
    struct tid_ctx_t *tctx, const struct sock_req_state_t *sreq, u64 sk_key, u32 tgid, u32 tid);
static __always_inline bool tcp_sendmsg_is_unrelated_client(
    u16 target_port, u16 local_port, const struct tid_ctx_t *tctx,
    bool valid_sreq, const u8 *srole);
static __always_inline struct tid_ctx_t *tcp_sendmsg_alloc_ctx_from_sreq(
    u32 tgid, u32 tid, u64 sk_key, const struct sock_req_state_t *sreq);

static __always_inline struct tid_ctx_t *tcp_sendmsg_resolve_ctx(
    u64 sk_key, u16 local_port, u16 target_port, u32 tgid, u32 tid, u64 now)
{
    u8 *srole = sock_role_map.lookup(&sk_key);
    if (srole && *srole == SOCK_ROLE_CLIENT)
        return NULL;
    struct sock_req_state_t *sreq = sock_req_map.lookup(&sk_key);
    const bool valid_sreq = (sreq && sreq->req_id != 0 && sreq->pid == tgid &&
                             now >= sreq->ts && (now - sreq->ts) < KRAY_SOCK_REQ_TTL_NS);
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tcp_sendmsg_is_unrelated_client(target_port, local_port, tctx, valid_sreq, srole)) {
        const u8 role_c = SOCK_ROLE_CLIENT;
        sock_role_map.update(&sk_key, &role_c);
        return NULL;
    }
    if (!tctx)
        return valid_sreq ? tcp_sendmsg_alloc_ctx_from_sreq(tgid, tid, sk_key, sreq) : NULL;
    if (tctx->req_id == 0 && !valid_sreq)
        return NULL;
    if (valid_sreq && (tctx->req_id == 0 || sreq->req_id != tctx->req_id))
        bind_tid_ctx_from_sock_req(tctx, sreq, sk_key, tgid, tid);
    else if (sk_key != 0ULL)
        tctx->active_sk_ptr = sk_key;
    return tctx;
}

static __always_inline void record_tcp_sendmsg_egress(
    struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size,
    struct tid_ctx_t *tctx, u32 tgid, u32 tid, u64 now)
{
    tctx->handoff_unconfirmed = 0;
    tctx->in_target_sendmsg   = 1;

    struct flow_key_t egress_key = {0};
    populate_sock_flow_key(sk, &egress_key, IPPROTO_TCP, 1);

    const u64 dur_ns = kray_safe_delta_ns(now, tctx->last_stage_ts);
    const u16 pkt16  = (size > 0xFFFFUL) ? 0xFFFFU : (u16)size;
    tctx->last_stage_ts = now;
    tctx->send_enter_ts = now;
    tctx->saddr         = egress_key.saddr;
    tctx->daddr         = egress_key.daddr;
    tctx->sport         = egress_key.sport;
    tctx->dport         = egress_key.dport;
    tctx->flow_proto    = IPPROTO_TCP;
    tctx->flow_family   = egress_key.family;
    tctx->copied_bytes  = pkt16;
    tctx->send_bytes    = (u64)size;

    {
        struct flow_state_t egress_state = {
            .req_id = tctx->req_id,
            .sendmsg_ts = now,
            .pid = tgid,
            .tid = tid,
            .pkt_len = pkt16,
            .flow_proto = IPPROTO_TCP,
            .flow_family = egress_key.family,
        };
        egress_flow_map.update(&egress_key, &egress_state);
    }
    record_sock_req(
        sk, tctx->req_id, now, tgid, tid, tctx->parent_tid, tctx->origin_tid,
        IPPROTO_TCP, egress_key.family);
    record_meta_maps(
        tctx->req_id, egress_key.saddr, egress_key.daddr, egress_key.sport,
        egress_key.dport, egress_key.family, IPPROTO_TCP);
    emit_kray_event(
        tctx->req_id, (u64)size, now, dur_ns,
        tgid, tid, tctx->parent_tid,
        egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport,
        LAYER_USER_EXIT, 0, OSI_L4_SOCKET, tctx->flags);
    kray_maybe_capture_user_stack(ctx, tctx->req_id, tgid, tid, OSI_L4_SOCKET, dur_ns, tctx->flags);
    emit_msghdr_user_sample_if_enabled(
        tctx->req_id, now, egress_key.saddr, egress_key.daddr,
        egress_key.sport, egress_key.dport,
        KRAY_PKT_DIR_EGRESS, egress_key.family, IPPROTO_TCP, msg, size);
}

static __always_inline void emit_tcp_sendmsg_completion_events(
    struct tid_ctx_t *tctx, u32 tgid, u32 tid, u64 now)
{
    if (tctx->call_depth > 0 && (tctx->deferred_uprobe_mask & 1U) && tctx->fn_entry_ip[0] != 0) {
        tctx->deferred_uprobe_mask &= ~1U;
        emit_kray_event(
            tctx->req_id, tctx->fn_entry_ip[0],
            tctx->fn_entry_ts[0] ? tctx->fn_entry_ts[0] : now, 0ULL,
            tgid, tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_FUNC, 0, 0, tctx->flags);
    }
    const u64 base_send_ts = tctx->send_enter_ts ? tctx->send_enter_ts : tctx->last_stage_ts;
    const u64 send_wait_ns = kray_safe_delta_ns(now, base_send_ts);
    if (send_wait_ns >= 50000ULL) {
        const u64 stall_bytes = tctx->send_bytes ? tctx->send_bytes : (u64)tctx->copied_bytes;
        emit_kray_event(
            tctx->req_id, stall_bytes, now, send_wait_ns,
            tgid, tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_EXIT, 1, OSI_L4_SOCKET, tctx->flags);
    }
}

static __always_inline void cleanup_peer_tid_ctx(
    u32 peer_tid, u32 self_tid, u32 skip_tid, u64 completed_req_id)
{
    if (peer_tid == 0 || peer_tid == self_tid || peer_tid == skip_tid)
        return;
    struct tid_ctx_t *pctx = active_ctx_map.lookup(&peer_tid);
    if (pctx && pctx->req_id == completed_req_id && pctx->call_depth == 0)
        active_ctx_map.delete(&peer_tid);
}

static __always_inline void cleanup_completed_tcp_sendmsg(
    struct tid_ctx_t *tctx, u32 tgid, u32 tid)
{
    const u64 completed_req_id = tctx->req_id;
    const u32 ptid = tctx->parent_tid;
    const u32 otid = tctx->origin_tid;
    if (tctx->handoff_state != 0)
        retire_handoff_slot(tgid, completed_req_id);
    cleanup_peer_tid_ctx(ptid, tid, 0, completed_req_id);
    cleanup_peer_tid_ctx(otid, tid, ptid, completed_req_id);
    /* Retain egress_flow_map so qdisc-queued or split-write SKBs keep correlation through
     * __tcp_transmit_skb -> ip_output -> net_dev_queue -> net_dev_xmit; evicted on TCP_CLOSE/LRU. */
    const u8 active_family = tctx->flow_family ? tctx->flow_family : AF_INET;
    struct flow_key_t ing_key = {
        .saddr  = tctx->daddr,
        .daddr  = tctx->saddr,
        .sport  = tctx->dport,
        .dport  = tctx->sport,
        .proto  = IPPROTO_TCP,
        .family = active_family,
    };
    ingress_flow_map.delete(&ing_key);

    u64 surviving_sk = 0ULL;
    const bool has_sibling = kray_async_track_send_complete(tctx->active_sk_ptr, tid, &surviving_sk);

    if (tctx->call_depth == 0) {
        if (has_sibling && surviving_sk != 0ULL) {
            struct sock_req_state_t *sib = sock_req_map.lookup(&surviving_sk);
            if (sib && sib->req_id != 0ULL) {
                bind_tid_ctx_from_sock_req(tctx, sib, surviving_sk, tgid, tid);
                tctx->in_target_sendmsg = 0;
                return;
            }
        }
        active_ctx_map.delete(&tid);
    } else {
        tctx->in_target_sendmsg = 2;
    }
}

static __always_inline void bind_tid_ctx_from_sock_req(
    struct tid_ctx_t *tctx, const struct sock_req_state_t *sreq, u64 sk_key, u32 tgid, u32 tid)
{
    tctx->req_id        = sreq->req_id;
    tctx->req_start_ts  = sreq->ts;
    tctx->last_stage_ts = sreq->ts;
    tctx->pid           = tgid;
    tctx->tid           = tid;
    tctx->active_sk_ptr = sk_key;
    tctx->parent_tid    = sreq->parent_tid ? sreq->parent_tid : ((sreq->tid != tid) ? sreq->tid : 0);
    tctx->origin_tid    = sreq->origin_tid;
    tctx->flow_proto    = sreq->flow_proto ? sreq->flow_proto : IPPROTO_TCP;
    tctx->flow_family   = sreq->flow_family;
    if (tctx->parent_tid != 0 && tctx->parent_tid != tid)
        tctx->flags |= FLAG_THREAD_HANDOFF;
}

static __always_inline bool tcp_sendmsg_is_unrelated_client(
    u16 target_port, u16 local_port, const struct tid_ctx_t *tctx,
    bool valid_sreq, const u8 *srole)
{
    if (target_port != 0 || !tctx || tctx->req_id == 0 || valid_sreq)
        return false;
    if (srole && *srole == SOCK_ROLE_SERVER)
        return false;
    return (local_port != tctx->dport && local_port != tctx->sport);
}

static __always_inline struct tid_ctx_t *tcp_sendmsg_alloc_ctx_from_sreq(
    u32 tgid, u32 tid, u64 sk_key, const struct sock_req_state_t *sreq)
{
    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return NULL;
    active_ctx_map.update(&tid, zero_template);
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx)
        bind_tid_ctx_from_sock_req(tctx, sreq, sk_key, tgid, tid);
    return tctx;
}

#endif /* PROGS_L5_SEND_HELPERS_H */
