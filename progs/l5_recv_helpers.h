/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l5_recv_helpers.h — Layer 5 TCP Socket Recv & TID Context Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Manages tcp_recvmsg target matching, MSG_PEEK filtering, reusable tid_ctx_t
 * acquisition, and ingress-to-socket consumption correlation.
 * ==============================================================================
 */
#ifndef PROGS_L5_RECV_HELPERS_H
#define PROGS_L5_RECV_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline void ensure_server_sock_role(u64 sk_k);
static __always_inline void maybe_evict_prev_exemplar(u64 sk_k, u64 new_req_id);
static __always_inline void consume_tcp_recvmsg_ingress(
    struct pt_regs *ctx, struct sock *sk, const struct flow_key_t *key, struct flow_state_t *state,
    struct tid_ctx_t *tctx, u32 tgid, u32 tid, u64 bind_now, u64 sreq_now, u64 payload_bytes);
static __always_inline bool tcp_recvmsg_match_target(
    struct sock *sk, u16 *out_local_port, u16 *out_target_port, u32 *out_tgid, u32 *out_tid);
static __always_inline bool tcp_recvmsg_is_peek_flags(struct pt_regs *ctx);
static __always_inline bool tcp_recvmsg_should_ignore_client_call(
    u16 target_port, u16 local_port, const struct tid_ctx_t *existing_ctx, const u8 *srole);
static __always_inline bool tcp_recvmsg_continue_active_read(
    struct tid_ctx_t *existing_ctx, const struct flow_state_t *state,
    u64 sk_key, const struct flow_key_t *key, u64 now_entry);
static __always_inline bool tcp_recvmsg_should_skip_empty_poll(
    const struct tid_ctx_t *existing_ctx, const struct flow_state_t *state);
static __always_inline u64 tcp_recvmsg_resolve_copy_enter_ts(
    const struct tid_ctx_t *existing_ctx, u64 now_entry);
static __always_inline struct tid_ctx_t *acquire_or_reset_tid_ctx(
    u32 tid, struct tid_ctx_t *existing_ctx);
static __always_inline void reset_reusable_tid_ctx(struct tid_ctx_t *tctx);

static __always_inline void ensure_server_sock_role(u64 sk_k)
{
    u8 *cur_role = sock_role_map.lookup(&sk_k);
    if (cur_role && *cur_role == SOCK_ROLE_SERVER)
        return;
    const u8 role_s = SOCK_ROLE_SERVER;
    sock_role_map.update(&sk_k, &role_s);
}

static __always_inline void maybe_evict_prev_exemplar(u64 sk_k, u64 new_req_id)
{
    u32 ao_zero = 0;
    struct kray_always_on_cfg_t *ao_cfg = always_on_cfg_map.lookup(&ao_zero);
    if (!ao_cfg || !ao_cfg->enabled)
        return;
    struct sock_req_state_t *prev_sreq = sock_req_map.lookup(&sk_k);
    if (prev_sreq && prev_sreq->req_id != 0 && prev_sreq->req_id != new_req_id) {
        const u64 old_rid = prev_sreq->req_id;
        req_exemplar_map.delete(&old_rid);
    }
}

static __always_inline void consume_tcp_recvmsg_ingress(
    struct pt_regs *ctx,
    struct sock *sk,
    const struct flow_key_t *key,
    struct flow_state_t *state,
    struct tid_ctx_t *tctx,
    u32 tgid,
    u32 tid,
    u64 bind_now,
    u64 sreq_now,
    u64 payload_bytes)
{
    state->consumed           = 1;
    state->pid                = tgid;
    state->tid                = tid;
    tctx->req_id              = state->req_id;
    tctx->last_stage_ts       = bind_now;
    tctx->req_start_ts        = bind_now;
    tctx->saddr               = key->saddr;
    tctx->daddr               = key->daddr;
    tctx->sport               = key->sport;
    tctx->dport               = key->dport;
    tctx->flow_proto          = IPPROTO_TCP;
    tctx->flow_family         = key->family;
    tctx->handoff_unconfirmed = 0;

    const u64 sk_k = (u64)sk;
    ensure_server_sock_role(sk_k);

    const u64 dwell_ns = kray_safe_delta_ns(bind_now, state->tcp_rcv_ts);
    if (tctx->call_depth == 0) {
        publish_handoff_slot_ex(
            tgid, state->req_id, bind_now, bind_now, tid,
            key->saddr, key->daddr, key->sport, key->dport,
            (u8)bpf_get_smp_processor_id(), IPPROTO_TCP, key->family);
        tctx->handoff_state = 1;
    } else {
        tctx->handoff_state = 2;
    }

    maybe_evict_prev_exemplar(sk_k, state->req_id);
    record_sock_req(sk, state->req_id, sreq_now, tgid, tid, 0, tid, IPPROTO_TCP, key->family);
    kray_async_track_recv(sk_k, tid, state->req_id, bind_now);
    record_meta_maps(state->req_id, key->saddr, key->daddr, key->sport, key->dport, key->family, IPPROTO_TCP);
    emit_kray_event(
        state->req_id, payload_bytes, bind_now, dwell_ns,
        tgid, tid, 0,
        key->saddr, key->daddr, key->sport, key->dport,
        LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, state->tcp_flags);
    kray_maybe_capture_user_stack(ctx, state->req_id, tgid, tid, OSI_L4_SOCKET, dwell_ns, state->tcp_flags);
}

static __always_inline bool tcp_recvmsg_match_target(
    struct sock *sk, u16 *out_local_port, u16 *out_target_port, u32 *out_tgid, u32 *out_tid)
{
    if (!sk || is_capture_paused())
        return false;
    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    const u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return false;
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return false;
    *out_local_port  = local_port;
    *out_target_port = target_port;
    *out_tgid        = tgid;
    *out_tid         = (u32)pid_tgid;
    return true;
}

static __always_inline bool tcp_recvmsg_is_peek_flags(struct pt_regs *ctx)
{
#if defined(KRAY_BPF_CORE) && defined(__bpf__)
    int recv_flags = 0;
    if (LINUX_KERNEL_VERSION >= KRAY_KERNEL_VERSION(5, 19, 0)) {
        u64 p4 = (u64)PT_REGS_PARM4(ctx);
        asm volatile("" : "+r"(p4));
        recv_flags = (int)p4;
    } else {
        u64 p5 = (u64)PT_REGS_PARM5(ctx);
        asm volatile("" : "+r"(p5));
        recv_flags = (int)p5;
    }
#else
    const int recv_flags = (int)PT_REGS_PARM5(ctx);
#endif
    return (recv_flags & 2) != 0;
}

static __always_inline bool tcp_recvmsg_should_ignore_client_call(
    u16 target_port, u16 local_port, const struct tid_ctx_t *existing_ctx, const u8 *srole)
{
    if (target_port != 0 || !existing_ctx || existing_ctx->req_id == 0 || existing_ctx->call_depth == 0)
        return false;
    if (local_port == existing_ctx->dport)
        return false;
    return (!srole || *srole != SOCK_ROLE_SERVER);
}

static __always_inline bool tcp_recvmsg_continue_active_read(
    struct tid_ctx_t *existing_ctx, const struct flow_state_t *state,
    u64 sk_key, const struct flow_key_t *key, u64 now_entry)
{
    if ((state && state->consumed == 0) || !existing_ctx || existing_ctx->req_id == 0)
        return false;
    if (existing_ctx->active_sk_ptr != sk_key ||
        existing_ctx->sport != key->sport || existing_ctx->dport != key->dport)
        return false;
    existing_ctx->active_sk_ptr = sk_key;
    existing_ctx->copy_enter_ts = now_entry;
    existing_ctx->copied_bytes  = 0;
    existing_ctx->page_faults   = 0;
    return true;
}

static __always_inline bool tcp_recvmsg_should_skip_empty_poll(
    const struct tid_ctx_t *existing_ctx, const struct flow_state_t *state)
{
    return (existing_ctx != NULL && existing_ctx->req_id != 0 &&
            (state == NULL || state->consumed != 0));
}

static __always_inline u64 tcp_recvmsg_resolve_copy_enter_ts(
    const struct tid_ctx_t *existing_ctx, u64 now_entry)
{
    if (!existing_ctx || existing_ctx->req_id != 0 || existing_ctx->copy_enter_ts == 0)
        return now_entry;
    if (now_entry >= existing_ctx->copy_enter_ts && (now_entry - existing_ctx->copy_enter_ts) < 1000000ULL)
        return existing_ctx->copy_enter_ts;
    return now_entry;
}

static __always_inline struct tid_ctx_t *acquire_or_reset_tid_ctx(
    u32 tid, struct tid_ctx_t *existing_ctx)
{
    if (existing_ctx && existing_ctx->req_id == 0 && existing_ctx->call_depth > 0) {
        reset_reusable_tid_ctx(existing_ctx);
        return existing_ctx;
    }
    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return NULL;
    active_ctx_map.update(&tid, zero_template);
    return active_ctx_map.lookup(&tid);
}

static __always_inline void reset_reusable_tid_ctx(struct tid_ctx_t *tctx)
{
    tctx->last_stage_ts       = 0;
    tctx->send_enter_ts       = 0;
    tctx->futex_enter_ts      = 0;
    tctx->wakeup_ts           = 0;
    tctx->off_cpu_enter_ts    = 0;
    tctx->acc_off_cpu_ns      = 0;
    tctx->acc_block_io_ns     = 0;
    tctx->copy_enter_ts       = 0;
    tctx->epoll_enter_ts      = 0;
    tctx->active_msg_name     = 0;
    tctx->page_faults         = 0;
    tctx->copied_bytes        = 0;
    tctx->flags               = 0;
    tctx->in_target_sendmsg   = 0;
    tctx->handoff_state       = 0;
    tctx->handoff_unconfirmed = 0;
}

#endif /* PROGS_L5_RECV_HELPERS_H */
