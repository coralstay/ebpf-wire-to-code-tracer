/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l5_udp_recv_helpers.h — Layer 5 UDPv4/UDPv6 Socket Recvmsg Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Handles udp_recvmsg / udpv6_recvmsg entry stashing and return correlation,
 * including dual-stack IPv4-mapped IPv6 address normalization.
 * ==============================================================================
 */
#ifndef PROGS_L5_UDP_RECV_HELPERS_H
#define PROGS_L5_UDP_RECV_HELPERS_H

#include "l5_recv_helpers.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline int handle_udp_recvmsg_enter(
    struct sock *sk, struct msghdr *msg, u8 default_family);
static __always_inline int handle_udp_recvmsg_exit(struct pt_regs *ctx, u8 default_family);
static __always_inline void udp_read_local_sock_addr(
    struct sock *sk, u8 default_family, u32 *out_daddr, u8 *out_fam);
static __always_inline void udp_recvmsg_fill_peer_from_msg_name(
    u64 active_msg_name, struct flow_key_t *key);

static __always_inline int handle_udp_recvmsg_enter(
    struct sock *sk, struct msghdr *msg, u8 default_family)
{
    if (!sk || !msg)
        return 0;
    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    const u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    const u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    struct tid_ctx_t *tctx = acquire_or_reset_tid_ctx(tid, active_ctx_map.lookup(&tid));
    if (!tctx)
        return 0;

    u32 loc_daddr = 0;
    u8 loc_fam = default_family ? default_family : AF_INET;
    udp_read_local_sock_addr(sk, default_family, &loc_daddr, &loc_fam);

    void *msg_name = NULL;
    bpf_probe_read_kernel(&msg_name, sizeof(msg_name), &msg->msg_name);
    tctx->pid             = tgid;
    tctx->tid             = tid;
    tctx->origin_tid      = tid;
    tctx->daddr           = loc_daddr;
    tctx->dport           = local_port;
    tctx->flow_proto      = IPPROTO_UDP;
    tctx->flow_family     = loc_fam;
    tctx->recv_is_ipv6    = (loc_fam == AF_INET6) ? 1 : 0;
    tctx->active_sk_ptr   = (u64)sk;
    tctx->active_msg_name = (u64)msg_name;
    tctx->recv_iov_base   = is_packet_capture_enabled() ? extract_msghdr_user_ptr(msg, NULL) : 0ULL;
    return 0;
}

static __always_inline int handle_udp_recvmsg_exit(struct pt_regs *ctx, u8 default_family)
{
    const int copied = (int)PT_REGS_RC(ctx);
    if (copied <= 0)
        return 0;

    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx)
        return 0;

    struct flow_key_t key = {
        .daddr  = tctx->daddr,
        .dport  = tctx->dport,
        .proto  = IPPROTO_UDP,
        .family = tctx->flow_family ? tctx->flow_family : (default_family ? default_family : AF_INET),
    };
    udp_recvmsg_fill_peer_from_msg_name(tctx->active_msg_name, &key);
    if ((key.saddr == 0 || key.sport == 0) && tctx->active_sk_ptr != 0)
        populate_sock_flow_key((struct sock *)tctx->active_sk_ptr, &key, IPPROTO_UDP, 0);

    struct flow_state_t *state = ingress_flow_map.lookup(&key);
    if (!state) {
        const struct flow_key_t port_key = { .dport = tctx->dport, .proto = IPPROTO_UDP, .family = key.family };
        state = ingress_flow_map.lookup(&port_key);
    }
    if (!state)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    state->consumed     = 1;
    state->pid          = tgid;
    state->tid          = tid;
    tctx->req_id        = state->req_id;
    tctx->last_stage_ts = now;
    tctx->req_start_ts  = now;
    tctx->saddr         = key.saddr;
    tctx->daddr         = key.daddr;
    tctx->sport         = key.sport;
    tctx->dport         = key.dport;
    tctx->flow_proto    = IPPROTO_UDP;
    tctx->flow_family   = key.family;

    const u64 dwell_ns = kray_safe_delta_ns(now, state->tcp_rcv_ts);
    if (tctx->call_depth == 0) {
        publish_handoff_slot_ex(
            tgid, state->req_id, now, now, tid,
            key.saddr, key.daddr, key.sport, key.dport,
            (u8)bpf_get_smp_processor_id(), IPPROTO_UDP, key.family);
        tctx->handoff_state = 1;
    } else {
        tctx->handoff_state = 2;
    }
    record_meta_maps(state->req_id, key.saddr, key.daddr, key.sport, key.dport, key.family, IPPROTO_UDP);
    emit_kray_event(
        state->req_id, (u64)copied, now, dwell_ns, tgid, tid, 0,
        key.saddr, key.daddr, key.sport, key.dport,
        LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, FLAG_NONE);
    if (is_packet_capture_enabled() && tctx->recv_iov_base != 0ULL) {
        emit_kray_pkt_sample_user(
            state->req_id, now, key.saddr, key.daddr, key.sport, key.dport,
            KRAY_PKT_DIR_INGRESS, key.family, IPPROTO_UDP,
            (const void *)tctx->recv_iov_base, (u32)copied);
        tctx->recv_iov_base = 0ULL;
    }
    return 0;
}

static __always_inline void udp_read_local_sock_addr(
    struct sock *sk, u8 default_family, u32 *out_daddr, u8 *out_fam)
{
    u16 sk_fam = 0;
    bpf_probe_read_kernel(&sk_fam, sizeof(sk_fam), &sk->__sk_common.skc_family);
    if (sk_fam == AF_INET6 || default_family == AF_INET6) {
        struct kray_ipv6_addr_t loc6 = {0};
        bpf_probe_read_kernel(loc6.addr, sizeof(loc6.addr), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        const bool is_v4_mapped = (loc6.addr[0] == 0 && loc6.addr[1] == 0 && loc6.addr[2] == bpf_htonl(0x0000ffff));
        if (is_v4_mapped) {
            *out_daddr = loc6.addr[3];
            *out_fam   = AF_INET;
        } else {
            const u32 folded = fold_ipv6_addr32(loc6.addr);
            if ((loc6.addr[0] | loc6.addr[1] | loc6.addr[2] | loc6.addr[3]) != 0)
                ipv6_addr_map.update(&folded, &loc6);
            *out_daddr = folded;
            *out_fam   = AF_INET6;
        }
        return;
    }
    bpf_probe_read_kernel(out_daddr, sizeof(u32), &sk->__sk_common.skc_rcv_saddr);
    *out_fam = AF_INET;
}

static __always_inline void udp_recvmsg_fill_peer_from_msg_name(
    u64 active_msg_name, struct flow_key_t *key)
{
    if (active_msg_name == 0)
        return;
    u16 msg_fam = 0;
    bpf_probe_read_kernel(&msg_fam, sizeof(msg_fam), (void *)active_msg_name);
    if (msg_fam == AF_INET || (msg_fam == 0 && key->family != AF_INET6)) {
        u16 sin_port_be = 0;
        u32 sin_addr = 0;
        bpf_probe_read_kernel(&sin_port_be, sizeof(sin_port_be), (void *)(active_msg_name + 2));
        bpf_probe_read_kernel(&sin_addr, sizeof(sin_addr), (void *)(active_msg_name + 4));
        key->saddr  = sin_addr;
        key->sport  = bpf_ntohs(sin_port_be);
        key->family = AF_INET;
    } else if (msg_fam == AF_INET6) {
        u16 sin6_port_be = 0;
        struct kray_ipv6_addr_t sin6_addr = {0};
        bpf_probe_read_kernel(&sin6_port_be, sizeof(sin6_port_be), (void *)(active_msg_name + 2));
        bpf_probe_read_kernel(sin6_addr.addr, sizeof(sin6_addr.addr), (void *)(active_msg_name + 8));
        const bool is_v4_mapped = (sin6_addr.addr[0] == 0 && sin6_addr.addr[1] == 0 &&
                                   sin6_addr.addr[2] == bpf_htonl(0x0000ffff));
        if (is_v4_mapped) {
            key->saddr  = sin6_addr.addr[3];
            key->family = AF_INET;
        } else {
            const u32 s_hash = fold_ipv6_addr32(sin6_addr.addr);
            if ((sin6_addr.addr[0] | sin6_addr.addr[1] | sin6_addr.addr[2] | sin6_addr.addr[3]) != 0)
                ipv6_addr_map.update(&s_hash, &sin6_addr);
            key->saddr  = s_hash;
            key->family = AF_INET6;
        }
        key->sport = bpf_ntohs(sin6_port_be);
    }
}

#endif /* PROGS_L5_UDP_RECV_HELPERS_H */
