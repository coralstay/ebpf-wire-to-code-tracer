/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l4_udp_unix_helpers.h — Layer 4 UDPv4/UDPv6 & AF_UNIX Stream Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Handles UDPv4/UDPv6 ingress & egress correlation and AF_UNIX stream sockets.
 * ==============================================================================
 */
#ifndef PROGS_L4_UDP_UNIX_HELPERS_H
#define PROGS_L4_UDP_UNIX_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline int handle_udp_rcv_common(struct sk_buff *skb, u8 family);
static __always_inline int handle_udp_sendmsg_common(struct sock *sk, struct msghdr *msg, size_t len);
static __always_inline int handle_udp_sendmsg_return(void);
static __always_inline int handle_unix_stream_recvmsg_common(struct socket *sock);
static __always_inline int handle_unix_stream_sendmsg_common(
    struct socket *sock, struct msghdr *msg, size_t len);
static __always_inline void udp_fill_dest_from_msghdr(
    struct msghdr *msg, const struct tid_ctx_t *tctx, struct flow_key_t *egress_key);
static __always_inline void udp_decode_msg_name_v6(void *msg_name, struct flow_key_t *egress_key);
static __always_inline bool unix_stream_allowed_for_tgid(u32 tgid);

static __always_inline int handle_udp_rcv_common(struct sk_buff *skb, u8 family)
{
    if (!skb)
        return 0;
    unsigned char *head = NULL;
    u16 net_off = 0, trans_off = 0;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
    bpf_probe_read_kernel(&trans_off, sizeof(trans_off), &skb->transport_header);
    if (!head)
        return 0;

    struct udphdr udph = {0};
    bpf_probe_read_kernel(&udph, sizeof(udph), head + trans_off);
    const u16 sport = bpf_ntohs(udph.source);
    const u16 dport = bpf_ntohs(udph.dest);
    const u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port)
        return 0;

    struct flow_key_t key = { .sport = sport, .dport = dport, .proto = IPPROTO_UDP, .family = family };
    u8 ttl_val = 64;
    u16 ihl_bytes = 20;
    if (family == AF_INET6) {
        struct ipv6hdr ip6h = {0};
        bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);
        kray_record_ipv6_pair(ip6h.saddr.in6_u.u6_addr8, ip6h.daddr.in6_u.u6_addr8, &key.saddr, &key.daddr);
        ttl_val   = ip6h.hop_limit;
        ihl_bytes = 40;
    } else {
        struct iphdr iph = {0};
        bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
        key.saddr = iph.saddr;
        key.daddr = iph.daddr;
        ttl_val   = iph.ttl;
        ihl_bytes = (iph.ihl & 0x0fU) * 4U;
    }

    const u64 now = bpf_ktime_get_ns();
    struct flow_state_t *existing = ingress_flow_map.lookup(&key);
    u64 dur_ns = 0ULL;
    struct flow_state_t state = {0};
    if (existing && existing->consumed == 0 && existing->req_id != 0) {
        state.req_id    = existing->req_id;
        state.xdp_ts    = existing->xdp_ts;
        state.ip_rcv_ts = existing->ip_rcv_ts;
        dur_ns = existing->ip_rcv_ts ? kray_safe_delta_ns(now, existing->ip_rcv_ts)
                                     : kray_safe_delta_ns(now, existing->xdp_ts);
    } else {
        state.req_id = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)sport << 4) ^ (u64)dport;
    }
    state.tcp_rcv_ts  = now;
    state.pkt_len     = bpf_ntohs(udph.len);
    state.flow_proto  = IPPROTO_UDP;
    state.flow_family = family;
    ingress_flow_map.update(&key, &state);

    const struct flow_key_t port_key = { .dport = dport, .proto = IPPROTO_UDP, .family = family };
    ingress_flow_map.update(&port_key, &state);

    const u64 encoded_ip = ((u64)ttl_val << 24) | ((u64)ihl_bytes << 16) | (u64)state.pkt_len;
    record_meta_maps(state.req_id, key.saddr, key.daddr, sport, dport, family, IPPROTO_UDP);
    emit_kray_event(
        state.req_id, encoded_ip, now, dur_ns, 0, 0, 0,
        key.saddr, key.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_NONE);
    return 0;
}

static __always_inline int handle_udp_sendmsg_common(struct sock *sk, struct msghdr *msg, size_t len)
{
    if (!sk || is_capture_paused())
        return 0;
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;

    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    const u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->req_id == 0 || tctx->in_target_sendmsg == 1)
        return 0;
    if (tctx->flow_proto != 0 && tctx->flow_proto != IPPROTO_UDP)
        return 0;

    tctx->in_target_sendmsg = 1;
    struct flow_key_t egress_key = {0};
    populate_sock_flow_key(sk, &egress_key, IPPROTO_UDP, 1);
    udp_fill_dest_from_msghdr(msg, tctx, &egress_key);

    const u64 now = bpf_ktime_get_ns();
    const u64 dur_ns = kray_safe_delta_ns(now, tctx->last_stage_ts);
    tctx->last_stage_ts = now;
    tctx->send_enter_ts = now;
    tctx->saddr         = egress_key.saddr;
    tctx->daddr         = egress_key.daddr;
    tctx->sport         = egress_key.sport;
    tctx->dport         = egress_key.dport;
    tctx->flow_proto    = IPPROTO_UDP;
    tctx->flow_family   = egress_key.family;
    tctx->copied_bytes  = (u16)len;

    const struct flow_state_t estate = {
        .req_id = tctx->req_id, .sendmsg_ts = now,
        .pid = tgid, .tid = tid, .pkt_len = (u16)len,
        .flow_proto = IPPROTO_UDP, .flow_family = egress_key.family,
    };
    egress_flow_map.update(&egress_key, &estate);
    record_meta_maps(tctx->req_id, egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport, egress_key.family, IPPROTO_UDP);
    emit_kray_event(
        tctx->req_id, (u64)len, now, dur_ns,
        tgid, tid, tctx->parent_tid,
        egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport,
        LAYER_USER_EXIT, 0, OSI_L4_SOCKET, tctx->flags);
    emit_msghdr_user_sample_if_enabled(
        tctx->req_id, now, egress_key.saddr, egress_key.daddr,
        egress_key.sport, egress_key.dport,
        KRAY_PKT_DIR_EGRESS, egress_key.family, IPPROTO_UDP, msg, len);
    return 0;
}

static __always_inline int handle_udp_sendmsg_return(void)
{
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx && tctx->in_target_sendmsg == 1) {
        retire_handoff_slot(tgid, tctx->req_id);
        const struct flow_key_t ing_key = {
            .saddr  = tctx->daddr,
            .daddr  = tctx->saddr,
            .sport  = tctx->dport,
            .dport  = tctx->sport,
            .proto  = IPPROTO_UDP,
            .family = tctx->flow_family ? tctx->flow_family : AF_INET,
        };
        ingress_flow_map.delete(&ing_key);
        if (tctx->call_depth == 0)
            active_ctx_map.delete(&tid);
        else
            tctx->in_target_sendmsg = 2;
    }
    return 0;
}

static __always_inline int handle_unix_stream_recvmsg_common(struct socket *sock)
{
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    if (!unix_stream_allowed_for_tgid(tgid) || !sock)
        return 0;
    struct sock *sk = NULL;
    bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
    if (!sk)
        return 0;
    struct unix_sock *usk = (struct unix_sock *)sk;
    struct sock *peer = NULL;
    bpf_probe_read_kernel(&peer, sizeof(peer), &usk->peer);
    const struct flow_key_t key = {
        .saddr = (u32)(u64)peer, .daddr = (u32)(u64)sk,
        .proto = PROTO_UNIX_TAG, .family = AF_UNIX,
    };
    struct flow_state_t *state = ingress_flow_map.lookup(&key);
    if (!state)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    state->consumed = 1;
    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (zero_template) {
        active_ctx_map.update(&tid, zero_template);
        struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
        if (tctx) {
            tctx->req_id        = state->req_id;
            tctx->last_stage_ts = now;
            tctx->req_start_ts  = now;
            tctx->pid           = tgid;
            tctx->tid           = tid;
            tctx->saddr         = key.saddr;
            tctx->daddr         = key.daddr;
            tctx->flow_proto    = PROTO_UNIX_TAG;
            tctx->flow_family   = AF_UNIX;
        }
    }
    record_meta_maps(state->req_id, key.saddr, key.daddr, 0, 0, AF_UNIX, PROTO_UNIX_TAG);
    emit_kray_event(
        state->req_id, (u64)state->pkt_len, now, kray_safe_delta_ns(now, state->sendmsg_ts),
        tgid, tid, 0, key.saddr, key.daddr, 0, 0,
        LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, FLAG_NONE);
    return 0;
}

static __always_inline int handle_unix_stream_sendmsg_common(
    struct socket *sock, struct msghdr *msg, size_t len)
{
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    if (!unix_stream_allowed_for_tgid(tgid) || !sock)
        return 0;
    struct sock *sk = NULL;
    bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
    if (!sk)
        return 0;
    struct unix_sock *usk = (struct unix_sock *)sk;
    struct sock *peer = NULL;
    bpf_probe_read_kernel(&peer, sizeof(peer), &usk->peer);
    const struct flow_key_t key = {
        .saddr = (u32)(u64)sk, .daddr = (u32)(u64)peer,
        .proto = PROTO_UNIX_TAG, .family = AF_UNIX,
    };

    const u64 now = bpf_ktime_get_ns();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    const bool is_server_reply = (tctx != NULL && tctx->req_id != 0 && tctx->flow_family == AF_UNIX);
    const struct flow_state_t state = {
        .req_id      = is_server_reply ? tctx->req_id : (((now & 0xFFFFFFFFULL) << 16) ^ (u64)key.saddr),
        .sendmsg_ts  = now,
        .pkt_len     = len ? (u16)len : 128,
        .flow_proto  = PROTO_UNIX_TAG,
        .flow_family = AF_UNIX,
    };
    ingress_flow_map.update(&key, &state);
    record_meta_maps(state.req_id, key.saddr, key.daddr, 0, 0, AF_UNIX, PROTO_UNIX_TAG);

    if (is_server_reply) {
        const u64 unix_out_dur = kray_safe_delta_ns(now, tctx->last_stage_ts);
        tctx->last_stage_ts = now;
        emit_kray_event(
            state.req_id, (u64)len, now, unix_out_dur,
            tgid, tid, tctx->parent_tid, key.saddr, key.daddr, 0, 0,
            LAYER_USER_EXIT, 0, OSI_L4_SOCKET, tctx->flags);
        active_ctx_map.delete(&tid);
    }
    emit_msghdr_user_sample_if_enabled(
        state.req_id, now, key.saddr, key.daddr, 0, 0,
        is_server_reply ? KRAY_PKT_DIR_EGRESS : KRAY_PKT_DIR_INGRESS,
        AF_UNIX, PROTO_UNIX_TAG, msg, len);
    return 0;
}

static __always_inline void udp_fill_dest_from_msghdr(
    struct msghdr *msg, const struct tid_ctx_t *tctx, struct flow_key_t *egress_key)
{
    if ((egress_key->daddr == 0 || egress_key->dport == 0) && msg) {
        void *msg_name = NULL;
        bpf_probe_read_kernel(&msg_name, sizeof(msg_name), &msg->msg_name);
        if (msg_name) {
            u16 msg_fam = 0;
            bpf_probe_read_kernel(&msg_fam, sizeof(msg_fam), msg_name);
            if (msg_fam == AF_INET || (msg_fam == 0 && egress_key->family != AF_INET6)) {
                u16 sin_port_be = 0;
                u32 sin_addr = 0;
                bpf_probe_read_kernel(&sin_port_be, sizeof(sin_port_be), (void *)((u64)msg_name + 2));
                bpf_probe_read_kernel(&sin_addr, sizeof(sin_addr), (void *)((u64)msg_name + 4));
                egress_key->daddr  = sin_addr;
                egress_key->dport  = bpf_ntohs(sin_port_be);
                egress_key->family = AF_INET;
            } else if (msg_fam == AF_INET6) {
                udp_decode_msg_name_v6(msg_name, egress_key);
            }
        }
    }
    if (egress_key->daddr == 0 && tctx->saddr != 0) egress_key->daddr = tctx->saddr;
    if (egress_key->dport == 0 && tctx->sport != 0) egress_key->dport = tctx->sport;
    if (egress_key->saddr == 0 && tctx->daddr != 0) egress_key->saddr = tctx->daddr;
    if (egress_key->sport == 0 && tctx->dport != 0) egress_key->sport = tctx->dport;
    if (tctx->flow_family != 0) egress_key->family = tctx->flow_family;
}

static __always_inline void udp_decode_msg_name_v6(void *msg_name, struct flow_key_t *egress_key)
{
    u16 sin6_port_be = 0;
    struct kray_ipv6_addr_t sin6_addr = {0};
    bpf_probe_read_kernel(&sin6_port_be, sizeof(sin6_port_be), (void *)((u64)msg_name + 2));
    bpf_probe_read_kernel(sin6_addr.addr, sizeof(sin6_addr.addr), (void *)((u64)msg_name + 8));
    const bool is_v4_mapped = (sin6_addr.addr[0] == 0 && sin6_addr.addr[1] == 0 &&
                               sin6_addr.addr[2] == bpf_htonl(0x0000ffff));
    if (is_v4_mapped) {
        egress_key->daddr  = sin6_addr.addr[3];
        egress_key->family = AF_INET;
    } else {
        const u32 d_hash = fold_ipv6_addr32(sin6_addr.addr);
        if ((sin6_addr.addr[0] | sin6_addr.addr[1] | sin6_addr.addr[2] | sin6_addr.addr[3]) != 0)
            ipv6_addr_map.update(&d_hash, &sin6_addr);
        egress_key->daddr  = d_hash;
        egress_key->family = AF_INET6;
    }
    egress_key->dport = bpf_ntohs(sin6_port_be);
}

static __always_inline bool unix_stream_allowed_for_tgid(u32 tgid)
{
    if (is_capture_paused())
        return false;
    const u32 target_pid = get_target_pid();
    if (target_pid != 0)
        return tgid == target_pid;
    return get_target_port() == 0;
}

#endif /* PROGS_L4_UDP_UNIX_HELPERS_H */
