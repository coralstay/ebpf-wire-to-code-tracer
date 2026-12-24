/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l4_tcp_helpers.h — Layer 4 TCP Ingress, State Machine & Retrans Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Supports TCPv4/TCPv6 ingress correlation, SYN epoch rollover, RST eviction,
 * inet_sock_set_state address decoding, and tcp_retransmit_skb lookup.
 * ==============================================================================
 */
#ifndef PROGS_L4_TCP_HELPERS_H
#define PROGS_L4_TCP_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline void handle_tcp_rcv_common(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u16 tot_pkt_len, u16 tcp_payload_len, u8 ttl_or_hl, u8 ihl_bytes,
    u8 tflags, bool is_rst);
static __always_inline void handle_tcp_rcv_rst(
    struct flow_key_t *key, u64 now, u16 tot_pkt_len, u8 ttl_or_hl, u8 ihl_bytes, u8 tflags);
static __always_inline void inet_sock_update_role(u64 sk_role_key, int oldstate, int newstate);
static __always_inline void inet_sock_decode_addrs(
    u16 family, const void *saddr_v4, const void *daddr_v4,
    const void *saddr_v6, const void *daddr_v6,
    u32 *out_saddr, u32 *out_daddr, u8 *out_family, u64 *out_ihl);
static __always_inline struct flow_state_t *inet_sock_lookup_and_cleanup(
    const struct flow_key_t *key, const struct flow_key_t *rev_key, u64 skp, int newstate);
static __always_inline u8 inet_sock_tcp_state_flags(int newstate);
static __always_inline struct flow_state_t *lookup_bidir_flow_state(const struct flow_key_t *key);
static __always_inline struct flow_state_t *tcp_transmit_get_or_init_egress(
    struct sock *sk, struct flow_key_t *egress_key, u32 skb_len, u64 now);

static __always_inline void handle_tcp_rcv_common(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u16 tot_pkt_len, u16 tcp_payload_len, u8 ttl_or_hl, u8 ihl_bytes,
    u8 tflags, bool is_rst)
{
    const u64 now = bpf_ktime_get_ns();
    if (is_rst) {
        handle_tcp_rcv_rst(key, now, tot_pkt_len, ttl_or_hl, ihl_bytes, tflags);
        return;
    }

    struct flow_state_t *state = ingress_flow_map.lookup(key);
    const bool syn_rollover = state && (state->tcp_flags & FLAG_TCP_SYN) &&
                              !(tflags & FLAG_TCP_SYN) && (tcp_payload_len > 0);
    if (!state || syn_rollover ||
        (state->consumed == 1 && (tcp_payload_len > 0 || (tflags & FLAG_TCP_SYN)))) {
        __builtin_memset(scratch_state, 0, sizeof(*scratch_state));
        scratch_state->req_id      = (tcp_payload_len > 0)
                                         ? (((now & 0xFFFFFFFFULL) << 16) ^ ((u64)key->sport << 4) ^ (u64)key->dport)
                                         : 0ULL;
        scratch_state->ip_rcv_ts   = (state && state->consumed == 0 && !syn_rollover) ? state->ip_rcv_ts : 0ULL;
        scratch_state->pkt_len     = tot_pkt_len;
        scratch_state->tcp_flags   = tflags;
        scratch_state->rx_cpu_id   = (u8)bpf_get_smp_processor_id();
        scratch_state->flow_proto  = IPPROTO_TCP;
        scratch_state->flow_family = key->family;
        ingress_flow_map.update(key, scratch_state);
        state = ingress_flow_map.lookup(key);
        if (!state)
            return;
    }

    if (state->tcp_rcv_ts != 0 && tcp_payload_len == 0)
        return;

    const u64 dur_ns = kray_safe_delta_ns(now, state->ip_rcv_ts);
    state->tcp_rcv_ts = now;
    state->tcp_flags  = tflags;
    const u64 encoded_ip = (((u64)tcp_payload_len & 0xFFFFULL) << 48) | ((u64)ttl_or_hl << 24) |
                           ((u64)ihl_bytes << 16) | (u64)state->pkt_len;
    record_meta_maps(state->req_id, key->saddr, key->daddr, key->sport, key->dport, key->family, IPPROTO_TCP);
    emit_kray_event(
        state->req_id, encoded_ip, now, dur_ns, 0, 0, 0,
        key->saddr, key->daddr, key->sport, key->dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, tflags);
    if (tcp_payload_len == 0)
        state->consumed = 1;
    else
        state->pkt_len = tcp_payload_len;
}

static __always_inline void handle_tcp_rcv_rst(
    struct flow_key_t *key, u64 now, u16 tot_pkt_len, u8 ttl_or_hl, u8 ihl_bytes, u8 tflags)
{
    struct flow_state_t *rst_state = ingress_flow_map.lookup(key);
    if (!rst_state)
        return;
    const u64 rst_req_id = rst_state->req_id;
    const u64 rst_dur_ns = kray_safe_delta_ns(now, rst_state->ip_rcv_ts);
    ingress_flow_map.delete(key);
    const u64 rst_encoded_ip = ((u64)ttl_or_hl << 24) | ((u64)ihl_bytes << 16) | (u64)tot_pkt_len;
    record_meta_maps(rst_req_id, key->saddr, key->daddr, key->sport, key->dport, key->family, IPPROTO_TCP);
    emit_kray_event(
        rst_req_id, rst_encoded_ip, now, rst_dur_ns, 0, 0, 0,
        key->saddr, key->daddr, key->sport, key->dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, tflags | FLAG_TCP_RST);
}

static __always_inline void inet_sock_update_role(u64 sk_role_key, int oldstate, int newstate)
{
    if (!sk_role_key)
        return;
    if (newstate == 2 || (oldstate == 2 && newstate == 1)) {
        const u8 role_c = SOCK_ROLE_CLIENT;
        sock_role_map.update(&sk_role_key, &role_c);
    } else if (oldstate == 3 && newstate == 1) {
        const u8 role_s = SOCK_ROLE_SERVER;
        sock_role_map.update(&sk_role_key, &role_s);
    } else if (newstate == 7) {
        sock_role_map.delete(&sk_role_key);
    }
}

static __always_inline void inet_sock_decode_addrs(
    u16 family, const void *saddr_v4, const void *daddr_v4,
    const void *saddr_v6, const void *daddr_v6,
    u32 *out_saddr, u32 *out_daddr, u8 *out_family, u64 *out_ihl)
{
    bpf_probe_read_kernel(out_saddr, sizeof(u32), saddr_v4);
    bpf_probe_read_kernel(out_daddr, sizeof(u32), daddr_v4);
    *out_family = AF_INET;
    if (out_ihl)
        *out_ihl = 20ULL;
    if (family != AF_INET6)
        return;
    struct kray_ipv6_addr_t s6 = {0}, d6 = {0};
    bpf_probe_read_kernel(s6.addr, sizeof(s6.addr), saddr_v6);
    bpf_probe_read_kernel(d6.addr, sizeof(d6.addr), daddr_v6);
    const bool is_v4_mapped = (s6.addr[0] == 0 && s6.addr[1] == 0 && s6.addr[2] == bpf_htonl(0x0000ffff) &&
                               d6.addr[0] == 0 && d6.addr[1] == 0 && d6.addr[2] == bpf_htonl(0x0000ffff));
    if (is_v4_mapped) {
        *out_saddr = s6.addr[3];
        *out_daddr = d6.addr[3];
        return;
    }
    if ((s6.addr[0] | s6.addr[1] | s6.addr[2] | s6.addr[3] |
         d6.addr[0] | d6.addr[1] | d6.addr[2] | d6.addr[3]) != 0) {
        kray_record_ipv6_pair(s6.addr, d6.addr, out_saddr, out_daddr);
        *out_family = AF_INET6;
        if (out_ihl)
            *out_ihl = 40ULL;
    }
}

static __always_inline struct flow_state_t *inet_sock_lookup_and_cleanup(
    const struct flow_key_t *key, const struct flow_key_t *rev_key, u64 skp, int newstate)
{
    struct flow_state_t *state = ingress_flow_map.lookup(key);
    if (!state) state = egress_flow_map.lookup(key);
    if (!state) state = ingress_flow_map.lookup(rev_key);
    if (!state) state = egress_flow_map.lookup(rev_key);
    if ((newstate == 6 || newstate == 7 || newstate == 9) && skp) {
        kray_async_track_close(skp);
        sock_req_map.delete(&skp);
    }
    if (newstate == 7) {
        ingress_flow_map.delete(key);
        egress_flow_map.delete(key);
        ingress_flow_map.delete(rev_key);
        egress_flow_map.delete(rev_key);
    }
    return state;
}

static __always_inline u8 inet_sock_tcp_state_flags(int newstate)
{
    if (newstate == 2 || newstate == 3)
        return FLAG_TCP_SYN;
    if (newstate == 1)
        return FLAG_TCP_ACK;
    return (newstate >= 4) ? FLAG_TCP_FIN : FLAG_NONE;
}

static __always_inline struct flow_state_t *lookup_bidir_flow_state(const struct flow_key_t *key)
{
    struct flow_state_t *state = egress_flow_map.lookup(key);
    if (!state)
        state = ingress_flow_map.lookup(key);
    if (state)
        return state;
    struct flow_key_t rev_key = *key;
    rev_key.saddr = key->daddr;
    rev_key.daddr = key->saddr;
    rev_key.sport = key->dport;
    rev_key.dport = key->sport;
    state = ingress_flow_map.lookup(&rev_key);
    return state ? state : egress_flow_map.lookup(&rev_key);
}

static __always_inline struct flow_state_t *tcp_transmit_get_or_init_egress(
    struct sock *sk, struct flow_key_t *egress_key, u32 skb_len, u64 now)
{
    struct flow_state_t *estate = egress_flow_map.lookup(egress_key);
    if (estate || skb_len == 0)
        return estate;
    const u64 skp = (u64)sk;
    struct sock_req_state_t *sreq = sock_req_map.lookup(&skp);
    if (!sreq || sreq->req_id == 0 || now < sreq->ts || (now - sreq->ts) >= KRAY_SOCK_REQ_TTL_NS)
        return NULL;
    const struct flow_state_t new_es = {
        .req_id      = sreq->req_id,
        .pid         = sreq->pid,
        .tid         = sreq->tid,
        .sendmsg_ts  = sreq->ts,
        .pkt_len     = (skb_len > 0xFFFFU) ? 0xFFFFU : (u16)skb_len,
        .flow_proto  = IPPROTO_TCP,
        .flow_family = egress_key->family,
    };
    egress_flow_map.update(egress_key, &new_es);
    return egress_flow_map.lookup(egress_key);
}

#endif /* PROGS_L4_TCP_HELPERS_H */
