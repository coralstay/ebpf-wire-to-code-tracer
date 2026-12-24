/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l3_helpers.h — Layer 3 IPv4/IPv6 Routing, Extension & Egress Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Supports progs/tracer_l3_ip.bpf.c for IPv4/IPv6 header parsing, IPv6 extension
 * header walking, ICMPv6 ingress telemetry, and L3 egress flow lookup.
 * ==============================================================================
 */
#ifndef PROGS_L3_HELPERS_H
#define PROGS_L3_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline bool ip_rcv_parse_l4(
    unsigned char *head, u16 trans_off, u8 proto,
    u16 *out_sport, u16 *out_dport, u16 *out_doff, u8 *out_tflags, bool *out_syn, bool *out_rst);
static __always_inline struct flow_state_t *ip_rcv_get_or_init_state(
    struct flow_key_t *key, u64 now, u16 tot_len, u16 payload_len,
    u8 proto, u8 tflags, bool syn_bit, bool rst_bit);
static __always_inline bool ipv6_walk_ext_headers(
    unsigned char *head, u8 *io_nexthdr, u16 *io_trans_off);
static __always_inline void ipv6_handle_icmpv6_ingress(
    unsigned char *head, u16 net_off, u16 trans_off, const struct ipv6hdr *ip6h);
static __always_inline bool ipv6_rcv_update_flow_state(
    struct flow_key_t *key, u64 now, u8 nexthdr, u16 tcp_payload_len, u8 tflags,
    u16 *io_pkt_len, u64 *out_req_id, u64 *out_dur_ns);
static __always_inline void emit_l3_egress_telemetry(
    struct flow_state_t *estate, struct flow_key_t *ekey, struct sk_buff *skb_arg,
    u8 family, u8 ttl_val, u8 ihl_bytes);
static __always_inline struct flow_state_t *ip_output_lookup_fallback(
    struct sock *sk_arg, struct sk_buff *skb_arg, unsigned char *head, u16 net_off,
    const struct iphdr *iph, u8 sk_proto, u8 ihl_bytes, struct flow_key_t *fallback_key);
static __always_inline struct flow_state_t *ip6_output_lookup_fallback(
    struct sock *sk_arg, struct sk_buff *skb_arg, unsigned char *head, u16 net_off,
    const struct ipv6hdr *ip6h, u8 sk_proto, struct flow_key_t *fallback_key);

static __always_inline bool ip_rcv_parse_l4(
    unsigned char *head, u16 trans_off, u8 proto,
    u16 *out_sport, u16 *out_dport, u16 *out_doff, u8 *out_tflags, bool *out_syn, bool *out_rst)
{
    if (proto == IPPROTO_UDP) {
        struct udphdr udph = {0};
        bpf_probe_read_kernel(&udph, sizeof(udph), head + trans_off);
        *out_sport = bpf_ntohs(udph.source);
        *out_dport = bpf_ntohs(udph.dest);
        *out_doff = sizeof(struct udphdr);
        return true;
    }
    struct tcphdr tcph = {0};
    bpf_probe_read_kernel(&tcph, sizeof(tcph), head + trans_off);
    const u16 doff_len = (tcph.doff & 0x0fU) * 4U;
    if (doff_len < sizeof(struct tcphdr))
        return false;
    *out_sport  = bpf_ntohs(tcph.source);
    *out_dport  = bpf_ntohs(tcph.dest);
    *out_doff   = doff_len;
    *out_tflags = extract_tcp_flags(&tcph);
    *out_syn    = tcph.syn ? true : false;
    *out_rst    = tcph.rst ? true : false;
    return true;
}

static __always_inline struct flow_state_t *ip_rcv_get_or_init_state(
    struct flow_key_t *key, u64 now, u16 tot_len, u16 payload_len,
    u8 proto, u8 tflags, bool syn_bit, bool rst_bit)
{
    struct flow_state_t *state = ingress_flow_map.lookup(key);
    const bool syn_rollover = state && (state->tcp_flags & FLAG_TCP_SYN) &&
                              !syn_bit && (payload_len > 0);
    const bool need_init = (!state || state->consumed == 1 || syn_rollover ||
                            (state->xdp_ts == 0 && state->ip_rcv_ts == 0));
    if (!need_init)
        return (state->ip_rcv_ts != 0) ? NULL : state;
    if (proto == IPPROTO_TCP && (payload_len == 0 || syn_bit || rst_bit))
        return NULL;
    const struct flow_state_t init_state = {
        .req_id      = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)key->sport << 4) ^ (u64)key->dport,
        .pkt_len     = tot_len,
        .tcp_flags   = tflags,
        .rx_cpu_id   = (u8)bpf_get_smp_processor_id(),
        .flow_proto  = proto,
        .flow_family = AF_INET,
    };
    ingress_flow_map.update(key, &init_state);
    return ingress_flow_map.lookup(key);
}

static __always_inline bool ipv6_walk_ext_headers(
    unsigned char *head, u8 *io_nexthdr, u16 *io_trans_off)
{
    u8 nexthdr = *io_nexthdr;
    u16 trans_off = *io_trans_off;
#ifdef __clang__
#pragma unroll
#endif
    for (int i = 0; i < 4; i++) {
        if (nexthdr == 0 || nexthdr == 43 || nexthdr == 60) {
            u8 ext_hdr[2] = {0};
            bpf_probe_read_kernel(ext_hdr, sizeof(ext_hdr), head + trans_off);
            nexthdr = ext_hdr[0];
            trans_off += (u16)(ext_hdr[1] + 1U) * 8U;
        } else if (nexthdr == 44) {
            u8 frag_hdr[4] = {0};
            bpf_probe_read_kernel(frag_hdr, sizeof(frag_hdr), head + trans_off);
            nexthdr = frag_hdr[0];
            if (((((u16)frag_hdr[2] << 8) | frag_hdr[3]) & 0xFFF8U) != 0)
                return false;
            trans_off += 8;
        } else if (nexthdr == 51) {
            u8 ah_hdr[2] = {0};
            bpf_probe_read_kernel(ah_hdr, sizeof(ah_hdr), head + trans_off);
            nexthdr = ah_hdr[0];
            trans_off += (u16)(ah_hdr[1] + 2U) * 4U;
        }
    }
    *io_nexthdr = nexthdr;
    *io_trans_off = trans_off;
    return true;
}

static __always_inline void ipv6_handle_icmpv6_ingress(
    unsigned char *head, u16 net_off, u16 trans_off, const struct ipv6hdr *ip6h)
{
    if (get_target_port() != 0)
        return;
    u8 icmp6_hdr[6] = {0};
    bpf_probe_read_kernel(icmp6_hdr, sizeof(icmp6_hdr), head + trans_off);
    const u16 sport6 = ((u16)icmp6_hdr[0] << 8) | (u16)icmp6_hdr[1];
    const u16 dport6 = ((u16)icmp6_hdr[4] << 8) | (u16)icmp6_hdr[5];
    u32 s_hash = 0, d_hash = 0;
    kray_record_ipv6_pair(ip6h->saddr.in6_u.u6_addr8, ip6h->daddr.in6_u.u6_addr8, &s_hash, &d_hash);
    const u64 now6 = bpf_ktime_get_ns();
    const u64 req6 = ((now6 & 0xFFFFFFFFULL) << 16) ^ ((u64)sport6 << 4) ^ (u64)dport6;
    const u16 plen6 = bpf_ntohs(ip6h->payload_len);
    const u16 tot6 = (plen6 > (u16)(0xFFFFU - 40U)) ? 0xFFFFU : (u16)(plen6 + 40U);
    record_meta_maps(req6, s_hash, d_hash, sport6, dport6, AF_INET6, IPPROTO_ICMPV6);
    emit_kray_event(
        req6, ((u64)ip6h->hop_limit << 24) | (40ULL << 16) | (u64)tot6, now6, 0ULL,
        0, 0, 0, s_hash, d_hash, sport6, dport6,
        LAYER_KERNEL_NET, 0, OSI_L3_IP, FLAG_NONE);
    emit_kray_pkt_sample_kernel(
        req6, now6, s_hash, d_hash, sport6, dport6,
        KRAY_PKT_DIR_INGRESS, KRAY_PKT_ENCAP_IP, AF_INET6, IPPROTO_ICMPV6,
        head + net_off, (u32)tot6);
}

static __always_inline bool ipv6_rcv_update_flow_state(
    struct flow_key_t *key, u64 now, u8 nexthdr, u16 tcp_payload_len, u8 tflags,
    u16 *io_pkt_len, u64 *out_req_id, u64 *out_dur_ns)
{
    struct flow_state_t *existing = ingress_flow_map.lookup(key);
    const bool syn_rollover = existing && (existing->tcp_flags & FLAG_TCP_SYN) &&
                              !(tflags & FLAG_TCP_SYN) && (tcp_payload_len > 0);
    if (!existing || existing->consumed == 1 || syn_rollover) {
        if (nexthdr == IPPROTO_TCP && tcp_payload_len == 0)
            return false;
        const struct flow_state_t state = {
            .req_id      = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)key->sport << 4) ^ (u64)key->dport,
            .ip_rcv_ts   = now,
            .pkt_len     = *io_pkt_len,
            .tcp_flags   = tflags,
            .rx_cpu_id   = (u8)bpf_get_smp_processor_id(),
            .flow_proto  = nexthdr,
            .flow_family = AF_INET6,
        };
        ingress_flow_map.update(key, &state);
        *out_req_id = state.req_id;
        *out_dur_ns = 0ULL;
        return true;
    }
    if (existing->ip_rcv_ts != 0 || (nexthdr == IPPROTO_TCP && tcp_payload_len == 0))
        return false;
    *out_dur_ns = kray_safe_delta_ns(now, existing->xdp_ts);
    existing->ip_rcv_ts = now;
    *out_req_id = existing->req_id;
    if (existing->pkt_len)
        *io_pkt_len = existing->pkt_len;
    return true;
}

static __always_inline void emit_l3_egress_telemetry(
    struct flow_state_t *estate, struct flow_key_t *ekey, struct sk_buff *skb_arg,
    u8 family, u8 ttl_val, u8 ihl_bytes)
{
    const u64 now = bpf_ktime_get_ns();
    const u64 dur_ns = kray_safe_delta_ns(now, estate->tcp_tx_ts);
    estate->ip_out_ts = now;
    const u64 encoded_ip = ((u64)ttl_val << 24) | ((u64)ihl_bytes << 16) | (u64)estate->pkt_len;
    const u8 out_flags = (ekey->proto == IPPROTO_TCP) ? (FLAG_TCP_PSH | FLAG_TCP_ACK) : FLAG_NONE;
    record_meta_maps(estate->req_id, ekey->saddr, ekey->daddr, ekey->sport, ekey->dport, family, ekey->proto);
    emit_kray_event(
        estate->req_id, encoded_ip, now, dur_ns,
        estate->pid, estate->tid, 0,
        ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
        LAYER_EGRESS_NIC, 0, OSI_L3_IP, out_flags);
    emit_kray_pkt_sample_skb(
        estate->req_id, now, ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
        KRAY_PKT_DIR_EGRESS, family, ekey->proto, skb_arg, false);
}

static __always_inline struct flow_state_t *ip_output_lookup_fallback(
    struct sock *sk_arg, struct sk_buff *skb_arg, unsigned char *head, u16 net_off,
    const struct iphdr *iph, u8 sk_proto, u8 ihl_bytes, struct flow_key_t *fallback_key)
{
    if (sk_proto == IPPROTO_UDP && head) {
        struct udphdr udph = {0};
        bpf_probe_read_kernel(&udph, sizeof(udph), head + net_off + ihl_bytes);
        fallback_key->saddr  = iph->saddr;
        fallback_key->daddr  = iph->daddr;
        fallback_key->sport  = bpf_ntohs(udph.source);
        fallback_key->dport  = bpf_ntohs(udph.dest);
        fallback_key->proto  = IPPROTO_UDP;
        fallback_key->family = AF_INET;
        struct flow_state_t *estate = egress_flow_map.lookup(fallback_key);
        if (!estate) {
            fallback_key->saddr = 0;
            estate = egress_flow_map.lookup(fallback_key);
            if (!estate)
                fallback_key->saddr = iph->saddr;
        }
        return estate;
    }
    if (!sk_arg)
        return NULL;
    populate_sock_flow_key(sk_arg, fallback_key, sk_proto, 1);
    u32 slen = 0;
    if (skb_arg)
        bpf_probe_read_kernel(&slen, sizeof(slen), &skb_arg->len);
    if (sk_proto == IPPROTO_TCP && head) {
        struct tcphdr tcph = {0};
        bpf_probe_read_kernel(&tcph, sizeof(tcph), head + net_off + ihl_bytes);
        const u32 l4_hdr = (u32)(tcph.doff & 0x0fU) * 4U;
        if (l4_hdr < 20U || (slen != 0U && slen <= (u32)ihl_bytes + l4_hdr))
            return NULL;
    }
    struct flow_state_t *estate = egress_flow_map.lookup(fallback_key);
    if (estate && slen > 0)
        estate->pkt_len = (slen > 0xFFFFU) ? 0xFFFFU : (u16)slen;
    return estate;
}

static __always_inline struct flow_state_t *ip6_output_lookup_fallback(
    struct sock *sk_arg, struct sk_buff *skb_arg, unsigned char *head, u16 net_off,
    const struct ipv6hdr *ip6h, u8 sk_proto, struct flow_key_t *fallback_key)
{
    if (sk_proto == IPPROTO_UDP && head) {
        struct udphdr udph = {0};
        bpf_probe_read_kernel(&udph, sizeof(udph), head + net_off + sizeof(struct ipv6hdr));
        u32 s6_fold = 0, d6_fold = 0;
        kray_record_ipv6_pair(ip6h->saddr.in6_u.u6_addr8, ip6h->daddr.in6_u.u6_addr8, &s6_fold, &d6_fold);
        fallback_key->saddr  = s6_fold;
        fallback_key->daddr  = d6_fold;
        fallback_key->sport  = bpf_ntohs(udph.source);
        fallback_key->dport  = bpf_ntohs(udph.dest);
        fallback_key->proto  = IPPROTO_UDP;
        fallback_key->family = AF_INET6;
        struct flow_state_t *estate = egress_flow_map.lookup(fallback_key);
        if (!estate) {
            fallback_key->saddr = 0;
            estate = egress_flow_map.lookup(fallback_key);
            if (!estate)
                fallback_key->saddr = s6_fold;
        }
        return estate;
    }
    if (!sk_arg)
        return NULL;
    populate_sock_flow_key(sk_arg, fallback_key, sk_proto, 1);
    u32 slen = 0;
    if (skb_arg)
        bpf_probe_read_kernel(&slen, sizeof(slen), &skb_arg->len);
    if (sk_proto == IPPROTO_TCP && head) {
        struct tcphdr tcph = {0};
        bpf_probe_read_kernel(&tcph, sizeof(tcph), head + net_off + sizeof(struct ipv6hdr));
        const u32 l4_hdr = (u32)(tcph.doff & 0x0fU) * 4U;
        if (l4_hdr < 20U || (slen != 0U && slen <= (u32)sizeof(struct ipv6hdr) + l4_hdr))
            return NULL;
    }
    struct flow_state_t *estate = egress_flow_map.lookup(fallback_key);
    if (estate && slen > 0)
        estate->pkt_len = (slen > 0xFFFFU) ? 0xFFFFU : (u16)slen;
    return estate;
}

#endif /* PROGS_L3_HELPERS_H */
