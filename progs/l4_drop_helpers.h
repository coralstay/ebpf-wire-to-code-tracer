/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l4_drop_helpers.h — Layer 4 skb:kfree_skb Drop Forensics Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Filters benign SKB frees (CO-RE enum checked) and attributes genuine kernel
 * packet drops across egress map, rx_sk socket, and raw IPv4/IPv6 SKB headers.
 * ==============================================================================
 */
#ifndef PROGS_L4_DROP_HELPERS_H
#define PROGS_L4_DROP_HELPERS_H

#include "kray_common.h"

#if defined(KRAY_BPF_CORE) && defined(__bpf__)
enum skb_drop_reason___kray {
    SKB_DROP_REASON_QUEUE_PURGE___kray = 97,
};
#endif

/* Forward declarations (top-down stepdown order) */
static __always_inline bool is_benign_skb_drop_reason(int reason);
static __always_inline bool kfree_skb_try_egress_map(u64 skb_ptr, u64 reason, u64 now);
static __always_inline bool kfree_skb_try_rx_sk(struct sock *rx_sk, u64 reason, u64 now);
static __always_inline void kfree_skb_try_skb_headers(struct sk_buff *skb, u64 reason, u64 now);
static __always_inline bool kfree_skb_parse_v4_key(
    unsigned char *head, u16 net_off, struct flow_key_t *ikey);
static __always_inline bool kfree_skb_parse_v6_key(
    unsigned char *head, u16 net_off, struct flow_key_t *ikey);

static __always_inline bool is_benign_skb_drop_reason(int reason)
{
    if (reason <= 2)
        return true;
#if defined(KRAY_BPF_CORE) && defined(__bpf__)
    if (bpf_core_enum_value_exists(enum skb_drop_reason___kray, SKB_DROP_REASON_QUEUE_PURGE___kray)) {
        if ((u64)reason == bpf_core_enum_value(enum skb_drop_reason___kray, SKB_DROP_REASON_QUEUE_PURGE___kray))
            return true;
    }
#elif defined(KRAY_BPF_CORE)
    if (reason == SKB_DROP_REASON_QUEUE_PURGE)
        return true;
#else
    if (reason == 97)
        return true;
#endif
    return false;
}

static __always_inline bool kfree_skb_try_egress_map(u64 skb_ptr, u64 reason, u64 now)
{
    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    if (!ekey)
        return false;
    const struct flow_key_t saved_key = *ekey;
    skb_egress_map.delete(&skb_ptr);
    struct flow_state_t *estate = egress_flow_map.lookup(&saved_key);
    if (!estate)
        return false;
    record_meta_maps(
        estate->req_id, saved_key.saddr, saved_key.daddr,
        saved_key.sport, saved_key.dport, saved_key.family, saved_key.proto);
    emit_kray_event(
        estate->req_id, reason, now, 0,
        estate->pid, estate->tid, 0,
        saved_key.saddr, saved_key.daddr, saved_key.sport, saved_key.dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_SKB_DROP);
    return true;
}

static __always_inline bool kfree_skb_try_rx_sk(struct sock *rx_sk, u64 reason, u64 now)
{
    if (!rx_sk)
        return false;
    struct flow_key_t sk_key = {0};
    populate_sock_flow_key(rx_sk, &sk_key, IPPROTO_TCP, 0);
    struct flow_state_t *istate = ingress_flow_map.lookup(&sk_key);
    if (!istate) {
        populate_sock_flow_key(rx_sk, &sk_key, IPPROTO_UDP, 0);
        istate = ingress_flow_map.lookup(&sk_key);
    }
    if (!istate)
        return false;
    record_meta_maps(
        istate->req_id, sk_key.saddr, sk_key.daddr,
        sk_key.sport, sk_key.dport, sk_key.family, sk_key.proto);
    emit_kray_event(
        istate->req_id, reason, now, 0,
        istate->pid, istate->tid, 0,
        sk_key.saddr, sk_key.daddr, sk_key.sport, sk_key.dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_SKB_DROP);
    return true;
}

static __always_inline void kfree_skb_try_skb_headers(struct sk_buff *skb, u64 reason, u64 now)
{
    if (!skb)
        return;

    unsigned char *head = NULL;
    u16 net_off = 0;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
    if (!head)
        return;
    if (net_off == (u16)~0U) {
        unsigned char *data_ptr = NULL;
        bpf_probe_read_kernel(&data_ptr, sizeof(data_ptr), &skb->data);
        if (!data_ptr || data_ptr < head)
            return;
        net_off = (u16)((unsigned long)data_ptr - (unsigned long)head);
    }

    u8 ver_b = 0;
    bpf_probe_read_kernel(&ver_b, sizeof(ver_b), head + net_off);
    const u8 ip_ver = (ver_b >> 4) & 0x0fU;

    struct flow_key_t ikey = {0};
    const bool parsed = (ip_ver == 4) ? kfree_skb_parse_v4_key(head, net_off, &ikey)
                        : (ip_ver == 6) ? kfree_skb_parse_v6_key(head, net_off, &ikey)
                                        : false;
    if (!parsed)
        return;

    const u16 target_port = get_target_port();
    if (target_port != 0 && ikey.dport != target_port && ikey.sport != target_port)
        return;

    struct flow_state_t *fstate = ingress_flow_map.lookup(&ikey);
    if (!fstate)
        fstate = egress_flow_map.lookup(&ikey);
    if (!fstate && target_port == 0)
        return;
    const u64 rid = fstate ? fstate->req_id : 0ULL;
    record_meta_maps(rid, ikey.saddr, ikey.daddr, ikey.sport, ikey.dport, ikey.family, ikey.proto);
    emit_kray_event(
        rid, reason, now, 0,
        fstate ? fstate->pid : 0, fstate ? fstate->tid : 0, 0,
        ikey.saddr, ikey.daddr, ikey.sport, ikey.dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_SKB_DROP);
}

static __always_inline bool kfree_skb_parse_v4_key(
    unsigned char *head, u16 net_off, struct flow_key_t *ikey)
{
    struct iphdr iph = {0};
    bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
    const u16 ihl_bytes = (iph.ihl & 0x0fU) * 4U;
    if (ihl_bytes < sizeof(struct iphdr) ||
        (iph.protocol != IPPROTO_TCP && iph.protocol != IPPROTO_UDP))
        return false;
    u16 ports[2] = {0};
    bpf_probe_read_kernel(ports, sizeof(ports), head + net_off + ihl_bytes);
    ikey->saddr  = iph.saddr;
    ikey->daddr  = iph.daddr;
    ikey->sport  = bpf_ntohs(ports[0]);
    ikey->dport  = bpf_ntohs(ports[1]);
    ikey->proto  = iph.protocol;
    ikey->family = AF_INET;
    return true;
}

static __always_inline bool kfree_skb_parse_v6_key(
    unsigned char *head, u16 net_off, struct flow_key_t *ikey)
{
    struct ipv6hdr ip6h = {0};
    bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);
    u8 nexthdr = ip6h.nexthdr;
    u16 trans_off = net_off + (u16)sizeof(struct ipv6hdr);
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
            trans_off += 8;
        } else if (nexthdr == 51) {
            u8 ah_hdr[2] = {0};
            bpf_probe_read_kernel(ah_hdr, sizeof(ah_hdr), head + trans_off);
            nexthdr = ah_hdr[0];
            trans_off += (u16)(ah_hdr[1] + 2U) * 4U;
        }
    }
    if (nexthdr != IPPROTO_TCP && nexthdr != IPPROTO_UDP)
        return false;
    kray_record_ipv6_pair(ip6h.saddr.in6_u.u6_addr8, ip6h.daddr.in6_u.u6_addr8, &ikey->saddr, &ikey->daddr);
    u16 ports[2] = {0};
    bpf_probe_read_kernel(ports, sizeof(ports), head + trans_off);
    ikey->sport  = bpf_ntohs(ports[0]);
    ikey->dport  = bpf_ntohs(ports[1]);
    ikey->proto  = nexthdr;
    ikey->family = AF_INET6;
    return true;
}

#endif /* PROGS_L4_DROP_HELPERS_H */
