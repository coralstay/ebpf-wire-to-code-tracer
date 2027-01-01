/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l2_parse_helpers.h — Layer 2 XDP & Netif IPv4/IPv6 Packet Parsers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Bounds-checked XDP direct-packet-access parsers and bpf_probe_read_kernel
 * netif_receive_skb parsers sharing a compact stack union (<320B frame budget).
 * ==============================================================================
 */
#ifndef PROGS_L2_PARSE_HELPERS_H
#define PROGS_L2_PARSE_HELPERS_H

#include "l2_flow_helpers.h"

union netif_hdr_scratch_u {
    struct {
        union {
            struct ipv6hdr v6;
            struct iphdr   v4;
        } l3;
        union {
            struct tcphdr tcp;
            struct udphdr udp;
        } l4;
    } hdr;
    struct {
        struct iphdr  v4;
        struct tcphdr tcp;
    } v4_tcp;
    struct flow_state_t state;
};

/* Forward declarations (top-down stepdown order) */
static __always_inline bool xdp_parse_ipv6(
    void *nh_ptr, void *data_end, struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags);
static __always_inline bool xdp_parse_ipv6_l4(
    struct ipv6hdr *ip6h, u8 nexthdr, void *l4_ptr, void *data_end, u16 ext_bytes,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags);
static __always_inline bool xdp_parse_ipv4(
    void *nh_ptr, void *data_end, struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags);
static __always_inline bool netif_parse_ipv6(
    unsigned char *nh_ptr, u16 target_port, union netif_hdr_scratch_u *sc,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags);
static __always_inline bool netif_parse_ipv4(
    unsigned char *nh_ptr, u16 target_port, union netif_hdr_scratch_u *sc,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags);
static __always_inline void netif_strip_vlans(
    unsigned char **nh_ptr_io, u16 *h_proto_io, u16 *vlan_id_out);
static __always_inline u16 netif_resolve_vlan_id(struct sk_buff *skb, u16 vlan_id);

static __always_inline bool xdp_parse_ipv6(
    void *nh_ptr, void *data_end, struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    struct ipv6hdr *ip6h = (struct ipv6hdr *)nh_ptr;
    if ((void *)(ip6h + 1) > data_end)
        return false;
    u8 nexthdr = ip6h->nexthdr;
    void *l4_ptr = (void *)(ip6h + 1);
    u16 ext_bytes = 0;
    for (int ext_i = 0; ext_i < 2; ext_i++) {
        if (nexthdr == 0 || nexthdr == 43 || nexthdr == 60) {
            if (l4_ptr + 8 > data_end)
                return false;
            const u8 nh_next = ((u8 *)l4_ptr)[0];
            const u16 hdr_len = (u16)(((u8 *)l4_ptr)[1] + 1U) * 8U;
            if (hdr_len > 256 || l4_ptr + hdr_len > data_end)
                return false;
            nexthdr = nh_next;
            l4_ptr += hdr_len;
            ext_bytes += hdr_len;
        }
    }
    return xdp_parse_ipv6_l4(ip6h, nexthdr, l4_ptr, data_end, ext_bytes, key, out_payload_len, out_tflags);
}

static __always_inline bool xdp_parse_ipv6_l4(
    struct ipv6hdr *ip6h, u8 nexthdr, void *l4_ptr, void *data_end, u16 ext_bytes,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    const u16 target_port = get_target_port();
    if (nexthdr == IPPROTO_UDP) {
        struct udphdr *udph6 = (struct udphdr *)l4_ptr;
        if ((void *)(udph6 + 1) > data_end)
            return false;
        const u16 dport = bpf_ntohs(udph6->dest);
        if (target_port != 0 && dport != target_port)
            return false;
        const u16 udp_len = bpf_ntohs(udph6->len);
        *out_payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
        kray_record_ipv6_pair(ip6h->saddr.in6_u.u6_addr8, ip6h->daddr.in6_u.u6_addr8, &key->saddr, &key->daddr);
        key->sport  = bpf_ntohs(udph6->source);
        key->dport  = dport;
        key->proto  = IPPROTO_UDP;
        key->family = AF_INET6;
        return true;
    }
    if (nexthdr != IPPROTO_TCP)
        return false;
    struct tcphdr *tcph6 = (struct tcphdr *)l4_ptr;
    if ((void *)(tcph6 + 1) > data_end)
        return false;
    const u16 doff6 = (tcph6->doff & 0x0fU) * 4U;
    if (doff6 < sizeof(struct tcphdr) || (void *)tcph6 + doff6 > data_end)
        return false;
    const u16 dport = bpf_ntohs(tcph6->dest);
    if (target_port != 0 && dport != target_port)
        return false;
    const u16 plen6 = bpf_ntohs(ip6h->payload_len);
    const u16 l4_tot6 = (plen6 > ext_bytes) ? (plen6 - ext_bytes) : 0;
    *out_payload_len = (l4_tot6 > doff6) ? (l4_tot6 - doff6) : 0;
    *out_tflags = extract_tcp_flags(tcph6);
    kray_record_ipv6_pair(ip6h->saddr.in6_u.u6_addr8, ip6h->daddr.in6_u.u6_addr8, &key->saddr, &key->daddr);
    key->sport  = bpf_ntohs(tcph6->source);
    key->dport  = dport;
    key->proto  = IPPROTO_TCP;
    key->family = AF_INET6;
    return true;
}

static __always_inline bool xdp_parse_ipv4(
    void *nh_ptr, void *data_end, struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    struct iphdr *iph = (struct iphdr *)nh_ptr;
    if ((void *)(iph + 1) > data_end)
        return false;
    if ((iph->version & 0x0fU) != 4 || (bpf_ntohs(iph->frag_off) & 0x3FFFU) != 0)
        return false;
    const u32 ihl_len = (iph->ihl & 0x0fU) * 4U;
    if (ihl_len < sizeof(struct iphdr) || (void *)iph + ihl_len > data_end)
        return false;
    const u16 target_port = get_target_port();
    if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + ihl_len;
        if ((void *)(udph + 1) > data_end)
            return false;
        const u16 dport = bpf_ntohs(udph->dest);
        if (target_port != 0 && dport != target_port)
            return false;
        const u16 udp_len = bpf_ntohs(udph->len);
        *out_payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
        key->saddr  = iph->saddr;
        key->daddr  = iph->daddr;
        key->sport  = bpf_ntohs(udph->source);
        key->dport  = dport;
        key->proto  = IPPROTO_UDP;
        key->family = AF_INET;
        return true;
    }
    if (iph->protocol != IPPROTO_TCP)
        return false;
    struct tcphdr *tcph = (void *)iph + ihl_len;
    if ((void *)(tcph + 1) > data_end)
        return false;
    const u16 doff_len = (tcph->doff & 0x0fU) * 4U;
    if (doff_len < sizeof(struct tcphdr) || (void *)tcph + doff_len > data_end)
        return false;
    const u16 dport = bpf_ntohs(tcph->dest);
    if (target_port != 0 && dport != target_port)
        return false;
    key->saddr  = iph->saddr;
    key->daddr  = iph->daddr;
    key->sport  = bpf_ntohs(tcph->source);
    key->dport  = dport;
    key->proto  = IPPROTO_TCP;
    key->family = AF_INET;
    const u16 tot_len = bpf_ntohs(iph->tot_len);
    *out_payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
    *out_tflags = extract_tcp_flags(tcph);
    return true;
}

static __always_inline bool netif_parse_ipv6(
    unsigned char *nh_ptr, u16 target_port, union netif_hdr_scratch_u *sc,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    bpf_probe_read_kernel(&sc->hdr.l3.v6, sizeof(sc->hdr.l3.v6), nh_ptr);
    if (sc->hdr.l3.v6.nexthdr == IPPROTO_TCP) {
        bpf_probe_read_kernel(&sc->hdr.l4.tcp, sizeof(sc->hdr.l4.tcp), nh_ptr + sizeof(struct ipv6hdr));
        const u16 doff6 = (sc->hdr.l4.tcp.doff & 0x0fU) * 4U;
        const u16 dport = bpf_ntohs(sc->hdr.l4.tcp.dest);
        if (doff6 < sizeof(struct tcphdr) || (target_port != 0 && dport != target_port))
            return false;
        const u16 plen6 = bpf_ntohs(sc->hdr.l3.v6.payload_len);
        *out_payload_len = (plen6 > doff6) ? (plen6 - doff6) : 0;
        *out_tflags = extract_tcp_flags(&sc->hdr.l4.tcp);
        kray_record_ipv6_pair(
            sc->hdr.l3.v6.saddr.in6_u.u6_addr8, sc->hdr.l3.v6.daddr.in6_u.u6_addr8,
            &key->saddr, &key->daddr);
        key->sport  = bpf_ntohs(sc->hdr.l4.tcp.source);
        key->dport  = dport;
        key->proto  = IPPROTO_TCP;
        key->family = AF_INET6;
        return true;
    }
    if (sc->hdr.l3.v6.nexthdr == IPPROTO_UDP) {
        bpf_probe_read_kernel(&sc->hdr.l4.udp, sizeof(sc->hdr.l4.udp), nh_ptr + sizeof(struct ipv6hdr));
        const u16 dport = bpf_ntohs(sc->hdr.l4.udp.dest);
        if (target_port != 0 && dport != target_port)
            return false;
        const u16 udp_len = bpf_ntohs(sc->hdr.l4.udp.len);
        *out_payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
        kray_record_ipv6_pair(
            sc->hdr.l3.v6.saddr.in6_u.u6_addr8, sc->hdr.l3.v6.daddr.in6_u.u6_addr8,
            &key->saddr, &key->daddr);
        key->sport  = bpf_ntohs(sc->hdr.l4.udp.source);
        key->dport  = dport;
        key->proto  = IPPROTO_UDP;
        key->family = AF_INET6;
        return true;
    }
    return false;
}

static __always_inline bool netif_parse_ipv4(
    unsigned char *nh_ptr, u16 target_port, union netif_hdr_scratch_u *sc,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    /* Fast path: single 40B kernel read covers standard 20B IPv4 + 20B TCP (or 8B UDP). */
    bpf_probe_read_kernel(&sc->v4_tcp, sizeof(sc->v4_tcp), nh_ptr);
    if ((sc->v4_tcp.v4.version & 0x0fU) != 4 || (bpf_ntohs(sc->v4_tcp.v4.frag_off) & 0x3FFFU) != 0)
        return false;
    const u32 ihl_len = (sc->v4_tcp.v4.ihl & 0x0fU) * 4U;
    if (ihl_len < sizeof(struct iphdr))
        return false;
    const u8 ip_proto = sc->v4_tcp.v4.protocol;
    if (ip_proto != IPPROTO_TCP && ip_proto != IPPROTO_UDP)
        return false;
    const u16 tot_len = bpf_ntohs(sc->v4_tcp.v4.tot_len);
    const u32 saddr = sc->v4_tcp.v4.saddr;
    const u32 daddr = sc->v4_tcp.v4.daddr;
    if (ip_proto == IPPROTO_TCP) {
        if (ihl_len > sizeof(struct iphdr))
            bpf_probe_read_kernel(&sc->v4_tcp.tcp, sizeof(sc->v4_tcp.tcp), nh_ptr + ihl_len);
        const u16 dport = bpf_ntohs(sc->v4_tcp.tcp.dest);
        if (target_port != 0 && dport != target_port)
            return false;
        const u16 doff_len = (sc->v4_tcp.tcp.doff & 0x0fU) * 4U;
        if (doff_len < sizeof(struct tcphdr))
            return false;
        key->saddr  = saddr;
        key->daddr  = daddr;
        key->sport  = bpf_ntohs(sc->v4_tcp.tcp.source);
        key->dport  = dport;
        key->proto  = IPPROTO_TCP;
        key->family = AF_INET;
        *out_payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
        *out_tflags = extract_tcp_flags(&sc->v4_tcp.tcp);
        return true;
    }
    struct udphdr udph = {0};
    if (ihl_len == sizeof(struct iphdr))
        __builtin_memcpy(&udph, &sc->v4_tcp.tcp, sizeof(udph));
    else
        bpf_probe_read_kernel(&udph, sizeof(udph), nh_ptr + ihl_len);
    const u16 dport = bpf_ntohs(udph.dest);
    if (target_port != 0 && dport != target_port)
        return false;
    *out_payload_len = (tot_len > (ihl_len + sizeof(struct udphdr)))
                           ? (tot_len - ihl_len - sizeof(struct udphdr))
                           : 0;
    key->saddr  = saddr;
    key->daddr  = daddr;
    key->sport  = bpf_ntohs(udph.source);
    key->dport  = dport;
    key->proto  = IPPROTO_UDP;
    key->family = AF_INET;
    return true;
}

static __always_inline void netif_strip_vlans(
    unsigned char **nh_ptr_io, u16 *h_proto_io, u16 *vlan_id_out)
{
    u16 h_proto = *h_proto_io;
    u16 vlan_id = 0;
    unsigned char *nh_ptr = *nh_ptr_io;
    if (h_proto == 0x8100 || h_proto == 0x88A8 || h_proto == 0x9100) {
#ifdef __clang__
#pragma unroll
#endif
        for (int i = 0; i < 2; i++) {
            if (h_proto == 0x8100 || h_proto == 0x88A8 || h_proto == 0x9100) {
                u16 vlan_hdr[2] = {0};
                bpf_probe_read_kernel(vlan_hdr, sizeof(vlan_hdr), nh_ptr);
                vlan_id = bpf_ntohs(vlan_hdr[0]) & 0x0FFFU;
                h_proto = bpf_ntohs(vlan_hdr[1]);
                nh_ptr += 4;
            }
        }
    }
    *nh_ptr_io = nh_ptr;
    *h_proto_io = h_proto;
    *vlan_id_out = vlan_id;
}

static __always_inline u16 netif_resolve_vlan_id(struct sk_buff *skb, u16 vlan_id)
{
    if (vlan_id != 0)
        return vlan_id;
    u16 vlan_tci = 0;
    bpf_probe_read_kernel(&vlan_tci, sizeof(vlan_tci), &skb->vlan_tci);
    return vlan_tci & 0x0FFFU;
}

#endif /* PROGS_L2_PARSE_HELPERS_H */
