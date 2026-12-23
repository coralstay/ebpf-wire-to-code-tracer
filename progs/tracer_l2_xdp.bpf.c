/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l2_xdp.bpf.c — Layer 2 NIC DMA / XDP & Netif Ingress Telemetry
 * ==============================================================================
 * Upstream References & RFC Standards:
 *   - Upstream XDP Parser Pattern: ref/oss/oss_xdp_tutorial/packet01-parsing/
 *   - Upstream Selftest VLAN: ref/local/upstream-kernel-bpf-docs/selftests/
 *   - Kernel Netif Ingress: ref/local/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/
 *   - IEEE 802.3 (Ethernet MAC) & IEEE 802.1Q / 802.1ad (VLAN Tagging 0x8100, 0x88A8, 0x9100)
 *   - Defensive Hardening: README.md (Incident 1 & 3)
 * ==============================================================================
 */

#include "kray_common.h"

static __always_inline void emit_l2_ingress_event(
    u64 req_id, u64 encoded_ip, u64 now, u64 dur_ns,
    u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 family, u8 proto, u8 is_ret, u8 flags)
{
    record_meta_maps(req_id, saddr, daddr, sport, dport, family, proto);
    emit_kray_event(
        req_id, encoded_ip, now, dur_ns,
        0, 0, 0,
        saddr, daddr, sport, dport,
        LAYER_INGRESS_NIC, is_ret, OSI_L2_DATALINK, flags);
}

static __always_inline void record_l2_ipv6_pair(
    const void *saddr_raw, const void *daddr_raw, struct flow_key_t *key)
{
    struct kray_ipv6_addr_t v6_tmp = {};
    __builtin_memcpy(v6_tmp.addr, saddr_raw, 16);
    key->saddr = fold_ipv6_addr32(v6_tmp.addr);
    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
        ipv6_addr_map.update(&key->saddr, &v6_tmp);
    __builtin_memcpy(v6_tmp.addr, daddr_raw, 16);
    key->daddr = fold_ipv6_addr32(v6_tmp.addr);
    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
        ipv6_addr_map.update(&key->daddr, &v6_tmp);
}

static __always_inline u64 encode_l2_ingress_ip(u16 payload_len, u32 rx_cpu, u16 vlan_id, u16 pkt_len)
{
    return (((u64)payload_len & 0xFFFFULL) << 48) | ((u64)rx_cpu << 32) |
           (((u64)(vlan_id & 0x0FFF)) << 16) | (u64)pkt_len;
}

static __always_inline int plan_l2_udp_ingress(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u64 now, u32 rx_cpu, u16 pkt_len)
{
    u64 req_id = 0ULL;
    u64 dur_ns = 0ULL;
    u8 is_ret = 0;
    struct flow_state_t *u_existing = ingress_flow_map.lookup(key);
    if (u_existing && u_existing->consumed == 0 && u_existing->xdp_ts != 0 && u_existing->tcp_rcv_ts == 0) {
        req_id = u_existing->req_id;
        dur_ns = kray_safe_delta_ns(now, u_existing->xdp_ts);
        u_existing->xdp_ts = now;
        is_ret = 1;
    } else {
        req_id = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)key->sport << 4) ^ (u64)key->dport;
        __builtin_memset(scratch_state, 0, sizeof(*scratch_state));
        scratch_state->req_id      = req_id;
        scratch_state->xdp_ts      = now;
        scratch_state->pkt_len     = pkt_len;
        scratch_state->rx_cpu_id   = (u8)rx_cpu;
        scratch_state->flow_proto  = key->proto;
        scratch_state->flow_family = key->family;
        ingress_flow_map.update(key, scratch_state);
    }
    scratch_state->req_id    = req_id;
    scratch_state->xdp_ts    = dur_ns;
    scratch_state->pkt_len   = pkt_len;
    scratch_state->tcp_flags = FLAG_NONE;
    scratch_state->consumed  = is_ret;
    return 1;
}

static __always_inline int plan_l2_tcp_rst(
    struct flow_key_t *key, struct flow_state_t *scratch_state, u16 pkt_len, u8 tflags)
{
    struct flow_state_t *rst_existing = ingress_flow_map.lookup(key);
    if (!rst_existing)
        return 0;
    scratch_state->req_id    = rst_existing->req_id;
    ingress_flow_map.delete(key);
    scratch_state->xdp_ts    = 0ULL;
    scratch_state->pkt_len   = pkt_len;
    scratch_state->tcp_flags = tflags | FLAG_TCP_RST;
    scratch_state->consumed  = 0;
    return 1;
}

static __always_inline int try_plan_l2_tcp_dedup(
    struct flow_state_t *existing, struct flow_state_t *scratch_state,
    u64 now, u16 payload_len, u8 tflags)
{
    if (existing->xdp_ts == 0)
        return (payload_len == 0) ? -1 : 0;
    if (now > existing->xdp_ts && existing->ip_rcv_ts == 0) {
        scratch_state->req_id    = existing->req_id;
        scratch_state->xdp_ts    = now - existing->xdp_ts;
        existing->xdp_ts         = now;
        scratch_state->pkt_len   = existing->pkt_len;
        scratch_state->tcp_flags = tflags;
        scratch_state->consumed  = 1;
        return 1;
    }
    return -1;
}

static __always_inline int plan_l2_tcp_new(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u64 now, u32 rx_cpu, u16 pkt_len, u16 payload_len, u8 tflags)
{
    u64 out_req_id = (payload_len > 0)
                         ? (((now & 0xFFFFFFFFULL) << 16) ^ ((u64)key->sport << 4) ^ (u64)key->dport)
                         : 0ULL;
    __builtin_memset(scratch_state, 0, sizeof(*scratch_state));
    scratch_state->req_id      = out_req_id;
    scratch_state->xdp_ts      = now;
    scratch_state->pkt_len     = pkt_len;
    scratch_state->tcp_flags   = tflags;
    scratch_state->rx_cpu_id   = (u8)rx_cpu;
    scratch_state->flow_proto  = key->proto;
    scratch_state->flow_family = key->family;
    ingress_flow_map.update(key, scratch_state);

    scratch_state->xdp_ts   = 0ULL;
    scratch_state->consumed = 0;
    return 1;
}

static __always_inline u64 record_l2_ingress_flow(
    struct flow_key_t *key,
    struct flow_state_t *scratch_state,
    u16 pkt_len,
    u16 payload_len,
    u16 vlan_id,
    u8 tflags,
    bool allow_zero_payload_syn,
    u8 *out_is_ret_ptr)
{
    if (out_is_ret_ptr)
        *out_is_ret_ptr = 1;
    u64 now = bpf_ktime_get_ns();
    u32 rx_cpu = bpf_get_smp_processor_id();
    int should_emit = 0;
    u16 emit_payload = payload_len;

    if (key->proto == IPPROTO_UDP) {
        should_emit = plan_l2_udp_ingress(key, scratch_state, now, rx_cpu, pkt_len);
    } else if (tflags & FLAG_TCP_RST) {
        emit_payload = 0;
        should_emit = plan_l2_tcp_rst(key, scratch_state, pkt_len, tflags);
    } else {
        struct flow_state_t *existing = ingress_flow_map.lookup(key);
        int dedup_rc = 0;
        if (!allow_zero_payload_syn || !(tflags & FLAG_TCP_SYN)) {
            bool syn_rollover = existing && (existing->tcp_flags & FLAG_TCP_SYN) &&
                                !(tflags & FLAG_TCP_SYN) && (payload_len > 0);
            if (existing && existing->consumed == 0 && !syn_rollover)
                dedup_rc = try_plan_l2_tcp_dedup(existing, scratch_state, now, payload_len, tflags);
            else if (payload_len == 0)
                dedup_rc = -1;
        }
        if (dedup_rc == 0)
            should_emit = plan_l2_tcp_new(key, scratch_state, now, rx_cpu, pkt_len, payload_len, tflags);
        else if (dedup_rc > 0)
            should_emit = 1;
    }

    if (!should_emit)
        return 0ULL;
    if (out_is_ret_ptr)
        *out_is_ret_ptr = scratch_state->consumed;

    emit_l2_ingress_event(
        scratch_state->req_id,
        encode_l2_ingress_ip(emit_payload, rx_cpu, vlan_id, scratch_state->pkt_len),
        now, scratch_state->xdp_ts, key->saddr, key->daddr, key->sport, key->dport,
        key->family, key->proto, scratch_state->consumed, scratch_state->tcp_flags);
    return scratch_state->req_id;
}

static __always_inline void xdp_handle_arp(
    void *nh_ptr, void *data, void *data_end, u16 vlan_id, u16 pkt_len)
{
    if (get_target_port() != 0 || nh_ptr + 28 > data_end)
        return;
    u32 arp_saddr = 0, arp_daddr = 0;
    __builtin_memcpy(&arp_saddr, (u8 *)nh_ptr + 14, sizeof(arp_saddr));
    __builtin_memcpy(&arp_daddr, (u8 *)nh_ptr + 24, sizeof(arp_daddr));
    u64 arp_now = bpf_ktime_get_ns();
    u32 arp_cpu = bpf_get_smp_processor_id();
    u64 arp_req_id = ((arp_now & 0xFFFFFFFFULL) << 16) ^ (u64)(arp_saddr & 0xffff);
    u64 arp_enc = encode_l2_ingress_ip(0, arp_cpu, vlan_id, pkt_len);
    emit_l2_ingress_event(
        arp_req_id, arp_enc, arp_now, 0ULL,
        arp_saddr, arp_daddr, 0, 0, AF_INET, PROTO_ARP_TAG, 0, FLAG_NONE);
    emit_kray_pkt_sample_xdp(
        arp_req_id, arp_now, arp_saddr, arp_daddr, 0, 0,
        AF_INET, PROTO_ARP_TAG, data, data_end, pkt_len);
}

static __always_inline bool xdp_parse_ipv6_l4(
    struct ipv6hdr *ip6h, u8 nexthdr, void *l4_ptr, void *data_end, u16 ext_bytes,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    u16 target_port = get_target_port();
    if (nexthdr == IPPROTO_UDP) {
        struct udphdr *udph6 = (struct udphdr *)l4_ptr;
        if ((void *)(udph6 + 1) > data_end)
            return false;
        u16 dport = bpf_ntohs(udph6->dest);
        if (target_port != 0 && dport != target_port)
            return false;
        u16 udp_len = bpf_ntohs(udph6->len);
        *out_payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
        record_l2_ipv6_pair(ip6h->saddr.in6_u.u6_addr8, ip6h->daddr.in6_u.u6_addr8, key);
        key->sport = bpf_ntohs(udph6->source);
        key->dport = dport;
        key->proto = IPPROTO_UDP;
        key->family = AF_INET6;
        return true;
    }
    if (nexthdr != IPPROTO_TCP)
        return false;
    struct tcphdr *tcph6 = (struct tcphdr *)l4_ptr;
    if ((void *)(tcph6 + 1) > data_end)
        return false;
    u16 doff6 = (tcph6->doff & 0x0f) * 4;
    if (doff6 < sizeof(struct tcphdr) || (void *)tcph6 + doff6 > data_end)
        return false;
    u16 dport = bpf_ntohs(tcph6->dest);
    if (target_port != 0 && dport != target_port)
        return false;
    u16 plen6 = bpf_ntohs(ip6h->payload_len);
    u16 l4_tot6 = (plen6 > ext_bytes) ? (plen6 - ext_bytes) : 0;
    *out_payload_len = (l4_tot6 > doff6) ? (l4_tot6 - doff6) : 0;
    *out_tflags = extract_tcp_flags(tcph6);
    record_l2_ipv6_pair(ip6h->saddr.in6_u.u6_addr8, ip6h->daddr.in6_u.u6_addr8, key);
    key->sport = bpf_ntohs(tcph6->source);
    key->dport = dport;
    key->proto = IPPROTO_TCP;
    key->family = AF_INET6;
    return true;
}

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
            u8 nh_next = ((u8 *)l4_ptr)[0];
            u16 hdr_len = (u16)(((u8 *)l4_ptr)[1] + 1U) * 8U;
            if (hdr_len > 256 || l4_ptr + hdr_len > data_end)
                return false;
            nexthdr = nh_next;
            l4_ptr += hdr_len;
            ext_bytes += hdr_len;
        }
    }
    return xdp_parse_ipv6_l4(ip6h, nexthdr, l4_ptr, data_end, ext_bytes, key, out_payload_len, out_tflags);
}

static __always_inline bool xdp_parse_ipv4(
    void *nh_ptr, void *data_end, struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    struct iphdr *iph = (struct iphdr *)nh_ptr;
    if ((void *)(iph + 1) > data_end)
        return false;
    if ((iph->version & 0x0f) != 4 || (bpf_ntohs(iph->frag_off) & 0x3FFF) != 0)
        return false;
    u32 ihl_len = (iph->ihl & 0x0f) * 4;
    if (ihl_len < sizeof(struct iphdr) || (void *)iph + ihl_len > data_end)
        return false;
    u16 target_port = get_target_port();
    if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + ihl_len;
        if ((void *)(udph + 1) > data_end)
            return false;
        u16 dport = bpf_ntohs(udph->dest);
        if (target_port != 0 && dport != target_port)
            return false;
        u16 udp_len = bpf_ntohs(udph->len);
        *out_payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
        key->saddr = iph->saddr;
        key->daddr = iph->daddr;
        key->sport = bpf_ntohs(udph->source);
        key->dport = dport;
        key->proto = IPPROTO_UDP;
        key->family = AF_INET;
        return true;
    }
    if (iph->protocol != IPPROTO_TCP)
        return false;
    struct tcphdr *tcph = (void *)iph + ihl_len;
    if ((void *)(tcph + 1) > data_end)
        return false;
    u16 doff_len = (tcph->doff & 0x0f) * 4;
    if (doff_len < sizeof(struct tcphdr) || (void *)tcph + doff_len > data_end)
        return false;
    u16 dport = bpf_ntohs(tcph->dest);
    if (target_port != 0 && dport != target_port)
        return false;
    key->saddr = iph->saddr;
    key->daddr = iph->daddr;
    key->sport = bpf_ntohs(tcph->source);
    key->dport = dport;
    key->proto = IPPROTO_TCP;
    key->family = AF_INET;
    u16 tot_len = bpf_ntohs(iph->tot_len);
    *out_payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
    *out_tflags = extract_tcp_flags(tcph);
    return true;
}

SEC("xdp")
int xdp_ingress_filter(struct xdp_md *ctx)
{
    if (is_capture_paused())
        return XDP_PASS;
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    u16 h_proto = bpf_ntohs(eth->h_proto);
    u16 vlan_id = 0;
    void *nh_ptr = (void *)(eth + 1);
    #ifdef __clang__
    #pragma unroll
    #endif
    for (int i = 0; i < 2; i++) {
        if (h_proto == 0x8100 || h_proto == 0x88A8 || h_proto == 0x9100) {
            if (nh_ptr + 4 > data_end)
                return XDP_PASS;
            u16 *vlan_hdr = (u16 *)nh_ptr;
            vlan_id = bpf_ntohs(vlan_hdr[0]) & 0x0FFF;
            h_proto = bpf_ntohs(vlan_hdr[1]);
            nh_ptr += 4;
        }
    }

    u16 pkt_len = (u16)((long)data_end - (long)data);
    if (h_proto == ETH_P_ARP_HOST) {
        xdp_handle_arp(nh_ptr, data, data_end, vlan_id, pkt_len);
        return XDP_PASS;
    }

    struct flow_key_t key = {};
    struct flow_state_t state = {};
    u16 payload_len = 0;
    u8  tflags = FLAG_NONE;
    bool parsed = false;
    if (h_proto == ETH_P_IPV6_HOST)
        parsed = xdp_parse_ipv6(nh_ptr, data_end, &key, &payload_len, &tflags);
    else if (h_proto == ETH_P_IP_HOST)
        parsed = xdp_parse_ipv4(nh_ptr, data_end, &key, &payload_len, &tflags);
    if (!parsed)
        return XDP_PASS;

    u8 xdp_is_ret = 1;
    u64 xdp_req_id = record_l2_ingress_flow(&key, &state, pkt_len, payload_len, vlan_id, tflags, true, &xdp_is_ret);
    if (xdp_is_ret == 0 && (xdp_req_id != 0ULL || (tflags & FLAG_TCP_SYN))) {
        emit_kray_pkt_sample_xdp(
            xdp_req_id, bpf_ktime_get_ns(),
            key.saddr, key.daddr, key.sport, key.dport,
            key.family, key.proto, data, data_end, pkt_len);
    }
    return XDP_PASS;
}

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
    struct flow_state_t state;
};

static __always_inline bool netif_parse_ipv6(
    unsigned char *nh_ptr, u16 target_port, union netif_hdr_scratch_u *sc,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    bpf_probe_read_kernel(&sc->hdr.l3.v6, sizeof(sc->hdr.l3.v6), nh_ptr);
    if (sc->hdr.l3.v6.nexthdr == IPPROTO_TCP) {
        bpf_probe_read_kernel(&sc->hdr.l4.tcp, sizeof(sc->hdr.l4.tcp), nh_ptr + sizeof(struct ipv6hdr));
        u16 doff6 = (sc->hdr.l4.tcp.doff & 0x0f) * 4;
        u16 dport = bpf_ntohs(sc->hdr.l4.tcp.dest);
        if (doff6 < sizeof(struct tcphdr) || (target_port != 0 && dport != target_port))
            return false;
        u16 plen6 = bpf_ntohs(sc->hdr.l3.v6.payload_len);
        *out_payload_len = (plen6 > doff6) ? (plen6 - doff6) : 0;
        *out_tflags = extract_tcp_flags(&sc->hdr.l4.tcp);
        record_l2_ipv6_pair(sc->hdr.l3.v6.saddr.in6_u.u6_addr8, sc->hdr.l3.v6.daddr.in6_u.u6_addr8, key);
        key->sport = bpf_ntohs(sc->hdr.l4.tcp.source);
        key->dport = dport;
        key->proto = IPPROTO_TCP;
        key->family = AF_INET6;
        return true;
    }
    if (sc->hdr.l3.v6.nexthdr == IPPROTO_UDP) {
        bpf_probe_read_kernel(&sc->hdr.l4.udp, sizeof(sc->hdr.l4.udp), nh_ptr + sizeof(struct ipv6hdr));
        u16 dport = bpf_ntohs(sc->hdr.l4.udp.dest);
        if (target_port != 0 && dport != target_port)
            return false;
        u16 udp_len = bpf_ntohs(sc->hdr.l4.udp.len);
        *out_payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
        record_l2_ipv6_pair(sc->hdr.l3.v6.saddr.in6_u.u6_addr8, sc->hdr.l3.v6.daddr.in6_u.u6_addr8, key);
        key->sport = bpf_ntohs(sc->hdr.l4.udp.source);
        key->dport = dport;
        key->proto = IPPROTO_UDP;
        key->family = AF_INET6;
        return true;
    }
    return false;
}

static __always_inline bool netif_parse_ipv4(
    unsigned char *nh_ptr, u16 target_port, union netif_hdr_scratch_u *sc,
    struct flow_key_t *key, u16 *out_payload_len, u8 *out_tflags)
{
    bpf_probe_read_kernel(&sc->hdr.l3.v4, sizeof(sc->hdr.l3.v4), nh_ptr);
    if ((sc->hdr.l3.v4.version & 0x0f) != 4 || (bpf_ntohs(sc->hdr.l3.v4.frag_off) & 0x3FFF) != 0)
        return false;
    u32 ihl_len = (sc->hdr.l3.v4.ihl & 0x0f) * 4;
    if (ihl_len < sizeof(struct iphdr))
        return false;
    u16 tot_len = bpf_ntohs(sc->hdr.l3.v4.tot_len);
    if (sc->hdr.l3.v4.protocol == IPPROTO_UDP) {
        bpf_probe_read_kernel(&sc->hdr.l4.udp, sizeof(sc->hdr.l4.udp), nh_ptr + ihl_len);
        u16 dport = bpf_ntohs(sc->hdr.l4.udp.dest);
        if (target_port != 0 && dport != target_port)
            return false;
        *out_payload_len = (tot_len > (ihl_len + sizeof(struct udphdr))) ? (tot_len - ihl_len - sizeof(struct udphdr)) : 0;
        key->saddr = sc->hdr.l3.v4.saddr;
        key->daddr = sc->hdr.l3.v4.daddr;
        key->sport = bpf_ntohs(sc->hdr.l4.udp.source);
        key->dport = dport;
        key->proto = IPPROTO_UDP;
        key->family = AF_INET;
        return true;
    }
    if (sc->hdr.l3.v4.protocol != IPPROTO_TCP)
        return false;
    bpf_probe_read_kernel(&sc->hdr.l4.tcp, sizeof(sc->hdr.l4.tcp), nh_ptr + ihl_len);
    u16 doff_len = (sc->hdr.l4.tcp.doff & 0x0f) * 4;
    u16 dport = bpf_ntohs(sc->hdr.l4.tcp.dest);
    if (doff_len < sizeof(struct tcphdr) || (target_port != 0 && dport != target_port))
        return false;
    key->saddr = sc->hdr.l3.v4.saddr;
    key->daddr = sc->hdr.l3.v4.daddr;
    key->sport = bpf_ntohs(sc->hdr.l4.tcp.source);
    key->dport = dport;
    key->proto = IPPROTO_TCP;
    key->family = AF_INET;
    *out_payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
    *out_tflags = extract_tcp_flags(&sc->hdr.l4.tcp);
    return true;
}

TRACEPOINT_PROBE(net, netif_receive_skb)
{
    struct sk_buff *skb = (struct sk_buff *)args->skbaddr;
    if (!skb)
        return 0;

    unsigned char *data = NULL;
    u16 proto = 0, vlan_tci = 0;
    bpf_probe_read_kernel(&data, sizeof(data), &skb->data);
    bpf_probe_read_kernel(&proto, sizeof(proto), &skb->protocol);
    if (!data)
        return 0;

    u16 h_proto = bpf_ntohs(proto);
    u16 vlan_id = 0;
    bpf_probe_read_kernel(&vlan_tci, sizeof(vlan_tci), &skb->vlan_tci);
    if ((vlan_tci & 0x0FFF) != 0)
        vlan_id = vlan_tci & 0x0FFF;

    unsigned char *nh_ptr = data;
    #ifdef __clang__
    #pragma unroll
    #endif
    for (int i = 0; i < 2; i++) {
        if (h_proto == 0x8100 || h_proto == 0x88A8 || h_proto == 0x9100) {
            u16 vlan_hdr[2] = {};
            bpf_probe_read_kernel(vlan_hdr, sizeof(vlan_hdr), nh_ptr);
            vlan_id = bpf_ntohs(vlan_hdr[0]) & 0x0FFF;
            h_proto = bpf_ntohs(vlan_hdr[1]);
            nh_ptr += 4;
        }
    }

    u16 target_port = get_target_port();
    u16 pkt_len = (u16)args->len;
    if (h_proto == ETH_P_ARP_HOST) {
        if (target_port == 0) {
            u64 arp_enc = encode_l2_ingress_ip(0, bpf_get_smp_processor_id(), vlan_id, pkt_len);
            emit_l2_ingress_event(0ULL, arp_enc, bpf_ktime_get_ns(), 0ULL, 0, 0, 0, 0, AF_INET, PROTO_ARP_TAG, 0, FLAG_NONE);
        }
        return 0;
    }

    union netif_hdr_scratch_u sc = {};
    struct flow_key_t key = {};
    u16 payload_len = 0;
    u8  tflags = FLAG_NONE;
    bool parsed = false;
    if (h_proto == ETH_P_IPV6_HOST)
        parsed = netif_parse_ipv6(nh_ptr, target_port, &sc, &key, &payload_len, &tflags);
    else if (h_proto == ETH_P_IP_HOST)
        parsed = netif_parse_ipv4(nh_ptr, target_port, &sc, &key, &payload_len, &tflags);
    if (!parsed)
        return 0;

    u8 netif_is_ret = 1;
    u64 netif_req_id = record_l2_ingress_flow(&key, &sc.state, pkt_len, payload_len, vlan_id, tflags, false, &netif_is_ret);
    if (netif_is_ret == 0 && netif_req_id != 0ULL) {
        emit_kray_pkt_sample_skb(
            netif_req_id, bpf_ktime_get_ns(),
            key.saddr, key.daddr, key.sport, key.dport,
            KRAY_PKT_DIR_INGRESS, key.family, key.proto, skb, true);
    }
    return 0;
}

TRACEPOINT_PROBE(net, net_dev_queue)
{
    u64 skb_ptr = (u64)args->skbaddr;
    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    if (!ekey)
        return 0;

    struct flow_state_t *estate = egress_flow_map.lookup(ekey);
    if (estate) {
        u64 now = bpf_ktime_get_ns();
        estate->qdisc_enq_ts = now;
        if (estate->ip_out_ts && now > estate->ip_out_ts) {
            u32 tx_cpu = bpf_get_smp_processor_id();
            u64 encoded_ip = ((u64)tx_cpu << 32) | (u64)estate->pkt_len;
            u8 out_flags = (ekey->proto == IPPROTO_TCP) ? (FLAG_TCP_PSH | FLAG_TCP_ACK) : FLAG_NONE;
            emit_kray_event(
                estate->req_id, encoded_ip, now, now - estate->ip_out_ts,
                estate->pid, estate->tid, 0,
                ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
                LAYER_EGRESS_NIC, 0, OSI_L2_DATALINK, out_flags);
        }
    }
    return 0;
}

TRACEPOINT_PROBE(net, net_dev_xmit)
{
    u64 skb_ptr = (u64)args->skbaddr;
    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    if (!ekey)
        return 0;

    struct flow_state_t *estate = egress_flow_map.lookup(ekey);
    if (!estate) {
        skb_egress_map.delete(&skb_ptr);
        return 0;
    }

    u64 now = bpf_ktime_get_ns();
    u64 qdisc_delay = (estate->qdisc_enq_ts && now > estate->qdisc_enq_ts)
                      ? (now - estate->qdisc_enq_ts)
                      : ((estate->ip_out_ts && now > estate->ip_out_ts) ? (now - estate->ip_out_ts) : 0ULL);
    u32 tx_cpu = bpf_get_smp_processor_id();
    u32 raw_len = args->len ? (u32)args->len : (u32)estate->pkt_len;
    u16 xmit_len = (raw_len > 0xFFFFU) ? 0xFFFFU : (u16)raw_len;
    u64 encoded_ip = ((u64)tx_cpu << 32) | (((u64)(args->rc & 0xffff)) << 16) | (u64)xmit_len;
    u8 out_flags = (ekey->proto == IPPROTO_TCP) ? (FLAG_TCP_PSH | FLAG_TCP_ACK) : FLAG_NONE;

    emit_kray_event(
        estate->req_id, encoded_ip, now, qdisc_delay,
        estate->pid, estate->tid, 0,
        ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
        LAYER_EGRESS_NIC, 1, OSI_L2_DATALINK, out_flags);

    u32 etid = estate->tid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&etid);
    if (tctx && tctx->req_id == estate->req_id && tctx->in_target_sendmsg != 1)
        tctx->last_stage_ts = now;

    estate->qdisc_enq_ts = 0;
    skb_egress_map.delete(&skb_ptr);
    return 0;
}
