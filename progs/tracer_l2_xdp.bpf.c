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
    u64 out_req_id = 0ULL;
    u64 out_encoded_ip = 0ULL;
    u64 out_dur = 0ULL;
    u8  out_is_ret = 0;
    u8  out_flags = FLAG_NONE;

    if (key->proto == IPPROTO_UDP) {
        struct flow_state_t *u_existing = ingress_flow_map.lookup(key);
        if (u_existing && u_existing->consumed == 0 && u_existing->xdp_ts != 0 && u_existing->tcp_rcv_ts == 0) {
            out_req_id = u_existing->req_id;
            out_dur = (now > u_existing->xdp_ts) ? (now - u_existing->xdp_ts) : 0ULL;
            u_existing->xdp_ts = now;
            out_is_ret = 1;
        } else {
            out_req_id = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)key->sport << 4) ^ (u64)key->dport;
            __builtin_memset(scratch_state, 0, sizeof(*scratch_state));
            scratch_state->req_id      = out_req_id;
            scratch_state->xdp_ts      = now;
            scratch_state->pkt_len     = pkt_len;
            scratch_state->rx_cpu_id   = (u8)rx_cpu;
            scratch_state->consumed    = 0;
            scratch_state->flow_proto  = key->proto;
            scratch_state->flow_family = key->family;
            ingress_flow_map.update(key, scratch_state);
        }
        out_encoded_ip = (((u64)payload_len & 0xFFFFULL) << 48) | ((u64)rx_cpu << 32) |
                         (((u64)(vlan_id & 0x0FFF)) << 16) | (u64)pkt_len;
        goto emit_flow_event;
    }

    /* TCP RST Immediate Flow Eviction (Checked BEFORE 0-byte payload guard) */
    if (tflags & FLAG_TCP_RST) {
        struct flow_state_t *rst_existing = ingress_flow_map.lookup(key);
        if (!rst_existing)
            return 0ULL;
        out_req_id = rst_existing->req_id;
        ingress_flow_map.delete(key);
        out_encoded_ip = ((u64)rx_cpu << 32) | (((u64)(vlan_id & 0x0FFF)) << 16) | (u64)pkt_len;
        out_flags = tflags | FLAG_TCP_RST;
        goto emit_flow_event;
    }

    struct flow_state_t *existing = ingress_flow_map.lookup(key);
    /* Bidirectional L2 Deduplication + Payload-Gated req_id Minting (with TCP SYN Epoch Rollover) */
    if (!allow_zero_payload_syn || !(tflags & FLAG_TCP_SYN)) {
        bool syn_epoch_rollover = existing && (existing->tcp_flags & FLAG_TCP_SYN) &&
                                  !(tflags & FLAG_TCP_SYN) && (payload_len > 0);
        if (existing && existing->consumed == 0 && !syn_epoch_rollover) {
            if (existing->xdp_ts != 0) {
                /* Generic XDP on loopback runs inside netif_receive_skb_internal AFTER trace_netif_receive_skb! */
                if (now > existing->xdp_ts && existing->ip_rcv_ts == 0) {
                    out_dur = now - existing->xdp_ts;
                    existing->xdp_ts = now;
                    out_req_id = existing->req_id;
                    out_encoded_ip = (((u64)payload_len & 0xFFFFULL) << 48) | ((u64)rx_cpu << 32) |
                                     (((u64)(vlan_id & 0x0FFF)) << 16) | (u64)existing->pkt_len;
                    out_is_ret = 1;
                    out_flags = tflags;
                    goto emit_flow_event;
                }
                return 0ULL;
            }
            if (payload_len == 0)
                return 0ULL;
        }
        if ((!existing || existing->consumed == 1 || syn_epoch_rollover) && payload_len == 0)
            return 0ULL;
    }

    /* Per RFC 9293 & W3C 3-Tier Lifecycle Separation: 0-byte handshake/teardown packets belong to Connection Lifecycle (req_id: 0x0) */
    out_req_id = (payload_len > 0) ? (((now & 0xFFFFFFFFULL) << 16) ^ ((u64)key->sport << 4) ^ (u64)key->dport) : 0ULL;

    __builtin_memset(scratch_state, 0, sizeof(*scratch_state));
    scratch_state->req_id      = out_req_id;
    scratch_state->xdp_ts      = now;
    scratch_state->pkt_len     = pkt_len;
    scratch_state->tcp_flags   = tflags;
    scratch_state->rx_cpu_id   = (u8)rx_cpu;
    scratch_state->consumed    = 0;
    scratch_state->flow_proto  = key->proto;
    scratch_state->flow_family = key->family;
    ingress_flow_map.update(key, scratch_state);

    out_encoded_ip = (((u64)payload_len & 0xFFFFULL) << 48) | ((u64)rx_cpu << 32) |
                     (((u64)(vlan_id & 0x0FFF)) << 16) | (u64)pkt_len;
    out_flags = tflags;

emit_flow_event:
    if (out_is_ret_ptr)
        *out_is_ret_ptr = out_is_ret;
    emit_l2_ingress_event(
        out_req_id, out_encoded_ip, now, out_dur,
        key->saddr, key->daddr, key->sport, key->dport,
        key->family, key->proto, out_is_ret, out_flags);
    return out_req_id;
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
        if (get_target_port() != 0)
            return XDP_PASS;
        if (nh_ptr + 28 > data_end)
            return XDP_PASS;
        u32 arp_saddr = 0, arp_daddr = 0;
        __builtin_memcpy(&arp_saddr, (u8 *)nh_ptr + 14, sizeof(arp_saddr));
        __builtin_memcpy(&arp_daddr, (u8 *)nh_ptr + 24, sizeof(arp_daddr));
        u64 arp_now = bpf_ktime_get_ns();
        u32 arp_cpu = bpf_get_smp_processor_id();
        u64 arp_req_id = ((arp_now & 0xFFFFFFFFULL) << 16) ^ (u64)(arp_saddr & 0xffff);
        u64 arp_enc = ((u64)arp_cpu << 32) | (((u64)(vlan_id & 0x0FFF)) << 16) | (u64)pkt_len;
        /* XDP runs in NAPI driver/SoftIRQ context without task_struct (point-in-time T=0 origin) */
        emit_l2_ingress_event(
            arp_req_id, arp_enc, arp_now, 0ULL,
            arp_saddr, arp_daddr, 0, 0,
            AF_INET, PROTO_ARP_TAG, 0, FLAG_NONE);
        emit_kray_pkt_sample_xdp(
            arp_req_id, arp_now, arp_saddr, arp_daddr, 0, 0,
            AF_INET, PROTO_ARP_TAG, data, data_end, pkt_len);
        return XDP_PASS;
    }

    struct flow_key_t key = {};
    struct flow_state_t state = {};
    u16 payload_len = 0;
    u8  tflags = FLAG_NONE;

    if (h_proto == ETH_P_IPV6_HOST) {
        struct ipv6hdr *ip6h = (struct ipv6hdr *)nh_ptr;
        if ((void *)(ip6h + 1) > data_end)
            return XDP_PASS;
        u8 nexthdr = ip6h->nexthdr;
        void *l4_ptr = (void *)(ip6h + 1);
        u16 ext_bytes = 0;
        for (int ext_i = 0; ext_i < 2; ext_i++) {
            if (nexthdr == 0 || nexthdr == 43 || nexthdr == 60) {
                if (l4_ptr + 8 > data_end)
                    return XDP_PASS;
                u8 nh_next = ((u8 *)l4_ptr)[0];
                u16 hdr_len = (u16)(((u8 *)l4_ptr)[1] + 1U) * 8U;
                if (hdr_len > 256 || l4_ptr + hdr_len > data_end)
                    return XDP_PASS;
                nexthdr = nh_next;
                l4_ptr += hdr_len;
                ext_bytes += hdr_len;
            }
        }
        if (nexthdr == IPPROTO_UDP) {
            struct udphdr *udph6 = (struct udphdr *)l4_ptr;
            if ((void *)(udph6 + 1) > data_end)
                return XDP_PASS;
            u16 sport = bpf_ntohs(udph6->source);
            u16 dport = bpf_ntohs(udph6->dest);
            u16 target_port = get_target_port();
            if (target_port != 0 && dport != target_port)
                return XDP_PASS;
            u16 udp_len = bpf_ntohs(udph6->len);
            payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
            {
                struct kray_ipv6_addr_t v6_tmp = {};
                __builtin_memcpy(v6_tmp.addr, ip6h->saddr.in6_u.u6_addr8, 16);
                key.saddr = fold_ipv6_addr32(v6_tmp.addr);
                if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                    ipv6_addr_map.update(&key.saddr, &v6_tmp);
                __builtin_memcpy(v6_tmp.addr, ip6h->daddr.in6_u.u6_addr8, 16);
                key.daddr = fold_ipv6_addr32(v6_tmp.addr);
                if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                    ipv6_addr_map.update(&key.daddr, &v6_tmp);
            }
            key.sport  = sport;
            key.dport  = dport;
            key.proto  = IPPROTO_UDP;
            key.family = AF_INET6;
            goto xdp_record_flow;
        }
        if (nexthdr != IPPROTO_TCP)
            return XDP_PASS;
        struct tcphdr *tcph6 = (struct tcphdr *)l4_ptr;
        if ((void *)(tcph6 + 1) > data_end)
            return XDP_PASS;
        u16 doff6 = (tcph6->doff & 0x0f) * 4;
        if (doff6 < sizeof(struct tcphdr) || (void *)tcph6 + doff6 > data_end)
            return XDP_PASS;
        u16 sport = bpf_ntohs(tcph6->source);
        u16 dport = bpf_ntohs(tcph6->dest);
        u16 target_port = get_target_port();
        if (target_port != 0 && dport != target_port)
            return XDP_PASS;
        u16 plen6 = bpf_ntohs(ip6h->payload_len);
        u16 l4_tot6 = (plen6 > ext_bytes) ? (plen6 - ext_bytes) : 0;
        payload_len = (l4_tot6 > doff6) ? (l4_tot6 - doff6) : 0;
        tflags = extract_tcp_flags(tcph6);
        {
            struct kray_ipv6_addr_t v6_tmp = {};
            __builtin_memcpy(v6_tmp.addr, ip6h->saddr.in6_u.u6_addr8, 16);
            key.saddr = fold_ipv6_addr32(v6_tmp.addr);
            if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                ipv6_addr_map.update(&key.saddr, &v6_tmp);
            __builtin_memcpy(v6_tmp.addr, ip6h->daddr.in6_u.u6_addr8, 16);
            key.daddr = fold_ipv6_addr32(v6_tmp.addr);
            if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                ipv6_addr_map.update(&key.daddr, &v6_tmp);
        }
        key.sport  = sport;
        key.dport  = dport;
        key.proto  = IPPROTO_TCP;
        key.family = AF_INET6;
        goto xdp_record_flow;
    }

    if (h_proto != ETH_P_IP_HOST)
        return XDP_PASS;

    struct iphdr *iph = (struct iphdr *)nh_ptr;
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    if ((iph->version & 0x0f) != 4 || (bpf_ntohs(iph->frag_off) & 0x3FFF) != 0)
        return XDP_PASS;

    u32 ihl_len = (iph->ihl & 0x0f) * 4;
    if (ihl_len < sizeof(struct iphdr))
        return XDP_PASS;
    if ((void *)iph + ihl_len > data_end)
        return XDP_PASS;

    if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + ihl_len;
        if ((void *)(udph + 1) > data_end)
            return XDP_PASS;
        u16 sport = bpf_ntohs(udph->source);
        u16 dport = bpf_ntohs(udph->dest);
        u16 target_port = get_target_port();
        if (target_port != 0 && dport != target_port)
            return XDP_PASS;
        u16 udp_len = bpf_ntohs(udph->len);
        payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
        key.saddr  = iph->saddr;
        key.daddr  = iph->daddr;
        key.sport  = sport;
        key.dport  = dport;
        key.proto  = IPPROTO_UDP;
        key.family = AF_INET;
        goto xdp_record_flow;
    }

    if (iph->protocol != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcph = (void *)iph + ihl_len;
    if ((void *)(tcph + 1) > data_end)
        return XDP_PASS;

    u16 doff_len = (tcph->doff & 0x0f) * 4;
    if (doff_len < sizeof(struct tcphdr))
        return XDP_PASS;
    if ((void *)tcph + doff_len > data_end)
        return XDP_PASS;

    {
        u16 sport = bpf_ntohs(tcph->source);
        u16 dport = bpf_ntohs(tcph->dest);
        u16 target_port = get_target_port();
        /* Loopback Server-Role Direction Guard: only accept packets destined for target_port */
        if (target_port != 0 && dport != target_port)
            return XDP_PASS;

        key.saddr  = iph->saddr;
        key.daddr  = iph->daddr;
        key.sport  = sport;
        key.dport  = dport;
        key.proto  = IPPROTO_TCP;
        key.family = AF_INET;

        u16 tot_len = bpf_ntohs(iph->tot_len);
        payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
        tflags = extract_tcp_flags(tcph);
    }

xdp_record_flow:
    /* XDP runs in NAPI driver/SoftIRQ context without task_struct (point-in-time T=0 origin) */
    {
        u8 xdp_is_ret = 1;
        u64 xdp_req_id = record_l2_ingress_flow(&key, &state, pkt_len, payload_len, vlan_id, tflags, true, &xdp_is_ret);
        if (xdp_is_ret == 0 && (xdp_req_id != 0ULL || (tflags & FLAG_TCP_SYN))) {
            emit_kray_pkt_sample_xdp(
                xdp_req_id, bpf_ktime_get_ns(),
                key.saddr, key.daddr, key.sport, key.dport,
                key.family, key.proto, data, data_end, pkt_len);
        }
    }
    return XDP_PASS;
}

TRACEPOINT_PROBE(net, netif_receive_skb)
{
    struct sk_buff *skb = (struct sk_buff *)args->skbaddr;
    if (!skb)
        return 0;

    /*
     * Per net/core/dev.c:5606-5636, trace_netif_receive_skb(skb) fires BEFORE
     * skb_reset_network_header(skb) and BEFORE skb_vlan_untag(skb), so skb->data
     * points directly to struct iphdr (or software 802.1Q/802.1AD VLAN tags)!
     */
    unsigned char *data = NULL;
    u16 proto = 0;
    bpf_probe_read_kernel(&data, sizeof(data), &skb->data);
    bpf_probe_read_kernel(&proto, sizeof(proto), &skb->protocol);
    if (!data)
        return 0;

    u16 h_proto = bpf_ntohs(proto);
    u16 vlan_id = 0;
    u16 vlan_tci = 0;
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
            u64 arp_now = bpf_ktime_get_ns();
            u32 arp_cpu = bpf_get_smp_processor_id();
            u64 arp_enc = ((u64)arp_cpu << 32) | (((u64)(vlan_id & 0x0FFF)) << 16) | (u64)pkt_len;
            emit_l2_ingress_event(
                0ULL, arp_enc, arp_now, 0ULL,
                0, 0, 0, 0,
                AF_INET, PROTO_ARP_TAG, 0, FLAG_NONE);
        }
        return 0;
    }

    union {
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
    } sc = {};
#define l3 (sc.hdr.l3)
#define l4 (sc.hdr.l4)

    struct flow_key_t key = {};
    u16 payload_len = 0;
    u8  tflags = FLAG_NONE;

    if (h_proto == ETH_P_IPV6_HOST) {
        bpf_probe_read_kernel(&l3.v6, sizeof(l3.v6), nh_ptr);
        if (l3.v6.nexthdr == IPPROTO_TCP) {
            bpf_probe_read_kernel(&l4.tcp, sizeof(l4.tcp), nh_ptr + sizeof(struct ipv6hdr));
            u16 doff6 = (l4.tcp.doff & 0x0f) * 4;
            if (doff6 < sizeof(struct tcphdr))
                return 0;
            u16 sport = bpf_ntohs(l4.tcp.source);
            u16 dport = bpf_ntohs(l4.tcp.dest);
            if (target_port != 0 && dport != target_port)
                return 0;
            u16 plen6 = bpf_ntohs(l3.v6.payload_len);
            payload_len = (plen6 > doff6) ? (plen6 - doff6) : 0;
            tflags = extract_tcp_flags(&l4.tcp);
            {
                struct kray_ipv6_addr_t v6_tmp = {};
                __builtin_memcpy(v6_tmp.addr, l3.v6.saddr.in6_u.u6_addr8, 16);
                key.saddr = fold_ipv6_addr32(v6_tmp.addr);
                if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                    ipv6_addr_map.update(&key.saddr, &v6_tmp);
                __builtin_memcpy(v6_tmp.addr, l3.v6.daddr.in6_u.u6_addr8, 16);
                key.daddr = fold_ipv6_addr32(v6_tmp.addr);
                if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                    ipv6_addr_map.update(&key.daddr, &v6_tmp);
            }
            key.sport  = sport;
            key.dport  = dport;
            key.proto  = IPPROTO_TCP;
            key.family = AF_INET6;
            goto netif_record_flow;
        } else if (l3.v6.nexthdr == IPPROTO_UDP) {
            bpf_probe_read_kernel(&l4.udp, sizeof(l4.udp), nh_ptr + sizeof(struct ipv6hdr));
            u16 sport = bpf_ntohs(l4.udp.source);
            u16 dport = bpf_ntohs(l4.udp.dest);
            if (target_port == 0 || dport == target_port) {
                u16 udp_len = bpf_ntohs(l4.udp.len);
                payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
                {
                    struct kray_ipv6_addr_t v6_tmp = {};
                    __builtin_memcpy(v6_tmp.addr, l3.v6.saddr.in6_u.u6_addr8, 16);
                    key.saddr = fold_ipv6_addr32(v6_tmp.addr);
                    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                        ipv6_addr_map.update(&key.saddr, &v6_tmp);
                    __builtin_memcpy(v6_tmp.addr, l3.v6.daddr.in6_u.u6_addr8, 16);
                    key.daddr = fold_ipv6_addr32(v6_tmp.addr);
                    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                        ipv6_addr_map.update(&key.daddr, &v6_tmp);
                }
                key.sport  = sport;
                key.dport  = dport;
                key.proto  = IPPROTO_UDP;
                key.family = AF_INET6;
                goto netif_record_flow;
            }
        }
        return 0;
    }

    if (h_proto != ETH_P_IP_HOST)
        return 0;

    bpf_probe_read_kernel(&l3.v4, sizeof(l3.v4), nh_ptr);
    if ((l3.v4.version & 0x0f) != 4)
        return 0;
    if ((bpf_ntohs(l3.v4.frag_off) & 0x3FFF) != 0)
        return 0;

    u32 ihl_len = (l3.v4.ihl & 0x0f) * 4;
    if (ihl_len < sizeof(struct iphdr))
        return 0;

    if (l3.v4.protocol == IPPROTO_UDP) {
        bpf_probe_read_kernel(&l4.udp, sizeof(l4.udp), nh_ptr + ihl_len);
        u16 sport = bpf_ntohs(l4.udp.source);
        u16 dport = bpf_ntohs(l4.udp.dest);
        if (target_port == 0 || dport == target_port) {
            u16 tot_len = bpf_ntohs(l3.v4.tot_len);
            payload_len = (tot_len > (ihl_len + sizeof(struct udphdr))) ? (tot_len - ihl_len - sizeof(struct udphdr)) : 0;
            key.saddr  = l3.v4.saddr;
            key.daddr  = l3.v4.daddr;
            key.sport  = sport;
            key.dport  = dport;
            key.proto  = IPPROTO_UDP;
            key.family = AF_INET;
            goto netif_record_flow;
        }
        return 0;
    }

    if (l3.v4.protocol != IPPROTO_TCP)
        return 0;

    bpf_probe_read_kernel(&l4.tcp, sizeof(l4.tcp), nh_ptr + ihl_len);
    u16 doff_len = (l4.tcp.doff & 0x0f) * 4;
    if (doff_len < sizeof(struct tcphdr))
        return 0;

    {
        u16 sport = bpf_ntohs(l4.tcp.source);
        u16 dport = bpf_ntohs(l4.tcp.dest);
        if (target_port != 0 && dport != target_port)
            return 0;

        key.saddr  = l3.v4.saddr;
        key.daddr  = l3.v4.daddr;
        key.sport  = sport;
        key.dport  = dport;
        key.proto  = IPPROTO_TCP;
        key.family = AF_INET;

        u16 tot_len = bpf_ntohs(l3.v4.tot_len);
        payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
        tflags = extract_tcp_flags(&l4.tcp);
    }

netif_record_flow:
#undef l3
#undef l4
    {
        u8 netif_is_ret = 1;
        u64 netif_req_id = record_l2_ingress_flow(&key, &sc.state, pkt_len, payload_len, vlan_id, tflags, false, &netif_is_ret);
        if (netif_is_ret == 0 && netif_req_id != 0ULL) {
            emit_kray_pkt_sample_skb(
                netif_req_id, bpf_ktime_get_ns(),
                key.saddr, key.daddr, key.sport, key.dport,
                KRAY_PKT_DIR_INGRESS, key.family, key.proto, skb, true);
        }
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
