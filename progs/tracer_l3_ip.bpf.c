/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l3_ip.bpf.c — Layer 3 IPv4/IPv6 Routing & Protocol Hooks
 * ==============================================================================
 * Modern C17 top-down eBPF module (6 BPF hooks):
 *   1. SEC("kprobe/ip_rcv")     kprobe__ip_rcv
 *   2. SEC("kprobe/ipv6_rcv")   kprobe__ipv6_rcv
 *   3. SEC("kprobe/ip_output")  kprobe__ip_output
 *   4. SEC("kprobe/ip6_output") kprobe__ip6_output
 *   5. SEC("kprobe/icmp_rcv")   kprobe__icmp_rcv
 *   6. SEC("kprobe/arp_rcv")    kprobe__arp_rcv
 *
 * Supporting L3 parsers and egress helpers live in progs/l3_helpers.h.
 * ==============================================================================
 */

#include "l3_helpers.h"

SEC("kprobe/ip_rcv")
int kprobe__ip_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
    if (is_capture_paused())
        return 0;
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    if (!skb)
        return 0;

    unsigned char *head = NULL;
    u16 net_off = 0;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
    if (!head)
        return 0;

    struct iphdr iph = {0};
    bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
    if ((iph.version & 0x0fU) != 4 || (iph.protocol != IPPROTO_TCP && iph.protocol != IPPROTO_UDP))
        return 0;

    const u16 ihl_bytes = (iph.ihl & 0x0fU) * 4U;
    if (ihl_bytes < sizeof(struct iphdr) || (bpf_ntohs(iph.frag_off) & 0x3FFFU) != 0)
        return 0;

    u16 sport = 0, dport = 0, doff_len = 0;
    u8 tflags = FLAG_NONE;
    bool syn_bit = false, rst_bit = false;
    if (!ip_rcv_parse_l4(head, net_off + ihl_bytes, iph.protocol,
                         &sport, &dport, &doff_len, &tflags, &syn_bit, &rst_bit))
        return 0;

    const u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port)
        return 0;

    struct flow_key_t key = {
        .saddr = iph.saddr, .daddr = iph.daddr,
        .sport = sport, .dport = dport,
        .proto = iph.protocol, .family = AF_INET,
    };
    const u64 now = bpf_ktime_get_ns();
    const u16 tot_len = bpf_ntohs(iph.tot_len);
    const u16 payload_len = (tot_len > (ihl_bytes + doff_len)) ? (tot_len - ihl_bytes - doff_len) : 0;

    struct flow_state_t *state = ip_rcv_get_or_init_state(
        &key, now, tot_len, payload_len, iph.protocol, tflags, syn_bit, rst_bit);
    if (!state)
        return 0;

    const u64 dur_ns = kray_safe_delta_ns(now, state->xdp_ts);
    state->ip_rcv_ts = now;
    const u64 encoded_ip = (((u64)payload_len & 0xFFFFULL) << 48) | ((u64)iph.ttl << 24) |
                           ((u64)ihl_bytes << 16) | (u64)state->pkt_len;
    record_meta_maps(state->req_id, key.saddr, key.daddr, sport, dport, AF_INET, iph.protocol);
    emit_kray_event(
        state->req_id, encoded_ip, now, dur_ns, 0, 0, 0,
        key.saddr, key.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L3_IP, state->tcp_flags);
    return 0;
}

SEC("kprobe/ipv6_rcv")
int kprobe__ipv6_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    if (!skb)
        return 0;
    unsigned char *head = NULL;
    u16 net_off = 0;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
    if (!head)
        return 0;

    struct ipv6hdr ip6h = {0};
    bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);
    u8 nexthdr = ip6h.nexthdr;
    u16 trans_off = net_off + (u16)sizeof(struct ipv6hdr);
    if (!ipv6_walk_ext_headers(head, &nexthdr, &trans_off))
        return 0;

    if (nexthdr == IPPROTO_ICMPV6) {
        ipv6_handle_icmpv6_ingress(head, net_off, trans_off, &ip6h);
        return 0;
    }
    if (nexthdr != IPPROTO_TCP && nexthdr != IPPROTO_UDP)
        return 0;

    u16 ports[2] = {0};
    bpf_probe_read_kernel(ports, sizeof(ports), head + trans_off);
    const u16 sport = bpf_ntohs(ports[0]);
    const u16 dport = bpf_ntohs(ports[1]);
    const u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port)
        return 0;

    struct flow_key_t key = { .sport = sport, .dport = dport, .proto = nexthdr, .family = AF_INET6 };
    kray_record_ipv6_pair(ip6h.saddr.in6_u.u6_addr8, ip6h.daddr.in6_u.u6_addr8, &key.saddr, &key.daddr);

    const u16 payload_len = bpf_ntohs(ip6h.payload_len);
    const u16 ext_bytes = trans_off - (net_off + (u16)sizeof(struct ipv6hdr));
    const u16 l4_total = (payload_len > ext_bytes) ? (payload_len - ext_bytes) : 0;
    u16 tcp_payload_len = l4_total;
    u8 tflags = FLAG_NONE;
    if (nexthdr == IPPROTO_TCP) {
        struct tcphdr tcph = {0};
        bpf_probe_read_kernel(&tcph, sizeof(tcph), head + trans_off);
        const u16 doff_len = (tcph.doff & 0x0fU) * 4U;
        if (doff_len >= sizeof(struct tcphdr)) {
            tcp_payload_len = (l4_total > doff_len) ? (l4_total - doff_len) : 0;
            tflags = extract_tcp_flags(&tcph);
        }
    }

    const u64 now = bpf_ktime_get_ns();
    u64 req_id = 0ULL, dur_ns = 0ULL;
    u16 pkt_len = (payload_len > (u16)(0xFFFFU - 40U)) ? 0xFFFFU : (u16)(payload_len + 40U);
    if (!ipv6_rcv_update_flow_state(&key, now, nexthdr, tcp_payload_len, tflags, &pkt_len, &req_id, &dur_ns))
        return 0;

    record_meta_maps(req_id, key.saddr, key.daddr, sport, dport, AF_INET6, nexthdr);
    emit_kray_event(
        req_id, ((u64)ip6h.hop_limit << 24) | (40ULL << 16) | pkt_len, now, dur_ns,
        0, 0, 0, key.saddr, key.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L3_IP, tflags);
    return 0;
}

SEC("kprobe/ip_output")
int kprobe__ip_output(struct pt_regs *ctx, struct net *net, struct sock *sk, struct sk_buff *skb)
{
    (void)net;
    (void)sk;
    (void)skb;
    u64 skb_ptr = (u64)PT_REGS_PARM3(ctx);
    struct sock *sk_arg = (struct sock *)PT_REGS_PARM2(ctx);
    struct sk_buff *skb_arg = (struct sk_buff *)PT_REGS_PARM3(ctx);

    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    struct flow_state_t *estate = ekey ? egress_flow_map.lookup(ekey) : NULL;
    const u16 target_port = get_target_port();
    if (!ekey && target_port != 0 && sk_arg) {
        u16 local_port = 0;
        bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk_arg->__sk_common.skc_num);
        if (local_port != target_port)
            return 0;
    }

    u8 ttl_val = 64, ihl_bytes = 20, ip_proto = 0;
    struct iphdr iph = {0};
    unsigned char *head = NULL;
    u16 net_off = 0;
    if (skb_arg) {
        bpf_probe_read_kernel(&head, sizeof(head), &skb_arg->head);
        bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb_arg->network_header);
        if (head) {
            bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
            if ((iph.version & 0x0fU) == 4) {
                ip_proto = iph.protocol;
                ttl_val = iph.ttl ? iph.ttl : 64;
                ihl_bytes = ((iph.ihl & 0x0fU) >= 5) ? (u8)((iph.ihl & 0x0fU) * 4U) : 20;
            }
        }
    }

    struct flow_key_t fallback_key = {0};
    if (!ekey) {
        const u8 sk_proto = ip_proto ? ip_proto : IPPROTO_TCP;
        estate = ip_output_lookup_fallback(
            sk_arg, skb_arg, head, net_off, &iph, sk_proto, ihl_bytes, &fallback_key);
        if (!estate || (target_port != 0 && fallback_key.sport != target_port))
            return 0;
        ekey = &fallback_key;
        skb_egress_map.update(&skb_ptr, ekey);
    }
    if (estate)
        emit_l3_egress_telemetry(estate, ekey, skb_arg, AF_INET, ttl_val, ihl_bytes);
    return 0;
}

SEC("kprobe/ip6_output")
int kprobe__ip6_output(struct pt_regs *ctx, struct net *net, struct sock *sk, struct sk_buff *skb)
{
    (void)net;
    (void)sk;
    (void)skb;
    u64 skb_ptr = (u64)PT_REGS_PARM3(ctx);
    struct sk_buff *skb_arg = (struct sk_buff *)PT_REGS_PARM3(ctx);
    u8 ttl_val = 64, ip6_proto = 0;
    struct ipv6hdr ip6h = {0};
    unsigned char *head = NULL;
    u16 net_off = 0;
    if (skb_arg) {
        bpf_probe_read_kernel(&head, sizeof(head), &skb_arg->head);
        bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb_arg->network_header);
        if (head) {
            bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);
            if ((ip6h.version & 0x0fU) == 6) {
                ip6_proto = ip6h.nexthdr;
                ttl_val = ip6h.hop_limit ? ip6h.hop_limit : 64;
            }
        }
    }

    struct flow_key_t fallback_key = {0};
    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    struct flow_state_t *estate = ekey ? egress_flow_map.lookup(ekey) : NULL;
    if (!ekey) {
        const u8 sk_proto = ip6_proto ? ip6_proto : IPPROTO_TCP;
        estate = ip6_output_lookup_fallback(
            (struct sock *)PT_REGS_PARM2(ctx), skb_arg, head, net_off, &ip6h, sk_proto, &fallback_key);
        const u16 target_port = get_target_port();
        if (!estate || (target_port != 0 && fallback_key.sport != target_port))
            return 0;
        ekey = &fallback_key;
        skb_egress_map.update(&skb_ptr, ekey);
    }
    if (estate)
        emit_l3_egress_telemetry(estate, ekey, skb_arg, AF_INET6, ttl_val, 40);
    return 0;
}

SEC("kprobe/icmp_rcv")
int kprobe__icmp_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
    if (is_capture_paused())
        return 0;
    const u16 target_port = get_target_port();
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    if (!skb)
        return 0;
    unsigned char *head = NULL;
    u16 net_off = 0, trans_off = 0;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
    bpf_probe_read_kernel(&trans_off, sizeof(trans_off), &skb->transport_header);
    if (!head)
        return 0;

    struct iphdr iph = {0};
    struct icmphdr icmph = {0};
    bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
    bpf_probe_read_kernel(&icmph, sizeof(icmph), head + trans_off);

    const u16 sport = ((u16)icmph.type << 8) | (u16)icmph.code;
    const u16 dport = bpf_ntohs(icmph.un.echo.id);
    if (target_port != 0 && dport != target_port)
        return 0;
    const u64 now = bpf_ktime_get_ns();
    const u64 req_id = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)sport << 4) ^ (u64)dport;
    const u16 ihl_bytes = (iph.ihl & 0x0fU) * 4U;
    const u16 tot_len = bpf_ntohs(iph.tot_len);
    const u64 encoded_ip = ((u64)iph.ttl << 24) | ((u64)ihl_bytes << 16) | (u64)tot_len;

    record_meta_maps(req_id, iph.saddr, iph.daddr, sport, dport, AF_INET, IPPROTO_ICMP);
    emit_kray_event(
        req_id, encoded_ip, now, 0ULL,
        0, 0, 0,
        iph.saddr, iph.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L3_IP, FLAG_NONE);
    emit_kray_pkt_sample_kernel(
        req_id, now, iph.saddr, iph.daddr, sport, dport,
        KRAY_PKT_DIR_INGRESS, KRAY_PKT_ENCAP_IP, AF_INET, IPPROTO_ICMP,
        head + net_off, (u32)tot_len);
    return 0;
}

SEC("kprobe/arp_rcv")
int kprobe__arp_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
    if (is_capture_paused() || get_target_port() != 0)
        return 0;
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    if (!skb)
        return 0;
    unsigned char *head = NULL;
    u16 net_off = 0;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
    if (!head)
        return 0;

    struct arphdr *arp = (struct arphdr *)(head + net_off);
    u32 ar_sip = 0, ar_tip = 0;
    bpf_probe_read_kernel(&ar_sip, sizeof(ar_sip), (u8 *)(arp + 1) + 6);
    bpf_probe_read_kernel(&ar_tip, sizeof(ar_tip), (u8 *)(arp + 1) + 16);

    const u64 now = bpf_ktime_get_ns();
    const u64 req_id = ((now & 0xFFFFFFFFULL) << 16) ^ (u64)(ar_sip & 0xffffU);
    record_meta_maps(req_id, ar_sip, ar_tip, 0, 0, AF_INET, PROTO_ARP_TAG);
    emit_kray_event(
        req_id, 28ULL, now, 0ULL,
        0, 0, 0,
        ar_sip, ar_tip, 0, 0,
        LAYER_INGRESS_NIC, 0, OSI_L2_DATALINK, FLAG_NONE);
    emit_kray_pkt_sample_skb(
        req_id, now, ar_sip, ar_tip, 0, 0,
        KRAY_PKT_DIR_INGRESS, AF_INET, PROTO_ARP_TAG, skb, true);
    return 0;
}
