/* SPDX-License-Identifier: GPL-2.0 */
/*
 * progs/tracer_l3_ip.bpf.c — Layer 3 IPv4/IPv6 Routing & Protocol Telemetry
 * Grounded in Rocky Linux 9.8 aarch64 (5.14.0-687.10.1.el9_8.0.1.aarch64)
 * References:
 *   - tools/testing/selftests/bpf/progs/test_tc_tunnel.c
 *   - ref/oss/oss_bcc/libbpf-tools/tcptracer.bpf.c
 */

#include "kray_common.h"

SEC("kprobe/ip_rcv")
int kprobe__ip_rcv(struct pt_regs *ctx, struct sk_buff *skb)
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

    struct iphdr iph = {};
    bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
    if ((iph.version & 0x0f) != 4 || (iph.protocol != IPPROTO_TCP && iph.protocol != IPPROTO_UDP))
        return 0;

    u16 ihl_bytes = (iph.ihl & 0x0f) * 4;
    if (ihl_bytes < sizeof(struct iphdr))
        return 0;
    if ((bpf_ntohs(iph.frag_off) & 0x3FFF) != 0)
        return 0;

    u16 trans_off = net_off + ihl_bytes;
    u16 sport = 0, dport = 0;
    u16 doff_len = 0;
    u8  tflags = FLAG_NONE;
    bool syn_bit = false;
    bool rst_bit = false;
    if (iph.protocol == IPPROTO_UDP) {
        struct udphdr udph = {};
        bpf_probe_read_kernel(&udph, sizeof(udph), head + trans_off);
        sport = bpf_ntohs(udph.source);
        dport = bpf_ntohs(udph.dest);
        doff_len = sizeof(struct udphdr);
    } else {
        struct tcphdr tcph = {};
        bpf_probe_read_kernel(&tcph, sizeof(tcph), head + trans_off);
        doff_len = (tcph.doff & 0x0f) * 4;
        if (doff_len < sizeof(struct tcphdr))
            return 0;
        sport = bpf_ntohs(tcph.source);
        dport = bpf_ntohs(tcph.dest);
        tflags = extract_tcp_flags(&tcph);
        syn_bit = tcph.syn ? true : false;
        rst_bit = tcph.rst ? true : false;
    }

    u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port)
        return 0;

    struct flow_key_t key = {};
    key.saddr  = iph.saddr;
    key.daddr  = iph.daddr;
    key.sport  = sport;
    key.dport  = dport;
    key.proto  = iph.protocol;
    key.family = AF_INET;

    u64 now = bpf_ktime_get_ns();
    u16 tot_len = bpf_ntohs(iph.tot_len);
    u16 payload_len = (tot_len > (ihl_bytes + doff_len)) ? (tot_len - ihl_bytes - doff_len) : 0;

    struct flow_state_t *state = ingress_flow_map.lookup(&key);
    bool syn_epoch_rollover = state && (state->tcp_flags & FLAG_TCP_SYN) && !syn_bit && (payload_len > 0);
    if (!state || state->consumed == 1 || syn_epoch_rollover || (state->xdp_ts == 0 && state->ip_rcv_ts == 0)) {
        if (iph.protocol == IPPROTO_TCP && (payload_len == 0 || syn_bit || rst_bit))
            return 0;
        struct flow_state_t init_state = {};
        init_state.req_id      = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)sport << 4) ^ (u64)dport;
        init_state.pkt_len     = tot_len;
        init_state.tcp_flags   = tflags;
        init_state.rx_cpu_id   = (u8)bpf_get_smp_processor_id();
        init_state.consumed    = 0;
        init_state.flow_proto  = iph.protocol;
        init_state.flow_family = AF_INET;
        ingress_flow_map.update(&key, &init_state);
        state = ingress_flow_map.lookup(&key);
        if (!state)
            return 0;
    } else if (state->ip_rcv_ts != 0) {
        return 0;
    }

    u64 dur_ns = kray_safe_delta_ns(now, state->xdp_ts);
    state->ip_rcv_ts = now;
    u64 encoded_ip = (((u64)payload_len & 0xFFFFULL) << 48) | ((u64)iph.ttl << 24) | ((u64)ihl_bytes << 16) | (u64)state->pkt_len;

    record_meta_maps(state->req_id, key.saddr, key.daddr, sport, dport, AF_INET, iph.protocol);
    emit_kray_event(
        state->req_id, encoded_ip, now, dur_ns,
        0, 0, 0,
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

    struct ipv6hdr ip6h = {};
    bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);

    u8 nexthdr = ip6h.nexthdr;
    u16 trans_off = net_off + sizeof(struct ipv6hdr);
#ifdef __clang__
    #pragma unroll
#endif
    for (int i = 0; i < 4; i++) {
        if (nexthdr == 0 || nexthdr == 43 || nexthdr == 60) {
            u8 ext_hdr[2] = {};
            bpf_probe_read_kernel(ext_hdr, sizeof(ext_hdr), head + trans_off);
            nexthdr = ext_hdr[0];
            trans_off += (u16)(ext_hdr[1] + 1) * 8;
        } else if (nexthdr == 44) {
            u8 frag_hdr[4] = {};
            bpf_probe_read_kernel(frag_hdr, sizeof(frag_hdr), head + trans_off);
            nexthdr = frag_hdr[0];
            u16 frag_off = ((u16)frag_hdr[2] << 8) | frag_hdr[3];
            if ((frag_off & 0xFFF8) != 0)
                return 0;
            trans_off += 8;
        } else if (nexthdr == 51) {
            u8 ah_hdr[2] = {};
            bpf_probe_read_kernel(ah_hdr, sizeof(ah_hdr), head + trans_off);
            nexthdr = ah_hdr[0];
            trans_off += (u16)(ah_hdr[1] + 2) * 4;
        }
    }
    if (nexthdr == IPPROTO_ICMPV6) {
        if (get_target_port() != 0)
            return 0;
        u8 icmp6_hdr[6] = {};
        bpf_probe_read_kernel(icmp6_hdr, sizeof(icmp6_hdr), head + trans_off);
        u16 sport6 = ((u16)icmp6_hdr[0] << 8) | (u16)icmp6_hdr[1];
        u16 dport6 = ((u16)icmp6_hdr[4] << 8) | (u16)icmp6_hdr[5];
        u32 s_hash = 0, d_hash = 0;
        struct kray_ipv6_addr_t v6_icmp = {};
        __builtin_memcpy(v6_icmp.addr, ip6h.saddr.in6_u.u6_addr8, 16);
        s_hash = fold_ipv6_addr32(v6_icmp.addr);
        if ((v6_icmp.addr[0] | v6_icmp.addr[1] | v6_icmp.addr[2] | v6_icmp.addr[3]) != 0)
            ipv6_addr_map.update(&s_hash, &v6_icmp);
        __builtin_memcpy(v6_icmp.addr, ip6h.daddr.in6_u.u6_addr8, 16);
        d_hash = fold_ipv6_addr32(v6_icmp.addr);
        if ((v6_icmp.addr[0] | v6_icmp.addr[1] | v6_icmp.addr[2] | v6_icmp.addr[3]) != 0)
            ipv6_addr_map.update(&d_hash, &v6_icmp);
        u64 now6 = bpf_ktime_get_ns();
        u64 req6 = ((now6 & 0xFFFFFFFFULL) << 16) ^ ((u64)sport6 << 4) ^ (u64)dport6;
        u16 plen6 = bpf_ntohs(ip6h.payload_len);
        u16 tot6 = (plen6 > (u16)(0xFFFFU - 40U)) ? 0xFFFFU : (u16)(plen6 + 40U);
        record_meta_maps(req6, s_hash, d_hash, sport6, dport6, AF_INET6, IPPROTO_ICMPV6);
        emit_kray_event(
            req6, ((u64)ip6h.hop_limit << 24) | (40ULL << 16) | (u64)tot6, now6, 0ULL,
            0, 0, 0, s_hash, d_hash, sport6, dport6,
            LAYER_KERNEL_NET, 0, OSI_L3_IP, FLAG_NONE);
        emit_kray_pkt_sample_kernel(
            req6, now6, s_hash, d_hash, sport6, dport6,
            KRAY_PKT_DIR_INGRESS, KRAY_PKT_ENCAP_IP, AF_INET6, IPPROTO_ICMPV6,
            head + net_off, (u32)tot6);
        return 0;
    }
    if (nexthdr != IPPROTO_TCP && nexthdr != IPPROTO_UDP)
        return 0;

    u16 ports[2] = {};
    bpf_probe_read_kernel(ports, sizeof(ports), head + trans_off);
    u16 sport = bpf_ntohs(ports[0]);
    u16 dport = bpf_ntohs(ports[1]);
    u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port)
        return 0;

    struct flow_key_t key = {};
    {
        struct kray_ipv6_addr_t v6_tmp = {};
        __builtin_memcpy(v6_tmp.addr, ip6h.saddr.in6_u.u6_addr8, 16);
        key.saddr = fold_ipv6_addr32(v6_tmp.addr);
        if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
            ipv6_addr_map.update(&key.saddr, &v6_tmp);
        __builtin_memcpy(v6_tmp.addr, ip6h.daddr.in6_u.u6_addr8, 16);
        key.daddr = fold_ipv6_addr32(v6_tmp.addr);
        if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
            ipv6_addr_map.update(&key.daddr, &v6_tmp);
    }
    key.sport  = sport;
    key.dport  = dport;
    key.proto  = nexthdr;
    key.family = AF_INET6;

    u64 now = bpf_ktime_get_ns();
    u16 payload_len = bpf_ntohs(ip6h.payload_len);
    u16 ext_bytes = trans_off - (net_off + sizeof(struct ipv6hdr));
    u16 l4_total = (payload_len > ext_bytes) ? (payload_len - ext_bytes) : 0;
    u16 tcp_payload_len = l4_total;
    u8 tflags = FLAG_NONE;
    if (nexthdr == IPPROTO_TCP) {
        struct tcphdr tcph = {};
        bpf_probe_read_kernel(&tcph, sizeof(tcph), head + trans_off);
        u16 doff_len = (tcph.doff & 0x0f) * 4;
        if (doff_len >= sizeof(struct tcphdr)) {
            tcp_payload_len = (l4_total > doff_len) ? (l4_total - doff_len) : 0;
            tflags = extract_tcp_flags(&tcph);
        }
    }

    struct flow_state_t *existing = ingress_flow_map.lookup(&key);
    bool syn_epoch_rollover = existing && (existing->tcp_flags & FLAG_TCP_SYN) && !(tflags & FLAG_TCP_SYN) && (tcp_payload_len > 0);
    u64 req_id = 0;
    u64 dur_ns = 0ULL;
    u16 pkt_len = (payload_len > (u16)(0xFFFFU - 40U)) ? 0xFFFFU : (u16)(payload_len + 40U);
    if (!existing || existing->consumed == 1 || syn_epoch_rollover) {
        if (nexthdr == IPPROTO_TCP && tcp_payload_len == 0)
            return 0;
        struct flow_state_t state = {};
        state.req_id      = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)sport << 4) ^ (u64)dport;
        state.ip_rcv_ts   = now;
        state.pkt_len     = pkt_len;
        state.tcp_flags   = tflags;
        state.rx_cpu_id   = (u8)bpf_get_smp_processor_id();
        state.consumed    = 0;
        state.flow_proto  = nexthdr;
        state.flow_family = AF_INET6;
        ingress_flow_map.update(&key, &state);
        req_id = state.req_id;
    } else {
        if (existing->ip_rcv_ts != 0 || (nexthdr == IPPROTO_TCP && tcp_payload_len == 0))
            return 0;
        dur_ns = kray_safe_delta_ns(now, existing->xdp_ts);
        existing->ip_rcv_ts = now;
        req_id = existing->req_id;
        pkt_len = existing->pkt_len ? existing->pkt_len : pkt_len;
    }

    record_meta_maps(req_id, key.saddr, key.daddr, sport, dport, AF_INET6, nexthdr);
    emit_kray_event(
        req_id, ((u64)ip6h.hop_limit << 24) | (40ULL << 16) | pkt_len, now, dur_ns,
        0, 0, 0,
        key.saddr, key.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L3_IP, tflags);
    return 0;
}

SEC("kprobe/ip_output")
int kprobe__ip_output(struct pt_regs *ctx, struct net *net, struct sock *sk, struct sk_buff *skb)
{
    u64 skb_ptr = (u64)PT_REGS_PARM3(ctx);
    struct sk_buff *skb_arg = (struct sk_buff *)PT_REGS_PARM3(ctx);
    u8 ttl_val = 64;
    u8 ihl_bytes = 20;
    u8 ip_proto = 0;
    struct iphdr iph = {};
    unsigned char *head = NULL;
    u16 net_off = 0;
    if (skb_arg) {
        bpf_probe_read_kernel(&head, sizeof(head), &skb_arg->head);
        bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb_arg->network_header);
        if (head) {
            bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
            if ((iph.version & 0x0f) == 4) {
                ip_proto = iph.protocol;
                if (iph.ttl != 0)
                    ttl_val = iph.ttl;
                if ((iph.ihl & 0x0f) >= 5)
                    ihl_bytes = (iph.ihl & 0x0f) * 4;
            }
        }
    }

    struct flow_key_t fallback_key = {};
    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    struct flow_state_t *estate = ekey ? egress_flow_map.lookup(ekey) : NULL;
    if (!ekey) {
        u8 sk_proto = ip_proto ? ip_proto : IPPROTO_TCP;
        if (sk_proto == IPPROTO_UDP && head) {
            struct udphdr udph = {};
            bpf_probe_read_kernel(&udph, sizeof(udph), head + net_off + ihl_bytes);
            fallback_key.saddr  = iph.saddr;
            fallback_key.daddr  = iph.daddr;
            fallback_key.sport  = bpf_ntohs(udph.source);
            fallback_key.dport  = bpf_ntohs(udph.dest);
            fallback_key.proto  = IPPROTO_UDP;
            fallback_key.family = AF_INET;
            estate = egress_flow_map.lookup(&fallback_key);
            if (!estate) {
                fallback_key.saddr = 0;
                estate = egress_flow_map.lookup(&fallback_key);
                if (!estate)
                    fallback_key.saddr = iph.saddr;
            }
        } else {
            struct sock *sk_arg = (struct sock *)PT_REGS_PARM2(ctx);
            if (!sk_arg)
                return 0;
            populate_sock_flow_key(sk_arg, &fallback_key, sk_proto, 1);
            u32 slen = 0;
            if (skb_arg)
                bpf_probe_read_kernel(&slen, sizeof(slen), &skb_arg->len);
            if (sk_proto == IPPROTO_TCP && head) {
                struct tcphdr tcph = {};
                bpf_probe_read_kernel(&tcph, sizeof(tcph), head + net_off + ihl_bytes);
                u32 l4_hdr = (u32)(tcph.doff & 0x0f) * 4U;
                if (l4_hdr < 20U || (slen != 0U && slen <= (u32)ihl_bytes + l4_hdr))
                    return 0;
            }
            estate = egress_flow_map.lookup(&fallback_key);
            if (estate && slen > 0)
                estate->pkt_len = (slen > 0xFFFFU) ? 0xFFFFU : (u16)slen;
        }
        u16 target_port = get_target_port();
        if (target_port != 0 && fallback_key.sport != target_port)
            return 0;
        if (!estate)
            return 0;
        ekey = &fallback_key;
        skb_egress_map.update(&skb_ptr, ekey);
    }

    if (!estate)
        return 0;

    u64 now = bpf_ktime_get_ns();
    u64 dur_ns = kray_safe_delta_ns(now, estate->tcp_tx_ts);
    estate->ip_out_ts = now;

    u64 encoded_ip = ((u64)ttl_val << 24) | ((u64)ihl_bytes << 16) | (u64)estate->pkt_len;
    u8 out_flags = (ekey->proto == IPPROTO_TCP) ? (FLAG_TCP_PSH | FLAG_TCP_ACK) : FLAG_NONE;
    record_meta_maps(estate->req_id, ekey->saddr, ekey->daddr, ekey->sport, ekey->dport, AF_INET, ekey->proto);
    emit_kray_event(
        estate->req_id, encoded_ip, now, dur_ns,
        estate->pid, estate->tid, 0,
        ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
        LAYER_EGRESS_NIC, 0, OSI_L3_IP, out_flags);
    emit_kray_pkt_sample_skb(
        estate->req_id, now, ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
        KRAY_PKT_DIR_EGRESS, AF_INET, ekey->proto, skb_arg, false);
    return 0;
}

SEC("kprobe/ip6_output")
int kprobe__ip6_output(struct pt_regs *ctx, struct net *net, struct sock *sk, struct sk_buff *skb)
{
    u64 skb_ptr = (u64)PT_REGS_PARM3(ctx);
    struct sk_buff *skb_arg = (struct sk_buff *)PT_REGS_PARM3(ctx);
    u8 ttl_val = 64;
    u8 ip6_proto = 0;
    struct ipv6hdr ip6h = {};
    unsigned char *head = NULL;
    u16 net_off = 0;
    if (skb_arg) {
        bpf_probe_read_kernel(&head, sizeof(head), &skb_arg->head);
        bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb_arg->network_header);
        if (head) {
            bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);
            if ((ip6h.version & 0x0f) == 6) {
                ip6_proto = ip6h.nexthdr;
                if (ip6h.hop_limit != 0)
                    ttl_val = ip6h.hop_limit;
            }
        }
    }

    struct flow_key_t fallback_key = {};
    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    struct flow_state_t *estate = ekey ? egress_flow_map.lookup(ekey) : NULL;
    if (!ekey) {
        u8 sk_proto = ip6_proto ? ip6_proto : IPPROTO_TCP;
        if (sk_proto == IPPROTO_UDP && head) {
            struct udphdr udph = {};
            bpf_probe_read_kernel(&udph, sizeof(udph), head + net_off + sizeof(struct ipv6hdr));
            struct kray_ipv6_addr_t v6_tmp = {};
            __builtin_memcpy(v6_tmp.addr, ip6h.saddr.in6_u.u6_addr8, 16);
            u32 s6_fold = fold_ipv6_addr32(v6_tmp.addr);
            if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                ipv6_addr_map.update(&s6_fold, &v6_tmp);
            __builtin_memcpy(v6_tmp.addr, ip6h.daddr.in6_u.u6_addr8, 16);
            u32 d6_fold = fold_ipv6_addr32(v6_tmp.addr);
            if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
                ipv6_addr_map.update(&d6_fold, &v6_tmp);
            fallback_key.saddr  = s6_fold;
            fallback_key.daddr  = d6_fold;
            fallback_key.sport  = bpf_ntohs(udph.source);
            fallback_key.dport  = bpf_ntohs(udph.dest);
            fallback_key.proto  = IPPROTO_UDP;
            fallback_key.family = AF_INET6;
            estate = egress_flow_map.lookup(&fallback_key);
            if (!estate) {
                fallback_key.saddr = 0;
                estate = egress_flow_map.lookup(&fallback_key);
                if (!estate)
                    fallback_key.saddr = s6_fold;
            }
        } else {
            struct sock *sk_arg = (struct sock *)PT_REGS_PARM2(ctx);
            if (!sk_arg)
                return 0;
            populate_sock_flow_key(sk_arg, &fallback_key, sk_proto, 1);
            u32 slen = 0;
            if (skb_arg)
                bpf_probe_read_kernel(&slen, sizeof(slen), &skb_arg->len);
            if (sk_proto == IPPROTO_TCP && head) {
                struct tcphdr tcph = {};
                bpf_probe_read_kernel(&tcph, sizeof(tcph), head + net_off + sizeof(struct ipv6hdr));
                u32 l4_hdr = (u32)(tcph.doff & 0x0f) * 4U;
                if (l4_hdr < 20U || (slen != 0U && slen <= (u32)sizeof(struct ipv6hdr) + l4_hdr))
                    return 0;
            }
            estate = egress_flow_map.lookup(&fallback_key);
            if (estate && slen > 0)
                estate->pkt_len = (slen > 0xFFFFU) ? 0xFFFFU : (u16)slen;
        }
        u16 target_port = get_target_port();
        if (target_port != 0 && fallback_key.sport != target_port)
            return 0;
        if (!estate)
            return 0;
        ekey = &fallback_key;
        skb_egress_map.update(&skb_ptr, ekey);
    }

    if (!estate)
        return 0;

    u64 now = bpf_ktime_get_ns();
    u64 dur_ns = kray_safe_delta_ns(now, estate->tcp_tx_ts);
    estate->ip_out_ts = now;

    u64 encoded_ip = ((u64)ttl_val << 24) | (40ULL << 16) | (u64)estate->pkt_len;
    u8 out_flags = (ekey->proto == IPPROTO_TCP) ? (FLAG_TCP_PSH | FLAG_TCP_ACK) : FLAG_NONE;
    record_meta_maps(estate->req_id, ekey->saddr, ekey->daddr, ekey->sport, ekey->dport, AF_INET6, ekey->proto);
    emit_kray_event(
        estate->req_id, encoded_ip, now, dur_ns,
        estate->pid, estate->tid, 0,
        ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
        LAYER_EGRESS_NIC, 0, OSI_L3_IP, out_flags);
    emit_kray_pkt_sample_skb(
        estate->req_id, now, ekey->saddr, ekey->daddr, ekey->sport, ekey->dport,
        KRAY_PKT_DIR_EGRESS, AF_INET6, ekey->proto, skb_arg, false);
    return 0;
}

SEC("kprobe/icmp_rcv")
int kprobe__icmp_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
    if (is_capture_paused())
        return 0;
    u16 target_port = get_target_port();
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

    struct iphdr iph = {};
    struct icmphdr icmph = {};
    bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
    bpf_probe_read_kernel(&icmph, sizeof(icmph), head + trans_off);

    u16 sport = ((u16)icmph.type << 8) | (u16)icmph.code;
    u16 dport = bpf_ntohs(icmph.un.echo.id);
    if (target_port != 0 && dport != target_port)
        return 0;
    u64 now   = bpf_ktime_get_ns();
    u64 req_id = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)sport << 4) ^ (u64)dport;
    u16 ihl_bytes = (iph.ihl & 0x0f) * 4;
    u16 tot_len   = bpf_ntohs(iph.tot_len);
    u64 encoded_ip = ((u64)iph.ttl << 24) | ((u64)ihl_bytes << 16) | (u64)tot_len;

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

    u64 now = bpf_ktime_get_ns();
    u64 req_id = ((now & 0xFFFFFFFFULL) << 16) ^ (u64)(ar_sip & 0xffff);
    record_meta_maps(req_id, ar_sip, ar_tip, 0, 0, AF_INET, 0xFE);
    emit_kray_event(
        req_id, 28ULL, now, 0ULL,
        0, 0, 0,
        ar_sip, ar_tip, 0, 0,
        LAYER_INGRESS_NIC, 0, OSI_L2_DATALINK, FLAG_NONE);
    emit_kray_pkt_sample_skb(
        req_id, now, ar_sip, ar_tip, 0, 0,
        KRAY_PKT_DIR_INGRESS, AF_INET, 0xFE, skb, true);
    return 0;
}
