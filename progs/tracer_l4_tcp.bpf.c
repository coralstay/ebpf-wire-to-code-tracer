/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l4_tcp.bpf.c — Layer 4 TCP/UDP/AF_UNIX Transport & Drop Hooks
 * ==============================================================================
 * Modern C17 top-down eBPF module (14 BPF hooks):
 *   TCP Ingress/State/Drops/Egress:
 *     tcp_v4_rcv, tcp_v6_rcv, inet_sock_set_state, tcp_retransmit_skb,
 *     kfree_skb, __tcp_transmit_skb
 *   UDP & AF_UNIX:
 *     udp_rcv, udpv6_rcv, udp_sendmsg/ret, udpv6_sendmsg/ret,
 *     unix_stream_recvmsg, unix_stream_sendmsg
 *
 * Supporting helpers live in:
 *   - progs/l4_tcp_helpers.h
 *   - progs/l4_drop_helpers.h
 *   - progs/l4_udp_unix_helpers.h
 * ==============================================================================
 */

#include "l4_tcp_helpers.h"
#include "l4_drop_helpers.h"
#include "l4_udp_unix_helpers.h"

SEC("kprobe/tcp_v4_rcv")
int kprobe__tcp_v4_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
    if (is_capture_paused())
        return 0;
    if (kprobe_enter_guard() < 0)
        return 0;
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    unsigned char *head = NULL;
    u16 net_off = 0, trans_off = 0;
    if (skb) {
        bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
        bpf_probe_read_kernel(&trans_off, sizeof(trans_off), &skb->transport_header);
    }
    if (!head) {
        kprobe_exit_guard();
        return 0;
    }

    union {
        struct {
            struct iphdr iph;
            struct tcphdr tcph;
        } hdr;
        struct flow_state_t scratch_state;
    } sc = {0};
    bpf_probe_read_kernel(&sc.hdr.tcph, sizeof(sc.hdr.tcph), head + trans_off);

    const u16 dport = bpf_ntohs(sc.hdr.tcph.dest);
    const u16 target_port = get_target_port();
    if (target_port == 0 || dport == target_port) {
        bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
        bpf_probe_read_kernel(&sc.hdr.iph, sizeof(sc.hdr.iph), head + net_off);
        const u16 sport = bpf_ntohs(sc.hdr.tcph.source);
        struct flow_key_t key = {
            .saddr = sc.hdr.iph.saddr, .daddr = sc.hdr.iph.daddr,
            .sport = sport, .dport = dport,
            .proto = IPPROTO_TCP, .family = AF_INET,
        };
        const u8 ttl = sc.hdr.iph.ttl;
        const u8 tflags = extract_tcp_flags(&sc.hdr.tcph);
        const u16 tot_len = bpf_ntohs(sc.hdr.iph.tot_len);
        const u16 ihl_len = (sc.hdr.iph.ihl & 0x0fU) * 4U;
        const u16 doff_len = (sc.hdr.tcph.doff & 0x0fU) * 4U;
        const u16 tcp_payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
        const bool is_rst = (sc.hdr.tcph.rst || (tflags & FLAG_TCP_RST));
        handle_tcp_rcv_common(&key, &sc.scratch_state, tot_len, tcp_payload_len, ttl, (u8)ihl_len, tflags, is_rst);
    }
    kprobe_exit_guard();
    return 0;
}

SEC("kprobe/tcp_v6_rcv")
int kprobe__tcp_v6_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
    if (kprobe_enter_guard() < 0)
        return 0;
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    unsigned char *head = NULL;
    u16 net_off = 0, trans_off = 0;
    if (skb) {
        bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
        bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
        bpf_probe_read_kernel(&trans_off, sizeof(trans_off), &skb->transport_header);
    }
    if (!head) {
        kprobe_exit_guard();
        return 0;
    }

    union {
        struct {
            struct ipv6hdr ip6h;
            struct tcphdr tcph;
        } hdr;
        struct flow_state_t init_state;
    } sc = {0};
    bpf_probe_read_kernel(&sc.hdr.ip6h, sizeof(sc.hdr.ip6h), head + net_off);
    bpf_probe_read_kernel(&sc.hdr.tcph, sizeof(sc.hdr.tcph), head + trans_off);

    const u16 sport = bpf_ntohs(sc.hdr.tcph.source);
    const u16 dport = bpf_ntohs(sc.hdr.tcph.dest);
    const u16 target_port = get_target_port();
    if (target_port == 0 || dport == target_port) {
        const u8 hop_limit    = sc.hdr.ip6h.hop_limit;
        const u16 payload_len = bpf_ntohs(sc.hdr.ip6h.payload_len);
        const u16 doff_len    = (sc.hdr.tcph.doff & 0x0fU) * 4U;
        const u8 tflags       = extract_tcp_flags(&sc.hdr.tcph);
        const bool is_rst     = (sc.hdr.tcph.rst || (tflags & FLAG_TCP_RST));
        struct flow_key_t key = { .sport = sport, .dport = dport, .proto = IPPROTO_TCP, .family = AF_INET6 };
        kray_record_ipv6_pair(
            sc.hdr.ip6h.saddr.in6_u.u6_addr8, sc.hdr.ip6h.daddr.in6_u.u6_addr8,
            &key.saddr, &key.daddr);
        const u16 tot_pkt_len = (payload_len > (u16)(0xFFFFU - 40U)) ? 0xFFFFU : (u16)(payload_len + 40U);
        const u16 tcp_payload_len = (payload_len > doff_len) ? (payload_len - doff_len) : 0;
        handle_tcp_rcv_common(&key, &sc.init_state, tot_pkt_len, tcp_payload_len, hop_limit, 40, tflags, is_rst);
    }
    kprobe_exit_guard();
    return 0;
}

TRACEPOINT_PROBE(sock, inet_sock_set_state)
{
    if (args->protocol != IPPROTO_TCP)
        return 0;
    const int oldstate = args->oldstate;
    const int newstate = args->newstate;
    inet_sock_update_role((u64)args->skaddr, oldstate, newstate);

    const u16 sport = args->sport;
    const u16 dport = args->dport;
    const u16 target_port = get_target_port();
    if (is_capture_paused() || (target_port != 0 && sport != target_port && dport != target_port))
        return 0;

    u32 saddr = 0, daddr = 0;
    u8 out_family = AF_INET;
    u64 out_ihl = 20ULL;
    inet_sock_decode_addrs(
        args->family, args->saddr, args->daddr, args->saddr_v6, args->daddr_v6,
        &saddr, &daddr, &out_family, &out_ihl);

    const struct flow_key_t key = {
        .saddr = saddr, .daddr = daddr, .sport = sport, .dport = dport,
        .proto = IPPROTO_TCP, .family = out_family,
    };
    const struct flow_key_t rev_key = {
        .saddr = daddr, .daddr = saddr, .sport = dport, .dport = sport,
        .proto = IPPROTO_TCP, .family = out_family,
    };
    struct flow_state_t *state = inet_sock_lookup_and_cleanup(&key, &rev_key, (u64)args->skaddr, newstate);

    const u64 encoded_ip = (((u64)(oldstate & 0xff)) << 40) | (((u64)(newstate & 0xff)) << 32) |
                           (64ULL << 24) | (out_ihl << 16);
    record_meta_maps(0ULL, saddr, daddr, sport, dport, out_family, IPPROTO_TCP);
    emit_kray_event(
        0ULL, encoded_ip, bpf_ktime_get_ns(), 0ULL,
        state ? state->pid : 0, state ? state->tid : 0, 0,
        saddr, daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, inet_sock_tcp_state_flags(newstate));
    return 0;
}

TRACEPOINT_PROBE(tcp, tcp_retransmit_skb)
{
    const u16 sport = args->sport;
    const u16 dport = args->dport;
    const u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port && sport != target_port)
        return 0;

    struct flow_key_t key = { .sport = sport, .dport = dport, .proto = IPPROTO_TCP, .family = AF_INET };
    inet_sock_decode_addrs(
        args->family, args->saddr, args->daddr, args->saddr_v6, args->daddr_v6,
        &key.saddr, &key.daddr, &key.family, NULL);

    struct flow_state_t *state = lookup_bidir_flow_state(&key);
    if (!state)
        return 0;

    state->retransmits++;
    const u64 now = bpf_ktime_get_ns();
    record_meta_maps(state->req_id, key.saddr, key.daddr, sport, dport, key.family, IPPROTO_TCP);
    emit_kray_event(
        state->req_id, (u64)state->retransmits, now, 0,
        state->pid, state->tid, 0,
        key.saddr, key.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, state->tcp_flags | FLAG_TCP_RETRANSMIT);
    return 0;
}

TRACEPOINT_PROBE(skb, kfree_skb)
{
    u64 skb_ptr = (u64)args->skbaddr;
    u32 raw_reason = 0U;
#if defined(KRAY_BPF_CORE) && defined(__bpf__)
    if (bpf_core_field_exists(((struct trace_event_raw_kfree_skb___reason *)args)->reason)) {
        raw_reason = BPF_CORE_READ((struct trace_event_raw_kfree_skb___reason *)args, reason);
    }
#else
    raw_reason = (u32)args->reason;
#endif
    if (is_benign_skb_drop_reason((int)raw_reason)) {
        skb_egress_map.delete(&skb_ptr);
        return 0;
    }

    const u64 now = bpf_ktime_get_ns();
    const u64 reason = (u64)raw_reason;
    if (kfree_skb_try_egress_map(skb_ptr, reason, now))
        return 0;

#if defined(KRAY_BPF_CORE) && defined(__bpf__)
    if (bpf_core_field_exists(((struct trace_event_raw_kfree_skb___kray *)args)->rx_sk)) {
        const void *rx_sk_ptr = BPF_CORE_READ((struct trace_event_raw_kfree_skb___kray *)args, rx_sk);
        if (kfree_skb_try_rx_sk((struct sock *)rx_sk_ptr, reason, now))
            return 0;
    }
#else
    if (kfree_skb_try_rx_sk((struct sock *)args->rx_sk, reason, now))
        return 0;
#endif

    kfree_skb_try_skb_headers((struct sk_buff *)args->skbaddr, reason, now);
    return 0;
}

SEC("kprobe/__tcp_transmit_skb")
int kprobe____tcp_transmit_skb(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb)
{
#ifdef KRAY_BPF_CORE
    sk  = (struct sock *)PT_REGS_PARM1(ctx);
    skb = (struct sk_buff *)PT_REGS_PARM2(ctx);
#endif
    if (!sk || !skb)
        return 0;

    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    const u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    u32 skb_len = 0;
    void *skb_head = NULL;
    bpf_probe_read_kernel(&skb_len, sizeof(skb_len), &skb->len);
    bpf_probe_read_kernel(&skb_head, sizeof(skb_head), &skb->head);
    if (skb_head != NULL && skb_len == 0)
        return 0;

    struct flow_key_t egress_key = {0};
    populate_sock_flow_key(sk, &egress_key, IPPROTO_TCP, 1);

    const u64 now = bpf_ktime_get_ns();
    struct flow_state_t *estate = tcp_transmit_get_or_init_egress(sk, &egress_key, skb_len, now);
    if (!estate)
        return 0;

    if (skb_len > 0)
        estate->pkt_len = (skb_len > 0xFFFFU) ? 0xFFFFU : (u16)skb_len;
    const u64 dur_ns = kray_safe_delta_ns(now, estate->sendmsg_ts);
    estate->tcp_tx_ts = now;

    /* __tcp_transmit_skb clones the write-queue skb before calling ip_output;
     * kprobe__ip_output records the post-clone skb_ptr in skb_egress_map. */
    const u64 out_ihl = (egress_key.family == AF_INET6) ? 40ULL : 20ULL;
    const u64 encoded_ip = (64ULL << 24) | (out_ihl << 16) | (u64)estate->pkt_len;
    record_meta_maps(
        estate->req_id, egress_key.saddr, egress_key.daddr,
        egress_key.sport, egress_key.dport, egress_key.family, IPPROTO_TCP);
    emit_kray_event(
        estate->req_id, encoded_ip, now, dur_ns,
        estate->pid, estate->tid, 0,
        egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport,
        LAYER_EGRESS_NIC, 0, OSI_L4_TCP, FLAG_TCP_PSH | FLAG_TCP_ACK);
    return 0;
}

SEC("kprobe/udp_rcv")
int kprobe__udp_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    return handle_udp_rcv_common(skb, AF_INET);
}

SEC("kprobe/udpv6_rcv")
int kprobe__udpv6_rcv(struct pt_regs *ctx, struct sk_buff *skb)
{
#ifdef KRAY_BPF_CORE
    skb = (struct sk_buff *)PT_REGS_PARM1(ctx);
#endif
    return handle_udp_rcv_common(skb, AF_INET6);
}

SEC("kprobe/udp_sendmsg")
int kprobe__udp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len)
{
#ifdef KRAY_BPF_CORE
    sk  = (struct sock *)PT_REGS_PARM1(ctx);
    msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    len = (size_t)PT_REGS_PARM3(ctx);
#endif
    return handle_udp_sendmsg_common(sk, msg, len);
}

SEC("kretprobe/udp_sendmsg")
int kretprobe__udp_sendmsg(struct pt_regs *ctx)
{
    (void)ctx;
    return handle_udp_sendmsg_return();
}

SEC("kprobe/udpv6_sendmsg")
int kprobe__udpv6_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len)
{
#ifdef KRAY_BPF_CORE
    sk  = (struct sock *)PT_REGS_PARM1(ctx);
    msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    len = (size_t)PT_REGS_PARM3(ctx);
#endif
    return handle_udp_sendmsg_common(sk, msg, len);
}

SEC("kretprobe/udpv6_sendmsg")
int kretprobe__udpv6_sendmsg(struct pt_regs *ctx)
{
    (void)ctx;
    return handle_udp_sendmsg_return();
}

SEC("kprobe/unix_stream_recvmsg")
int kprobe__unix_stream_recvmsg(struct pt_regs *ctx, struct socket *sock)
{
#ifdef KRAY_BPF_CORE
    sock = (struct socket *)PT_REGS_PARM1(ctx);
#endif
    return handle_unix_stream_recvmsg_common(sock);
}

SEC("kprobe/unix_stream_sendmsg")
int kprobe__unix_stream_sendmsg(struct pt_regs *ctx, struct socket *sock, struct msghdr *msg, size_t len)
{
#ifdef KRAY_BPF_CORE
    sock = (struct socket *)PT_REGS_PARM1(ctx);
    msg  = (struct msghdr *)PT_REGS_PARM2(ctx);
    len  = (size_t)PT_REGS_PARM3(ctx);
#endif
    return handle_unix_stream_sendmsg_common(sock, msg, len);
}
