/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l4_tcp.bpf.c — Layer 4 TCP/UDP/AF_UNIX Transport & Forensics
 * ==============================================================================
 * Upstream References & RFC Standards:
 *   - BCC Libbpf Tools: ref/oss/oss_bcc/libbpf-tools/tcpconnect.bpf.c, ref/oss/oss_bcc/libbpf-tools/tcpstates.bpf.c
 *   - Kernel TCP State Machine: ref/local/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/
 *   - RFC 793 (Transmission Control Protocol), RFC 768 (User Datagram Protocol)
 *   - Defensive Hardening: README.md
 *     * SYN Epoch Rollover (Dynamic Ephemeral Port Reuse)
 *     * RST Immediate Eviction (Lingering State Elimination)
 *     * kfree_skb Drop Reason Code Interception
 * ==============================================================================
 */

#include "kray_common.h"

static __always_inline void handle_tcp_rcv_rst(
    struct flow_key_t *key, u64 now, u16 tot_pkt_len, u8 ttl_or_hl, u8 ihl_bytes, u8 tflags)
{
    struct flow_state_t *rst_state = ingress_flow_map.lookup(key);
    if (!rst_state)
        return;
    u64 rst_req_id = rst_state->req_id;
    u64 rst_dur_ns = kray_safe_delta_ns(now, rst_state->ip_rcv_ts);
    ingress_flow_map.delete(key);
    u64 rst_encoded_ip = ((u64)ttl_or_hl << 24) | ((u64)ihl_bytes << 16) | (u64)tot_pkt_len;
    record_meta_maps(rst_req_id, key->saddr, key->daddr, key->sport, key->dport, key->family, IPPROTO_TCP);
    emit_kray_event(
        rst_req_id, rst_encoded_ip, now, rst_dur_ns, 0, 0, 0,
        key->saddr, key->daddr, key->sport, key->dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, tflags | FLAG_TCP_RST);
}

static __always_inline void handle_tcp_rcv_common(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u16 tot_pkt_len, u16 tcp_payload_len, u8 ttl_or_hl, u8 ihl_bytes,
    u8 tflags, bool is_rst)
{
    u64 now = bpf_ktime_get_ns();
    if (is_rst) {
        handle_tcp_rcv_rst(key, now, tot_pkt_len, ttl_or_hl, ihl_bytes, tflags);
        return;
    }

    struct flow_state_t *state = ingress_flow_map.lookup(key);
    bool syn_rollover = state && (state->tcp_flags & FLAG_TCP_SYN) &&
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

    u64 dur_ns = kray_safe_delta_ns(now, state->ip_rcv_ts);
    state->tcp_rcv_ts = now;
    state->tcp_flags  = tflags;
    u64 encoded_ip = (((u64)tcp_payload_len & 0xFFFFULL) << 48) | ((u64)ttl_or_hl << 24) |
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

SEC("kprobe/tcp_v4_rcv")
int kprobe__tcp_v4_rcv(struct pt_regs *ctx, struct sk_buff *skb)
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
            struct iphdr iph;
            struct tcphdr tcph;
        } hdr;
        struct flow_state_t scratch_state;
    } sc = {};
    bpf_probe_read_kernel(&sc.hdr.iph, sizeof(sc.hdr.iph), head + net_off);
    bpf_probe_read_kernel(&sc.hdr.tcph, sizeof(sc.hdr.tcph), head + trans_off);

    u16 sport = bpf_ntohs(sc.hdr.tcph.source);
    u16 dport = bpf_ntohs(sc.hdr.tcph.dest);
    u16 target_port = get_target_port();
    if (target_port == 0 || dport == target_port) {
        struct flow_key_t key = {
            .saddr = sc.hdr.iph.saddr, .daddr = sc.hdr.iph.daddr,
            .sport = sport, .dport = dport,
            .proto = IPPROTO_TCP, .family = AF_INET,
        };
        u8 ttl = sc.hdr.iph.ttl;
        u8 tflags = extract_tcp_flags(&sc.hdr.tcph);
        u16 tot_len = bpf_ntohs(sc.hdr.iph.tot_len);
        u16 ihl_len = (sc.hdr.iph.ihl & 0x0f) * 4;
        u16 doff_len = (sc.hdr.tcph.doff & 0x0f) * 4;
        u16 tcp_payload_len = (tot_len > (ihl_len + doff_len)) ? (tot_len - ihl_len - doff_len) : 0;
        bool is_rst = (sc.hdr.tcph.rst || (tflags & FLAG_TCP_RST));
        handle_tcp_rcv_common(&key, &sc.scratch_state, tot_len, tcp_payload_len, ttl, (u8)ihl_len, tflags, is_rst);
    }
    kprobe_exit_guard();
    return 0;
}

static __always_inline void record_l4_ipv6_pair(
    const void *saddr_raw, const void *daddr_raw, u32 *out_saddr, u32 *out_daddr)
{
    struct kray_ipv6_addr_t v6_tmp = {};
    __builtin_memcpy(v6_tmp.addr, saddr_raw, 16);
    u32 s_fold = fold_ipv6_addr32(v6_tmp.addr);
    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
        ipv6_addr_map.update(&s_fold, &v6_tmp);
    __builtin_memcpy(v6_tmp.addr, daddr_raw, 16);
    u32 d_fold = fold_ipv6_addr32(v6_tmp.addr);
    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
        ipv6_addr_map.update(&d_fold, &v6_tmp);
    *out_saddr = s_fold;
    *out_daddr = d_fold;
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
    } sc = {};
    bpf_probe_read_kernel(&sc.hdr.ip6h, sizeof(sc.hdr.ip6h), head + net_off);
    bpf_probe_read_kernel(&sc.hdr.tcph, sizeof(sc.hdr.tcph), head + trans_off);

    u16 sport = bpf_ntohs(sc.hdr.tcph.source);
    u16 dport = bpf_ntohs(sc.hdr.tcph.dest);
    u16 target_port = get_target_port();
    if (target_port == 0 || dport == target_port) {
        u8  hop_limit   = sc.hdr.ip6h.hop_limit;
        u16 payload_len = bpf_ntohs(sc.hdr.ip6h.payload_len);
        u16 doff_len    = (sc.hdr.tcph.doff & 0x0f) * 4;
        u8  tflags      = extract_tcp_flags(&sc.hdr.tcph);
        bool is_rst     = (sc.hdr.tcph.rst || (tflags & FLAG_TCP_RST));
        struct flow_key_t key = { .sport = sport, .dport = dport, .proto = IPPROTO_TCP, .family = AF_INET6 };
        record_l4_ipv6_pair(sc.hdr.ip6h.saddr.in6_u.u6_addr8, sc.hdr.ip6h.daddr.in6_u.u6_addr8, &key.saddr, &key.daddr);
        u16 tot_pkt_len = (payload_len > (u16)(0xFFFFU - 40U)) ? 0xFFFFU : (u16)(payload_len + 40U);
        u16 tcp_payload_len = (payload_len > doff_len) ? (payload_len - doff_len) : 0;
        handle_tcp_rcv_common(&key, &sc.init_state, tot_pkt_len, tcp_payload_len, hop_limit, 40, tflags, is_rst);
    }
    kprobe_exit_guard();
    return 0;
}

static __always_inline void inet_sock_update_role(u64 sk_role_key, int oldstate, int newstate)
{
    if (!sk_role_key)
        return;
    if (newstate == 2 || (oldstate == 2 && newstate == 1)) {
        u8 role_c = SOCK_ROLE_CLIENT;
        sock_role_map.update(&sk_role_key, &role_c);
    } else if (oldstate == 3 && newstate == 1) {
        u8 role_s = SOCK_ROLE_SERVER;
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
    *out_ihl = 20ULL;
    if (family != AF_INET6)
        return;
    struct kray_ipv6_addr_t s6 = {}, d6 = {};
    bpf_probe_read_kernel(s6.addr, sizeof(s6.addr), saddr_v6);
    bpf_probe_read_kernel(d6.addr, sizeof(d6.addr), daddr_v6);
    bool is_v4_mapped = (s6.addr[0] == 0 && s6.addr[1] == 0 && s6.addr[2] == bpf_htonl(0x0000ffff) &&
                         d6.addr[0] == 0 && d6.addr[1] == 0 && d6.addr[2] == bpf_htonl(0x0000ffff));
    if (is_v4_mapped) {
        *out_saddr = s6.addr[3];
        *out_daddr = d6.addr[3];
        return;
    }
    if ((s6.addr[0] | s6.addr[1] | s6.addr[2] | s6.addr[3] |
         d6.addr[0] | d6.addr[1] | d6.addr[2] | d6.addr[3]) != 0) {
        record_l4_ipv6_pair(s6.addr, d6.addr, out_saddr, out_daddr);
        *out_family = AF_INET6;
        *out_ihl = 40ULL;
    }
}

static __always_inline struct flow_state_t *inet_sock_lookup_and_cleanup(
    const struct flow_key_t *key, const struct flow_key_t *rev_key, u64 skp, int newstate)
{
    struct flow_state_t *state = ingress_flow_map.lookup((void *)key);
    if (!state) state = egress_flow_map.lookup((void *)key);
    if (!state) state = ingress_flow_map.lookup((void *)rev_key);
    if (!state) state = egress_flow_map.lookup((void *)rev_key);
    if ((newstate == 6 || newstate == 7 || newstate == 9) && skp)
        sock_req_map.delete(&skp);
    if (newstate == 7) {
        ingress_flow_map.delete((void *)key);
        egress_flow_map.delete((void *)key);
        ingress_flow_map.delete((void *)rev_key);
        egress_flow_map.delete((void *)rev_key);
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

TRACEPOINT_PROBE(sock, inet_sock_set_state)
{
    if (args->protocol != IPPROTO_TCP)
        return 0;
    int oldstate = args->oldstate;
    int newstate = args->newstate;
    inet_sock_update_role((u64)args->skaddr, oldstate, newstate);

    u16 sport = args->sport;
    u16 dport = args->dport;
    u16 target_port = get_target_port();
    if (is_capture_paused() || (target_port != 0 && sport != target_port && dport != target_port))
        return 0;

    u32 saddr = 0, daddr = 0;
    u8 out_family = AF_INET;
    u64 out_ihl = 20ULL;
    inet_sock_decode_addrs(
        args->family, args->saddr, args->daddr, args->saddr_v6, args->daddr_v6,
        &saddr, &daddr, &out_family, &out_ihl);

    struct flow_key_t key = { .saddr = saddr, .daddr = daddr, .sport = sport, .dport = dport, .proto = IPPROTO_TCP, .family = out_family };
    struct flow_key_t rev_key = { .saddr = daddr, .daddr = saddr, .sport = dport, .dport = sport, .proto = IPPROTO_TCP, .family = out_family };
    struct flow_state_t *state = inet_sock_lookup_and_cleanup(&key, &rev_key, (u64)args->skaddr, newstate);

    u64 encoded_ip = (((u64)(oldstate & 0xff)) << 40) | (((u64)(newstate & 0xff)) << 32) |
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
    u16 sport = args->sport;
    u16 dport = args->dport;
    u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port && sport != target_port)
        return 0;

    struct flow_key_t key = {};
    u16 family = args->family;
    key.proto  = IPPROTO_TCP;
    key.family = AF_INET;
    bpf_probe_read_kernel(&key.saddr, sizeof(u32), args->saddr);
    bpf_probe_read_kernel(&key.daddr, sizeof(u32), args->daddr);
    if (family == AF_INET6) {
        struct kray_ipv6_addr_t s6 = {};
        struct kray_ipv6_addr_t d6 = {};
        bpf_probe_read_kernel(s6.addr, sizeof(s6.addr), args->saddr_v6);
        bpf_probe_read_kernel(d6.addr, sizeof(d6.addr), args->daddr_v6);
        int is_v4_mapped = (s6.addr[0] == 0 && s6.addr[1] == 0 && s6.addr[2] == bpf_htonl(0x0000ffff) &&
                            d6.addr[0] == 0 && d6.addr[1] == 0 && d6.addr[2] == bpf_htonl(0x0000ffff));
        int v6_non_zero = (s6.addr[0] | s6.addr[1] | s6.addr[2] | s6.addr[3] |
                           d6.addr[0] | d6.addr[1] | d6.addr[2] | d6.addr[3]) != 0;
        if (is_v4_mapped) {
            key.saddr = s6.addr[3];
            key.daddr = d6.addr[3];
        } else if (v6_non_zero) {
            u32 s_hash = fold_ipv6_addr32(s6.addr);
            u32 d_hash = fold_ipv6_addr32(d6.addr);
            if ((s6.addr[0] | s6.addr[1] | s6.addr[2] | s6.addr[3]) != 0)
                ipv6_addr_map.update(&s_hash, &s6);
            if ((d6.addr[0] | d6.addr[1] | d6.addr[2] | d6.addr[3]) != 0)
                ipv6_addr_map.update(&d_hash, &d6);
            key.saddr  = s_hash;
            key.daddr  = d_hash;
            key.family = AF_INET6;
        }
    }
    key.sport  = sport;
    key.dport  = dport;

    struct flow_state_t *state = egress_flow_map.lookup(&key);
    if (!state)
        state = ingress_flow_map.lookup(&key);
    if (!state) {
        struct flow_key_t rev_key = key;
        rev_key.saddr = key.daddr;
        rev_key.daddr = key.saddr;
        rev_key.sport = key.dport;
        rev_key.dport = key.sport;
        state = ingress_flow_map.lookup(&rev_key);
        if (!state)
            state = egress_flow_map.lookup(&rev_key);
    }
    if (!state)
        return 0;

    state->retransmits++;
    u64 now = bpf_ktime_get_ns();
    record_meta_maps(state->req_id, key.saddr, key.daddr, sport, dport, key.family, IPPROTO_TCP);
    emit_kray_event(
        state->req_id, (u64)state->retransmits, now, 0,
        state->pid, state->tid, 0,
        key.saddr, key.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, state->tcp_flags | FLAG_TCP_RETRANSMIT);
    return 0;
}

static __always_inline bool kfree_skb_try_egress_map(u64 skb_ptr, u64 reason, u64 now)
{
    struct flow_key_t *ekey = skb_egress_map.lookup(&skb_ptr);
    if (!ekey)
        return false;
    struct flow_key_t saved_key = *ekey;
    skb_egress_map.delete(&skb_ptr);
    struct flow_state_t *estate = egress_flow_map.lookup(&saved_key);
    if (!estate)
        return false;
    record_meta_maps(estate->req_id, saved_key.saddr, saved_key.daddr, saved_key.sport, saved_key.dport, saved_key.family, saved_key.proto);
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
    struct flow_key_t sk_key = {};
    populate_sock_flow_key(rx_sk, &sk_key, IPPROTO_TCP, 0);
    struct flow_state_t *istate = ingress_flow_map.lookup(&sk_key);
    if (!istate) {
        populate_sock_flow_key(rx_sk, &sk_key, IPPROTO_UDP, 0);
        istate = ingress_flow_map.lookup(&sk_key);
    }
    if (!istate)
        return false;
    record_meta_maps(istate->req_id, sk_key.saddr, sk_key.daddr, sk_key.sport, sk_key.dport, sk_key.family, sk_key.proto);
    emit_kray_event(
        istate->req_id, reason, now, 0,
        istate->pid, istate->tid, 0,
        sk_key.saddr, sk_key.daddr, sk_key.sport, sk_key.dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_SKB_DROP);
    return true;
}

static __always_inline bool kfree_skb_parse_v4_key(
    unsigned char *head, u16 net_off, struct flow_key_t *ikey)
{
    struct iphdr iph = {};
    bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
    u16 ihl_bytes = (iph.ihl & 0x0f) * 4;
    if (ihl_bytes < sizeof(struct iphdr) ||
        (iph.protocol != IPPROTO_TCP && iph.protocol != IPPROTO_UDP))
        return false;
    u16 ports[2] = {};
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
    struct ipv6hdr ip6h = {};
    bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);
    u8 nexthdr = ip6h.nexthdr;
    u16 trans_off = net_off + (u16)sizeof(struct ipv6hdr);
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
            trans_off += 8;
        } else if (nexthdr == 51) {
            u8 ah_hdr[2] = {};
            bpf_probe_read_kernel(ah_hdr, sizeof(ah_hdr), head + trans_off);
            nexthdr = ah_hdr[0];
            trans_off += (u16)(ah_hdr[1] + 2) * 4;
        }
    }
    if (nexthdr != IPPROTO_TCP && nexthdr != IPPROTO_UDP)
        return false;
    record_l4_ipv6_pair(ip6h.saddr.in6_u.u6_addr8, ip6h.daddr.in6_u.u6_addr8, &ikey->saddr, &ikey->daddr);
    u16 ports[2] = {};
    bpf_probe_read_kernel(ports, sizeof(ports), head + trans_off);
    ikey->sport  = bpf_ntohs(ports[0]);
    ikey->dport  = bpf_ntohs(ports[1]);
    ikey->proto  = nexthdr;
    ikey->family = AF_INET6;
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
    u8 ip_ver = (ver_b >> 4) & 0x0f;

    struct flow_key_t ikey = {};
    bool parsed = (ip_ver == 4) ? kfree_skb_parse_v4_key(head, net_off, &ikey)
                  : (ip_ver == 6) ? kfree_skb_parse_v6_key(head, net_off, &ikey)
                                  : false;
    if (!parsed)
        return;

    u16 target_port = get_target_port();
    if (target_port != 0 && ikey.dport != target_port && ikey.sport != target_port)
        return;

    struct flow_state_t *fstate = ingress_flow_map.lookup(&ikey);
    if (!fstate)
        fstate = egress_flow_map.lookup(&ikey);
    if (!fstate && target_port == 0)
        return;
    u64 rid = fstate ? fstate->req_id : 0ULL;
    record_meta_maps(rid, ikey.saddr, ikey.daddr, ikey.sport, ikey.dport, ikey.family, ikey.proto);
    emit_kray_event(
        rid, reason, now, 0,
        fstate ? fstate->pid : 0, fstate ? fstate->tid : 0, 0,
        ikey.saddr, ikey.daddr, ikey.sport, ikey.dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_SKB_DROP);
}

#if defined(KRAY_BPF_CORE) && defined(__bpf__)
enum skb_drop_reason___kray {
    SKB_DROP_REASON_QUEUE_PURGE___kray = 97,
};
#endif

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
        /* Always release skb_egress_map before early exit so slab-reused sk_buffs never misattribute */
        skb_egress_map.delete(&skb_ptr);
        return 0;
    }

    u64 now = bpf_ktime_get_ns();
    u64 reason = (u64)raw_reason;

    /* Stage 1: Egress SKB pointer lookup */
    if (kfree_skb_try_egress_map(skb_ptr, reason, now))
        return 0;

    /* Stage 2: Receiving socket pointer rx_sk (CO-RE guarded for Linux 6.8 where rx_sk is absent) */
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

    /* Stage 3: Parse L3/L4 headers (IPv4 TCP/UDP & IPv6 TCP/UDP) from sk_buff */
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
    u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    u32 skb_len = 0;
    void *skb_head = NULL;
    bpf_probe_read_kernel(&skb_len, sizeof(skb_len), &skb->len);
    bpf_probe_read_kernel(&skb_head, sizeof(skb_head), &skb->head);
    if (skb_head != NULL && skb_len == 0)
        return 0;

    struct flow_key_t egress_key = {};
    populate_sock_flow_key(sk, &egress_key, IPPROTO_TCP, 1);

    u64 now = bpf_ktime_get_ns();
    struct flow_state_t *estate = egress_flow_map.lookup(&egress_key);
    if (!estate) {
        if (skb_len == 0)
            return 0;
        u64 skp = (u64)sk;
        struct sock_req_state_t *sreq = sock_req_map.lookup(&skp);
        if (!sreq || sreq->req_id == 0 || now < sreq->ts || (now - sreq->ts) >= 5000000000ULL)
            return 0;
        struct flow_state_t new_es = {};
        new_es.req_id      = sreq->req_id;
        new_es.pid         = sreq->pid;
        new_es.tid         = sreq->tid;
        new_es.sendmsg_ts  = sreq->ts;
        new_es.pkt_len     = (skb_len > 0xFFFFU) ? 0xFFFFU : (u16)skb_len;
        new_es.flow_proto  = IPPROTO_TCP;
        new_es.flow_family = egress_key.family;
        egress_flow_map.update(&egress_key, &new_es);
        estate = egress_flow_map.lookup(&egress_key);
        if (!estate)
            return 0;
    }

    if (skb_len > 0)
        estate->pkt_len = (skb_len > 0xFFFFU) ? 0xFFFFU : (u16)skb_len;
    u64 dur_ns = kray_safe_delta_ns(now, estate->sendmsg_ts);
    estate->tcp_tx_ts = now;

    /*
     * Note: __tcp_transmit_skb receives the uncloned write-queue skb and clones it
     * before calling ip_output(net, sk, skb). Do NOT insert the pre-clone skb_ptr
     * into skb_egress_map here; kprobe__ip_output inserts the post-clone skb_ptr
     * via PT_REGS_PARM2(ctx) (struct sock *sk) and net_dev_xmit deletes it!
     */
    u64 out_ihl = (egress_key.family == AF_INET6) ? 40ULL : 20ULL;
    u64 encoded_ip = (64ULL << 24) | (out_ihl << 16) | (u64)estate->pkt_len;
    record_meta_maps(estate->req_id, egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport, egress_key.family, IPPROTO_TCP);
    emit_kray_event(
        estate->req_id, encoded_ip, now, dur_ns,
        estate->pid, estate->tid, 0,
        egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport,
        LAYER_EGRESS_NIC, 0, OSI_L4_TCP, FLAG_TCP_PSH | FLAG_TCP_ACK);
    return 0;
}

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

    struct udphdr udph = {};
    bpf_probe_read_kernel(&udph, sizeof(udph), head + trans_off);

    u16 sport = bpf_ntohs(udph.source);
    u16 dport = bpf_ntohs(udph.dest);
    u16 target_port = get_target_port();
    if (target_port != 0 && dport != target_port)
        return 0;

    struct flow_key_t key = {};
    u8  ttl_val = 64;
    u16 ihl_bytes = 20;
    if (family == AF_INET6) {
        struct ipv6hdr ip6h = {};
        bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + net_off);
        struct kray_ipv6_addr_t v6_tmp = {};
        __builtin_memcpy(v6_tmp.addr, ip6h.saddr.in6_u.u6_addr8, 16);
        key.saddr = fold_ipv6_addr32(v6_tmp.addr);
        if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
            ipv6_addr_map.update(&key.saddr, &v6_tmp);
        __builtin_memcpy(v6_tmp.addr, ip6h.daddr.in6_u.u6_addr8, 16);
        key.daddr = fold_ipv6_addr32(v6_tmp.addr);
        if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
            ipv6_addr_map.update(&key.daddr, &v6_tmp);
        ttl_val   = ip6h.hop_limit;
        ihl_bytes = 40;
    } else {
        struct iphdr iph = {};
        bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off);
        key.saddr = iph.saddr;
        key.daddr = iph.daddr;
        ttl_val   = iph.ttl;
        ihl_bytes = (iph.ihl & 0x0f) * 4;
    }

    u64 now = bpf_ktime_get_ns();
    key.sport  = sport;
    key.dport  = dport;
    key.proto  = IPPROTO_UDP;
    key.family = family;

    struct flow_state_t *existing = ingress_flow_map.lookup(&key);
    u64 dur_ns = 0ULL;
    struct flow_state_t state = {};
    if (existing && existing->consumed == 0 && existing->req_id != 0) {
        state.req_id = existing->req_id;
        state.xdp_ts = existing->xdp_ts;
        state.ip_rcv_ts = existing->ip_rcv_ts;
        if (existing->ip_rcv_ts && now > existing->ip_rcv_ts)
            dur_ns = now - existing->ip_rcv_ts;
        else if (existing->xdp_ts && now > existing->xdp_ts)
            dur_ns = now - existing->xdp_ts;
    } else {
        state.req_id = ((now & 0xFFFFFFFFULL) << 16) ^ ((u64)sport << 4) ^ (u64)dport;
    }
    state.tcp_rcv_ts  = now;
    state.pkt_len     = bpf_ntohs(udph.len);
    state.flow_proto  = IPPROTO_UDP;
    state.flow_family = family;
    ingress_flow_map.update(&key, &state);

    struct flow_key_t port_key = {};
    port_key.daddr  = 0;
    port_key.dport  = dport;
    port_key.proto  = IPPROTO_UDP;
    port_key.family = family;
    ingress_flow_map.update(&port_key, &state);

    u64 encoded_ip = ((u64)ttl_val << 24) | ((u64)ihl_bytes << 16) | (u64)state.pkt_len;
    record_meta_maps(state.req_id, key.saddr, key.daddr, sport, dport, family, IPPROTO_UDP);
    emit_kray_event(
        state.req_id, encoded_ip, now, dur_ns,
        0, 0, 0,
        key.saddr, key.daddr, sport, dport,
        LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_NONE);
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

static __always_inline void udp_decode_msg_name_v6(
    void *msg_name, struct flow_key_t *egress_key)
{
    u16 sin6_port_be = 0;
    struct kray_ipv6_addr_t sin6_addr = {};
    bpf_probe_read_kernel(&sin6_port_be, sizeof(sin6_port_be), (void *)((u64)msg_name + 2));
    bpf_probe_read_kernel(sin6_addr.addr, sizeof(sin6_addr.addr), (void *)((u64)msg_name + 8));
    bool is_v4_mapped = (sin6_addr.addr[0] == 0 && sin6_addr.addr[1] == 0 &&
                         sin6_addr.addr[2] == bpf_htonl(0x0000ffff));
    if (is_v4_mapped) {
        egress_key->daddr  = sin6_addr.addr[3];
        egress_key->family = AF_INET;
    } else {
        u32 d_hash = fold_ipv6_addr32(sin6_addr.addr);
        if ((sin6_addr.addr[0] | sin6_addr.addr[1] | sin6_addr.addr[2] | sin6_addr.addr[3]) != 0)
            ipv6_addr_map.update(&d_hash, &sin6_addr);
        egress_key->daddr  = d_hash;
        egress_key->family = AF_INET6;
    }
    egress_key->dport = bpf_ntohs(sin6_port_be);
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

static __always_inline void emit_msghdr_user_sample_if_enabled(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 dir, u8 family, u8 proto, struct msghdr *msg, size_t len)
{
    if (!is_packet_capture_enabled() || len == 0)
        return;
    u32 ulen = 0;
    u64 uptr = extract_msghdr_user_ptr(msg, &ulen);
    u32 cap_src = (len < (size_t)ulen || ulen == 0) ? (u32)len : ulen;
    if (uptr != 0ULL && cap_src > 0) {
        emit_kray_pkt_sample_user(
            req_id, now, saddr, daddr, sport, dport,
            dir, family, proto, (const void *)uptr, cap_src);
    }
}

static __always_inline int handle_udp_sendmsg_common(struct sock *sk, struct msghdr *msg, size_t len)
{
    if (!sk || is_capture_paused())
        return 0;
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;

    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->req_id == 0 || tctx->in_target_sendmsg == 1)
        return 0;
    if (tctx->flow_proto != 0 && tctx->flow_proto != IPPROTO_UDP)
        return 0;

    tctx->in_target_sendmsg = 1;
    struct flow_key_t egress_key = {};
    populate_sock_flow_key(sk, &egress_key, IPPROTO_UDP, 1);
    udp_fill_dest_from_msghdr(msg, tctx, &egress_key);

    u64 now = bpf_ktime_get_ns();
    u64 dur_ns = kray_safe_delta_ns(now, tctx->last_stage_ts);
    tctx->last_stage_ts = now;
    tctx->send_enter_ts = now;
    tctx->saddr         = egress_key.saddr;
    tctx->daddr         = egress_key.daddr;
    tctx->sport         = egress_key.sport;
    tctx->dport         = egress_key.dport;
    tctx->flow_proto    = IPPROTO_UDP;
    tctx->flow_family   = egress_key.family;
    tctx->copied_bytes  = (u16)len;

    struct flow_state_t estate = {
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
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx && tctx->in_target_sendmsg == 1) {
        u64 completed_req_id = tctx->req_id;
        retire_handoff_slot(tgid, completed_req_id);
        struct flow_key_t ing_key = {};
        ing_key.saddr  = tctx->daddr;
        ing_key.daddr  = tctx->saddr;
        ing_key.sport  = tctx->dport;
        ing_key.dport  = tctx->sport;
        ing_key.proto  = IPPROTO_UDP;
        ing_key.family = tctx->flow_family ? tctx->flow_family : AF_INET;
        ingress_flow_map.delete(&ing_key);
        if (tctx->call_depth == 0)
            active_ctx_map.delete(&tid);
        else
            tctx->in_target_sendmsg = 2;
    }
    return 0;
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
    if (is_capture_paused())
        return 0;
    u16 target_port = get_target_port();
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u32 target_pid = get_target_pid();
    if (target_pid != 0) {
        if (tgid != target_pid)
            return 0;
    } else if (target_port != 0) {
        return 0;
    }
#ifdef KRAY_BPF_CORE
    sock = (struct socket *)PT_REGS_PARM1(ctx);
#endif
    if (!sock)
        return 0;
    struct sock *sk = NULL;
    bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
    if (!sk)
        return 0;

    struct unix_sock *usk = (struct unix_sock *)sk;
    struct sock *peer = NULL;
    bpf_probe_read_kernel(&peer, sizeof(peer), &usk->peer);

    struct flow_key_t key = {};
    key.saddr  = (u32)(u64)peer;
    key.daddr  = (u32)(u64)sk;
    key.proto  = PROTO_UNIX_TAG;
    key.family = AF_UNIX;

    struct flow_state_t *state = ingress_flow_map.lookup(&key);
    if (state) {
        u64 now  = bpf_ktime_get_ns();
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
        u64 unix_dur = (state->sendmsg_ts && now > state->sendmsg_ts) ? (now - state->sendmsg_ts) : 0ULL;
        emit_kray_event(
            state->req_id, (u64)state->pkt_len, now, unix_dur,
            tgid, tid, 0,
            key.saddr, key.daddr, 0, 0,
            LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, FLAG_NONE);
    }
    return 0;
}

static __always_inline bool unix_stream_allowed_for_tgid(u32 tgid)
{
    if (is_capture_paused())
        return false;
    u32 target_pid = get_target_pid();
    if (target_pid != 0)
        return tgid == target_pid;
    return get_target_port() == 0;
}

SEC("kprobe/unix_stream_sendmsg")
int kprobe__unix_stream_sendmsg(struct pt_regs *ctx, struct socket *sock, struct msghdr *msg, size_t len)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    if (!unix_stream_allowed_for_tgid(tgid))
        return 0;
#ifdef KRAY_BPF_CORE
    sock = (struct socket *)PT_REGS_PARM1(ctx);
    msg  = (struct msghdr *)PT_REGS_PARM2(ctx);
    len  = (size_t)PT_REGS_PARM3(ctx);
#endif
    if (!sock)
        return 0;
    struct sock *sk = NULL;
    bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
    if (!sk)
        return 0;

    struct sock *peer = NULL;
    bpf_probe_read_kernel(&peer, sizeof(peer), &((struct unix_sock *)sk)->peer);
    struct flow_key_t key = {
        .saddr = (u32)(u64)sk, .daddr = (u32)(u64)peer,
        .proto = PROTO_UNIX_TAG, .family = AF_UNIX,
    };

    u64 now = bpf_ktime_get_ns();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    bool is_server_reply = (tctx != NULL && tctx->req_id != 0 && tctx->flow_family == AF_UNIX);

    struct flow_state_t state = {
        .req_id = is_server_reply ? tctx->req_id : (((now & 0xFFFFFFFFULL) << 16) ^ (u64)key.saddr),
        .sendmsg_ts = now,
        .pkt_len = len ? (u16)len : 128,
        .flow_proto = PROTO_UNIX_TAG,
        .flow_family = AF_UNIX,
    };
    ingress_flow_map.update(&key, &state);
    record_meta_maps(state.req_id, key.saddr, key.daddr, 0, 0, AF_UNIX, PROTO_UNIX_TAG);

    if (is_server_reply) {
        u64 unix_out_dur = kray_safe_delta_ns(now, tctx->last_stage_ts);
        tctx->last_stage_ts = now;
        emit_kray_event(
            state.req_id, (u64)len, now, unix_out_dur,
            tgid, tid, tctx->parent_tid,
            key.saddr, key.daddr, 0, 0,
            LAYER_USER_EXIT, 0, OSI_L4_SOCKET, tctx->flags);
        active_ctx_map.delete(&tid);
    }
    emit_msghdr_user_sample_if_enabled(
        state.req_id, now, key.saddr, key.daddr, 0, 0,
        is_server_reply ? KRAY_PKT_DIR_EGRESS : KRAY_PKT_DIR_INGRESS,
        AF_UNIX, PROTO_UNIX_TAG, msg, len);
    return 0;
}
