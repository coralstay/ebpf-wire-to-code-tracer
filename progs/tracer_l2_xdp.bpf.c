/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l2_xdp.bpf.c — Layer 2 NIC DMA / XDP & Netif Telemetry Hooks
 * ==============================================================================
 * Modern C17 top-down eBPF module (4 BPF hooks):
 *   1. SEC("xdp")                     xdp_ingress_filter
 *   2. TRACEPOINT_PROBE(net, netif_receive_skb)
 *   3. TRACEPOINT_PROBE(net, net_dev_queue)
 *   4. TRACEPOINT_PROBE(net, net_dev_xmit)
 *
 * Supporting parsers and ingress flow state planners live in:
 *   - progs/l2_flow_helpers.h
 *   - progs/l2_parse_helpers.h
 * ==============================================================================
 */

#include "l2_parse_helpers.h"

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
            vlan_id = bpf_ntohs(vlan_hdr[0]) & 0x0FFFU;
            h_proto = bpf_ntohs(vlan_hdr[1]);
            nh_ptr += 4;
        }
    }

    const u16 pkt_len = (u16)((long)data_end - (long)data);
    if (h_proto == ETH_P_ARP_HOST) {
        xdp_handle_arp(nh_ptr, data, data_end, vlan_id, pkt_len);
        return XDP_PASS;
    }

    struct flow_key_t key = {0};
    struct flow_state_t state = {0};
    u16 payload_len = 0;
    u8 tflags = FLAG_NONE;
    bool parsed = false;
    if (h_proto == ETH_P_IPV6_HOST)
        parsed = xdp_parse_ipv6(nh_ptr, data_end, &key, &payload_len, &tflags);
    else if (h_proto == ETH_P_IP_HOST)
        parsed = xdp_parse_ipv4(nh_ptr, data_end, &key, &payload_len, &tflags);
    if (!parsed)
        return XDP_PASS;

    u8 xdp_is_ret = 1;
    const u64 xdp_req_id = record_l2_ingress_flow(
        &key, &state, pkt_len, payload_len, vlan_id, tflags, true, &xdp_is_ret);
    if (xdp_is_ret == 0 && (xdp_req_id != 0ULL || (tflags & FLAG_TCP_SYN))) {
        emit_kray_pkt_sample_xdp(
            xdp_req_id, bpf_ktime_get_ns(),
            key.saddr, key.daddr, key.sport, key.dport,
            key.family, key.proto, data, data_end, pkt_len);
    }
    return XDP_PASS;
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
    if ((vlan_tci & 0x0FFFU) != 0)
        vlan_id = vlan_tci & 0x0FFFU;

    unsigned char *nh_ptr = data;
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

    const u16 target_port = get_target_port();
    const u16 pkt_len = (u16)args->len;
    if (h_proto == ETH_P_ARP_HOST) {
        if (target_port == 0) {
            const u64 arp_enc = encode_l2_ingress_ip(0, bpf_get_smp_processor_id(), vlan_id, pkt_len);
            emit_l2_ingress_event(
                0ULL, arp_enc, bpf_ktime_get_ns(), 0ULL,
                0, 0, 0, 0, AF_INET, PROTO_ARP_TAG, 0, FLAG_NONE);
        }
        return 0;
    }

    union netif_hdr_scratch_u sc = {0};
    struct flow_key_t key = {0};
    u16 payload_len = 0;
    u8 tflags = FLAG_NONE;
    bool parsed = false;
    if (h_proto == ETH_P_IPV6_HOST)
        parsed = netif_parse_ipv6(nh_ptr, target_port, &sc, &key, &payload_len, &tflags);
    else if (h_proto == ETH_P_IP_HOST)
        parsed = netif_parse_ipv4(nh_ptr, target_port, &sc, &key, &payload_len, &tflags);
    if (!parsed)
        return 0;

    u8 netif_is_ret = 1;
    const u64 netif_req_id = record_l2_ingress_flow(
        &key, &sc.state, pkt_len, payload_len, vlan_id, tflags, false, &netif_is_ret);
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
        const u64 now = bpf_ktime_get_ns();
        estate->qdisc_enq_ts = now;
        if (estate->ip_out_ts && now > estate->ip_out_ts) {
            const u32 tx_cpu = bpf_get_smp_processor_id();
            const u64 encoded_ip = ((u64)tx_cpu << 32) | (u64)estate->pkt_len;
            const u8 out_flags = (ekey->proto == IPPROTO_TCP) ? (FLAG_TCP_PSH | FLAG_TCP_ACK) : FLAG_NONE;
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

    const u64 now = bpf_ktime_get_ns();
    const u64 qdisc_delay = (estate->qdisc_enq_ts && now > estate->qdisc_enq_ts)
                                ? (now - estate->qdisc_enq_ts)
                                : kray_safe_delta_ns(now, estate->ip_out_ts);
    const u32 tx_cpu = bpf_get_smp_processor_id();
    const u32 raw_len = args->len ? (u32)args->len : (u32)estate->pkt_len;
    const u16 xmit_len = (raw_len > 0xFFFFU) ? 0xFFFFU : (u16)raw_len;
    const u64 encoded_ip = ((u64)tx_cpu << 32) | (((u64)(args->rc & 0xffffU)) << 16) | (u64)xmit_len;
    const u8 out_flags = (ekey->proto == IPPROTO_TCP) ? (FLAG_TCP_PSH | FLAG_TCP_ACK) : FLAG_NONE;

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
