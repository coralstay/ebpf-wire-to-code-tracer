/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/l2_flow_helpers.h — Layer 2 Ingress Flow State & ARP Telemetry Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Manages L2 ingress flow deduplication, TCP SYN epoch rollover, RST eviction,
 * UDP ingress flow creation, and ARP L2 telemetry emission.
 * ==============================================================================
 */
#ifndef PROGS_L2_FLOW_HELPERS_H
#define PROGS_L2_FLOW_HELPERS_H

#include "kray_common.h"

/* Forward declarations (top-down stepdown order) */
static __always_inline u64 record_l2_ingress_flow(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u16 pkt_len, u16 payload_len, u16 vlan_id, u8 tflags,
    bool allow_zero_payload_syn, u8 *out_is_ret_ptr);
static __always_inline void xdp_handle_arp(
    void *nh_ptr, void *data, void *data_end, u16 vlan_id, u16 pkt_len);
static __always_inline void emit_l2_ingress_event(
    u64 req_id, u64 encoded_ip, u64 now, u64 dur_ns,
    u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 family, u8 proto, u8 is_ret, u8 flags);
static __always_inline u64 encode_l2_ingress_ip(
    u16 payload_len, u32 rx_cpu, u16 vlan_id, u16 pkt_len);
static __always_inline int plan_l2_udp_ingress(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u64 now, u32 rx_cpu, u16 pkt_len);
static __always_inline int plan_l2_tcp_rst(
    struct flow_key_t *key, struct flow_state_t *scratch_state, u16 pkt_len, u8 tflags);
static __always_inline int try_plan_l2_tcp_dedup(
    struct flow_state_t *existing, struct flow_state_t *scratch_state,
    u64 now, u16 payload_len, u8 tflags);
static __always_inline int plan_l2_tcp_new(
    struct flow_key_t *key, struct flow_state_t *scratch_state,
    u64 now, u32 rx_cpu, u16 pkt_len, u16 payload_len, u8 tflags);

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
    const u64 now = bpf_ktime_get_ns();
    const u32 rx_cpu = bpf_get_smp_processor_id();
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
            const bool syn_rollover = existing && (existing->tcp_flags & FLAG_TCP_SYN) &&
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
    const u64 arp_now = bpf_ktime_get_ns();
    const u32 arp_cpu = bpf_get_smp_processor_id();
    const u64 arp_req_id = ((arp_now & 0xFFFFFFFFULL) << 16) ^ (u64)(arp_saddr & 0xffffU);
    const u64 arp_enc = encode_l2_ingress_ip(0, arp_cpu, vlan_id, pkt_len);
    emit_l2_ingress_event(
        arp_req_id, arp_enc, arp_now, 0ULL,
        arp_saddr, arp_daddr, 0, 0, AF_INET, PROTO_ARP_TAG, 0, FLAG_NONE);
    emit_kray_pkt_sample_xdp(
        arp_req_id, arp_now, arp_saddr, arp_daddr, 0, 0,
        AF_INET, PROTO_ARP_TAG, data, data_end, pkt_len);
}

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

static __always_inline u64 encode_l2_ingress_ip(
    u16 payload_len, u32 rx_cpu, u16 vlan_id, u16 pkt_len)
{
    return (((u64)payload_len & 0xFFFFULL) << 48) | ((u64)rx_cpu << 32) |
           (((u64)(vlan_id & 0x0FFFU)) << 16) | (u64)pkt_len;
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
    const u64 out_req_id = (payload_len > 0)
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

#endif /* PROGS_L2_FLOW_HELPERS_H */
