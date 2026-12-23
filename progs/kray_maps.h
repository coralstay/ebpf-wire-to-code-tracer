/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_maps.h — 24 BPF Maps, Socket/Flow Helpers & Lock-Free Handoff Ring
 * ==============================================================================
 * Kernel / KRAY_USER_SIM only (omitted when KRAY_USER_DAEMON is defined).
 * All helpers are marked static __always_inline for BPF verifier predictability
 * and <320B kernel stack safety.
 * ==============================================================================
 */
#ifndef PROGS_KRAY_MAPS_H
#define PROGS_KRAY_MAPS_H

#include "kray_abi.h"

#ifndef KRAY_USER_DAEMON
#ifndef KRAY_COMMON_MAPS_DECLARED
#define KRAY_COMMON_MAPS_DECLARED

BPF_ARRAY(runtime_config_map, struct kray_runtime_cfg_t, 1);
BPF_LRU_HASH(ingress_flow_map, struct flow_key_t, struct flow_state_t, 8192);
BPF_LRU_HASH(active_ctx_map, u32, struct tid_ctx_t, 8192);
BPF_PERCPU_ARRAY(zero_ctx_map, struct tid_ctx_t, 1);
BPF_LRU_HASH(pending_handoff_map, u32, struct handoff_ring_t, 1024);
BPF_PERCPU_ARRAY(zero_ring_map, struct handoff_ring_t, 1);
BPF_LRU_HASH(egress_flow_map, struct flow_key_t, struct flow_state_t, 8192);
BPF_LRU_HASH(skb_egress_map, u64, struct flow_key_t, 8192);
BPF_LRU_HASH(inflight_bio_map, struct bio_key_t, struct bio_state_t, 4096);
BPF_LRU_HASH(ipv6_addr_map, u32, struct kray_ipv6_addr_t, 4096);
BPF_LRU_HASH(req_meta_map, u64, struct kray_flow_meta_t, 8192);
BPF_LRU_HASH(flow_meta_map, struct kray_flow_tuple_t, struct kray_flow_meta_t, 8192);
BPF_LRU_HASH(sock_req_map, u64, struct sock_req_state_t, 8192);
BPF_LRU_HASH(sock_role_map, u64, u8, 8192);
BPF_RINGBUF_OUTPUT(events, 1 << 10); /* 4 MiB default (1024 * 4096 B); override via --ringbuf-mb */
BPF_ARRAY(drop_cnt_map, u64, 1);
BPF_ARRAY(uprobe_rate_limit_map, struct uprobe_rate_limiter_t, 1);
BPF_PERCPU_ARRAY(kprobe_recursion_guard, u32, 1);

#ifndef KRAY_ALWAYS_ON_MAPS_DECLARED
#define KRAY_ALWAYS_ON_MAPS_DECLARED
BPF_ARRAY(always_on_cfg_map, struct kray_always_on_cfg_t, 1);
BPF_PERCPU_ARRAY(always_on_stats_map, struct kray_always_on_stats_t, 1);
BPF_PERCPU_ARRAY(layer_hist_map, struct kray_layer_hist_t, KRAY_HIST_LAYERS);
BPF_LRU_HASH(req_exemplar_map, u64, struct kray_req_exemplar_t, 8192);
BPF_PERCPU_ARRAY(zero_exemplar_map, struct kray_req_exemplar_t, 1);
BPF_PERCPU_ARRAY(always_on_scratch_map, struct kray_always_on_scratch_t, 1);
#endif /* KRAY_ALWAYS_ON_MAPS_DECLARED */

static __always_inline int kprobe_enter_guard(void) {
    u32 zero = 0;
    u32 *val = kprobe_recursion_guard.lookup(&zero);
    if (!val) return 0;
    if (*val >= 4) return -1;
    (*val)++;
    return 0;
}

static __always_inline void kprobe_exit_guard(void) {
    u32 zero = 0;
    u32 *val = kprobe_recursion_guard.lookup(&zero);
    if (val && *val > 0) (*val)--;
}

static __always_inline u64 kray_safe_delta_ns(u64 now, u64 prev) {
    return (prev != 0ULL && now > prev) ? (now - prev) : 0ULL;
}

static __always_inline bool is_capture_paused(void) {
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    return (cfg != NULL && cfg->capture_enabled == 0 && cfg->config_epoch > 0);
}

static __always_inline bool is_packet_capture_enabled(void) {
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    return (cfg != NULL && cfg->config_epoch > 0 &&
            (cfg->filter_flags & KRAY_FILTER_CAPTURE_PACKETS) != 0);
}

static __always_inline void fill_pkt_sample_hdr(
    struct kray_pkt_sample_t *pkt,
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 encap, u8 family, u8 proto, u16 orig_len, u16 cap_len)
{
    pkt->magic     = KRAY_PKT_SAMPLE_MAGIC;
    pkt->orig_len  = orig_len;
    pkt->cap_len   = cap_len;
    pkt->req_id    = req_id;
    pkt->timestamp = now;
    pkt->src_ip    = saddr;
    pkt->dst_ip    = daddr;
    pkt->src_port  = sport;
    pkt->dst_port  = dport;
    pkt->direction = direction;
    pkt->encap     = encap;
    pkt->family    = family;
    pkt->proto     = proto;
}

static __always_inline void emit_kray_pkt_sample_xdp(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 family, u8 proto, void *data, void *data_end, u16 orig_len)
{
    if (!is_packet_capture_enabled() || orig_len == 0)
        return;
    struct kray_pkt_sample_t *pkt = events.ringbuf_reserve(sizeof(*pkt));
    if (!pkt)
        return;
    u32 cap = 0;
    for (u32 off = 0; off < KRAY_PKT_SAMPLE_MAX_BYTES; off += 8) {
        if ((u8 *)data + off + 8 <= (u8 *)data_end) {
            u64 word = 0;
            __builtin_memcpy(&word, (u8 *)data + off, 8);
            __builtin_memcpy(pkt->data + off, &word, 8);
            cap = off + 8;
        } else {
            break;
        }
    }
    if (cap < KRAY_PKT_SAMPLE_MAX_BYTES) {
        for (u32 rem = 0; rem < 7; rem++) {
            u32 pos = cap + rem;
            if (pos < KRAY_PKT_SAMPLE_MAX_BYTES && (u8 *)data + pos + 1 <= (u8 *)data_end) {
                pkt->data[pos] = *((u8 *)data + pos);
            } else {
                cap = pos;
                goto xdp_sample_done;
            }
        }
        cap += 7;
    }
xdp_sample_done:
    if (cap > orig_len)
        cap = orig_len;
    if (cap > KRAY_PKT_SAMPLE_MAX_BYTES)
        cap = KRAY_PKT_SAMPLE_MAX_BYTES;
    fill_pkt_sample_hdr(
        pkt, req_id, now, saddr, daddr, sport, dport,
        KRAY_PKT_DIR_INGRESS, KRAY_PKT_ENCAP_ETH, family, proto, orig_len, (u16)cap);
    events.ringbuf_submit(pkt, 0);
}

static __always_inline void emit_kray_pkt_sample_kernel(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 encap, u8 family, u8 proto, const void *src_ptr, u32 orig_len)
{
    if (!is_packet_capture_enabled() || !src_ptr || orig_len == 0)
        return;
    u32 copy_len = orig_len;
    if (copy_len > KRAY_PKT_SAMPLE_MAX_BYTES)
        copy_len = KRAY_PKT_SAMPLE_MAX_BYTES;
    asm volatile("" : "+r"(copy_len));
    copy_len &= 0xFFU;
    if (copy_len == 0 || copy_len > KRAY_PKT_SAMPLE_MAX_BYTES)
        copy_len = KRAY_PKT_SAMPLE_MAX_BYTES;
    struct kray_pkt_sample_t *pkt = events.ringbuf_reserve(sizeof(*pkt));
    if (!pkt)
        return;
    u16 orig16 = (orig_len > 0xFFFFU) ? 0xFFFFU : (u16)orig_len;
    fill_pkt_sample_hdr(
        pkt, req_id, now, saddr, daddr, sport, dport,
        direction, encap, family, proto, orig16, (u16)copy_len);
    if (bpf_probe_read_kernel(pkt->data, copy_len, src_ptr) != 0)
        pkt->cap_len = 0;
    events.ringbuf_submit(pkt, 0);
}

static __always_inline void emit_kray_pkt_sample_user(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 family, u8 proto, const void *user_ptr, u32 orig_len)
{
    if (!is_packet_capture_enabled() || !user_ptr || orig_len == 0)
        return;
    u32 copy_len = orig_len;
    if (copy_len > KRAY_PKT_SAMPLE_MAX_BYTES)
        copy_len = KRAY_PKT_SAMPLE_MAX_BYTES;
    asm volatile("" : "+r"(copy_len));
    copy_len &= 0xFFU;
    if (copy_len == 0 || copy_len > KRAY_PKT_SAMPLE_MAX_BYTES)
        copy_len = KRAY_PKT_SAMPLE_MAX_BYTES;
    struct kray_pkt_sample_t *pkt = events.ringbuf_reserve(sizeof(*pkt));
    if (!pkt)
        return;
    u16 orig16 = (orig_len > 0xFFFFU) ? 0xFFFFU : (u16)orig_len;
    fill_pkt_sample_hdr(
        pkt, req_id, now, saddr, daddr, sport, dport,
        direction, KRAY_PKT_ENCAP_RAW_L7, family, proto, orig16, (u16)copy_len);
    if (bpf_probe_read_user(pkt->data, copy_len, user_ptr) != 0)
        pkt->cap_len = 0;
    events.ringbuf_submit(pkt, 0);
}

static __always_inline u64 extract_msghdr_user_ptr(struct msghdr *msg, u32 *out_len)
{
    if (out_len)
        *out_len = 0;
    if (!msg)
        return 0ULL;
#if defined(KRAY_BPF_CORE) && defined(__bpf__)
    u8 itype = 0;
    size_t iov_off = 0;
    bpf_probe_read_kernel(&itype, sizeof(itype), &msg->msg_iter.iter_type);
    bpf_probe_read_kernel(&iov_off, sizeof(iov_off), &msg->msg_iter.iov_offset);
    if (itype == 6 /* ITER_UBUF */) {
        void *ubuf = NULL;
        size_t cnt = 0;
        bpf_probe_read_kernel(&ubuf, sizeof(ubuf), &msg->msg_iter.ubuf);
        bpf_probe_read_kernel(&cnt, sizeof(cnt), &msg->msg_iter.count);
        if (ubuf) {
            if (out_len)
                *out_len = (cnt > 0xFFFFU) ? 0xFFFFU : (u32)cnt;
            return (u64)ubuf + (u64)iov_off;
        }
        return 0ULL;
    }
    if (itype == 0 /* ITER_IOVEC */) {
        const struct iovec *iovp = NULL;
        bpf_probe_read_kernel(&iovp, sizeof(iovp), &msg->msg_iter.__iov);
        if (iovp) {
            struct iovec iov = {};
            bpf_probe_read_kernel(&iov, sizeof(iov), iovp);
            if (iov.iov_base && iov.iov_len > iov_off) {
                size_t rem = iov.iov_len - iov_off;
                if (out_len)
                    *out_len = (rem > 0xFFFFU) ? 0xFFFFU : (u32)rem;
                return (u64)iov.iov_base + (u64)iov_off;
            }
        }
    }
    return 0ULL;
#elif defined(KRAY_USER_SIM)
    if (msg->sim_iov_base && msg->sim_iov_len > 0) {
        if (out_len)
            *out_len = (u32)msg->sim_iov_len;
        return (u64)(uintptr_t)msg->sim_iov_base;
    }
    return 0ULL;
#else
    return 0ULL;
#endif
}

static __always_inline void emit_kray_pkt_sample_skb(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 family, u8 proto, struct sk_buff *skb, bool prefer_eth)
{
    if (!is_packet_capture_enabled() || !skb)
        return;
    unsigned char *head = NULL;
    unsigned char *data = NULL;
    u16 mac_off = 0xFFFFU;
    u16 net_off = 0xFFFFU;
    u32 skb_len = 0;
    u32 data_len = 0;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&data, sizeof(data), &skb->data);
    bpf_probe_read_kernel(&mac_off, sizeof(mac_off), &skb->mac_header);
    bpf_probe_read_kernel(&net_off, sizeof(net_off), &skb->network_header);
    bpf_probe_read_kernel(&skb_len, sizeof(skb_len), &skb->len);
    bpf_probe_read_kernel(&data_len, sizeof(data_len), &skb->data_len);
    if (!head || skb_len == 0)
        return;
    u32 headlen = (skb_len > data_len) ? (skb_len - data_len) : skb_len;
    const void *start_ptr = NULL;
    u8 encap = KRAY_PKT_ENCAP_IP;
    if (prefer_eth && mac_off != 0xFFFFU && net_off != 0xFFFFU && mac_off < net_off) {
        start_ptr = head + mac_off;
        encap = KRAY_PKT_ENCAP_ETH;
        headlen += (u32)(net_off - mac_off);
    } else if (net_off != 0xFFFFU) {
        start_ptr = head + net_off;
        encap = KRAY_PKT_ENCAP_IP;
    } else if (data) {
        start_ptr = data;
        encap = prefer_eth ? KRAY_PKT_ENCAP_ETH : KRAY_PKT_ENCAP_IP;
    }
    if (!start_ptr || headlen == 0)
        return;
    emit_kray_pkt_sample_kernel(
        req_id, now, saddr, daddr, sport, dport,
        direction, encap, family, proto, start_ptr, headlen);
}

static __always_inline bool is_event_allowed_by_filter_flags(u8 layer_type, u8 call_depth) {
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (!cfg || cfg->config_epoch == 0 || cfg->filter_flags == 0)
        return true;
    u8 layer_mask = (u8)((cfg->filter_flags >> 4) & 0x0FU);
    if (layer_mask == 0)
        return true;
    /* Layer mask bits: bit0=L2/L3, bit1=L4/Socket, bit2=L5/L6, bit3=L7 */
    if (layer_type == LAYER_USER_FUNC || call_depth == OSI_L7_APP)
        return (layer_mask & 0x08U) != 0;
    if (call_depth == OSI_L5_SYSCALL_MEM || call_depth == OSI_L6_PRE_COMPUTE)
        return (layer_mask & 0x04U) != 0;
    if (call_depth == OSI_L4_TCP || call_depth == OSI_L4_SOCKET)
        return (layer_mask & 0x02U) != 0;
    return (layer_mask & 0x01U) != 0;
}

static __always_inline u16 get_target_port(void) {
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (cfg && cfg->config_epoch > 0)
        return cfg->target_port;
    return (u16)__TARGET_PORT__;
}

static __always_inline u32 get_target_pid(void) {
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (cfg && cfg->target_pid != 0)
        return cfg->target_pid;
    return (u32)__TARGET_PID__;
}

static __always_inline u8 extract_tcp_flags(struct tcphdr *tcph) {
    u8 flags = 0;
    if (tcph->syn) flags |= FLAG_TCP_SYN;
    if (tcph->ack) flags |= FLAG_TCP_ACK;
    if (tcph->psh) flags |= FLAG_TCP_PSH;
    if (tcph->fin) flags |= FLAG_TCP_FIN;
    if (tcph->rst) flags |= FLAG_TCP_RST;
    return flags;
}

static __always_inline void record_meta_maps(
    u64 req_id, u32 saddr, u32 daddr, u16 sport, u16 dport, u8 family, u8 proto)
{
    struct kray_flow_meta_t meta = {
        .family = family,
        .proto  = proto,
        .pad    = 0,
    };
    if (req_id != 0)
        req_meta_map.update(&req_id, &meta);
    if ((saddr | daddr) != 0 || (sport | dport) != 0) {
        struct kray_flow_tuple_t t = {
            .src_ip   = saddr,
            .dst_ip   = daddr,
            .src_port = sport,
            .dst_port = dport,
            .pad      = 0,
        };
        flow_meta_map.update(&t, &meta);
    }
}

static __always_inline void populate_sock_flow_key(
    struct sock *sk, struct flow_key_t *key, u8 proto, int is_egress)
{
    u16 family = 0, local_port = 0, rem_port_be = 0;
    u32 rem_ip4 = 0, loc_ip4 = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&rem_port_be, sizeof(rem_port_be), &sk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&rem_ip4, sizeof(rem_ip4), &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&loc_ip4, sizeof(loc_ip4), &sk->__sk_common.skc_rcv_saddr);

    u16 rem_port = bpf_ntohs(rem_port_be);
    key->proto = proto;

    if (family == AF_INET6) {
        struct kray_ipv6_addr_t rem6 = {};
        struct kray_ipv6_addr_t loc6 = {};
        bpf_probe_read_kernel(rem6.addr, sizeof(rem6.addr), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(loc6.addr, sizeof(loc6.addr), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        int v6_non_zero = (rem6.addr[0] | rem6.addr[1] | rem6.addr[2] | rem6.addr[3]) != 0;
        int is_v4_mapped = (rem6.addr[0] == 0 && rem6.addr[1] == 0 && rem6.addr[2] == bpf_htonl(0x0000ffff));
        if (rem_ip4 == 0 || rem_ip4 == bpf_htonl(0x7f000006) || (v6_non_zero && !is_v4_mapped)) {
            u32 rem_hash = fold_ipv6_addr32(rem6.addr);
            u32 loc_hash = fold_ipv6_addr32(loc6.addr);
            if ((rem6.addr[0] | rem6.addr[1] | rem6.addr[2] | rem6.addr[3]) != 0)
                ipv6_addr_map.update(&rem_hash, &rem6);
            if ((loc6.addr[0] | loc6.addr[1] | loc6.addr[2] | loc6.addr[3]) != 0)
                ipv6_addr_map.update(&loc_hash, &loc6);
            key->saddr  = is_egress ? loc_hash : rem_hash;
            key->daddr  = is_egress ? rem_hash : loc_hash;
            key->family = AF_INET6;
        } else {
            key->saddr  = is_egress ? loc_ip4 : rem_ip4;
            key->daddr  = is_egress ? rem_ip4 : loc_ip4;
            key->family = AF_INET;
        }
    } else {
        key->saddr  = is_egress ? loc_ip4 : rem_ip4;
        key->daddr  = is_egress ? rem_ip4 : loc_ip4;
        key->family = AF_INET;
    }
    key->sport = is_egress ? local_port : rem_port;
    key->dport = is_egress ? rem_port : local_port;
}

static __always_inline void record_sock_req(
    struct sock *sk, u64 req_id, u64 now, u32 tgid, u32 tid,
    u32 ptid, u32 otid, u8 proto, u8 family)
{
    if (!sk || !req_id)
        return;
    u64 sk_key = (u64)sk;
    struct sock_req_state_t sreq = {};
    sreq.req_id      = req_id;
    sreq.ts          = now;
    sreq.pid         = tgid;
    sreq.tid         = tid;
    sreq.parent_tid  = ptid;
    sreq.origin_tid  = otid;
    sreq.flow_proto  = proto;
    sreq.flow_family = family;
    sock_req_map.update(&sk_key, &sreq);
}

static __always_inline void publish_handoff_slot_ex(
    u32 tgid, u64 req_id, u64 now, u64 req_start_ts, u32 waker_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport, u8 cpu_id,
    u8 flow_proto, u8 flow_family)
{
    struct handoff_ring_t *ring = pending_handoff_map.lookup(&tgid);
    if (!ring) {
        u32 zero_idx = 0;
        struct handoff_ring_t *zero_ring = zero_ring_map.lookup(&zero_idx);
        if (!zero_ring)
            return;
#ifdef KRAY_BPF_CORE
        (void)bpf_map_update_elem(&__bpf_map_pending_handoff_map, &tgid, zero_ring, BPF_NOEXIST);
#else
        pending_handoff_map.update(&tgid, zero_ring);
#endif
        ring = pending_handoff_map.lookup(&tgid);
        if (!ring)
            return;
    }
    u32 cur_w = ring->write_idx;
    if (cur_w > 0) {
        u32 prev_idx = (cur_w - 1U) & HANDOFF_RING_MASK;
        if (ring->slots[prev_idx].req_id == req_id) {
            if (__sync_val_compare_and_swap(&ring->slots[prev_idx].claimed, 0U, 1U) == 0U) {
                ring->slots[prev_idx].wakeup_ts    = now;
                ring->slots[prev_idx].req_start_ts = req_start_ts;
                ring->slots[prev_idx].waker_tid    = waker_tid;
                ring->slots[prev_idx].prev_cpu_id  = cpu_id;
                ring->slots[prev_idx].flow_proto   = flow_proto;
                ring->slots[prev_idx].flow_family  = flow_family;
                (void)__sync_val_compare_and_swap(&ring->slots[prev_idx].claimed, 1U, 0U);
            }
            return;
        }
    }
    u32 w_idx = __sync_fetch_and_add(&ring->write_idx, 1U);
    u32 cur_r = ring->read_idx;
    if ((u32)(w_idx + 1U - cur_r) > HANDOFF_RING_SIZE) {
        u32 desired_r = w_idx - (HANDOFF_RING_SIZE - 1U);
        (void)__sync_val_compare_and_swap(&ring->read_idx, cur_r, desired_r);
    }
    u32 slot_idx = w_idx & HANDOFF_RING_MASK;
    (void)__sync_lock_test_and_set(&ring->slots[slot_idx].claimed, 1U);
    ring->slots[slot_idx].req_id       = req_id;
    ring->slots[slot_idx].wakeup_ts    = now;
    ring->slots[slot_idx].req_start_ts = req_start_ts;
    ring->slots[slot_idx].waker_tid    = waker_tid;
    ring->slots[slot_idx].saddr        = saddr;
    ring->slots[slot_idx].daddr        = daddr;
    ring->slots[slot_idx].sport        = sport;
    ring->slots[slot_idx].dport        = dport;
    ring->slots[slot_idx].prev_cpu_id  = cpu_id;
    ring->slots[slot_idx].flow_proto   = flow_proto;
    ring->slots[slot_idx].flow_family  = flow_family;
    ring->slots[slot_idx].pad_slot[0]  = 0;
    /* Full atomic release barrier (ARM64 LSE / x86 LOCK CMPXCHG) before clearing claimed */
    (void)__sync_val_compare_and_swap(&ring->slots[slot_idx].claimed, 1U, 0U);
}

static __always_inline bool claim_handoff_slot(
    u32 tgid, u32 tid, u64 now, bool allow_same_waker, struct handoff_slot_t *out)
{
    struct handoff_ring_t *ring = pending_handoff_map.lookup(&tgid);
    if (!ring || !out)
        return false;
    u32 r_start = ring->read_idx;
    u32 w_snap  = ring->write_idx;
    if ((s32)(w_snap - r_start) <= 0)
        return false;
    if ((u32)(w_snap - r_start) > HANDOFF_RING_SIZE)
        r_start = w_snap - HANDOFF_RING_SIZE;

    for (u32 step = 0; step < HANDOFF_RING_SIZE; step++) {
        u32 w = ring->write_idx;
        u32 cur = r_start + step;
        if ((s32)(w - cur) <= 0)
            break;
        u32 idx = cur & HANDOFF_RING_MASK;
        struct handoff_slot_t *sl = &ring->slots[idx];
        u64 wts = sl->wakeup_ts;
        if (sl->req_id == 0 || sl->claimed != 0 || now < wts || (now - wts) >= 2000000000ULL) {
            if (cur == ring->read_idx) {
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1);
            }
            continue;
        }
        if (!allow_same_waker && sl->waker_tid == tid)
            continue;
        if (__sync_fetch_and_add(&sl->claimed, 1) == 0) {
            *out = *sl;
            if (cur == ring->read_idx) {
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1);
            }
            return true;
        }
    }
    return false;
}

static __always_inline void publish_handoff_slot(
    u32 tgid, u64 req_id, u64 now, u32 waker_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport, u8 cpu_id)
{
    publish_handoff_slot_ex(tgid, req_id, now, now, waker_tid,
                            saddr, daddr, sport, dport, cpu_id, 0, 0);
}

static __always_inline void retire_handoff_slot(u32 tgid, u64 req_id)
{
    if (!req_id)
        return;
    struct handoff_ring_t *ring = pending_handoff_map.lookup(&tgid);
    if (!ring)
        return;
    for (int i = 0; i < HANDOFF_RING_SIZE; i++) {
        if (ring->slots[i].req_id == req_id && ring->slots[i].claimed == 0) {
            (void)__sync_fetch_and_add(&ring->slots[i].claimed, 1);
            u32 cur_r = ring->read_idx;
            if ((cur_r & HANDOFF_RING_MASK) == (u32)i && (s32)(ring->write_idx - cur_r) > 0) {
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur_r, cur_r + 1);
            }
        }
    }
}

#endif /* KRAY_COMMON_MAPS_DECLARED */
#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_MAPS_H */
