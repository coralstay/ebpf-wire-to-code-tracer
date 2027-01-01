/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_sock_handoff.h — Config Filters, Socket Tuples & Lock-Free Handoff
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Provides runtime filter helpers, TCP flag decoding, IPv4/IPv6 socket 4-tuple
 * normalization, socket-to-request correlation, and the 64-slot lock-free FIFO
 * handoff ring shared between acceptor and worker threads.
 * ==============================================================================
 */
#ifndef PROGS_KRAY_SOCK_HANDOFF_H
#define PROGS_KRAY_SOCK_HANDOFF_H

#ifndef KRAY_USER_DAEMON

/* Forward declarations (top-down stepdown order) */
static __always_inline bool is_event_captured_and_allowed(u8 layer_type, u8 call_depth);
static __always_inline bool is_event_allowed_by_filter_flags(u8 layer_type, u8 call_depth);
static __always_inline u16 get_target_port(void);
static __always_inline u32 get_target_pid(void);
static __always_inline u8 extract_tcp_flags(const struct tcphdr *tcph);
static __always_inline void record_meta_maps(
    u64 req_id, u32 saddr, u32 daddr, u16 sport, u16 dport, u8 family, u8 proto);
static __always_inline void kray_record_ipv6_pair(
    const void *saddr_raw, const void *daddr_raw, u32 *out_saddr, u32 *out_daddr);
static __always_inline void populate_sock_flow_key(
    struct sock *sk, struct flow_key_t *key, u8 proto, int is_egress);
static __always_inline void record_sock_req(
    struct sock *sk, u64 req_id, u64 now, u32 tgid, u32 tid,
    u32 ptid, u32 otid, u8 proto, u8 family);
static __always_inline void publish_handoff_slot_ex(
    u32 tgid, u64 req_id, u64 now, u64 req_start_ts, u32 waker_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport, u8 cpu_id,
    u8 flow_proto, u8 flow_family);
static __always_inline bool claim_handoff_slot(
    u32 tgid, u32 tid, u64 now, bool allow_same_waker, struct handoff_slot_t *out);
static __always_inline void publish_handoff_slot(
    u32 tgid, u64 req_id, u64 now, u32 waker_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport, u8 cpu_id);
static __always_inline void retire_handoff_slot(u32 tgid, u64 req_id);

static __always_inline bool is_event_captured_and_allowed(u8 layer_type, u8 call_depth)
{
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (!cfg || cfg->config_epoch == 0)
        return true;
    if (cfg->capture_enabled == 0)
        return false;
    const u8 layer_mask = (u8)((cfg->filter_flags >> 4) & 0x0FU);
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

static __always_inline bool is_event_allowed_by_filter_flags(u8 layer_type, u8 call_depth)
{
    return is_event_captured_and_allowed(layer_type, call_depth);
}

static __always_inline u16 get_target_port(void)
{
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (cfg && cfg->config_epoch > 0)
        return cfg->target_port;
    return (u16)__TARGET_PORT__;
}

static __always_inline u32 get_target_pid(void)
{
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (cfg && cfg->target_pid != 0)
        return cfg->target_pid;
    return (u32)__TARGET_PID__;
}

static __always_inline u8 extract_tcp_flags(const struct tcphdr *tcph)
{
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
    /* Fast path: userspace resolve_flow_meta() defaults absent entries with non-zero ports to
     * AF_INET + IPPROTO_TCP, eliminating 16 redundant LRU hash updates per IPv4/TCP request. */
    if (family == AF_INET && proto == IPPROTO_TCP && (sport | dport) != 0)
        return;
    const struct kray_flow_meta_t meta = {
        .family = family,
        .proto  = proto,
        .pad    = 0,
    };
    if (req_id != 0)
        req_meta_map.update(&req_id, &meta);
    if ((saddr | daddr) != 0 || (sport | dport) != 0) {
        const struct kray_flow_tuple_t tuple = {
            .src_ip   = saddr,
            .dst_ip   = daddr,
            .src_port = sport,
            .dst_port = dport,
            .pad      = 0,
        };
        flow_meta_map.update(&tuple, &meta);
    }
}

static __always_inline void kray_record_ipv6_pair(
    const void *saddr_raw, const void *daddr_raw, u32 *out_saddr, u32 *out_daddr)
{
    struct kray_ipv6_addr_t v6_tmp = {0};
    __builtin_memcpy(v6_tmp.addr, saddr_raw, 16);
    const u32 s_fold = fold_ipv6_addr32(v6_tmp.addr);
    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
        ipv6_addr_map.update(&s_fold, &v6_tmp);
    __builtin_memcpy(v6_tmp.addr, daddr_raw, 16);
    const u32 d_fold = fold_ipv6_addr32(v6_tmp.addr);
    if ((v6_tmp.addr[0] | v6_tmp.addr[1] | v6_tmp.addr[2] | v6_tmp.addr[3]) != 0)
        ipv6_addr_map.update(&d_fold, &v6_tmp);
    *out_saddr = s_fold;
    *out_daddr = d_fold;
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

    const u16 rem_port = bpf_ntohs(rem_port_be);
    key->proto = proto;

    if (family == AF_INET6) {
        struct kray_ipv6_addr_t rem6 = {0};
        struct kray_ipv6_addr_t loc6 = {0};
        bpf_probe_read_kernel(rem6.addr, sizeof(rem6.addr), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(loc6.addr, sizeof(loc6.addr), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        const bool v6_non_zero = (rem6.addr[0] | rem6.addr[1] | rem6.addr[2] | rem6.addr[3]) != 0;
        const bool is_v4_mapped = (rem6.addr[0] == 0 && rem6.addr[1] == 0 && rem6.addr[2] == bpf_htonl(0x0000ffff));
        if (rem_ip4 == 0 || rem_ip4 == bpf_htonl(0x7f000006) || (v6_non_zero && !is_v4_mapped)) {
            u32 rem_hash = 0, loc_hash = 0;
            kray_record_ipv6_pair(rem6.addr, loc6.addr, &rem_hash, &loc_hash);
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
    const u64 sk_key = (u64)sk;
    struct sock_req_state_t *prev = sock_req_map.lookup(&sk_key);
    if (prev) {
        /* Fast path: mutate existing socket state in-place to avoid LRU bucket lock on keep-alive. */
        const u8 preserved_counted =
            (prev->req_id == req_id || prev->origin_tid == otid) ? prev->inflight_counted : 0U;
        prev->req_id           = req_id;
        prev->ts               = now;
        prev->pid              = tgid;
        prev->tid              = tid;
        prev->parent_tid       = ptid;
        prev->origin_tid       = otid;
        prev->flow_proto       = proto;
        prev->flow_family      = family;
        prev->inflight_counted = preserved_counted;
        return;
    }
    const struct sock_req_state_t sreq = {
        .req_id           = req_id,
        .ts               = now,
        .pid              = tgid,
        .tid              = tid,
        .parent_tid       = ptid,
        .origin_tid       = otid,
        .flow_proto       = proto,
        .flow_family      = family,
        .inflight_counted = 0U,
    };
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
    const u32 cur_w = ring->write_idx;
    if (cur_w > 0) {
        const u32 prev_idx = (cur_w - 1U) & HANDOFF_RING_MASK;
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
    const u32 w_idx = __sync_fetch_and_add(&ring->write_idx, 1U);
    const u32 cur_r = ring->read_idx;
    if ((u32)(w_idx + 1U - cur_r) > HANDOFF_RING_SIZE) {
        const u32 desired_r = w_idx - (HANDOFF_RING_SIZE - 1U);
        (void)__sync_val_compare_and_swap(&ring->read_idx, cur_r, desired_r);
    }
    const u32 slot_idx = w_idx & HANDOFF_RING_MASK;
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
    const u32 w_snap = ring->write_idx;
    if ((s32)(w_snap - r_start) <= 0)
        return false;
    if ((u32)(w_snap - r_start) > HANDOFF_RING_SIZE)
        r_start = w_snap - HANDOFF_RING_SIZE;

    for (u32 step = 0; step < HANDOFF_RING_SIZE; step++) {
        const u32 w = ring->write_idx;
        const u32 cur = r_start + step;
        if ((s32)(w - cur) <= 0)
            break;
        const u32 idx = cur & HANDOFF_RING_MASK;
        struct handoff_slot_t *sl = &ring->slots[idx];
        const u64 wts = sl->wakeup_ts;
        if (sl->req_id == 0 || sl->claimed != 0 || now < wts || (now - wts) >= 2000000000ULL) {
            if (cur == ring->read_idx)
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1);
            continue;
        }
        if (!allow_same_waker && sl->waker_tid == tid)
            continue;
        if (__sync_fetch_and_add(&sl->claimed, 1) == 0) {
            *out = *sl;
            if (cur == ring->read_idx)
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1);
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
    u32 r_start = ring->read_idx;
    const u32 w_snap = ring->write_idx;
    if ((s32)(w_snap - r_start) <= 0)
        return;
    if ((u32)(w_snap - r_start) > HANDOFF_RING_SIZE)
        r_start = w_snap - HANDOFF_RING_SIZE;
    for (u32 step = 0; step < HANDOFF_RING_SIZE; step++) {
        const u32 cur = r_start + step;
        if ((s32)(w_snap - cur) <= 0)
            break;
        const u32 idx = cur & HANDOFF_RING_MASK;
        if (ring->slots[idx].req_id == req_id && ring->slots[idx].claimed == 0) {
            (void)__sync_fetch_and_add(&ring->slots[idx].claimed, 1);
            const u32 cur_r = ring->read_idx;
            if ((cur_r & HANDOFF_RING_MASK) == idx && (s32)(ring->write_idx - cur_r) > 0)
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur_r, cur_r + 1);
            break;
        }
    }
}

#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_SOCK_HANDOFF_H */
