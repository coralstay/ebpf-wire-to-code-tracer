/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_pkt_sample.h — Opt-In 200B Wire & Payload Packet Preview Helpers
 * ==============================================================================
 * Modern C17 kernel helper header (forward-declared top-down layout).
 * Emits 200-byte struct kray_pkt_sample_t records onto the dedicated pkt_events
 * BPF_MAP_TYPE_RINGBUF ONLY when filter_flags carries KRAY_FILTER_CAPTURE_PACKETS
 * (-P / --packets), keeping the primary 64-byte events ringbuf strictly isolated.
 * ==============================================================================
 */
#ifndef PROGS_KRAY_PKT_SAMPLE_H
#define PROGS_KRAY_PKT_SAMPLE_H

#ifndef KRAY_USER_DAEMON

/* Forward declarations (top-down stepdown order) */
static __always_inline void emit_kray_pkt_sample_xdp(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 family, u8 proto, void *data, void *data_end, u16 orig_len);
static __always_inline void emit_kray_pkt_sample_skb(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 family, u8 proto, struct sk_buff *skb, bool prefer_eth);
static __always_inline void emit_kray_pkt_sample_kernel(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 encap, u8 family, u8 proto, const void *src_ptr, u32 orig_len);
static __always_inline void emit_kray_pkt_sample_user(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 family, u8 proto, const void *user_ptr, u32 orig_len);
static __always_inline void emit_msghdr_user_sample_if_enabled(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 dir, u8 family, u8 proto, struct msghdr *msg, size_t len);
static __always_inline u64 extract_msghdr_user_ptr(struct msghdr *msg, u32 *out_len);
static __always_inline void fill_pkt_sample_hdr(
    struct kray_pkt_sample_t *pkt,
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 direction, u8 encap, u8 family, u8 proto, u16 orig_len, u16 cap_len);

static __always_inline void emit_kray_pkt_sample_xdp(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 family, u8 proto, void *data, void *data_end, u16 orig_len)
{
    if (!is_packet_capture_enabled() || orig_len == 0)
        return;
    struct kray_pkt_sample_t *pkt = pkt_events.ringbuf_reserve(sizeof(*pkt));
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
            const u32 pos = cap + rem;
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
    pkt_events.ringbuf_submit(pkt, 0);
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

    struct kray_pkt_sample_t *pkt = pkt_events.ringbuf_reserve(sizeof(*pkt));
    if (!pkt)
        return;
    const u16 orig16 = (orig_len > 0xFFFFU) ? 0xFFFFU : (u16)orig_len;
    fill_pkt_sample_hdr(
        pkt, req_id, now, saddr, daddr, sport, dport,
        direction, encap, family, proto, orig16, (u16)copy_len);
    if (bpf_probe_read_kernel(pkt->data, copy_len, src_ptr) != 0)
        pkt->cap_len = 0;
    pkt_events.ringbuf_submit(pkt, 0);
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

    struct kray_pkt_sample_t *pkt = pkt_events.ringbuf_reserve(sizeof(*pkt));
    if (!pkt)
        return;
    const u16 orig16 = (orig_len > 0xFFFFU) ? 0xFFFFU : (u16)orig_len;
    fill_pkt_sample_hdr(
        pkt, req_id, now, saddr, daddr, sport, dport,
        direction, KRAY_PKT_ENCAP_RAW_L7, family, proto, orig16, (u16)copy_len);
    if (bpf_probe_read_user(pkt->data, copy_len, user_ptr) != 0)
        pkt->cap_len = 0;
    pkt_events.ringbuf_submit(pkt, 0);
}

static __always_inline void emit_msghdr_user_sample_if_enabled(
    u64 req_id, u64 now, u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 dir, u8 family, u8 proto, struct msghdr *msg, size_t len)
{
    if (!is_packet_capture_enabled() || len == 0)
        return;
    u32 ulen = 0;
    const u64 uptr = extract_msghdr_user_ptr(msg, &ulen);
    const u32 cap_src = (len < (size_t)ulen || ulen == 0) ? (u32)len : ulen;
    if (uptr != 0ULL && cap_src > 0) {
        emit_kray_pkt_sample_user(
            req_id, now, saddr, daddr, sport, dport,
            dir, family, proto, (const void *)uptr, cap_src);
    }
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
            struct iovec iov = {0};
            bpf_probe_read_kernel(&iov, sizeof(iov), iovp);
            if (iov.iov_base && iov.iov_len > iov_off) {
                const size_t rem = iov.iov_len - iov_off;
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

#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_PKT_SAMPLE_H */
