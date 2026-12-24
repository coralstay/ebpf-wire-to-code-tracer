/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_fmt_labels.h — OSI Labels, Flow Metadata, IP & Color Helpers
 * ==============================================================================
 * Modern C17 module (forward-declared top-down layout):
 *   Stream-aware ANSI color helpers, OSI layer/title/protocol formatters, and
 *   BPF map-backed IPv4/IPv6/AF_UNIX metadata resolvers.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_FMT_LABELS_H
#define KRAY_DAEMON_FMT_LABELS_H

#include "daemon_types.h"

/* Forward declarations (top-down stepdown order) */
static void lookup_flow_meta_by_tuple(
    const struct kray_event_t *ev, uint8_t *family_out, uint8_t *proto_out);
static uint8_t infer_default_flow_family(const struct kray_event_t *ev);
static uint8_t infer_default_flow_proto(const struct kray_event_t *ev);

static bool kray_stream_use_color(int fd)
{
    const char *no_color = getenv("NO_COLOR");
    if (no_color && no_color[0] != '\0')
        return false;
    const char *term = getenv("TERM");
    if (term && strcmp(term, "dumb") == 0)
        return false;
    const char *force_color = getenv("FORCE_COLOR");
    if (force_color && force_color[0] != '\0')
        return true;
    return isatty(fd) != 0;
}

static const char *kray_layer_color_code(uint8_t layer_type, bool use_color)
{
    static const char *const layer_colors[] = {
        [0] = "\033[0m",
        [1] = "\033[36m", /* Cyan (L2) */
        [2] = "\033[34m", /* Blue (L3/L4) */
        [3] = "\033[33m", /* Yellow (L5/L6) */
        [4] = "\033[32m", /* Green (L7 Code) */
        [5] = "\033[35m", /* Magenta (L5 Exit) */
        [6] = "\033[31m", /* Red (L2-L4 Egress) */
    };
    if (!use_color)
        return "";
    if (layer_type < (sizeof(layer_colors) / sizeof(layer_colors[0])))
        return layer_colors[layer_type];
    return "\033[0m";
}

static uint8_t event_osi_layer(uint8_t layer, uint8_t osi_sublayer)
{
    switch (layer) {
    case 1: return 2;
    case 2:
        if (osi_sublayer == 3) return 3;
        if (osi_sublayer == 4) return 4;
        return 2;
    case 3:
        if (osi_sublayer == 8) return 6;
        if (osi_sublayer == 6) return 5;
        return 5;
    case 4: return 7;
    case 5: return 5;
    case 6:
        if (osi_sublayer == 4) return 4;
        if (osi_sublayer == 3) return 3;
        return 2;
    default: return 0;
    }
}

static const char *layer_name(uint8_t layer, uint8_t osi_sublayer, uint8_t is_return)
{
    switch (layer) {
    case 1: return "L2:NIC_INGRESS";
    case 2:
        if (osi_sublayer == 3) return "L3:KERNEL_IP";
        if (osi_sublayer == 4) return "L4:KERNEL_TCP";
        return "L2:KERNEL_NET";
    case 3:
        if (osi_sublayer == 8) return "L6:PRE_COMPUTE";
        if (osi_sublayer == 6) return "L5:SYSCALL_MEM";
        return "L5:SOCKET_RECV";
    case 4:
        return is_return ? "L7:USER_EXIT" : "L7:USER_ENTRY";
    case 5:
        return "L5:SOCKET_SEND";
    case 6:
        if (osi_sublayer == 4) return "L4:TCP_TRANSMIT";
        if (osi_sublayer == 3) return "L3:IP_OUTPUT";
        return "L2:NIC_EGRESS";
    default:
        return "UNKNOWN";
    }
}

static const char *osi_layer_title(uint8_t osi)
{
    switch (osi) {
    case 2: return "L2 (NIC XDP / Driver / Qdisc)";
    case 3: return "L3 (Kernel IP Routing / Netfilter)";
    case 4: return "L4 (Kernel TCP/UDP State Machine)";
    case 5: return "L5 (Socket sk_rcvbuf Dwell & Copy)";
    case 6: return "L6 (Scheduler runqlat & Handoff)";
    case 7: return "L7 (Userspace Uprobe / Native Code)";
    case KRAY_STAT_SLOT_APP_GAP: return "L7 (App Processing Gap: recv->send)";
    default: return "Unknown Layer";
    }
}

static void resolve_flow_meta(
    const struct kray_event_t *ev, uint8_t *out_family, uint8_t *out_proto)
{
    uint8_t fam = 0;
    uint8_t proto = 0;

    if (ev->req_id != 0 && s_req_meta_map_fd >= 0) {
        struct kray_flow_meta_t meta = {0};
        uint64_t req_id = ev->req_id;
        if (bpf_map_lookup_elem(s_req_meta_map_fd, &req_id, &meta) == 0) {
            fam = meta.family;
            proto = meta.proto;
        }
    }
    if (fam == 0 || proto == 0)
        lookup_flow_meta_by_tuple(ev, &fam, &proto);
    if (fam == 0)
        fam = infer_default_flow_family(ev);
    if (proto == 0)
        proto = infer_default_flow_proto(ev);

    *out_family = fam;
    *out_proto  = proto;
}

static void format_kray_ip(uint32_t raw_ip, uint8_t family, char *out, size_t out_sz)
{
    if (family == KRAY_AF_UNIX) {
        if (raw_ip == 0)
            snprintf(out, out_sz, "0.0.0.0");
        else
            snprintf(out, out_sz, "unix:0x%x", raw_ip);
        return;
    }
    if (family == KRAY_AF_INET6) {
        if (raw_ip == 0) {
            snprintf(out, out_sz, "::");
            return;
        }
        if (s_ipv6_addr_map_fd >= 0) {
            struct kray_ipv6_addr_t v6 = {0};
            if (bpf_map_lookup_elem(s_ipv6_addr_map_fd, &raw_ip, &v6) == 0 &&
                inet_ntop(AF_INET6, v6.addr, out, (socklen_t)out_sz) != NULL) {
                return;
            }
        }
        snprintf(out, out_sz, "v6:0x%08x", raw_ip);
        return;
    }
    const struct in_addr addr = { .s_addr = raw_ip };
    if (inet_ntop(AF_INET, &addr, out, (socklen_t)out_sz) == NULL)
        snprintf(out, out_sz, "0.0.0.0");
}

static const char *format_kray_proto(
    const struct kray_event_t *ev, uint8_t family, uint8_t proto, bool is_conn_lifecycle)
{
    if (proto == 0xFEU) return "ARP";
    if (proto == IPPROTO_ICMP) return "ICMP";
    if (proto == IPPROTO_ICMPV6) return "ICMPv6";
    if (proto == IPPROTO_UDP) return "UDP";
    if (proto == PROTO_UNIX_TAG || family == KRAY_AF_UNIX) return "UNIX";
    if (proto == IPPROTO_TCP) {
        if (!is_conn_lifecycle &&
            (ev->dst_port == 8080 || ev->src_port == 8080 ||
             ev->dst_port == 80 || ev->src_port == 80)) {
            return "HTTP";
        }
        return "TCP";
    }
    if (ev->layer_type == 3 && ev->call_depth == 8)
        return "SCHED";
    return "TCP";
}

static void lookup_flow_meta_by_tuple(
    const struct kray_event_t *ev, uint8_t *family_out, uint8_t *proto_out)
{
    const bool has_tuple = (ev->src_ip != 0 || ev->dst_ip != 0 ||
                            ev->src_port != 0 || ev->dst_port != 0);
    if (s_flow_meta_map_fd < 0 || !has_tuple)
        return;

    struct kray_flow_tuple_t fkey = {
        .src_ip = ev->src_ip,
        .dst_ip = ev->dst_ip,
        .src_port = ev->src_port,
        .dst_port = ev->dst_port,
        .pad = 0,
    };
    struct kray_flow_meta_t meta = {0};
    if (bpf_map_lookup_elem(s_flow_meta_map_fd, &fkey, &meta) != 0) {
        fkey = (struct kray_flow_tuple_t){
            .src_ip = ev->dst_ip,
            .dst_ip = ev->src_ip,
            .src_port = ev->dst_port,
            .dst_port = ev->src_port,
            .pad = 0,
        };
        if (bpf_map_lookup_elem(s_flow_meta_map_fd, &fkey, &meta) != 0)
            return;
    }
    if (*family_out == 0) *family_out = meta.family;
    if (*proto_out == 0) *proto_out = meta.proto;
}

static uint8_t infer_default_flow_family(const struct kray_event_t *ev)
{
    if ((ev->layer_type == 2 || ev->layer_type == 6) && ((ev->ip >> 16) & 0xffU) == 40U)
        return KRAY_AF_INET6;
    const bool zero_tuple = (ev->src_ip == 0 && ev->dst_ip == 0 &&
                             ev->src_port == 0 && ev->dst_port == 0);
    if (zero_tuple && (ev->layer_type == 3 || ev->layer_type == 4 || ev->layer_type == 5))
        return 0;
    return KRAY_AF_INET;
}

static uint8_t infer_default_flow_proto(const struct kray_event_t *ev)
{
    if (ev->layer_type == 1 && ev->call_depth == 2 &&
        ev->src_port == 0 && ev->dst_port == 0 &&
        ev->src_ip != 0 && ev->dst_ip != 0) {
        return 0xFEU; /* ARP */
    }
    if (ev->layer_type == 3 && ev->call_depth == 8 &&
        ev->src_ip == 0 && ev->dst_ip == 0 &&
        ev->src_port == 0 && ev->dst_port == 0) {
        return 0; /* Unbound SCHED */
    }
    return IPPROTO_TCP;
}

#endif /* KRAY_DAEMON_FMT_LABELS_H */
