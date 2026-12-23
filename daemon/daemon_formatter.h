/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_formatter.h — RingBuffer Consumer, ARM64 Barriers & Output Stream
 * ==============================================================================
 * Reference: ref/oss/oss_libbpf_bootstrap/examples/c/bootstrap.c#L115-L165
 * Hardening: README.md
 *   - Incident 1: Boundary check & null pointer prevention
 *   - Section 4: ARM64 weakly ordered memory barrier (__atomic_thread_fence)
 *   - Incident 3: Non-blocking telemetry drop detection & visual alert
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_FORMATTER_H
#define KRAY_DAEMON_FORMATTER_H

#include "daemon_types.h"
#include "daemon_hist.h"

static bool kray_stream_use_color(int fd);
static const char *kray_layer_color_code(uint8_t layer_type, bool use_color);

static uint8_t event_osi_layer(uint8_t layer, uint8_t osi_sublayer)
{
    switch (layer) {
    case 1: return 2; /* L2 NIC Ingress */
    case 2:
        if (osi_sublayer == 3) return 3; /* L3 IP */
        if (osi_sublayer == 4) return 4; /* L4 TCP */
        return 2; /* L2 Net */
    case 3:
        if (osi_sublayer == 8) return 6; /* L6 Sched Handoff */
        if (osi_sublayer == 6) return 5; /* L5 Syscall Mem */
        return 5; /* L5 Socket Recv */
    case 4: return 7; /* L7 Uprobe */
    case 5: return 5; /* L5 Socket Send */
    case 6:
        if (osi_sublayer == 4) return 4; /* L4 TCP Transmit */
        if (osi_sublayer == 3) return 3; /* L3 IP Output */
        return 2; /* L2 NIC Egress */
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

static void lookup_flow_meta_by_tuple(
    const struct kray_event_t *ev, uint8_t *fam, uint8_t *proto)
{
    bool has_tuple = (ev->src_ip != 0 || ev->dst_ip != 0 ||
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
    struct kray_flow_meta_t meta = {};
    if (bpf_map_lookup_elem(s_flow_meta_map_fd, &fkey, &meta) != 0) {
        fkey.src_ip = ev->dst_ip;
        fkey.dst_ip = ev->src_ip;
        fkey.src_port = ev->dst_port;
        fkey.dst_port = ev->src_port;
        if (bpf_map_lookup_elem(s_flow_meta_map_fd, &fkey, &meta) != 0)
            return;
    }
    if (*fam == 0) *fam = meta.family;
    if (*proto == 0) *proto = meta.proto;
}

static uint8_t infer_default_flow_family(const struct kray_event_t *ev)
{
    if ((ev->layer_type == 2 || ev->layer_type == 6) && ((ev->ip >> 16) & 0xff) == 40)
        return KRAY_AF_INET6;
    bool zero_tuple = (ev->src_ip == 0 && ev->dst_ip == 0 &&
                       ev->src_port == 0 && ev->dst_port == 0);
    if (zero_tuple && (ev->layer_type == 3 || ev->layer_type == 4 || ev->layer_type == 5))
        return 0;
    return KRAY_AF_INET;
}

static uint8_t infer_default_flow_proto(const struct kray_event_t *ev)
{
    if (ev->layer_type == 1 && ev->call_depth == 2 &&
        ev->src_port == 0 && ev->dst_port == 0 &&
        ev->src_ip != 0 && ev->dst_ip != 0)
        return 0xFE; /* ARP */
    if (ev->layer_type == 3 && ev->call_depth == 8 &&
        ev->src_ip == 0 && ev->dst_ip == 0 &&
        ev->src_port == 0 && ev->dst_port == 0)
        return 0; /* Unbound SCHED */
    return IPPROTO_TCP;
}

static void resolve_flow_meta(const struct kray_event_t *ev, uint8_t *out_family, uint8_t *out_proto)
{
    uint8_t fam = 0;
    uint8_t proto = 0;

    if (ev->req_id != 0 && s_req_meta_map_fd >= 0) {
        struct kray_flow_meta_t meta = {};
        uint64_t rid = ev->req_id;
        if (bpf_map_lookup_elem(s_req_meta_map_fd, &rid, &meta) == 0) {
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
            struct kray_ipv6_addr_t v6 = {};
            if (bpf_map_lookup_elem(s_ipv6_addr_map_fd, &raw_ip, &v6) == 0) {
                if (inet_ntop(AF_INET6, v6.addr, out, (socklen_t)out_sz) != NULL)
                    return;
            }
        }
        snprintf(out, out_sz, "v6:0x%08x", raw_ip);
        return;
    }
    struct in_addr addr = { .s_addr = raw_ip };
    if (inet_ntop(AF_INET, &addr, out, (socklen_t)out_sz) == NULL)
        snprintf(out, out_sz, "0.0.0.0");
}

static const char *format_kray_proto(const struct kray_event_t *ev, uint8_t family, uint8_t proto, bool is_conn_lifecycle)
{
    if (proto == 0xFE)
        return "ARP";
    if (proto == IPPROTO_ICMP)
        return "ICMP";
    if (proto == IPPROTO_ICMPV6)
        return "ICMPv6";
    if (proto == IPPROTO_UDP)
        return "UDP";
    if (proto == PROTO_UNIX_TAG || family == KRAY_AF_UNIX)
        return "UNIX";
    if (proto == IPPROTO_TCP) {
        if (!is_conn_lifecycle &&
            (ev->dst_port == 8080 || ev->src_port == 8080 || ev->dst_port == 80 || ev->src_port == 80))
            return "HTTP";
        return "TCP";
    }
    if (ev->layer_type == 3 && ev->call_depth == 8)
        return "SCHED";
    return "TCP";
}

/* Adaptive Uprobe Rate-Limiting Guard:
 * Track call rate across 1-second window. Guard against CPU spike if > 10,000 calls/sec.
 * Returns true if the event should be throttled (dropped). */
static bool check_uprobe_rate_limit(const struct kray_event_t *ev)
{
    if (ev->layer_type != LAYER_USER_FUNC)
        return false;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;

    if (now_ns >= s_uprobe_rate_window_ns && now_ns - s_uprobe_rate_window_ns >= 1000000000ULL) {
        s_uprobe_rate_window_ns = now_ns;
        s_uprobe_rate_calls = (ev->is_return == 0) ? 1U : 0U;
        return false;
    }

    if (ev->is_return == 0)
        s_uprobe_rate_calls++;
    if (s_uprobe_rate_calls > 10000) {
        time_t now_sec = time(NULL);
        if (now_sec - s_uprobe_rate_alert_ts >= 2) {
            s_uprobe_rate_alert_ts = now_sec;
            if (!config.json_output) {
                bool err_color = kray_stream_use_color(STDERR_FILENO);
                fprintf(stderr, "%s[!] WARNING: Adaptive Uprobe Rate-Limiting Guard engaged: "
                                "Call rate exceeded 10,000 calls/sec (%u calls/sec). "
                                "Throttling uprobe telemetry to prevent latency collapse.%s\n",
                        err_color ? "\033[1;33m" : "",
                        s_uprobe_rate_calls,
                        err_color ? "\033[0m" : "");
            }
        }
        return true; /* Throttle event processing */
    }
    return false;
}

static void update_layer_telemetry_stats(
    const struct kray_event_t *ev, uint8_t osi, bool is_tcp_state_transition)
{
    uint8_t stat_slot = osi;
    if (ev->layer_type == LAYER_USER_EXIT && ev->is_return == 0)
        stat_slot = KRAY_STAT_SLOT_APP_GAP;

    bool skip_app_gap_in_layer_filter =
        (stat_slot == KRAY_STAT_SLOT_APP_GAP && config.filter_layer != 0 && config.filter_layer != 7);

    if (!is_tcp_state_transition && !skip_app_gap_in_layer_filter &&
        stat_slot >= 2 && stat_slot <= KRAY_STAT_SLOT_APP_GAP &&
        !(osi == 7 && ev->is_return == 0)) {
        s_layer_stats[stat_slot].count++;
        s_layer_stats[stat_slot].sum_ns += ev->duration_ns;
        if (ev->duration_ns > s_layer_stats[stat_slot].max_ns) {
            s_layer_stats[stat_slot].max_ns = ev->duration_ns;
            s_layer_stats[stat_slot].max_req_id = ev->req_id;
        }
    }
    if (ev->flags & FLAG_SKB_DROP)
        s_skb_drop_events++;
    if (ev->flags & FLAG_TCP_RETRANSMIT)
        s_tcp_retrans_events++;
}

static uint32_t compute_traffic_bytes(const struct kray_event_t *ev, bool is_conn_lifecycle)
{
    if (is_conn_lifecycle)
        return 0;
    if (ev->layer_type == LAYER_INGRESS_NIC) {
        uint32_t l7_bytes = (uint32_t)((ev->ip >> 48) & 0xffff);
        return (l7_bytes > 0) ? l7_bytes : (uint32_t)(ev->ip & 0xffff);
    }
    if (ev->layer_type == LAYER_EGRESS_NIC) {
        return (uint32_t)(ev->ip & 0xffff);
    }
    if (ev->layer_type == LAYER_KERNEL_NET &&
        (ev->flags & (FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT)) == 0) {
        uint32_t l7_bytes = (uint32_t)((ev->ip >> 48) & 0xffff);
        return (l7_bytes > 0) ? l7_bytes : (uint32_t)(ev->ip & 0xffff);
    }
    if ((ev->layer_type == LAYER_USER_ENTRY &&
         (ev->call_depth == OSI_L4_SOCKET || ev->call_depth == OSI_L5_SYSCALL_MEM)) ||
        ev->layer_type == LAYER_USER_EXIT) {
        return (uint32_t)(ev->ip & 0xffffffff);
    }
    return 0;
}

static uint32_t check_ringbuf_drops(const struct kray_event_t *ev)
{
    uint32_t ev_drop_count = __atomic_load_n(&ev->drop_count, __ATOMIC_ACQUIRE);
    uint32_t last_drop_cnt = __atomic_load_n(&s_telemetry_drop_counter, __ATOMIC_ACQUIRE);
    if (ev_drop_count > last_drop_cnt) {
        uint32_t drops_delta = ev_drop_count - last_drop_cnt;
        __atomic_store_n(&s_telemetry_drop_counter, ev_drop_count, __ATOMIC_RELEASE);
        time_t now = time(NULL);
        if (now - s_last_drop_alert_ts >= 2) {
            s_last_drop_alert_ts = now;
            if (!config.json_output) {
                bool err_color = kray_stream_use_color(STDERR_FILENO);
                fprintf(stderr, "%s[!] WARNING: Ring Buffer Overrun Detected! +%u events dropped (Cumulative: %u)%s\n",
                        err_color ? "\033[1;31m" : "",
                        drops_delta, ev_drop_count,
                        err_color ? "\033[0m" : "");
            }
        }
    }
    return ev_drop_count;
}

static void emit_event_json(
    const struct kray_event_t *ev,
    uint8_t osi,
    const char *s_ip,
    const char *d_ip,
    uint32_t traffic_bytes,
    const char *proto_str,
    uint32_t ev_drop_count,
    bool is_tcp_state_transition)
{
    printf("{\"req_id\":\"0x%llx\",\"ts\":%llu,\"duration_ns\":%llu,\"layer\":%u,\"layer_type\":%u,\"osi\":%u,\"call_depth\":%u,\"is_ret\":%u,"
           "\"pid\":%u,\"tid\":%u,\"parent_tid\":%u,\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"src_port\":%u,\"dst_port\":%u,"
           "\"payload_bytes\":%u,\"proto\":\"%s\",\"ip\":\"0x%llx\",\"flags\":%u,\"drops\":%u",
           (unsigned long long)ev->req_id,
           (unsigned long long)ev->timestamp,
           (unsigned long long)ev->duration_ns,
           ev->layer_type,
           ev->layer_type,
           osi,
           ev->call_depth,
           ev->is_return,
           ev->pid,
           ev->tid,
           ev->parent_tid,
           s_ip, d_ip,
           ev->src_port, ev->dst_port,
           traffic_bytes,
           proto_str,
           (unsigned long long)ev->ip,
           ev->flags,
           ev_drop_count);
    if (is_tcp_state_transition) {
        printf(",\"old_tcp_state\":%u,\"new_tcp_state\":%u",
               (unsigned int)((ev->ip >> 40) & 0xff),
               (unsigned int)((ev->ip >> 32) & 0xff));
    }
    printf("}\n");
    if (fflush(stdout) == EOF || ferror(stdout))
        exiting = 1;
}

static void emit_event_tcp_flag_tags(const struct kray_event_t *ev)
{
    if (ev->duration_ns == 0 && ev->layer_type != LAYER_USER_FUNC) printf(" [point-in-time]");
    if (ev->flags & FLAG_TCP_SYN) printf(" [SYN]");
    if (ev->flags & FLAG_TCP_ACK) printf(" [ACK]");
    if (ev->flags & FLAG_TCP_PSH) printf(" [PSH]");
    if (ev->flags & FLAG_TCP_FIN) printf(" [FIN]");
    if (ev->flags & FLAG_THREAD_HANDOFF) printf(" [HANDOFF waker:%u]", ev->parent_tid);
    if (ev->flags & FLAG_SKB_DROP) printf(" [DROP reason:%llu]", (unsigned long long)ev->ip);
}

static void emit_event_anomaly_tags(const struct kray_event_t *ev)
{
    bool is_net_layer = (ev->layer_type == LAYER_INGRESS_NIC ||
                         ev->layer_type == LAYER_KERNEL_NET ||
                         ev->layer_type == LAYER_EGRESS_NIC);
    if ((ev->flags & FLAG_TCP_RST) && is_net_layer)
        printf(" [RST]");
    if ((ev->flags & FLAG_STRIPPED_SYMBOL) && ev->layer_type == LAYER_USER_FUNC)
        printf(" [STRIPPED]");
    if (ev->layer_type == LAYER_KERNEL_NET && ev->call_depth == OSI_L4_TCP &&
        ((ev->ip >> 32) & 0xffff) != 0)
        printf(" [TCP_STATE %u->%u]",
               (unsigned int)((ev->ip >> 40) & 0xff),
               (unsigned int)((ev->ip >> 32) & 0xff));
    if (ev->flags & FLAG_TCP_RETRANSMIT)
        printf(" [RETRANS count:%llu]", (unsigned long long)ev->ip);
}

static void emit_event_payload_and_stage_tags(
    const struct kray_event_t *ev, uint32_t traffic_bytes, const char *proto_str)
{
    if (traffic_bytes > 0) {
        if (strcmp(proto_str, "HTTP") == 0 && (ev->dst_port == 8080 || ev->dst_port == 80))
            printf(" [HTTP Req: %u B]", traffic_bytes);
        else if (strcmp(proto_str, "HTTP") == 0 && (ev->src_port == 8080 || ev->src_port == 80))
            printf(" [HTTP Resp: %u B]", traffic_bytes);
        else
            printf(" [%s %u B]", proto_str, traffic_bytes);
    }

    if (ev->layer_type == LAYER_USER_ENTRY && ev->call_depth == OSI_L5_SYSCALL_MEM) {
        printf(" [copied:%uB pf:%u]", (uint32_t)(ev->ip & 0xffffffff), (uint32_t)(ev->ip >> 32));
    } else if (ev->layer_type == LAYER_USER_ENTRY && ev->call_depth == OSI_L6_PRE_COMPUTE) {
        uint64_t lock_wait_ns = ev->ip >> 16;
        uint8_t prev_cpu = (uint8_t)((ev->ip >> 8) & 0xff);
        uint8_t target_cpu = (uint8_t)(ev->ip & 0xff);
        printf(" [futex:%.1fus cpu:%u->%u%s]",
               (double)lock_wait_ns / 1000.0, prev_cpu, target_cpu,
               (prev_cpu != target_cpu) ? " MIGRATED" : "");
    } else if (ev->layer_type == LAYER_USER_FUNC) {
        printf(" [depth:%u fn:0x%llx]", ev->call_depth, (unsigned long long)ev->ip);
    }
}

static void emit_event_text(
    const struct kray_event_t *ev,
    const char *s_ip,
    const char *d_ip,
    uint32_t traffic_bytes,
    const char *proto_str)
{
    time_t raw_time = time(NULL);
    struct tm tm_buf;
    memset(&tm_buf, 0, sizeof(tm_buf));
    char time_str[32] = "00:00:00";
    if (localtime_r(&raw_time, &tm_buf) != NULL)
        strftime(time_str, sizeof(time_str), "%H:%M:%S", &tm_buf);

    bool out_color = kray_stream_use_color(STDOUT_FILENO);
    const char *color_code = kray_layer_color_code(ev->layer_type, out_color);
    const char *color_reset = out_color ? "\033[0m" : "";
    const char *lname = layer_name(ev->layer_type, ev->call_depth, ev->is_return);

    printf("%s[%s]%s %s%-16s%s req:0x%016llx tid:%-5u | dur:%8.2fus | %s:%-5u -> %s:%-5u",
           color_code, time_str, color_reset,
           color_code, lname, color_reset,
           (unsigned long long)ev->req_id,
           ev->tid,
           (double)ev->duration_ns / 1000.0,
           s_ip, ev->src_port,
           d_ip, ev->dst_port);

    emit_event_tcp_flag_tags(ev);
    emit_event_anomaly_tags(ev);
    emit_event_payload_and_stage_tags(ev, traffic_bytes, proto_str);
    printf("\n");
    if (fflush(stdout) == EOF || ferror(stdout))
        exiting = 1;
}

static const char *pkt_encap_name(uint8_t encap)
{
    if (encap == KRAY_PKT_ENCAP_ETH)
        return "eth";
    if (encap == KRAY_PKT_ENCAP_IP)
        return "ip";
    return "raw";
}

static const char *pkt_proto_name(uint8_t family, uint8_t proto)
{
    if (proto == 0xFE)
        return "ARP";
    if (proto == IPPROTO_ICMP)
        return "ICMP";
    if (proto == IPPROTO_ICMPV6)
        return "ICMPv6";
    if (proto == IPPROTO_UDP)
        return "UDP";
    if (proto == PROTO_UNIX_TAG || family == KRAY_AF_UNIX)
        return "UNIX";
    return "TCP";
}

static void encode_hex_bytes(const uint8_t *src, uint16_t len, char *out_hex)
{
    static const char hex_digits[] = "0123456789abcdef";
    for (uint16_t i = 0; i < len; i++) {
        uint8_t b = src[i];
        out_hex[i * 2]     = hex_digits[(b >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex_digits[b & 0x0F];
    }
    out_hex[len * 2] = '\0';
}

static void emit_pkt_sample_text(
    const struct kray_pkt_sample_t *pkt,
    uint16_t cap,
    const char *dir_str,
    const char *encap_str,
    const char *proto_str,
    const char *s_ip,
    const char *d_ip,
    const char *hex_buf)
{
    bool out_color = kray_stream_use_color(STDOUT_FILENO);
    const char *c_dir = out_color
        ? ((pkt->direction == KRAY_PKT_DIR_EGRESS) ? "\033[1;35m" : "\033[1;36m")
        : "";
    const char *c_rst = out_color ? "\033[0m" : "";
    char ascii_buf[KRAY_PKT_SAMPLE_MAX_BYTES + 1];
    for (uint16_t i = 0; i < cap; i++) {
        uint8_t b = pkt->data[i];
        ascii_buf[i] = (b >= 32 && b <= 126) ? (char)b : '.';
    }
    ascii_buf[cap] = '\0';
    printf("%s[PKT %-3s %s/%s]%s req:0x%016llx %s:%u -> %s:%u (%u/%u B)\n",
           c_dir, dir_str, proto_str, encap_str, c_rst,
           (unsigned long long)pkt->req_id,
           s_ip, (unsigned int)pkt->src_port,
           d_ip, (unsigned int)pkt->dst_port,
           (unsigned int)cap, (unsigned int)pkt->orig_len);
    printf("   ascii: %.96s%s\n", ascii_buf, (cap > 96) ? "..." : "");
    printf("   hex  : %.96s%s\n", hex_buf, (cap > 48) ? "..." : "");
}

static void handle_pkt_sample(const struct kray_pkt_sample_t *pkt)
{
    if (!config.capture_packets)
        return;
    uint16_t cap = pkt->cap_len;
    if (cap > KRAY_PKT_SAMPLE_MAX_BYTES)
        cap = KRAY_PKT_SAMPLE_MAX_BYTES;
    if (cap == 0)
        return;

    s_captured_pkt_samples++;
    char s_ip[INET6_ADDRSTRLEN] = "0.0.0.0";
    char d_ip[INET6_ADDRSTRLEN] = "0.0.0.0";
    format_kray_ip(pkt->src_ip, pkt->family, s_ip, sizeof(s_ip));
    format_kray_ip(pkt->dst_ip, pkt->family, d_ip, sizeof(d_ip));

    const char *dir_str   = (pkt->direction == KRAY_PKT_DIR_EGRESS) ? "OUT" : "IN";
    const char *encap_str = pkt_encap_name(pkt->encap);
    const char *proto_str = pkt_proto_name(pkt->family, pkt->proto);

    char hex_buf[KRAY_PKT_SAMPLE_MAX_BYTES * 2 + 1];
    encode_hex_bytes(pkt->data, cap, hex_buf);

    if (config.json_output) {
        printf("{\"type\":\"packet_sample\",\"req_id\":\"0x%llx\",\"ts\":%llu,"
               "\"dir\":\"%s\",\"encap\":\"%s\",\"proto\":\"%s\",\"family\":%u,"
               "\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"src_port\":%u,\"dst_port\":%u,"
               "\"orig_len\":%u,\"cap_len\":%u,\"hex\":\"%s\"}\n",
               (unsigned long long)pkt->req_id,
               (unsigned long long)pkt->timestamp,
               dir_str, encap_str, proto_str, (unsigned int)pkt->family,
               s_ip, d_ip, (unsigned int)pkt->src_port, (unsigned int)pkt->dst_port,
               (unsigned int)pkt->orig_len, (unsigned int)cap, hex_buf);
    } else {
        emit_pkt_sample_text(pkt, cap, dir_str, encap_str, proto_str, s_ip, d_ip, hex_buf);
    }
    if (fflush(stdout) == EOF || ferror(stdout))
        exiting = 1;
}

static bool should_suppress_event_by_latency(const struct kray_event_t *ev)
{
    if (config.always_on || config.min_latency_ns == 0 || ev->duration_ns >= config.min_latency_ns)
        return false;
    uint8_t anomaly_flags = ev->flags;
    if (ev->layer_type != LAYER_INGRESS_NIC &&
        ev->layer_type != LAYER_KERNEL_NET &&
        ev->layer_type != LAYER_EGRESS_NIC) {
        anomaly_flags &= (uint8_t)(~FLAG_TCP_RST);
    }
    return (anomaly_flags & (FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT | FLAG_TCP_RST)) == 0;
}

static bool classify_event_lifecycle(
    const struct kray_event_t *ev, bool *out_is_tcp_state)
{
    bool is_tcp_state = (ev->layer_type == LAYER_KERNEL_NET &&
                         ev->call_depth == OSI_L4_TCP &&
                         ((ev->ip >> 32) & 0xffff) != 0);
    *out_is_tcp_state = is_tcp_state;
    if (is_tcp_state)
        return true;
    return (ev->req_id == 0 &&
            (ev->flags & (FLAG_TCP_SYN | FLAG_TCP_FIN)) != 0 &&
            (ev->flags & FLAG_TCP_PSH) == 0);
}

static bool should_filter_out_event(const struct kray_event_t *ev, uint8_t osi)
{
    if (check_uprobe_rate_limit(ev))
        return true;
    if (config.filter_layer != 0 && osi != config.filter_layer)
        return true;
    if (config.target_pid != 0 && ev->pid != 0 && ev->pid != config.target_pid)
        return true;
    if (should_suppress_event_by_latency(ev))
        return true;
    if (config.max_events > 0 && s_emitted_event_count >= config.max_events) {
        exiting = true;
        return true;
    }
    return false;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz == sizeof(struct kray_pkt_sample_t)) {
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const struct kray_pkt_sample_t *pkt = data;
        if (pkt->magic == KRAY_PKT_SAMPLE_MAGIC)
            handle_pkt_sample(pkt);
        return 0;
    }
    if (data_sz < sizeof(struct kray_event_t))
        return 0;

    /* ARM64 Weak Memory Ordering Protection:
     * Acquire fence to ensure producer writes from remote ARM64 CPU cores are visible */
    __atomic_thread_fence(__ATOMIC_ACQUIRE);

    const struct kray_event_t *ev = data;

    /* Telemetry sequence counter increment with atomic acquire-release */
    uint64_t seq = __atomic_load_n(&s_telemetry_seq_counter, __ATOMIC_ACQUIRE);
    __atomic_store_n(&s_telemetry_seq_counter, seq + 1, __ATOMIC_RELEASE);

    uint8_t osi = event_osi_layer(ev->layer_type, ev->call_depth);
    if (should_filter_out_event(ev, osi))
        return 0;

    bool is_tcp_state_transition = false;
    bool is_conn_lifecycle = classify_event_lifecycle(ev, &is_tcp_state_transition);

    update_layer_telemetry_stats(ev, osi, is_tcp_state_transition);

    s_emitted_event_count++;
    if (config.max_events > 0 && s_emitted_event_count >= config.max_events)
        exiting = true;

    uint8_t ev_family = 0;
    uint8_t ev_proto = 0;
    resolve_flow_meta(ev, &ev_family, &ev_proto);

    char s_ip[INET6_ADDRSTRLEN] = "0.0.0.0";
    char d_ip[INET6_ADDRSTRLEN] = "0.0.0.0";
    format_kray_ip(ev->src_ip, ev_family, s_ip, sizeof(s_ip));
    format_kray_ip(ev->dst_ip, ev_family, d_ip, sizeof(d_ip));
    const char *proto_str = format_kray_proto(ev, ev_family, ev_proto, is_conn_lifecycle);

    uint32_t traffic_bytes = compute_traffic_bytes(ev, is_conn_lifecycle);
    uint32_t ev_drop_count = check_ringbuf_drops(ev);

    if (config.json_output) {
        emit_event_json(ev, osi, s_ip, d_ip, traffic_bytes, proto_str, ev_drop_count, is_tcp_state_transition);
        return 0;
    }

    emit_event_text(ev, s_ip, d_ip, traffic_bytes, proto_str);
    return 0;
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

static void print_production_diagnostic_summary(void)
{
    if (config.json_output || s_emitted_event_count == 0)
        return;

    uint8_t bottleneck_slot = 0;
    uint64_t bottleneck_max_ns = 0;
    uint64_t bottleneck_req_id = 0;

    fprintf(stderr, "================================================================================\n");
    fprintf(stderr, " [PRODUCTION DIAGNOSTIC SUMMARY & BOTTLENECK VERDICT]\n");
    fprintf(stderr, " Total Captured Events: %llu | SKB Drops: %llu | TCP Retransmits: %llu | RingBuf Drops: %u\n",
            (unsigned long long)s_emitted_event_count,
            (unsigned long long)s_skb_drop_events,
            (unsigned long long)s_tcp_retrans_events,
            s_telemetry_drop_counter);
    fprintf(stderr, "--------------------------------------------------------------------------------\n");
    fprintf(stderr, " %-36s | %8s | %12s | %12s\n", "OSI Layer Stage", "Events", "Avg (us)", "Max (us)");
    fprintf(stderr, "--------------------------------------------------------------------------------\n");

    for (uint8_t slot = 2; slot <= KRAY_STAT_SLOT_APP_GAP; slot++) {
        if (s_layer_stats[slot].count == 0)
            continue;
        double avg_us = ((double)s_layer_stats[slot].sum_ns / (double)s_layer_stats[slot].count) / 1000.0;
        double max_us = (double)s_layer_stats[slot].max_ns / 1000.0;
        fprintf(stderr, " %-36s | %8llu | %12.2f | %12.2f\n",
                osi_layer_title(slot),
                (unsigned long long)s_layer_stats[slot].count,
                avg_us,
                max_us);
        if (bottleneck_slot == 0 || s_layer_stats[slot].max_ns > bottleneck_max_ns) {
            bottleneck_max_ns = s_layer_stats[slot].max_ns;
            bottleneck_slot = slot;
            bottleneck_req_id = s_layer_stats[slot].max_req_id;
        }
    }

    if (bottleneck_slot >= 2 && bottleneck_slot <= KRAY_STAT_SLOT_APP_GAP) {
        fprintf(stderr, "--------------------------------------------------------------------------------\n");
        fprintf(stderr, " [VERDICT] Primary Bottleneck: %s\n", osi_layer_title(bottleneck_slot));
        fprintf(stderr, "           Peak Spike: %.2f us (req_id: 0x%016llx)\n",
                (double)bottleneck_max_ns / 1000.0,
                (unsigned long long)bottleneck_req_id);
    }
    fprintf(stderr, "================================================================================\n");
}

/*
 * Stream-aware ANSI color eligibility (no-color.org & clig.dev):
 *   - Non-empty NO_COLOR disables ANSI escapes on all streams (NO_COLOR="" is unset)
 *   - TERM=dumb disables ANSI escapes
 *   - Non-empty FORCE_COLOR overrides non-TTY detection
 *   - Otherwise emit ANSI escapes only when fd is attached to an interactive TTY
 */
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
    if (!use_color)
        return "";
    switch (layer_type) {
    case 1: return "\033[36m"; /* Cyan (L2) */
    case 2: return "\033[34m"; /* Blue (L3/L4) */
    case 3: return "\033[33m"; /* Yellow (L5/L6) */
    case 4: return "\033[32m"; /* Green (L7 Code) */
    case 5: return "\033[35m"; /* Magenta (L5 Exit) */
    case 6: return "\033[31m"; /* Red (L2-L4 Egress) */
    default: return "\033[0m";
    }
}

static void kray_read_always_on_stats(int stats_map_fd, int ncpus, struct kray_always_on_stats_t *tot_stats)
{
    if (!tot_stats)
        return;
    memset(tot_stats, 0, sizeof(*tot_stats));
    if (stats_map_fd < 0 || ncpus <= 0)
        return;

    struct kray_always_on_stats_t *percpu_st = calloc((size_t)ncpus, sizeof(*percpu_st));
    if (!percpu_st)
        return;

    uint32_t zero = 0;
    if (bpf_map_lookup_elem(stats_map_fd, &zero, percpu_st) == 0) {
        for (int c = 0; c < ncpus; c++) {
            tot_stats->total_observed    += percpu_st[c].total_observed;
            tot_stats->suppressed_events += percpu_st[c].suppressed_events;
            tot_stats->exemplar_emitted  += percpu_st[c].exemplar_emitted;
            tot_stats->anomaly_emitted   += percpu_st[c].anomaly_emitted;
        }
    }
    free(percpu_st);
}

static void kray_print_always_on_hist_table(
    FILE *out,
    uint64_t min_latency_ns,
    const struct kray_always_on_stats_t *tot_stats,
    const struct kray_layer_hist_t agg[KRAY_HIST_LAYERS])
{
    double sup_pct = (tot_stats->total_observed > 0)
                         ? (100.0 * (double)tot_stats->suppressed_events / (double)tot_stats->total_observed)
                         : 0.0;

    fprintf(out, "================================================================================\n");
    fprintf(out, " [KERNEL IN-BAND LOG2 LATENCY HISTOGRAM (Always-On)]\n");
    fprintf(out, " Threshold: >= %llu us | Observed: %llu | Suppressed: %llu (%.1f%%) | Exemplars Emitted: %llu | Anomaly Emitted: %llu\n",
            (unsigned long long)(min_latency_ns / 1000ULL),
            (unsigned long long)tot_stats->total_observed,
            (unsigned long long)tot_stats->suppressed_events,
            sup_pct,
            (unsigned long long)tot_stats->exemplar_emitted,
            (unsigned long long)tot_stats->anomaly_emitted);
    fprintf(out, "--------------------------------------------------------------------------------\n");
    fprintf(out, " %-14s | %8s | %10s | %10s | %10s | %10s | %10s\n",
            "Layer", "Count", "p50 (us)", "p95 (us)", "p99 (us)", "p99.9 (us)", "Max (us)");
    fprintf(out, "--------------------------------------------------------------------------------\n");
    for (uint32_t l = 0; l < KRAY_HIST_LAYERS; l++) {
        double p50_us  = kray_hist_quantile_us(&agg[l], 0.50);
        double p95_us  = kray_hist_quantile_us(&agg[l], 0.95);
        double p99_us  = kray_hist_quantile_us(&agg[l], 0.99);
        double p999_us = kray_hist_quantile_us(&agg[l], 0.999);
        double max_us  = (double)agg[l].max_ns / 1000.0;
        fprintf(out, " %-14s | %8llu | %10.2f | %10.2f | %10.2f | %10.2f | %10.2f\n",
                kray_hist_layer_label(l),
                (unsigned long long)agg[l].count,
                p50_us, p95_us, p99_us, p999_us, max_us);
    }
    fprintf(out, "================================================================================\n");
}

/*
 * Aggregate per-CPU Always-On log2 histograms and emit either pure JSON Lines
 * (via daemon_hist.h) to stdout or a human-readable quantile table to stderr.
 */
static void print_always_on_kernel_histogram(int hist_map_fd, int stats_map_fd)
{
    if (!config.always_on || hist_map_fd < 0)
        return;

    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        return;

    struct kray_always_on_stats_t tot_stats;
    kray_read_always_on_stats(stats_map_fd, ncpus, &tot_stats);

    struct kray_layer_hist_t agg[KRAY_HIST_LAYERS];
    memset(agg, 0, sizeof(agg));
    struct kray_layer_hist_t *percpu_h = calloc((size_t)ncpus, sizeof(*percpu_h));
    if (!percpu_h)
        return;

    for (uint32_t l = 0; l < KRAY_HIST_LAYERS; l++) {
        memset(percpu_h, 0, (size_t)ncpus * sizeof(*percpu_h));
        if (bpf_map_lookup_elem(hist_map_fd, &l, percpu_h) == 0) {
            kray_hist_aggregate_percpu(percpu_h, ncpus, &agg[l]);
        }
    }
    free(percpu_h);

    if (config.json_output) {
        char json_line[4096];
        int written = kray_hist_format_json_line(
            json_line, sizeof(json_line), config.min_latency_ns, &tot_stats, agg);
        if (written > 0) {
            fputs(json_line, stdout);
            fputc('\n', stdout);
            fflush(stdout);
        }
        return;
    }

    kray_print_always_on_hist_table(stderr, config.min_latency_ns, &tot_stats, agg);
}

static void kray_export_prometheus_metrics(const char *metrics_path, int hist_map_fd, int stats_map_fd)
{
    if (!metrics_path || metrics_path[0] == '\0')
        return;

    char tmp_path[4096];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", metrics_path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path))
        return;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0)
        return;
    FILE *fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        unlink(tmp_path);
        return;
    }

    fprintf(fp, "# HELP kray_telemetry_events_total Total telemetry events emitted by tracer_daemon\n");
    fprintf(fp, "# TYPE kray_telemetry_events_total counter\n");
    fprintf(fp, "kray_telemetry_events_total %llu\n", (unsigned long long)s_emitted_event_count);
    fprintf(fp, "# HELP kray_ringbuf_drops_total Total BPF ringbuffer drops observed\n");
    fprintf(fp, "# TYPE kray_ringbuf_drops_total counter\n");
    fprintf(fp, "kray_ringbuf_drops_total %u\n", s_telemetry_drop_counter);
    fprintf(fp, "# HELP kray_skb_drops_total Total kernel SKB drop events observed\n");
    fprintf(fp, "# TYPE kray_skb_drops_total counter\n");
    fprintf(fp, "kray_skb_drops_total %llu\n", (unsigned long long)s_skb_drop_events);
    fprintf(fp, "# HELP kray_tcp_retransmits_total Total TCP retransmit events observed\n");
    fprintf(fp, "# TYPE kray_tcp_retransmits_total counter\n");
    fprintf(fp, "kray_tcp_retransmits_total %llu\n", (unsigned long long)s_tcp_retrans_events);

    if (config.always_on && hist_map_fd >= 0) {
        int ncpus = libbpf_num_possible_cpus();
        if (ncpus > 0) {
            struct kray_always_on_stats_t tot_stats;
            kray_read_always_on_stats(stats_map_fd, ncpus, &tot_stats);
            fprintf(fp, "# HELP kray_always_on_observed_total Total events observed in Always-On mode\n");
            fprintf(fp, "# TYPE kray_always_on_observed_total counter\n");
            fprintf(fp, "kray_always_on_observed_total %llu\n", (unsigned long long)tot_stats.total_observed);
            fprintf(fp, "# HELP kray_always_on_suppressed_total Total fast events suppressed in-kernel\n");
            fprintf(fp, "# TYPE kray_always_on_suppressed_total counter\n");
            fprintf(fp, "kray_always_on_suppressed_total %llu\n", (unsigned long long)tot_stats.suppressed_events);

            struct kray_layer_hist_t *percpu_h = calloc((size_t)ncpus, sizeof(*percpu_h));
            if (percpu_h) {
                fprintf(fp, "# HELP kray_layer_latency_microseconds_sum Total latency sum per OSI layer\n");
                fprintf(fp, "# TYPE kray_layer_latency_microseconds_sum counter\n");
                fprintf(fp, "# HELP kray_layer_latency_microseconds_count Total sample count per OSI layer\n");
                fprintf(fp, "# TYPE kray_layer_latency_microseconds_count counter\n");
                for (uint32_t l = 0; l < KRAY_HIST_LAYERS; l++) {
                    struct kray_layer_hist_t agg_l;
                    memset(&agg_l, 0, sizeof(agg_l));
                    memset(percpu_h, 0, (size_t)ncpus * sizeof(*percpu_h));
                    if (bpf_map_lookup_elem(hist_map_fd, &l, percpu_h) == 0) {
                        kray_hist_aggregate_percpu(percpu_h, ncpus, &agg_l);
                    }
                    const char *lbl = kray_hist_layer_label(l);
                    fprintf(fp, "kray_layer_latency_microseconds_sum{layer=\"%s\"} %.3f\n",
                            lbl, (double)agg_l.sum_ns / 1000.0);
                    fprintf(fp, "kray_layer_latency_microseconds_count{layer=\"%s\"} %llu\n",
                            lbl, (unsigned long long)agg_l.count);
                }
                free(percpu_h);
            }
        }
    }

    int close_rc = fclose(fp);
    if (close_rc != 0 || rename(tmp_path, metrics_path) != 0) {
        unlink(tmp_path);
    }
}

#endif /* KRAY_DAEMON_FORMATTER_H */
