/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_fmt_event.c — Dedicated 64B Telemetry RingBuf Consumer
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Registered on __bpf_rb_events via ring_buffer__new(..., daemon_ctx, NULL).
 *   Handles strictly 64-byte struct kray_event_t records (200-byte packet
 *   samples are dispatched separately via __bpf_rb_pkt_events).
 * ==============================================================================
 */
#include "daemon/daemon_formatter.h"

enum { KRAY_UPROBE_MAX_CALLS_PER_SEC = 10000U };

/* Forward declarations (top-down stepdown order) */
static bool should_filter_out_event(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_event_t *ev, uint8_t osi);
static bool check_uprobe_rate_limit(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_event_t *ev);
static bool should_suppress_event_by_latency(
    const struct kray_daemon_cfg *cfg, const struct kray_event_t *ev);
static bool classify_event_lifecycle(const struct kray_event_t *ev, bool *out_is_tcp_state);
static void update_layer_telemetry_stats(
    struct kray_daemon_ctx *daemon_ctx,
    const struct kray_event_t *ev,
    uint8_t osi,
    bool is_tcp_state_transition);
static uint32_t compute_traffic_bytes(const struct kray_event_t *ev, bool is_conn_lifecycle);
static uint32_t check_ringbuf_drops(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_event_t *ev);
static void emit_event_json(
    struct kray_daemon_ctx *daemon_ctx,
    const struct kray_event_t *ev,
    uint8_t osi,
    const char *src_ip_str,
    const char *dst_ip_str,
    uint32_t traffic_bytes,
    const char *proto_str,
    uint32_t ev_drop_count,
    bool is_tcp_state_transition);
static void emit_event_text(
    struct kray_daemon_ctx *daemon_ctx,
    const struct kray_event_t *ev,
    const char *src_ip_str,
    const char *dst_ip_str,
    uint32_t traffic_bytes,
    const char *proto_str);

int handle_telemetry_event(void *ctx, void *data, size_t data_sz)
{
    struct kray_daemon_ctx *daemon_ctx = (struct kray_daemon_ctx *)ctx;
    if (!daemon_ctx || data_sz < sizeof(struct kray_event_t))
        return 0;

    /* ARM64 weak memory ordering acquire fence before reading producer ringbuf record */
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    const struct kray_event_t *ev = (const struct kray_event_t *)data;

    const uint64_t seq =
        __atomic_load_n(&daemon_ctx->counters.telemetry_seq_counter, __ATOMIC_ACQUIRE);
    __atomic_store_n(&daemon_ctx->counters.telemetry_seq_counter, seq + 1U, __ATOMIC_RELEASE);

    const uint8_t osi = event_osi_layer(ev->layer_type, ev->call_depth);
    if (should_filter_out_event(daemon_ctx, ev, osi))
        return 0;

    bool is_tcp_state_transition = false;
    const bool is_conn_lifecycle = classify_event_lifecycle(ev, &is_tcp_state_transition);
    update_layer_telemetry_stats(daemon_ctx, ev, osi, is_tcp_state_transition);

    daemon_ctx->counters.emitted_event_count++;
    if (daemon_ctx->cfg.max_events > 0 &&
        daemon_ctx->counters.emitted_event_count >= daemon_ctx->cfg.max_events) {
        g_kray_exiting = 1;
    }

    uint8_t ev_family = 0;
    uint8_t ev_proto = 0;
    resolve_flow_meta(daemon_ctx, ev, &ev_family, &ev_proto);

    char src_ip_str[INET6_ADDRSTRLEN] = "0.0.0.0";
    char dst_ip_str[INET6_ADDRSTRLEN] = "0.0.0.0";
    format_kray_ip(daemon_ctx, ev->src_ip, ev_family, src_ip_str, sizeof(src_ip_str));
    format_kray_ip(daemon_ctx, ev->dst_ip, ev_family, dst_ip_str, sizeof(dst_ip_str));

    const char *proto_str = format_kray_proto(ev, ev_family, ev_proto, is_conn_lifecycle);
    const uint32_t traffic_bytes = compute_traffic_bytes(ev, is_conn_lifecycle);
    const uint32_t ev_drop_count = check_ringbuf_drops(daemon_ctx, ev);

    if (daemon_ctx->cfg.json_output) {
        emit_event_json(
            daemon_ctx, ev, osi, src_ip_str, dst_ip_str, traffic_bytes, proto_str,
            ev_drop_count, is_tcp_state_transition);
        return 0;
    }

    emit_event_text(daemon_ctx, ev, src_ip_str, dst_ip_str, traffic_bytes, proto_str);
    return 0;
}

static bool should_filter_out_event(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_event_t *ev, uint8_t osi)
{
    const struct kray_daemon_cfg *cfg = &daemon_ctx->cfg;
    if (check_uprobe_rate_limit(daemon_ctx, ev))
        return true;
    if (cfg->filter_layer != 0 && osi != cfg->filter_layer)
        return true;
    if (cfg->target_pid != 0 && ev->pid != 0 && ev->pid != cfg->target_pid)
        return true;
    if (should_suppress_event_by_latency(cfg, ev))
        return true;
    if (cfg->max_events > 0 && daemon_ctx->counters.emitted_event_count >= cfg->max_events) {
        g_kray_exiting = 1;
        return true;
    }
    return false;
}

static bool check_uprobe_rate_limit(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_event_t *ev)
{
    if (ev->layer_type != LAYER_USER_FUNC)
        return false;

    struct kray_daemon_counters *cnt = &daemon_ctx->counters;
    struct timespec ts = {0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;

    if (now_ns >= cnt->uprobe_rate_window_ns &&
        now_ns - cnt->uprobe_rate_window_ns >= 1000000000ULL) {
        cnt->uprobe_rate_window_ns = now_ns;
        cnt->uprobe_rate_calls = (ev->is_return == 0) ? 1U : 0U;
        return false;
    }

    if (ev->is_return == 0)
        cnt->uprobe_rate_calls++;
    if (cnt->uprobe_rate_calls > KRAY_UPROBE_MAX_CALLS_PER_SEC) {
        const time_t now_sec = time(NULL);
        if (now_sec - cnt->uprobe_rate_alert_ts >= 2) {
            cnt->uprobe_rate_alert_ts = now_sec;
            if (!daemon_ctx->cfg.json_output) {
                const bool err_color = kray_stream_use_color(STDERR_FILENO);
                fprintf(stderr,
                        "%s[!] WARNING: Adaptive Uprobe Rate-Limiting Guard engaged: "
                        "Call rate exceeded 10,000 calls/sec (%u calls/sec). "
                        "Throttling uprobe telemetry to prevent latency collapse.%s\n",
                        err_color ? "\033[1;33m" : "",
                        cnt->uprobe_rate_calls,
                        err_color ? "\033[0m" : "");
            }
        }
        return true;
    }
    return false;
}

static bool should_suppress_event_by_latency(
    const struct kray_daemon_cfg *cfg, const struct kray_event_t *ev)
{
    if (cfg->always_on || cfg->min_latency_ns == 0 || ev->duration_ns >= cfg->min_latency_ns)
        return false;
    uint8_t anomaly_flags = ev->flags;
    if (ev->layer_type != LAYER_INGRESS_NIC &&
        ev->layer_type != LAYER_KERNEL_NET &&
        ev->layer_type != LAYER_EGRESS_NIC) {
        anomaly_flags &= (uint8_t)(~FLAG_TCP_RST);
    }
    return (anomaly_flags & (FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT | FLAG_TCP_RST)) == 0;
}

static bool classify_event_lifecycle(const struct kray_event_t *ev, bool *out_is_tcp_state)
{
    const bool is_tcp_state = (ev->layer_type == LAYER_KERNEL_NET &&
                               ev->call_depth == OSI_L4_TCP &&
                               ((ev->ip >> 32) & 0xffffU) != 0);
    *out_is_tcp_state = is_tcp_state;
    if (is_tcp_state)
        return true;
    return (ev->req_id == 0 &&
            (ev->flags & (FLAG_TCP_SYN | FLAG_TCP_FIN)) != 0 &&
            (ev->flags & FLAG_TCP_PSH) == 0);
}

static void update_layer_telemetry_stats(
    struct kray_daemon_ctx *daemon_ctx,
    const struct kray_event_t *ev,
    uint8_t osi,
    bool is_tcp_state_transition)
{
    uint8_t stat_slot = osi;
    if (ev->layer_type == LAYER_USER_EXIT && ev->is_return == 0)
        stat_slot = KRAY_STAT_SLOT_APP_GAP;

    const bool skip_app_gap = (stat_slot == KRAY_STAT_SLOT_APP_GAP &&
                               daemon_ctx->cfg.filter_layer != 0 &&
                               daemon_ctx->cfg.filter_layer != 7);

    if (!is_tcp_state_transition && !skip_app_gap &&
        stat_slot >= 2 && stat_slot <= KRAY_STAT_SLOT_APP_GAP &&
        !(osi == 7 && ev->is_return == 0)) {
        struct kray_layer_stats *slot_stats = &daemon_ctx->layer_stats[stat_slot];
        slot_stats->count++;
        slot_stats->sum_ns += ev->duration_ns;
        if (ev->duration_ns > slot_stats->max_ns) {
            slot_stats->max_ns = ev->duration_ns;
            slot_stats->max_req_id = ev->req_id;
        }
    }
    if (ev->flags & FLAG_SKB_DROP)
        daemon_ctx->counters.skb_drop_events++;
    if (ev->flags & FLAG_TCP_RETRANSMIT)
        daemon_ctx->counters.tcp_retrans_events++;
}

static uint32_t compute_traffic_bytes(const struct kray_event_t *ev, bool is_conn_lifecycle)
{
    if (is_conn_lifecycle)
        return 0;
    if (ev->layer_type == LAYER_INGRESS_NIC) {
        const uint32_t l7_bytes = (uint32_t)((ev->ip >> 48) & 0xffffU);
        return (l7_bytes > 0) ? l7_bytes : (uint32_t)(ev->ip & 0xffffU);
    }
    if (ev->layer_type == LAYER_EGRESS_NIC)
        return (uint32_t)(ev->ip & 0xffffU);
    if (ev->layer_type == LAYER_KERNEL_NET &&
        (ev->flags & (FLAG_SKB_DROP | FLAG_TCP_RETRANSMIT)) == 0) {
        const uint32_t l7_bytes = (uint32_t)((ev->ip >> 48) & 0xffffU);
        return (l7_bytes > 0) ? l7_bytes : (uint32_t)(ev->ip & 0xffffU);
    }
    if ((ev->layer_type == LAYER_USER_ENTRY &&
         (ev->call_depth == OSI_L4_SOCKET || ev->call_depth == OSI_L5_SYSCALL_MEM)) ||
        ev->layer_type == LAYER_USER_EXIT) {
        return (uint32_t)(ev->ip & 0xffffffffU);
    }
    return 0;
}

static uint32_t check_ringbuf_drops(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_event_t *ev)
{
    struct kray_daemon_counters *cnt = &daemon_ctx->counters;
    const uint32_t ev_drop_count = __atomic_load_n(&ev->drop_count, __ATOMIC_ACQUIRE);
    const uint32_t last_drop_cnt = __atomic_load_n(&cnt->telemetry_drop_counter, __ATOMIC_ACQUIRE);
    if (ev_drop_count > last_drop_cnt) {
        const uint32_t drops_delta = ev_drop_count - last_drop_cnt;
        __atomic_store_n(&cnt->telemetry_drop_counter, ev_drop_count, __ATOMIC_RELEASE);
        const time_t now = time(NULL);
        if (now - cnt->last_drop_alert_ts >= 2) {
            cnt->last_drop_alert_ts = now;
            if (!daemon_ctx->cfg.json_output) {
                const bool err_color = kray_stream_use_color(STDERR_FILENO);
                fprintf(stderr,
                        "%s[!] WARNING: Ring Buffer Overrun Detected: +%u events dropped (Cumulative: %u)%s\n",
                        err_color ? "\033[1;31m" : "",
                        drops_delta, ev_drop_count,
                        err_color ? "\033[0m" : "");
            }
        }
    }
    return ev_drop_count;
}

static void emit_event_json(
    struct kray_daemon_ctx *daemon_ctx,
    const struct kray_event_t *ev,
    uint8_t osi,
    const char *src_ip_str,
    const char *dst_ip_str,
    uint32_t traffic_bytes,
    const char *proto_str,
    uint32_t ev_drop_count,
    bool is_tcp_state_transition)
{
    printf("{\"req_id\":\"0x%llx\",\"ts\":%llu,\"duration_ns\":%llu,\"layer\":%u,\"layer_type\":%u,\"osi\":%u,\"call_depth\":%u,\"is_ret\":%u,"
           "\"pid\":%u,\"tid\":%u,\"parent_tid\":%u,\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"src_port\":%u,\"dst_port\":%u,"
           "\"payload_bytes\":%u,\"proto\":\"%s\",\"ip\":\"0x%llx\",\"flags\":%u,\"drops\":%u",
           (unsigned long long)ev->req_id, (unsigned long long)ev->timestamp,
           (unsigned long long)ev->duration_ns, ev->layer_type, ev->layer_type,
           osi, ev->call_depth, ev->is_return, ev->pid, ev->tid, ev->parent_tid,
           src_ip_str, dst_ip_str, ev->src_port, ev->dst_port, traffic_bytes,
           proto_str, (unsigned long long)ev->ip, ev->flags, ev_drop_count);
    if (is_tcp_state_transition) {
        printf(",\"old_tcp_state\":%u,\"new_tcp_state\":%u",
               (unsigned int)((ev->ip >> 40) & 0xffU),
               (unsigned int)((ev->ip >> 32) & 0xffU));
    }
    struct kray_async_meta_t async_meta = {0};
    if (kray_lookup_async_meta(daemon_ctx, ev->req_id, &async_meta))
        kray_emit_async_json_fields(daemon_ctx, &async_meta);
    printf("}\n");
    if (fflush(stdout) == EOF || ferror(stdout))
        g_kray_exiting = 1;
}

static void emit_event_text(
    struct kray_daemon_ctx *daemon_ctx,
    const struct kray_event_t *ev,
    const char *src_ip_str,
    const char *dst_ip_str,
    uint32_t traffic_bytes,
    const char *proto_str)
{
    const time_t raw_time = time(NULL);
    struct tm tm_buf = {0};
    char time_str[32] = "00:00:00";
    if (localtime_r(&raw_time, &tm_buf) != NULL)
        strftime(time_str, sizeof(time_str), "%H:%M:%S", &tm_buf);

    const bool out_color = kray_stream_use_color(STDOUT_FILENO);
    const char *color_code = kray_layer_color_code(ev->layer_type, out_color);
    const char *color_reset = out_color ? "\033[0m" : "";
    const char *lname = layer_name(ev->layer_type, ev->call_depth, ev->is_return);

    printf("%s[%s]%s %s%-16s%s req:0x%016llx tid:%-5u | dur:%8.2fus | %s:%-5u -> %s:%-5u",
           color_code, time_str, color_reset, color_code, lname, color_reset,
           (unsigned long long)ev->req_id, ev->tid, (double)ev->duration_ns / 1000.0,
           src_ip_str, ev->src_port, dst_ip_str, ev->dst_port);

    emit_event_tcp_flag_tags(ev);
    emit_event_anomaly_tags(ev);
    emit_event_payload_and_stage_tags(ev, traffic_bytes, proto_str);
    struct kray_async_meta_t async_meta = {0};
    if (kray_lookup_async_meta(daemon_ctx, ev->req_id, &async_meta))
        kray_emit_async_text_suffix(daemon_ctx, &async_meta);
    printf("\n");
    if (fflush(stdout) == EOF || ferror(stdout))
        g_kray_exiting = 1;
}
