/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_formatter.h — Dual RingBuf Consumers, Async & Summary API
 * ==============================================================================
 * Public C17 header unifying the 5 formatter translation units:
 *   - daemon/daemon_fmt_labels.c  : ANSI color, OSI layer names, IP/flow lookup
 *   - daemon/daemon_fmt_packet.c  : Dedicated pkt_events 200B ringbuf callback
 *   - daemon/daemon_fmt_async.c   : M:N attribution & LRU perf-map stack format
 *   - daemon/daemon_fmt_event.c   : Dedicated events 64B ringbuf callback
 *   - daemon/daemon_fmt_summary.c : Diagnostic verdict, histogram & Prometheus
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_FORMATTER_H
#define KRAY_DAEMON_FORMATTER_H

#include "daemon/daemon_types.h"

/* Dual ring_buffer callbacks registered via ring_buffer__new + ring_buffer__add */
int handle_telemetry_event(void *ctx, void *data, size_t data_sz);
int handle_packet_sample_event(void *ctx, void *data, size_t data_sz);
void handle_pkt_sample(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_pkt_sample_t *pkt);

/* Session-end reporting & Prometheus textfile export */
void print_production_diagnostic_summary(const struct kray_daemon_ctx *daemon_ctx);
void print_always_on_kernel_histogram(
    const struct kray_daemon_ctx *daemon_ctx, int hist_map_fd, int stats_map_fd);
void kray_export_prometheus_metrics(
    const struct kray_daemon_ctx *daemon_ctx,
    const char *metrics_path,
    int hist_map_fd,
    int stats_map_fd);

/* Shared label, flow metadata & async-stack helpers across formatter TUs */
bool kray_stream_use_color(int fd);
const char *kray_layer_color_code(uint8_t layer_type, bool use_color);
uint8_t event_osi_layer(uint8_t layer, uint8_t osi_sublayer);
const char *layer_name(uint8_t layer, uint8_t osi_sublayer, uint8_t is_return);
const char *osi_layer_title(uint8_t osi);
void resolve_flow_meta(
    const struct kray_daemon_ctx *daemon_ctx,
    const struct kray_event_t *ev,
    uint8_t *out_family,
    uint8_t *out_proto);
void format_kray_ip(
    const struct kray_daemon_ctx *daemon_ctx,
    uint32_t raw_ip,
    uint8_t family,
    char *out,
    size_t out_sz);
const char *format_kray_proto(
    const struct kray_event_t *ev, uint8_t family, uint8_t proto, bool is_conn_lifecycle);
bool kray_lookup_async_meta(
    const struct kray_daemon_ctx *daemon_ctx,
    uint64_t req_id,
    struct kray_async_meta_t *out_meta);
void kray_emit_async_json_fields(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_async_meta_t *meta);
void kray_emit_async_text_suffix(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_async_meta_t *meta);
void emit_event_tcp_flag_tags(const struct kray_event_t *ev);
void emit_event_anomaly_tags(const struct kray_event_t *ev);
void emit_event_payload_and_stage_tags(
    const struct kray_event_t *ev, uint32_t traffic_bytes, const char *proto_str);

#endif /* KRAY_DAEMON_FORMATTER_H */
