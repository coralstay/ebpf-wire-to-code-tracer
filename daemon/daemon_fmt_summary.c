/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_fmt_summary.c — Diagnostic Verdict, Always-On Histogram & Prometheus
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Public session-end reporters first (print_production_diagnostic_summary,
 *   print_always_on_kernel_histogram, kray_export_prometheus_metrics), followed
 *   by per-CPU BPF map aggregation and table formatting helpers.
 * ==============================================================================
 */
#include "daemon/daemon_formatter.h"
#include "daemon/daemon_hist.h"

/* Forward declarations (top-down stepdown order) */
static void kray_read_always_on_stats(
    int stats_map_fd, int ncpus, struct kray_always_on_stats_t *tot_stats);
static void kray_print_always_on_hist_table(
    FILE *out,
    uint64_t min_latency_ns,
    const struct kray_always_on_stats_t *tot_stats,
    const struct kray_layer_hist_t agg[KRAY_HIST_LAYERS]);
static void kray_export_prometheus_always_on_section(
    FILE *fp, int hist_map_fd, int stats_map_fd);

void print_production_diagnostic_summary(const struct kray_daemon_ctx *daemon_ctx)
{
    const struct kray_daemon_counters *cnt = &daemon_ctx->counters;
    if (daemon_ctx->cfg.json_output || cnt->emitted_event_count == 0)
        return;

    uint8_t bottleneck_slot = 0;
    uint64_t bottleneck_max_ns = 0;
    uint64_t bottleneck_req_id = 0;

    fprintf(stderr, "================================================================================\n");
    fprintf(stderr, " [PRODUCTION DIAGNOSTIC SUMMARY & BOTTLENECK VERDICT]\n");
    fprintf(stderr, " Total Captured Events: %llu | SKB Drops: %llu | TCP Retransmits: %llu | RingBuf Drops: %u\n",
            (unsigned long long)cnt->emitted_event_count,
            (unsigned long long)cnt->skb_drop_events,
            (unsigned long long)cnt->tcp_retrans_events,
            cnt->telemetry_drop_counter);
    fprintf(stderr, "--------------------------------------------------------------------------------\n");
    fprintf(stderr, " %-36s | %8s | %12s | %12s\n", "OSI Layer Stage", "Events", "Avg (us)", "Max (us)");
    fprintf(stderr, "--------------------------------------------------------------------------------\n");

    for (uint8_t slot = 2; slot <= KRAY_STAT_SLOT_APP_GAP; slot++) {
        const struct kray_layer_stats *slot_stats = &daemon_ctx->layer_stats[slot];
        if (slot_stats->count == 0)
            continue;
        const double avg_us = ((double)slot_stats->sum_ns / (double)slot_stats->count) / 1000.0;
        const double max_us = (double)slot_stats->max_ns / 1000.0;
        fprintf(stderr, " %-36s | %8llu | %12.2f | %12.2f\n",
                osi_layer_title(slot),
                (unsigned long long)slot_stats->count,
                avg_us, max_us);
        if (bottleneck_slot == 0 || slot_stats->max_ns > bottleneck_max_ns) {
            bottleneck_max_ns = slot_stats->max_ns;
            bottleneck_slot = slot;
            bottleneck_req_id = slot_stats->max_req_id;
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

void print_always_on_kernel_histogram(
    const struct kray_daemon_ctx *daemon_ctx, int hist_map_fd, int stats_map_fd)
{
    if (!daemon_ctx->cfg.always_on || hist_map_fd < 0)
        return;

    const int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        return;

    struct kray_always_on_stats_t tot_stats = {0};
    kray_read_always_on_stats(stats_map_fd, ncpus, &tot_stats);

    struct kray_layer_hist_t agg[KRAY_HIST_LAYERS] = {0};
    struct kray_layer_hist_t *percpu_h = calloc((size_t)ncpus, sizeof(*percpu_h));
    if (!percpu_h)
        return;

    for (uint32_t layer_idx = 0; layer_idx < KRAY_HIST_LAYERS; layer_idx++) {
        memset(percpu_h, 0, (size_t)ncpus * sizeof(*percpu_h));
        if (bpf_map_lookup_elem(hist_map_fd, &layer_idx, percpu_h) == 0)
            kray_hist_aggregate_percpu(percpu_h, ncpus, &agg[layer_idx]);
    }
    free(percpu_h);

    if (daemon_ctx->cfg.json_output) {
        char json_line[4096] = {0};
        const int written = kray_hist_format_json_line(
            json_line, sizeof(json_line), daemon_ctx->cfg.min_latency_ns, &tot_stats, agg);
        if (written > 0) {
            fputs(json_line, stdout);
            fputc('\n', stdout);
            fflush(stdout);
        }
        return;
    }

    kray_print_always_on_hist_table(stderr, daemon_ctx->cfg.min_latency_ns, &tot_stats, agg);
}

void kray_export_prometheus_metrics(
    const struct kray_daemon_ctx *daemon_ctx,
    const char *metrics_path,
    int hist_map_fd,
    int stats_map_fd)
{
    if (!metrics_path || metrics_path[0] == '\0')
        return;

    char tmp_path[4096] = {0};
    const int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", metrics_path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path))
        return;

    const int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return;
    FILE *fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        unlink(tmp_path);
        return;
    }

    const struct kray_daemon_counters *cnt = &daemon_ctx->counters;
    fprintf(fp, "# HELP kray_telemetry_events_total Total telemetry events emitted by tracer_daemon\n");
    fprintf(fp, "# TYPE kray_telemetry_events_total counter\n");
    fprintf(fp, "kray_telemetry_events_total %llu\n", (unsigned long long)cnt->emitted_event_count);
    fprintf(fp, "# HELP kray_ringbuf_drops_total Total BPF ringbuffer drops observed\n");
    fprintf(fp, "# TYPE kray_ringbuf_drops_total counter\n");
    fprintf(fp, "kray_ringbuf_drops_total %u\n", cnt->telemetry_drop_counter);
    fprintf(fp, "# HELP kray_skb_drops_total Total kernel SKB drop events observed\n");
    fprintf(fp, "# TYPE kray_skb_drops_total counter\n");
    fprintf(fp, "kray_skb_drops_total %llu\n", (unsigned long long)cnt->skb_drop_events);
    fprintf(fp, "# HELP kray_tcp_retransmits_total Total TCP retransmit events observed\n");
    fprintf(fp, "# TYPE kray_tcp_retransmits_total counter\n");
    fprintf(fp, "kray_tcp_retransmits_total %llu\n", (unsigned long long)cnt->tcp_retrans_events);

    if (daemon_ctx->cfg.always_on && hist_map_fd >= 0)
        kray_export_prometheus_always_on_section(fp, hist_map_fd, stats_map_fd);

    const int close_rc = fclose(fp);
    if (close_rc != 0 || rename(tmp_path, metrics_path) != 0)
        unlink(tmp_path);
}

static void kray_read_always_on_stats(
    int stats_map_fd, int ncpus, struct kray_always_on_stats_t *tot_stats)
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
        for (int cpu = 0; cpu < ncpus; cpu++) {
            tot_stats->total_observed       += percpu_st[cpu].total_observed;
            tot_stats->suppressed_events    += percpu_st[cpu].suppressed_events;
            tot_stats->exemplar_emitted     += percpu_st[cpu].exemplar_emitted;
            tot_stats->anomaly_emitted      += percpu_st[cpu].anomaly_emitted;
            tot_stats->stack_capture_errors += percpu_st[cpu].stack_capture_errors;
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
    const double sup_pct = (tot_stats->total_observed > 0)
                               ? (100.0 * (double)tot_stats->suppressed_events /
                                  (double)tot_stats->total_observed)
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
    for (uint32_t layer_idx = 0; layer_idx < KRAY_HIST_LAYERS; layer_idx++) {
        fprintf(out, " %-14s | %8llu | %10.2f | %10.2f | %10.2f | %10.2f | %10.2f\n",
                kray_hist_layer_label(layer_idx),
                (unsigned long long)agg[layer_idx].count,
                kray_hist_quantile_us(&agg[layer_idx], 0.50),
                kray_hist_quantile_us(&agg[layer_idx], 0.95),
                kray_hist_quantile_us(&agg[layer_idx], 0.99),
                kray_hist_quantile_us(&agg[layer_idx], 0.999),
                (double)agg[layer_idx].max_ns / 1000.0);
    }
    fprintf(out, "================================================================================\n");
}

static void kray_export_prometheus_always_on_section(
    FILE *fp, int hist_map_fd, int stats_map_fd)
{
    const int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        return;

    struct kray_always_on_stats_t tot_stats = {0};
    kray_read_always_on_stats(stats_map_fd, ncpus, &tot_stats);
    fprintf(fp, "# HELP kray_always_on_observed_total Total events observed in Always-On mode\n");
    fprintf(fp, "# TYPE kray_always_on_observed_total counter\n");
    fprintf(fp, "kray_always_on_observed_total %llu\n", (unsigned long long)tot_stats.total_observed);
    fprintf(fp, "# HELP kray_always_on_suppressed_total Total fast events suppressed in-kernel\n");
    fprintf(fp, "# TYPE kray_always_on_suppressed_total counter\n");
    fprintf(fp, "kray_always_on_suppressed_total %llu\n",
            (unsigned long long)tot_stats.suppressed_events);

    struct kray_layer_hist_t *percpu_h = calloc((size_t)ncpus, sizeof(*percpu_h));
    if (!percpu_h)
        return;

    fprintf(fp, "# HELP kray_layer_latency_microseconds_sum Total latency sum per OSI layer\n");
    fprintf(fp, "# TYPE kray_layer_latency_microseconds_sum counter\n");
    fprintf(fp, "# HELP kray_layer_latency_microseconds_count Total sample count per OSI layer\n");
    fprintf(fp, "# TYPE kray_layer_latency_microseconds_count counter\n");
    for (uint32_t layer_idx = 0; layer_idx < KRAY_HIST_LAYERS; layer_idx++) {
        struct kray_layer_hist_t agg_layer = {0};
        memset(percpu_h, 0, (size_t)ncpus * sizeof(*percpu_h));
        if (bpf_map_lookup_elem(hist_map_fd, &layer_idx, percpu_h) == 0)
            kray_hist_aggregate_percpu(percpu_h, ncpus, &agg_layer);
        const char *lbl = kray_hist_layer_label(layer_idx);
        fprintf(fp, "kray_layer_latency_microseconds_sum{layer=\"%s\"} %.3f\n",
                lbl, (double)agg_layer.sum_ns / 1000.0);
        fprintf(fp, "kray_layer_latency_microseconds_count{layer=\"%s\"} %llu\n",
                lbl, (unsigned long long)agg_layer.count);
    }
    free(percpu_h);
}
