/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_hist.h — Pure-C17 Always-On log2 Histogram & Quantile Helpers
 * ==============================================================================
 * Zero-dependency ISO C17 helper header (no libbpf or Linux-only headers)
 * shared between the Linux production daemon (daemon/daemon_fmt_summary.h) and
 * the cross-platform macOS/Linux simulation harness (kernel_sim_harness.c).
 *
 * Layout: Forward declarations first, top-level APIs next, helpers below.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_HIST_H
#define KRAY_DAEMON_HIST_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef PROGS_KRAY_COMMON_H
#ifndef KRAY_USER_DAEMON
#define KRAY_USER_DAEMON
#endif
#include "../progs/kray_common.h"
#endif

/* --------------------------------------------------------------------------
 * Forward Declarations (Public APIs -> Internal Helpers)
 * -------------------------------------------------------------------------- */
static inline const char *kray_hist_layer_label(uint32_t layer_idx);
static inline void kray_hist_aggregate_percpu(
    const struct kray_layer_hist_t *percpu_slice,
    int ncpus,
    struct kray_layer_hist_t *out);
static inline double kray_hist_quantile_us(const struct kray_layer_hist_t *hist, double quantile);
static inline int kray_hist_format_json_line(
    char *buf,
    size_t buf_sz,
    uint64_t min_latency_ns,
    const struct kray_always_on_stats_t *stats,
    const struct kray_layer_hist_t layers[KRAY_HIST_LAYERS]);
static inline double kray_hist_interpolate_bucket_us(
    uint32_t bucket_index,
    uint64_t prev_cum,
    uint64_t bucket_cnt,
    double target,
    double max_us);

/* --------------------------------------------------------------------------
 * Data-Driven Layer Labels & Public Histogram APIs
 * -------------------------------------------------------------------------- */
static inline const char *kray_hist_layer_label(uint32_t layer_idx)
{
    static const char *const kLayerLabels[KRAY_HIST_LAYERS] = {
        [0] = "L2_DATALINK",
        [1] = "L3_IP",
        [2] = "L4_TRANSPORT",
        [3] = "L4.5_SOCKET",
        [4] = "L5_SYSCALL",
        [5] = "L6_SCHED",
        [6] = "L7_APP",
    };
    return (layer_idx < KRAY_HIST_LAYERS) ? kLayerLabels[layer_idx] : "UNKNOWN";
}

static inline void kray_hist_aggregate_percpu(
    const struct kray_layer_hist_t *percpu_slice,
    int ncpus,
    struct kray_layer_hist_t *out)
{
    if (!out)
        return;
    *out = (struct kray_layer_hist_t){0};
    if (!percpu_slice || ncpus <= 0)
        return;

    for (int cpu_idx = 0; cpu_idx < ncpus; cpu_idx++) {
        out->count  += percpu_slice[cpu_idx].count;
        out->sum_ns += percpu_slice[cpu_idx].sum_ns;
        if (percpu_slice[cpu_idx].max_ns > out->max_ns)
            out->max_ns = percpu_slice[cpu_idx].max_ns;
        for (uint32_t bucket = 0; bucket < KRAY_HIST_BUCKETS; bucket++)
            out->buckets[bucket] += percpu_slice[cpu_idx].buckets[bucket];
    }
}

static inline double kray_hist_quantile_us(const struct kray_layer_hist_t *hist, double quantile)
{
    if (!hist || hist->count == 0)
        return 0.0;
    if (quantile < 0.0)
        quantile = 0.0;
    if (quantile > 1.0)
        quantile = 1.0;

    const double target = quantile * (double)hist->count;
    const double max_us = (double)hist->max_ns / 1000.0;
    uint64_t cumulative = 0;

    for (uint32_t bucket = 0; bucket < KRAY_HIST_BUCKETS; bucket++) {
        const uint64_t cnt = hist->buckets[bucket];
        if (cnt == 0)
            continue;
        const uint64_t prev_cum = cumulative;
        cumulative += cnt;
        if ((double)cumulative >= target)
            return kray_hist_interpolate_bucket_us(bucket, prev_cum, cnt, target, max_us);
    }
    return max_us;
}

static inline int kray_hist_format_json_line(
    char *buf,
    size_t buf_sz,
    uint64_t min_latency_ns,
    const struct kray_always_on_stats_t *stats,
    const struct kray_layer_hist_t layers[KRAY_HIST_LAYERS])
{
    if (!buf || buf_sz == 0 || !stats || !layers)
        return -1;

    const double sup_pct = (stats->total_observed > 0)
                               ? (100.0 * (double)stats->suppressed_events / (double)stats->total_observed)
                               : 0.0;

    size_t pos = 0;
    int written = snprintf(
        buf, buf_sz,
        "{\"type\":\"kernel_histogram\",\"always_on\":true,\"min_latency_ns\":%llu,"
        "\"stats\":{\"total_observed\":%llu,\"suppressed_events\":%llu,"
        "\"suppression_pct\":%.2f,\"exemplar_emitted\":%llu,\"anomaly_emitted\":%llu},\"layers\":{",
        (unsigned long long)min_latency_ns,
        (unsigned long long)stats->total_observed,
        (unsigned long long)stats->suppressed_events,
        sup_pct,
        (unsigned long long)stats->exemplar_emitted,
        (unsigned long long)stats->anomaly_emitted);
    if (written < 0 || (size_t)written >= buf_sz)
        return -1;
    pos = (size_t)written;

    for (uint32_t layer = 0; layer < KRAY_HIST_LAYERS; layer++) {
        const double avg_us = (layers[layer].count > 0)
                                  ? (((double)layers[layer].sum_ns / (double)layers[layer].count) / 1000.0)
                                  : 0.0;
        const double p50_us  = kray_hist_quantile_us(&layers[layer], 0.50);
        const double p95_us  = kray_hist_quantile_us(&layers[layer], 0.95);
        const double p99_us  = kray_hist_quantile_us(&layers[layer], 0.99);
        const double p999_us = kray_hist_quantile_us(&layers[layer], 0.999);
        const double max_us  = (double)layers[layer].max_ns / 1000.0;

        written = snprintf(
            buf + pos, buf_sz - pos,
            "%s\"%s\":{\"count\":%llu,\"avg_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,"
            "\"p99_us\":%.2f,\"p999_us\":%.2f,\"max_us\":%.2f}",
            (layer > 0) ? "," : "",
            kray_hist_layer_label(layer),
            (unsigned long long)layers[layer].count,
            avg_us, p50_us, p95_us, p99_us, p999_us, max_us);
        if (written < 0 || (size_t)written >= buf_sz - pos)
            return -1;
        pos += (size_t)written;
    }

    written = snprintf(buf + pos, buf_sz - pos, "}}");
    if (written < 0 || (size_t)written >= buf_sz - pos)
        return -1;
    pos += (size_t)written;
    return (int)pos;
}

/* --------------------------------------------------------------------------
 * Internal Interpolation Helper
 * -------------------------------------------------------------------------- */
static inline double kray_hist_interpolate_bucket_us(
    uint32_t bucket_index,
    uint64_t prev_cum,
    uint64_t bucket_cnt,
    double target,
    double max_us)
{
    const double low_us = (bucket_index == 0) ? 0.0 : (double)(1ULL << (bucket_index - 1));
    double high_us = (bucket_index == 0) ? 1.0 : (double)(1ULL << bucket_index);
    if (bucket_index == KRAY_HIST_BUCKETS - 1 && max_us > high_us)
        high_us = max_us;

    double frac = (target - (double)prev_cum) / (double)bucket_cnt;
    if (frac < 0.0)
        frac = 0.0;
    if (frac > 1.0)
        frac = 1.0;

    double estimate = low_us + frac * (high_us - low_us);
    if (max_us > 0.0 && estimate > max_us)
        estimate = max_us;
    return estimate;
}

#endif /* KRAY_DAEMON_HIST_H */
