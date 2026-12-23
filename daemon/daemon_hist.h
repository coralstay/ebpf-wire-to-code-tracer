/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_hist.h — Pure-C Always-On log2 Histogram & Quantile Helpers
 * ==============================================================================
 * Zero-dependency ISO C99/GNU11 helper header (no libbpf or Linux-only headers)
 * shared between the Linux production daemon (daemon/daemon_formatter.h) and
 * the cross-platform macOS/Linux simulation harness (kernel_sim_harness.c).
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

static inline const char *kray_hist_layer_label(uint32_t layer_idx)
{
    switch (layer_idx) {
    case 0: return "L2_DATALINK";
    case 1: return "L3_IP";
    case 2: return "L4_TRANSPORT";
    case 3: return "L4.5_SOCKET";
    case 4: return "L5_SYSCALL";
    case 5: return "L6_SCHED";
    case 6: return "L7_APP";
    default: return "UNKNOWN";
    }
}

static inline double kray_hist_interpolate_bucket_us(
    uint32_t bucket_index,
    uint64_t prev_cum,
    uint64_t bucket_cnt,
    double target,
    double max_us)
{
    double low_us = (bucket_index == 0) ? 0.0 : (double)(1ULL << (bucket_index - 1));
    double high_us = (bucket_index == 0) ? 1.0 : (double)(1ULL << bucket_index);
    if (bucket_index == KRAY_HIST_BUCKETS - 1 && max_us > high_us)
        high_us = max_us;
    double frac = (target - (double)prev_cum) / (double)bucket_cnt;
    if (frac < 0.0)
        frac = 0.0;
    if (frac > 1.0)
        frac = 1.0;
    double est = low_us + frac * (high_us - low_us);
    if (max_us > 0.0 && est > max_us)
        est = max_us;
    return est;
}

static inline double kray_hist_quantile_us(const struct kray_layer_hist_t *h, double q)
{
    if (!h || h->count == 0)
        return 0.0;
    if (q < 0.0)
        q = 0.0;
    if (q > 1.0)
        q = 1.0;

    double target = q * (double)h->count;
    double max_us = (double)h->max_ns / 1000.0;
    uint64_t cum = 0;

    for (uint32_t b = 0; b < KRAY_HIST_BUCKETS; b++) {
        uint64_t cnt = h->buckets[b];
        if (cnt == 0)
            continue;
        uint64_t prev = cum;
        cum += cnt;
        if ((double)cum >= target)
            return kray_hist_interpolate_bucket_us(b, prev, cnt, target, max_us);
    }
    return max_us;
}

static inline void kray_hist_aggregate_percpu(
    const struct kray_layer_hist_t *percpu_slice,
    int ncpus,
    struct kray_layer_hist_t *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!percpu_slice || ncpus <= 0)
        return;

    for (int c = 0; c < ncpus; c++) {
        out->count  += percpu_slice[c].count;
        out->sum_ns += percpu_slice[c].sum_ns;
        if (percpu_slice[c].max_ns > out->max_ns)
            out->max_ns = percpu_slice[c].max_ns;
        for (uint32_t b = 0; b < KRAY_HIST_BUCKETS; b++)
            out->buckets[b] += percpu_slice[c].buckets[b];
    }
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

    double sup_pct = (stats->total_observed > 0)
                         ? (100.0 * (double)stats->suppressed_events / (double)stats->total_observed)
                         : 0.0;

    size_t pos = 0;
    int n = snprintf(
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
    if (n < 0 || (size_t)n >= buf_sz)
        return -1;
    pos = (size_t)n;

    for (uint32_t l = 0; l < KRAY_HIST_LAYERS; l++) {
        double avg_us  = (layers[l].count > 0)
                             ? (((double)layers[l].sum_ns / (double)layers[l].count) / 1000.0)
                             : 0.0;
        double p50_us  = kray_hist_quantile_us(&layers[l], 0.50);
        double p95_us  = kray_hist_quantile_us(&layers[l], 0.95);
        double p99_us  = kray_hist_quantile_us(&layers[l], 0.99);
        double p999_us = kray_hist_quantile_us(&layers[l], 0.999);
        double max_us  = (double)layers[l].max_ns / 1000.0;
        n = snprintf(
            buf + pos, buf_sz - pos,
            "%s\"%s\":{\"count\":%llu,\"avg_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f,\"p999_us\":%.2f,\"max_us\":%.2f}",
            (l > 0) ? "," : "",
            kray_hist_layer_label(l),
            (unsigned long long)layers[l].count,
            avg_us, p50_us, p95_us, p99_us, p999_us, max_us);
        if (n < 0 || (size_t)n >= buf_sz - pos)
            return -1;
        pos += (size_t)n;
    }

    n = snprintf(buf + pos, buf_sz - pos, "}}");
    if (n < 0 || (size_t)n >= buf_sz - pos)
        return -1;
    pos += (size_t)n;
    return (int)pos;
}

#endif /* KRAY_DAEMON_HIST_H */
