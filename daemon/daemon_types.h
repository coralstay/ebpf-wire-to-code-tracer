/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_types.h — Daemon Context Structs, Constants & Signal Declaration
 * ==============================================================================
 * Modern C17 shared types header (zero mutable static global definitions):
 *   All runtime configuration, BPF map file descriptors, telemetry counters,
 *   per-layer statistics, and the 16-slot multi-PID perf-map LRU cache live
 *   explicitly inside struct kray_daemon_ctx passed across translation units.
 *   Only g_kray_exiting (volatile sig_atomic_t) remains process-global for
 *   POSIX async-signal-safe termination (ISO C17 section 7.14.1.1).
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_TYPES_H
#define KRAY_DAEMON_TYPES_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
#include <string.h>
#include <strings.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/resource.h>
#include <getopt.h>
#if defined(__has_include)
#if __has_include(<sysexits.h>)
#include <sysexits.h>
#endif
#else
#include <sysexits.h>
#endif
#ifndef EX_OK
#define EX_OK          0
#endif
#ifndef EX_USAGE
#define EX_USAGE       64
#endif
#ifndef EX_DATAERR
#define EX_DATAERR     65
#endif
#ifndef EX_NOINPUT
#define EX_NOINPUT     66
#endif
#ifndef EX_UNAVAILABLE
#define EX_UNAVAILABLE 69
#endif
#ifndef EX_SOFTWARE
#define EX_SOFTWARE    70
#endif
#ifndef EX_OSERR
#define EX_OSERR       71
#endif
#ifndef EX_NOPERM
#define EX_NOPERM      77
#endif
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#ifdef __linux__
#include <libelf.h>
#include <gelf.h>
#include <linux/if_link.h>
#endif

#ifndef ENOTSUPP
#define ENOTSUPP 524
#endif
#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE (1U << 1)
#endif

#define KRAY_USER_DAEMON
#include "progs/kray_common.h"
#include "tracer_kernel.skel.h"
#include "daemon/daemon_perfmap.h"

#define KRAY_STAT_SLOT_APP_GAP            8U
#define KRAY_LAYER_STAT_SLOTS             9U
#define KRAY_RINGBUF_DEFAULT_MB           4U
#define KRAY_RINGBUF_LOW_HEADROOM_MB      1U
#define KRAY_RINGBUF_LOW_HEADROOM_CAP_MB  2U
#define KRAY_RINGBUF_MAX_MB               256U
#define KRAY_PKT_RINGBUF_LOW_HEADROOM_BYTES (256U * 1024U)
#define KRAY_ALWAYS_ON_DEFAULT_THRESH_NS  10000000ULL /* 10 ms default tail threshold */
#define KRAY_PROFILE_FULL                 0U
#define KRAY_PROFILE_LOW_OVERHEAD         1U

#ifndef KRAY_DAEMON_VERSION
#define KRAY_DAEMON_VERSION "2.0.4"
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#define KRAY_BUILD_ARCH "arm64"
#elif defined(__x86_64__) || defined(_M_X64)
#define KRAY_BUILD_ARCH "amd64"
#else
#define KRAY_BUILD_ARCH "unknown"
#endif

struct kray_layer_stats {
    uint64_t count;
    uint64_t sum_ns;
    uint64_t max_ns;
    uint64_t max_req_id;
};

struct kray_daemon_cfg {
    uint32_t target_pid;
    uint16_t target_port;
    const char *iface;
    const char *binary_path;
    const char *symbol_name;
    const char *instance_id;
    const char *metrics_file;
    uint64_t uprobe_offset;
    uint64_t uprobe_offsets[64];
    size_t uprobe_offset_cnt;
    uint64_t min_latency_ns;
    uint32_t duration_sec;
    uint64_t max_events;
    uint32_t ringbuf_mb;
    uint8_t filter_layer;
    uint8_t hook_profile;
    bool json_output;
    bool verbose;
    bool always_on;
    bool min_latency_set;
    bool capture_packets;
    bool capture_stack;
};

struct kray_daemon_map_fds {
    int ipv6_addr_map_fd;
    int req_meta_map_fd;
    int flow_meta_map_fd;
    int req_async_meta_map_fd;
    int user_stack_map_fd;
};

struct kray_daemon_counters {
    uint64_t telemetry_seq_counter;
    uint64_t emitted_event_count;
    uint32_t telemetry_drop_counter;
    time_t last_drop_alert_ts;
    uint64_t uprobe_rate_window_ns;
    uint32_t uprobe_rate_calls;
    time_t uprobe_rate_alert_ts;
    uint64_t skb_drop_events;
    uint64_t tcp_retrans_events;
    uint64_t captured_pkt_samples;
};

struct kray_daemon_ctx {
    struct kray_daemon_cfg cfg;
    struct kray_daemon_map_fds map_fds;
    struct kray_daemon_counters counters;
    struct kray_layer_stats layer_stats[KRAY_LAYER_STAT_SLOTS];
    struct kray_perfmap_lru_t perfmap_lru;
    bool cgroup_low_headroom;
};

/* Single POSIX async-signal-safe termination flag defined in daemon/tracer_daemon.c */
extern volatile sig_atomic_t g_kray_exiting;

void kray_daemon_ctx_init(struct kray_daemon_ctx *daemon_ctx);
void kray_daemon_ctx_destroy(struct kray_daemon_ctx *daemon_ctx);
void kray_sig_handler(int sig);

#endif /* KRAY_DAEMON_TYPES_H */
