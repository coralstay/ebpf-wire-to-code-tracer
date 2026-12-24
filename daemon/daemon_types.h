/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_types.h — Daemon Configuration, Atomic State & Signal Handling
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_TYPES_H
#define KRAY_DAEMON_TYPES_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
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
#include "../progs/kray_common.h"
#include "../tracer_kernel.skel.h"

static volatile sig_atomic_t exiting = 0;
static bool s_cgroup_low_headroom = false;
static uint64_t s_telemetry_seq_counter = 0;
static uint64_t s_emitted_event_count = 0;
static uint32_t s_telemetry_drop_counter = 0;
static time_t s_last_drop_alert_ts = 0;
static uint64_t s_uprobe_rate_window_ns = 0;
static uint32_t s_uprobe_rate_calls = 0;
static time_t s_uprobe_rate_alert_ts = 0;
static uint64_t s_skb_drop_events = 0;
static uint64_t s_tcp_retrans_events = 0;
static uint64_t s_captured_pkt_samples = 0;
static int s_ipv6_addr_map_fd = -1;
static int s_req_meta_map_fd  = -1;
static int s_flow_meta_map_fd = -1;
static int s_req_async_meta_map_fd = -1;
static int s_user_stack_map_fd     = -1;

struct layer_stats_t {
    uint64_t count;
    uint64_t sum_ns;
    uint64_t max_ns;
    uint64_t max_req_id;
};

#define KRAY_STAT_SLOT_APP_GAP 8U
static struct layer_stats_t s_layer_stats[9];

#define KRAY_RINGBUF_DEFAULT_MB          4U
#define KRAY_RINGBUF_LOW_HEADROOM_MB     1U
#define KRAY_RINGBUF_LOW_HEADROOM_CAP_MB 2U
#define KRAY_RINGBUF_MAX_MB              256U
#define KRAY_ALWAYS_ON_DEFAULT_THRESH_NS 10000000ULL /* 10 ms (10,000 us) default tail threshold */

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

struct daemon_cfg {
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
    bool json_output;
    bool verbose;
    bool always_on;
    bool min_latency_set;
    bool capture_packets;
    bool capture_stack;
};

static struct daemon_cfg config = {
    .target_pid = 0,
    .target_port = 8080,
    .iface = NULL,
    .binary_path = NULL,
    .symbol_name = NULL,
    .uprobe_offset = 0,
    .uprobe_offsets = {0},
    .uprobe_offset_cnt = 0,
    .min_latency_ns = 0,
    .duration_sec = 0,
    .max_events = 0,
    .ringbuf_mb = 0,
    .filter_layer = 0,
    .json_output = false,
    .verbose = false,
    .always_on = false,
    .min_latency_set = false,
    .capture_packets = false,
    .capture_stack = false,
};

static void sig_handler(int sig)
{
    (void)sig;
    exiting = 1;
}

#endif /* KRAY_DAEMON_TYPES_H */
