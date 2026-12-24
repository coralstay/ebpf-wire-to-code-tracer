/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/tracer_daemon.c — Modern C17 eBPF Wire-to-Code Telemetry Daemon Main
 * ==============================================================================
 * Top-down stepdown entrypoint (ISO/IEC 9899:2018 C17 / Jens Gustedt Modern C):
 *   main() sits at the top after explicit forward declarations, delegating to
 *   cohesive single-responsibility headers under daemon/:
 *     - daemon_types.h       : Config state, atomic counters, signals, constants
 *     - daemon_cli.h         : POSIX/TLPI getopt_long parsing & usage
 *     - daemon_elf_ehframe.h : ELF symbols, DWARF .eh_frame & AArch64 RET scan
 *     - daemon_preflight.h   : Capabilities, BTF & cgroup v2 low-memory guard
 *     - daemon_sweeper.h     : 30s TTL flow sweeper & tracefs r2048 kretprobes
 *     - daemon_attach.h      : Autoload pruning, kernel/XDP/uprobe attach & cleanup
 *     - daemon_formatter.h   : Ringbuf event/200B packet consumer & summaries
 * ==============================================================================
 */
#include "daemon/daemon_types.h"
#include "daemon/daemon_cli.h"
#include "daemon/daemon_preflight.h"
#include "daemon/daemon_sweeper.h"
#include "daemon/daemon_attach.h"
#include "daemon/daemon_formatter.h"

enum {
    KRAY_FLOW_SWEEP_INTERVAL_LOOPS = 50,
    KRAY_LOWMEM_LRU_MAX_ENTRIES    = 2048U,
};

static const uint64_t KRAY_FLOW_STALE_TTL_NS = 30000000000ULL; /* 30 seconds */

/* Forward declarations (top-down stepdown order) */
static void install_signal_handlers(void);
static void init_pinned_map_paths(struct kray_daemon_state *st);
static int run_daemon_session(
    struct kray_daemon_state *st, const uint64_t *uprobe_offsets, size_t uprobe_offset_cnt);
static int configure_bpf_maps_and_autoload(
    struct tracer_kernel_bpf *skel, size_t uprobe_offset_cnt, int *out_skipped_sched);
static int apply_bpf_map_sizing(struct tracer_kernel_bpf *skel);
static void run_ringbuf_event_loop(struct kray_daemon_state *st);
static void finalize_daemon_session_outputs(struct kray_daemon_state *st);
static void print_startup_banner(void);

int main(int argc, char **argv)
{
    /* Stream separation: unbuffered stderr for real-time diagnostic emission */
    setvbuf(stderr, NULL, _IONBF, 0);

    int exit_code = EX_OK;
    if (!parse_cli_args(argc, argv, &exit_code))
        return exit_code;

    install_signal_handlers();

    if (!config.verbose || config.json_output) {
        libbpf_set_print(NULL);
    } else {
        fprintf(stderr, "[verbose] Enabled libbpf verifier & BTF relocation debug logging (-v)\n");
    }

    const struct rlimit rlim = { .rlim_cur = RLIM_INFINITY, .rlim_max = RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    const int prereq_err = check_system_prerequisites(config.json_output);
    if (prereq_err != 0) {
        if (prereq_err == -EPERM)
            return EX_NOPERM;
        if (prereq_err == -ENOENT)
            return EX_UNAVAILABLE;
        return EX_OSERR;
    }

    print_startup_banner();

    uint64_t uprobe_offsets[KRAY_MAX_UPROBE_ENTRIES] = {0};
    size_t uprobe_offset_cnt = 0;
    exit_code = resolve_target_uprobe_offsets(
        uprobe_offsets, KRAY_MAX_UPROBE_ENTRIES, &uprobe_offset_cnt);
    if (exit_code != EX_OK)
        return exit_code;

    struct kray_daemon_state st = {0};
    init_pinned_map_paths(&st);

    exit_code = run_daemon_session(&st, uprobe_offsets, uprobe_offset_cnt);
    cleanup_daemon_state(&st);

    if (exit_code == EX_OK && !config.json_output)
        fprintf(stderr, "[+] All BPF programs safely detached and destroyed. Done.\n");
    return exit_code;
}

static void install_signal_handlers(void)
{
    struct sigaction sa_stop = { .sa_handler = sig_handler };
    sigemptyset(&sa_stop.sa_mask);
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);
    sigaction(SIGHUP, &sa_stop, NULL);
    signal(SIGPIPE, SIG_IGN);
}

static void init_pinned_map_paths(struct kray_daemon_state *st)
{
    if (config.instance_id && config.instance_id[0] != '\0') {
        snprintf(st->pinned_cfg_path, sizeof(st->pinned_cfg_path),
                 "/sys/fs/bpf/kray_runtime_config_map_%s", config.instance_id);
        snprintf(st->pinned_ao_cfg_path, sizeof(st->pinned_ao_cfg_path),
                 "/sys/fs/bpf/kray_always_on_cfg_map_%s", config.instance_id);
    } else {
        snprintf(st->pinned_cfg_path, sizeof(st->pinned_cfg_path),
                 "/sys/fs/bpf/kray_runtime_config_map");
        snprintf(st->pinned_ao_cfg_path, sizeof(st->pinned_ao_cfg_path),
                 "/sys/fs/bpf/kray_always_on_cfg_map");
    }
}

static int run_daemon_session(
    struct kray_daemon_state *st, const uint64_t *uprobe_offsets, size_t uprobe_offset_cnt)
{
    st->skel = tracer_kernel_bpf__open();
    if (!st->skel) {
        fprintf(stderr, "[-] Failed to open BPF skeleton: %s\n", strerror(errno));
        return EX_SOFTWARE;
    }

    int skipped_sched = 0;
    int exit_code = configure_bpf_maps_and_autoload(st->skel, uprobe_offset_cnt, &skipped_sched);
    if (exit_code != EX_OK)
        return exit_code;

    const int err = tracer_kernel_bpf__load(st->skel);
    if (err) {
        fprintf(stderr, "[-] BPF Verifier failed to load skeleton: %d (%s)\n",
                err, strerror(err < 0 ? -err : err));
        return EX_SOFTWARE;
    }

    s_ipv6_addr_map_fd      = bpf_map__fd(st->skel->maps.__bpf_map_ipv6_addr_map);
    s_req_meta_map_fd       = bpf_map__fd(st->skel->maps.__bpf_map_req_meta_map);
    s_flow_meta_map_fd      = bpf_map__fd(st->skel->maps.__bpf_map_flow_meta_map);
    s_req_async_meta_map_fd = bpf_map__fd(st->skel->maps.__bpf_map_req_async_meta_map);
    s_user_stack_map_fd     = bpf_map__fd(st->skel->maps.__bpf_map_user_stack_map);

    unlink(st->pinned_cfg_path);
    unlink(st->pinned_ao_cfg_path);
    exit_code = write_initial_bpf_configs(st->skel);
    if (exit_code != EX_OK)
        return exit_code;

    int attached = 0;
    attach_kernel_programs(st, &attached);
    if (skipped_sched > 0 && !config.json_output) {
        fprintf(stderr, "[*] Selective Layer Isolation (L%u): bypassed %d high-frequency L6 scheduler/futex hooks\n",
                config.filter_layer, skipped_sched);
    }

    attach_optional_xdp(st);
    exit_code = attach_optional_uprobes(st, uprobe_offsets, uprobe_offset_cnt);
    if (exit_code != EX_OK)
        return exit_code;

    if (bpf_map__pin(st->skel->maps.__bpf_map_runtime_config_map, st->pinned_cfg_path) == 0)
        st->cfg_map_pinned = true;
    if (bpf_map__pin(st->skel->maps.__bpf_map_always_on_cfg_map, st->pinned_ao_cfg_path) == 0)
        st->ao_cfg_map_pinned = true;

    st->rb = ring_buffer__new(bpf_map__fd(st->skel->maps.__bpf_rb_events), handle_event, NULL, NULL);
    if (!st->rb) {
        fprintf(stderr, "[-] Failed to create BPF ringbuffer reader: %s\n", strerror(errno));
        return EX_SOFTWARE;
    }

    if (!config.json_output) {
        fprintf(stderr, "[+] Attached %d kernel tracepoints/kprobes. Listening for requests...\n", attached);
        fprintf(stderr, "--------------------------------------------------------------------------------\n");
    }

    run_ringbuf_event_loop(st);
    finalize_daemon_session_outputs(st);
    return EX_OK;
}

static int configure_bpf_maps_and_autoload(
    struct tracer_kernel_bpf *skel, size_t uprobe_offset_cnt, int *out_skipped_sched)
{
    const int rc = apply_bpf_map_sizing(skel);
    if (rc != EX_OK)
        return rc;
    apply_bpf_autoload_filters(skel, uprobe_offset_cnt, out_skipped_sched);
    return EX_OK;
}

static int apply_bpf_map_sizing(struct tracer_kernel_bpf *skel)
{
    uint32_t effective_rb_mb = (config.ringbuf_mb > 0) ? config.ringbuf_mb : KRAY_RINGBUF_DEFAULT_MB;
    bool apply_rb_resize = (config.ringbuf_mb > 0);
    size_t scaled_lru_count = 0;
    if (s_cgroup_low_headroom) {
        struct bpf_map *lru_maps[] = {
            skel->maps.__bpf_map_ingress_flow_map,
            skel->maps.__bpf_map_active_ctx_map,
            skel->maps.__bpf_map_egress_flow_map,
            skel->maps.__bpf_map_skb_egress_map,
            skel->maps.__bpf_map_ipv6_addr_map,
            skel->maps.__bpf_map_req_meta_map,
            skel->maps.__bpf_map_flow_meta_map,
            skel->maps.__bpf_map_req_exemplar_map,
            skel->maps.__bpf_map_tid_inflight_map,
            skel->maps.__bpf_map_req_async_meta_map,
        };
        scaled_lru_count = sizeof(lru_maps) / sizeof(lru_maps[0]);
        for (size_t mi = 0; mi < scaled_lru_count; mi++) {
            const int m_err = bpf_map__set_max_entries(lru_maps[mi], KRAY_LOWMEM_LRU_MAX_ENTRIES);
            if (m_err != 0) {
                const char *mname = bpf_map__name(lru_maps[mi]);
                fprintf(stderr, "[!] WARNING: Failed to scale LRU map '%s' to %u entries: %d (%s)\n",
                        mname ? mname : "unknown", KRAY_LOWMEM_LRU_MAX_ENTRIES, m_err, strerror(-m_err));
            }
        }
        (void)bpf_map__set_max_entries(skel->maps.__bpf_map_user_stack_map, 512U);
        if (effective_rb_mb > KRAY_RINGBUF_LOW_HEADROOM_CAP_MB)
            effective_rb_mb = KRAY_RINGBUF_LOW_HEADROOM_MB;
        apply_rb_resize = true;
    }
    if (apply_rb_resize) {
        const uint32_t ringbuf_bytes = effective_rb_mb * 1024U * 1024U;
        const int rb_err = bpf_map__set_max_entries(skel->maps.__bpf_rb_events, ringbuf_bytes);
        if (rb_err != 0) {
            fprintf(stderr, "[-] Failed to set BPF ringbuf (__bpf_rb_events) max_entries=%u: %d (%s)\n",
                    ringbuf_bytes, rb_err, strerror(-rb_err));
            return EX_SOFTWARE;
        }
        if (s_cgroup_low_headroom) {
            if (config.json_output) {
                fprintf(stderr,
                        "{\"info\":\"ADAPTIVE_BPF_MAP_SIZING\",\"lru_max_entries\":%u,\"ringbuf_mb\":%u,\"ringbuf_bytes\":%u}\n",
                        KRAY_LOWMEM_LRU_MAX_ENTRIES, effective_rb_mb, ringbuf_bytes);
            } else {
                fprintf(stderr,
                        "[*] Adaptive dynamic BPF map sizing: scaled %zu LRU maps to %u entries and __bpf_rb_events to %u MB (%u bytes) to avoid container OOM\n",
                        scaled_lru_count,
                        KRAY_LOWMEM_LRU_MAX_ENTRIES, effective_rb_mb, ringbuf_bytes);
            }
        } else if (!config.json_output) {
            fprintf(stderr,
                    "[*] Configured BPF RingBuf (__bpf_rb_events) max_entries to %u MB (%u bytes)\n",
                    effective_rb_mb, ringbuf_bytes);
        }
    }
    return EX_OK;
}

static void run_ringbuf_event_loop(struct kray_daemon_state *st)
{
    int loop_cnt = 0;
    const int flow_map_fd = bpf_map__fd(st->skel->maps.__bpf_map_ingress_flow_map);
    struct timespec ts_start = {0};
    clock_gettime(CLOCK_MONOTONIC, &ts_start);

    while (!exiting) {
        const int polled = ring_buffer__poll(st->rb, 100);
        if (polled < 0 && polled != -EINTR) {
            fprintf(stderr, "[-] Error polling ringbuffer: %d\n", polled);
            break;
        }

        if (config.duration_sec > 0) {
            struct timespec ts_now = {0};
            clock_gettime(CLOCK_MONOTONIC, &ts_now);
            const int64_t elapsed_ms =
                (int64_t)(ts_now.tv_sec - ts_start.tv_sec) * 1000LL +
                (int64_t)(ts_now.tv_nsec - ts_start.tv_nsec) / 1000000LL;
            if (elapsed_ms >= (int64_t)config.duration_sec * 1000LL)
                break;
        }

        if (++loop_cnt >= KRAY_FLOW_SWEEP_INTERVAL_LOOPS) {
            loop_cnt = 0;
            sweep_stale_flows(flow_map_fd, KRAY_FLOW_STALE_TTL_NS);
        }
    }
}

static void finalize_daemon_session_outputs(struct kray_daemon_state *st)
{
    print_production_diagnostic_summary();
    const int hist_fd = bpf_map__fd(st->skel->maps.__bpf_map_layer_hist_map);
    const int stats_fd = bpf_map__fd(st->skel->maps.__bpf_map_always_on_stats_map);
    if (config.always_on)
        print_always_on_kernel_histogram(hist_fd, stats_fd);
    if (config.metrics_file)
        kray_export_prometheus_metrics(config.metrics_file, hist_fd, stats_fd);
    kray_perfmap_free(&s_daemon_perfmap_cache);
    if (!config.json_output)
        fprintf(stderr, "\n[+] Detaching hooks and stopping tracer_daemon...\n");
}

static void print_startup_banner(void)
{
    if (config.json_output)
        return;
    fprintf(stderr, "================================================================================\n");
    fprintf(stderr, " [tracer_daemon v%s (%s)] Starting 7-Layer Wire-to-Code eBPF Telemetry Collector\n",
            KRAY_DAEMON_VERSION, KRAY_BUILD_ARCH);
    const char *iface_label = config.iface ? config.iface : "none (tracepoint-only; pass -i <dev> for XDP)";
    if (config.filter_layer > 0) {
        fprintf(stderr, " Target Port: %u | Target PID: %u | Layer Filter: L%u Only | Interface: %s\n",
                config.target_port, config.target_pid, config.filter_layer, iface_label);
    } else {
        fprintf(stderr, " Target Port: %u | Target PID: %u | Layer Filter: All 7 Layers | Interface: %s\n",
                config.target_port, config.target_pid, iface_label);
    }
    if (config.capture_packets) {
        fprintf(stderr, " Live Packet Preview: ENABLED (Ingress/Egress up to %u B per sample)\n",
                KRAY_PKT_SAMPLE_MAX_BYTES);
    }
    if (config.always_on) {
        fprintf(stderr, " Always-On Mode: ENABLED (In-Kernel log2 Histogram + Exemplar >= %llu us / DROP|RETRANS|RST)\n",
                (unsigned long long)(config.min_latency_ns / 1000ULL));
    }
    fprintf(stderr, "================================================================================\n");
}
