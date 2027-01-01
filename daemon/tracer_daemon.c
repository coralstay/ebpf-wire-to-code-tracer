/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/tracer_daemon.c — Modern C17 eBPF Wire-to-Code Telemetry Daemon Main
 * ==============================================================================
 * Top-down stepdown entrypoint (ISO/IEC 9899:2018 C17 / Jens Gustedt Modern C):
 *   Owns struct kray_daemon_ctx on the stack and links 18 cohesive multi-TU .c
 *   modules under daemon/ with zero hidden mutable globals (only POSIX
 *   async-signal-safe g_kray_exiting). Consumes dual BPF_MAP_TYPE_RINGBUF
 *   channels (__bpf_rb_events 64B + __bpf_rb_pkt_events 200B) in a single epoll
 *   loop via ring_buffer__new() + ring_buffer__add().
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

/* Single POSIX async-signal-safe termination flag (ISO C17 section 7.14.1.1) */
volatile sig_atomic_t g_kray_exiting = 0;

/* Forward declarations (top-down stepdown order) */
static void install_signal_handlers(void);
static void init_pinned_map_paths(
    const struct kray_daemon_cfg *cfg, struct kray_daemon_state *st);
static int run_daemon_session(
    struct kray_daemon_ctx *daemon_ctx,
    struct kray_daemon_state *st,
    const uint64_t *uprobe_offsets,
    size_t uprobe_offset_cnt);
static int setup_dual_ring_buffers(
    struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st);
static int configure_bpf_maps_and_autoload(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    size_t uprobe_offset_cnt,
    int *out_skipped_sched);
static int apply_bpf_map_sizing(
    const struct kray_daemon_ctx *daemon_ctx, struct tracer_kernel_bpf *skel);
static size_t scale_low_headroom_bpf_maps(struct tracer_kernel_bpf *skel);
static void run_ringbuf_event_loop(
    const struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st);
static void finalize_daemon_session_outputs(
    struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st);

void kray_daemon_ctx_init(struct kray_daemon_ctx *daemon_ctx)
{
    if (!daemon_ctx)
        return;
    memset(daemon_ctx, 0, sizeof(*daemon_ctx));
    daemon_ctx->cfg.target_port = 8080U;
    daemon_ctx->map_fds.ipv6_addr_map_fd      = -1;
    daemon_ctx->map_fds.req_meta_map_fd       = -1;
    daemon_ctx->map_fds.flow_meta_map_fd      = -1;
    daemon_ctx->map_fds.req_async_meta_map_fd = -1;
    daemon_ctx->map_fds.user_stack_map_fd     = -1;
    kray_perfmap_lru_init(&daemon_ctx->perfmap_lru);
}

void kray_daemon_ctx_destroy(struct kray_daemon_ctx *daemon_ctx)
{
    if (!daemon_ctx)
        return;
    kray_perfmap_lru_destroy(&daemon_ctx->perfmap_lru);
}

void kray_sig_handler(int sig)
{
    (void)sig;
    g_kray_exiting = 1;
}

int main(int argc, char **argv)
{
    /* Stream separation: unbuffered stderr for real-time diagnostic emission */
    setvbuf(stderr, NULL, _IONBF, 0);

    struct kray_daemon_ctx daemon_ctx;
    kray_daemon_ctx_init(&daemon_ctx);

    int exit_code = EX_OK;
    if (!parse_cli_args(&daemon_ctx.cfg, argc, argv, &exit_code)) {
        kray_daemon_ctx_destroy(&daemon_ctx);
        return exit_code;
    }

    install_signal_handlers();

    if (!daemon_ctx.cfg.verbose || daemon_ctx.cfg.json_output) {
        libbpf_set_print(NULL);
    } else {
        fprintf(stderr, "[verbose] Enabled libbpf verifier & BTF relocation debug logging (-v)\n");
    }

    const struct rlimit rlim = { .rlim_cur = RLIM_INFINITY, .rlim_max = RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    const int prereq_err = check_system_prerequisites(&daemon_ctx);
    if (prereq_err != 0) {
        kray_daemon_ctx_destroy(&daemon_ctx);
        if (prereq_err == -EPERM)
            return EX_NOPERM;
        if (prereq_err == -ENOENT)
            return EX_UNAVAILABLE;
        return EX_OSERR;
    }

    print_startup_banner(&daemon_ctx.cfg);

    uint64_t uprobe_offsets[KRAY_MAX_UPROBE_ENTRIES] = {0};
    size_t uprobe_offset_cnt = 0;
    exit_code = resolve_target_uprobe_offsets(
        &daemon_ctx, uprobe_offsets, KRAY_MAX_UPROBE_ENTRIES, &uprobe_offset_cnt);
    if (exit_code != EX_OK) {
        kray_daemon_ctx_destroy(&daemon_ctx);
        return exit_code;
    }

    struct kray_daemon_state st = {0};
    init_pinned_map_paths(&daemon_ctx.cfg, &st);

    exit_code = run_daemon_session(&daemon_ctx, &st, uprobe_offsets, uprobe_offset_cnt);
    cleanup_daemon_state(&daemon_ctx, &st);
    kray_daemon_ctx_destroy(&daemon_ctx);

    if (exit_code == EX_OK && !daemon_ctx.cfg.json_output)
        fprintf(stderr, "[+] All BPF programs safely detached and destroyed. Done.\n");
    return exit_code;
}

static void install_signal_handlers(void)
{
    struct sigaction sa_stop = { .sa_handler = kray_sig_handler };
    sigemptyset(&sa_stop.sa_mask);
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);
    sigaction(SIGHUP, &sa_stop, NULL);
    signal(SIGPIPE, SIG_IGN);
}

static void init_pinned_map_paths(
    const struct kray_daemon_cfg *cfg, struct kray_daemon_state *st)
{
    if (cfg->instance_id && cfg->instance_id[0] != '\0') {
        snprintf(st->pinned_cfg_path, sizeof(st->pinned_cfg_path),
                 "/sys/fs/bpf/kray_runtime_config_map_%s", cfg->instance_id);
        snprintf(st->pinned_ao_cfg_path, sizeof(st->pinned_ao_cfg_path),
                 "/sys/fs/bpf/kray_always_on_cfg_map_%s", cfg->instance_id);
    } else {
        snprintf(st->pinned_cfg_path, sizeof(st->pinned_cfg_path),
                 "/sys/fs/bpf/kray_runtime_config_map");
        snprintf(st->pinned_ao_cfg_path, sizeof(st->pinned_ao_cfg_path),
                 "/sys/fs/bpf/kray_always_on_cfg_map");
    }
}

static int run_daemon_session(
    struct kray_daemon_ctx *daemon_ctx,
    struct kray_daemon_state *st,
    const uint64_t *uprobe_offsets,
    size_t uprobe_offset_cnt)
{
    st->skel = tracer_kernel_bpf__open();
    if (!st->skel) {
        fprintf(stderr, "[-] Failed to open BPF skeleton: %s\n", strerror(errno));
        return EX_SOFTWARE;
    }

    int skipped_sched = 0;
    int exit_code = configure_bpf_maps_and_autoload(
        daemon_ctx, st->skel, uprobe_offset_cnt, &skipped_sched);
    if (exit_code != EX_OK)
        return exit_code;

    const int err = tracer_kernel_bpf__load(st->skel);
    if (err) {
        fprintf(stderr, "[-] BPF Verifier failed to load skeleton: %d (%s)\n",
                err, strerror(err < 0 ? -err : err));
        return EX_SOFTWARE;
    }

    daemon_ctx->map_fds.ipv6_addr_map_fd      = bpf_map__fd(st->skel->maps.__bpf_map_ipv6_addr_map);
    daemon_ctx->map_fds.req_meta_map_fd       = bpf_map__fd(st->skel->maps.__bpf_map_req_meta_map);
    daemon_ctx->map_fds.flow_meta_map_fd      = bpf_map__fd(st->skel->maps.__bpf_map_flow_meta_map);
    daemon_ctx->map_fds.req_async_meta_map_fd = bpf_map__fd(st->skel->maps.__bpf_map_req_async_meta_map);
    daemon_ctx->map_fds.user_stack_map_fd     = bpf_map__fd(st->skel->maps.__bpf_map_user_stack_map);

    unlink(st->pinned_cfg_path);
    unlink(st->pinned_ao_cfg_path);
    exit_code = write_initial_bpf_configs(daemon_ctx, st->skel);
    if (exit_code != EX_OK)
        return exit_code;

    int attached = 0;
    attach_kernel_programs(daemon_ctx, st, &attached);
    if (skipped_sched > 0 && !daemon_ctx->cfg.json_output) {
        fprintf(stderr, "[*] Selective Layer Isolation (L%u): bypassed %d high-frequency L6 scheduler/futex hooks\n",
                daemon_ctx->cfg.filter_layer, skipped_sched);
    }

    attach_optional_xdp(daemon_ctx, st);
    exit_code = attach_optional_uprobes(daemon_ctx, st, uprobe_offsets, uprobe_offset_cnt);
    if (exit_code != EX_OK)
        return exit_code;

    if (bpf_map__pin(st->skel->maps.__bpf_map_runtime_config_map, st->pinned_cfg_path) == 0)
        st->cfg_map_pinned = true;
    if (bpf_map__pin(st->skel->maps.__bpf_map_always_on_cfg_map, st->pinned_ao_cfg_path) == 0)
        st->ao_cfg_map_pinned = true;

    exit_code = setup_dual_ring_buffers(daemon_ctx, st);
    if (exit_code != EX_OK)
        return exit_code;

    if (!daemon_ctx->cfg.json_output) {
        fprintf(stderr, "[+] Attached %d kernel tracepoints/kprobes. Listening for requests...\n", attached);
        fprintf(stderr, "--------------------------------------------------------------------------------\n");
    }

    run_ringbuf_event_loop(daemon_ctx, st);
    finalize_daemon_session_outputs(daemon_ctx, st);
    return EX_OK;
}

static int setup_dual_ring_buffers(
    struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st)
{
    const int events_rb_fd = bpf_map__fd(st->skel->maps.__bpf_rb_events);
    const int pkt_events_rb_fd = bpf_map__fd(st->skel->maps.__bpf_rb_pkt_events);

    st->rb = ring_buffer__new(events_rb_fd, handle_telemetry_event, daemon_ctx, NULL);
    if (!st->rb) {
        fprintf(stderr, "[-] Failed to create BPF events ringbuffer reader: %s\n", strerror(errno));
        return EX_SOFTWARE;
    }
    const int add_err = ring_buffer__add(
        st->rb, pkt_events_rb_fd, handle_packet_sample_event, daemon_ctx);
    if (add_err != 0) {
        fprintf(stderr, "[-] Failed to attach pkt_events ringbuffer via ring_buffer__add: %d (%s)\n",
                add_err, strerror(add_err < 0 ? -add_err : add_err));
        return EX_SOFTWARE;
    }
    return EX_OK;
}

static int configure_bpf_maps_and_autoload(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    size_t uprobe_offset_cnt,
    int *out_skipped_sched)
{
    const int rc = apply_bpf_map_sizing(daemon_ctx, skel);
    if (rc != EX_OK)
        return rc;
    apply_bpf_autoload_filters(daemon_ctx, skel, uprobe_offset_cnt, out_skipped_sched);
    return EX_OK;
}

static int apply_bpf_map_sizing(
    const struct kray_daemon_ctx *daemon_ctx, struct tracer_kernel_bpf *skel)
{
    const struct kray_daemon_cfg *cfg = &daemon_ctx->cfg;
    uint32_t effective_rb_mb = (cfg->ringbuf_mb > 0) ? cfg->ringbuf_mb : KRAY_RINGBUF_DEFAULT_MB;
    bool apply_rb_resize = (cfg->ringbuf_mb > 0);
    size_t scaled_lru_count = 0;

    if (daemon_ctx->cgroup_low_headroom) {
        scaled_lru_count = scale_low_headroom_bpf_maps(skel);
        if (effective_rb_mb > KRAY_RINGBUF_LOW_HEADROOM_CAP_MB)
            effective_rb_mb = KRAY_RINGBUF_LOW_HEADROOM_MB;
        apply_rb_resize = true;
    }
    if (!apply_rb_resize)
        return EX_OK;

    const uint32_t ringbuf_bytes = effective_rb_mb * 1024U * 1024U;
    const int rb_err = bpf_map__set_max_entries(skel->maps.__bpf_rb_events, ringbuf_bytes);
    if (rb_err != 0) {
        fprintf(stderr, "[-] Failed to set BPF ringbuf (__bpf_rb_events) max_entries=%u: %d (%s)\n",
                ringbuf_bytes, rb_err, strerror(-rb_err));
        return EX_SOFTWARE;
    }
    if (daemon_ctx->cgroup_low_headroom) {
        if (cfg->json_output) {
            fprintf(stderr,
                    "{\"info\":\"ADAPTIVE_BPF_MAP_SIZING\",\"lru_max_entries\":%u,\"ringbuf_mb\":%u,\"ringbuf_bytes\":%u,\"pkt_ringbuf_bytes\":%u}\n",
                    KRAY_LOWMEM_LRU_MAX_ENTRIES, effective_rb_mb, ringbuf_bytes,
                    KRAY_PKT_RINGBUF_LOW_HEADROOM_BYTES);
        } else {
            fprintf(stderr,
                    "[*] Adaptive dynamic BPF map sizing: scaled %zu LRU maps to %u entries, __bpf_rb_events to %u MB (%u bytes), and __bpf_rb_pkt_events to %u bytes\n",
                    scaled_lru_count, KRAY_LOWMEM_LRU_MAX_ENTRIES,
                    effective_rb_mb, ringbuf_bytes, KRAY_PKT_RINGBUF_LOW_HEADROOM_BYTES);
        }
    } else if (!cfg->json_output) {
        fprintf(stderr,
                "[*] Configured BPF RingBuf (__bpf_rb_events) max_entries to %u MB (%u bytes)\n",
                effective_rb_mb, ringbuf_bytes);
    }
    return EX_OK;
}

static size_t scale_low_headroom_bpf_maps(struct tracer_kernel_bpf *skel)
{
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
    const size_t scaled_lru_count = sizeof(lru_maps) / sizeof(lru_maps[0]);
    for (size_t idx = 0; idx < scaled_lru_count; idx++) {
        const int map_err = bpf_map__set_max_entries(lru_maps[idx], KRAY_LOWMEM_LRU_MAX_ENTRIES);
        if (map_err != 0) {
            const char *map_name = bpf_map__name(lru_maps[idx]);
            fprintf(stderr, "[!] WARNING: Failed to scale LRU map '%s' to %u entries: %d (%s)\n",
                    map_name ? map_name : "unknown", KRAY_LOWMEM_LRU_MAX_ENTRIES,
                    map_err, strerror(-map_err));
        }
    }
    (void)bpf_map__set_max_entries(skel->maps.__bpf_map_user_stack_map, 512U);
    (void)bpf_map__set_max_entries(
        skel->maps.__bpf_rb_pkt_events, KRAY_PKT_RINGBUF_LOW_HEADROOM_BYTES);
    return scaled_lru_count;
}

static void run_ringbuf_event_loop(
    const struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st)
{
    const int flow_map_fd = bpf_map__fd(st->skel->maps.__bpf_map_ingress_flow_map);
    struct timespec ts_start = {0};
    clock_gettime(CLOCK_MONOTONIC, &ts_start);
    time_t last_sweep_sec = ts_start.tv_sec;

    while (!g_kray_exiting) {
        int polled = ring_buffer__poll(st->rb, 10);
        if (polled == 0)
            polled = ring_buffer__consume(st->rb);
        if (polled < 0 && polled != -EINTR) {
            fprintf(stderr, "[-] Error polling ringbuffer: %d\n", polled);
            break;
        }
        if (polled > 0 && (fflush(stdout) == EOF || ferror(stdout))) {
            g_kray_exiting = 1;
            break;
        }

        struct timespec ts_now = {0};
        clock_gettime(CLOCK_MONOTONIC, &ts_now);
        if (daemon_ctx->cfg.duration_sec > 0) {
            const int64_t elapsed_ms =
                (int64_t)(ts_now.tv_sec - ts_start.tv_sec) * 1000LL +
                (int64_t)(ts_now.tv_nsec - ts_start.tv_nsec) / 1000000LL;
            if (elapsed_ms >= (int64_t)daemon_ctx->cfg.duration_sec * 1000LL)
                break;
        }

        if ((ts_now.tv_sec - last_sweep_sec) >= 10) {
            last_sweep_sec = ts_now.tv_sec;
            sweep_stale_flows(daemon_ctx, flow_map_fd, KRAY_FLOW_STALE_TTL_NS);
        }
    }
}

static void finalize_daemon_session_outputs(
    struct kray_daemon_ctx *daemon_ctx, struct kray_daemon_state *st)
{
    print_production_diagnostic_summary(daemon_ctx);
    const int hist_fd = bpf_map__fd(st->skel->maps.__bpf_map_layer_hist_map);
    const int stats_fd = bpf_map__fd(st->skel->maps.__bpf_map_always_on_stats_map);
    if (daemon_ctx->cfg.always_on)
        print_always_on_kernel_histogram(daemon_ctx, hist_fd, stats_fd);
    if (daemon_ctx->cfg.metrics_file)
        kray_export_prometheus_metrics(daemon_ctx, daemon_ctx->cfg.metrics_file, hist_fd, stats_fd);
    if (!daemon_ctx->cfg.json_output)
        fprintf(stderr, "\n[+] Detaching hooks and stopping tracer_daemon...\n");
}
