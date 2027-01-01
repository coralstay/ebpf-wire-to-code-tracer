/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_cli_usage.c — CLI Help Text & Parse Error Reporting
 * ==============================================================================
 * Separated from daemon/daemon_cli.c so option parsing and help/error
 * presentation each remain compact, single-responsibility C17 units.
 * ==============================================================================
 */
#include "daemon/daemon_cli.h"

void report_cli_parse_error(int opt, int argc, char **argv)
{
    const char *bad_arg = (optind > 0 && optind <= argc) ? argv[optind - 1] : "unknown";
    if (opt == ':') {
        if (optopt == OPT_RINGBUF_MB)
            fprintf(stderr, "%s: option '--ringbuf-mb' requires an argument\n", argv[0]);
        else if (optopt == OPT_PROFILE)
            fprintf(stderr, "%s: option '--profile' requires an argument\n", argv[0]);
        else if (optopt > 0 && optopt < 128)
            fprintf(stderr, "%s: option '-%c' requires an argument\n", argv[0], optopt);
        else
            fprintf(stderr, "%s: option '%s' requires an argument\n", argv[0], bad_arg);
        fprintf(stderr, "Try '%s --help' for more information.\n", argv[0]);
    } else if (opt == '?') {
        if (optopt > 0 && optopt < 128)
            fprintf(stderr, "%s: unrecognized option '-%c'\n", argv[0], optopt);
        else
            fprintf(stderr, "%s: unrecognized option '%s'\n", argv[0], bad_arg);
        fprintf(stderr, "Try '%s --help' for more information.\n", argv[0]);
    } else {
        fprintf(stderr, "%s: unexpected argument vector state\n", argv[0]);
    }
}

void print_usage(const char *prog_name)
{
    fprintf(stdout, "Usage: %s [options]\n", prog_name);
    fprintf(stdout, "eBPF-WireToCode-Tracer C Daemon (Linux CO-RE glibc %s)\n\n", KRAY_BUILD_ARCH);
    fprintf(stdout, "Options:\n");
    fprintf(stdout, "  -p, --port <port>             Target server TCP/UDP port (0..65535, default: 8080, 0 = all)\n");
    fprintf(stdout, "  -t, --pid <pid>               Target process PID/TGID (default: 0 = all)\n");
    fprintf(stdout, "  -L, --layer <2..7>            Filter by specific OSI layer (2:XDP, 3:IP, 4:TCP, 5:Socket, 6:Sched, 7:Uprobe)\n");
    fprintf(stdout, "  -i, --iface <dev>             Attach XDP to network interface (e.g. lo, eth0)\n");
    fprintf(stdout, "  -b, --binary <path>           Target binary or shared library (.so) path for Uprobe tracking\n");
    fprintf(stdout, "  -s, --symbol <name>           Auto-resolve ELF symbol (.symtab/.dynsym) for Uprobe (e.g. SSL_read)\n");
    fprintf(stdout, "  -o, --offset <hex>            Explicit symbol file offset for Uprobe (e.g. 0x1180)\n");
    fprintf(stdout, "  -m, --min-latency-us <us>     Surgical tail-latency threshold filter in microseconds\n");
    fprintf(stdout, "  -d, --duration <sec>          Auto-detach and exit after <sec> seconds\n");
    fprintf(stdout, "  -c, --max-events <count>      Auto-detach and exit after capturing <count> events\n");
    fprintf(stdout, "      --ringbuf-mb <MB>         BPF ring buffer size in MiB (power of 2, 1..%u, default: %u)\n",
            KRAY_RINGBUF_MAX_MB, KRAY_RINGBUF_DEFAULT_MB);
    fprintf(stdout, "      --always-on               Enable in-kernel L2-L7 log2 histogram + tail-latency Exemplar mode\n");
    fprintf(stdout, "      --instance <name>         Optional pin suffix for concurrent daemons (alnum/._-)\n");
    fprintf(stdout, "      --metrics-file <path>     Export Prometheus textfile metrics atomically on exit\n");
    fprintf(stdout, "      --capture-stack           Enable tail-only/anomaly user-space stack trace capture\n");
    fprintf(stdout, "      --profile <mode>          Hook profile: full (default) or low-overhead (prunes high-freq hooks)\n");
    fprintf(stdout, "  -P, --packets                 Capture and display live Ingress/Egress wire & L7 packet previews (up to 160B)\n");
    fprintf(stdout, "  -j, --json                    Output telemetry in JSON Lines format to stdout\n");
    fprintf(stdout, "  -v, --verbose                 Enable libbpf debug prints\n");
    fprintf(stdout, "  -V, --version                 Print daemon version and exit\n");
    fprintf(stdout, "  -h, --help                    Show this help message\n");
}

void print_startup_banner(const struct kray_daemon_cfg *cfg)
{
    if (cfg->json_output)
        return;
    fprintf(stderr, "================================================================================\n");
    fprintf(stderr, " [tracer_daemon v%s (%s)] Starting 7-Layer Wire-to-Code eBPF Telemetry Collector\n",
            KRAY_DAEMON_VERSION, KRAY_BUILD_ARCH);
    const char *iface_label = cfg->iface ? cfg->iface : "none (tracepoint-only; pass -i <dev> for XDP)";
    if (cfg->filter_layer > 0) {
        fprintf(stderr, " Target Port: %u | Target PID: %u | Layer Filter: L%u Only | Interface: %s\n",
                cfg->target_port, cfg->target_pid, cfg->filter_layer, iface_label);
    } else {
        fprintf(stderr, " Target Port: %u | Target PID: %u | Layer Filter: All 7 Layers | Interface: %s\n",
                cfg->target_port, cfg->target_pid, iface_label);
    }
    if (cfg->capture_packets) {
        fprintf(stderr, " Live Packet Preview: ENABLED (Dedicated pkt_events ringbuf, up to %u B/sample)\n",
                KRAY_PKT_SAMPLE_MAX_BYTES);
    }
    if (cfg->hook_profile == KRAY_PROFILE_LOW_OVERHEAD) {
        fprintf(stderr, " Hook Profile: low-overhead (pruned host-wide sched/futex/read/write/mm_fault/block/epoll%s)\n",
                cfg->iface ? "/redundant netif_receive_skb" : "");
    }
    if (cfg->always_on) {
        fprintf(stderr, " Always-On Mode: ENABLED (In-Kernel log2 Histogram + Exemplar >= %llu us / DROP|RETRANS|RST)\n",
                (unsigned long long)(cfg->min_latency_ns / 1000ULL));
    }
    fprintf(stderr, "================================================================================\n");
}
