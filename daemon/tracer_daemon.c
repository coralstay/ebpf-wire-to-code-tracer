/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * tracer_daemon.c — Production C eBPF Wire-to-Code Telemetry Daemon Entrypoint
 * ==============================================================================
 * Modular Architecture (daemon/<module>.h):
 *   - daemon/daemon_hist.h: In-kernel log2(us) histogram quantile interpolation
 *   - daemon/daemon_types.h: Configuration state, atomic counters & signals
 *   - daemon/daemon_elf_ehframe.h: ELF .symtab/.dynsym resolver & AArch64 .eh_frame RET scan
 *   - daemon/daemon_preflight.h: Privilege, BTF, Cgroups v2 & stripped ELF checks
 *   - daemon/daemon_sweeper.h: 30s TTL orphan flow sweeper, XDP guard & tracefs r2048 kretprobes
 *   - daemon/daemon_formatter.h: Ringbuffer consumer & JSON/ANSI/Always-On histogram output
 *
 * Authoritative CLI Standards:
 *   - Michael Kerrisk, "The Linux Programming Interface" (TLPI), Appendix B
 *   - POSIX IEEE Std 1003.1-2017 Utility Conventions & BSD <sysexits.h>
 * ==============================================================================
 */
#include "daemon/daemon_types.h"
#include "daemon/daemon_preflight.h"
#include "daemon/daemon_sweeper.h"
#include "daemon/daemon_formatter.h"

static bool parse_u64_strict(const char *s, uint64_t min_v, uint64_t max_v, uint64_t *out)
{
    if (!s || *s == '\0' || *s < '0' || *s > '9')
        return false;
    errno = 0;
    char *endptr = NULL;
    unsigned long long val = strtoull(s, &endptr, 10);
    if (errno == ERANGE || endptr == s || *endptr != '\0')
        return false;
    if ((uint64_t)val < min_v || (uint64_t)val > max_v)
        return false;
    if (out)
        *out = (uint64_t)val;
    return true;
}

static void print_usage(const char *prog)
{
    fprintf(stdout, "Usage: %s [options]\n", prog);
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
    fprintf(stdout, "  -P, --packets                 Capture and display live Ingress/Egress wire & L7 packet previews (up to 160B)\n");
    fprintf(stdout, "  -j, --json                    Output telemetry in JSON Lines format to stdout\n");
    fprintf(stdout, "  -v, --verbose                 Enable libbpf debug prints\n");
    fprintf(stdout, "  -V, --version                 Print daemon version and exit\n");
    fprintf(stdout, "  -h, --help                    Show this help message\n");
}

struct kray_daemon_state {
    struct tracer_kernel_bpf *skel;
    struct bpf_link *prog_links[64];
    int prog_link_cnt;
    struct kray_kretprobe_registry kret_reg;
    struct bpf_link *xdp_link;
    int xdp_generic_ifindex;
    struct bpf_link *uprobe_entry_links[64];
    struct bpf_link *uprobe_ret_links[512];
    size_t uprobe_entry_cnt;
    size_t uprobe_ret_cnt;
    char pinned_cfg_path[256];
    bool cfg_map_pinned;
    char pinned_ao_cfg_path[256];
    bool ao_cfg_map_pinned;
    struct ring_buffer *rb;
};

static bool parse_layer_spec(const char *arg, uint8_t *out_layer)
{
    static const struct {
        const char *alias;
        uint8_t layer;
    } kLayerAliases[] = {
        {"l2", 2}, {"xdp", 2}, {"2", 2},
        {"l3", 3}, {"ip", 3}, {"3", 3},
        {"l4", 4}, {"tcp", 4}, {"4", 4},
        {"l5", 5}, {"socket", 5}, {"syscall", 5}, {"5", 5},
        {"l6", 6}, {"sched", 6}, {"handoff", 6}, {"6", 6},
        {"l7", 7}, {"uprobe", 7}, {"app", 7}, {"7", 7},
    };
    if (!arg || !out_layer)
        return false;
    for (size_t idx = 0; idx < sizeof(kLayerAliases) / sizeof(kLayerAliases[0]); idx++) {
        if (strcasecmp(arg, kLayerAliases[idx].alias) == 0) {
            *out_layer = kLayerAliases[idx].layer;
            return true;
        }
    }
    uint64_t val = 0;
    if (!parse_u64_strict(arg, 2, 7, &val))
        return false;
    *out_layer = (uint8_t)val;
    return true;
}

static bool parse_uprobe_offset_list(const char *arg, const char *prog_name)
{
    char off_list_buf[2048] = {0};
    snprintf(off_list_buf, sizeof(off_list_buf), "%s", arg);
    char *saveptr = NULL;
    char *tok = strtok_r(off_list_buf, ",", &saveptr);
    while (tok && config.uprobe_offset_cnt < 64) {
        while (*tok == ' ')
            tok++;
        if (*tok != '\0') {
            errno = 0;
            char *endptr = NULL;
            uint64_t val = (*tok != '-') ? strtoull(tok, &endptr, 16) : 0;
            if (*tok == '-' || errno == ERANGE || endptr == tok || *endptr != '\0') {
                fprintf(stderr, "%s: invalid hex offset '%s'\n", prog_name, tok);
                return false;
            }
            if (val > 0) {
                bool dup = false;
                for (size_t oi = 0; oi < config.uprobe_offset_cnt; oi++) {
                    if (config.uprobe_offsets[oi] == val) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    config.uprobe_offsets[config.uprobe_offset_cnt++] = val;
                    if (config.uprobe_offset == 0)
                        config.uprobe_offset = val;
                }
            }
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
    return true;
}

static bool parse_ringbuf_mb_arg(const char *arg, const char *prog_name, uint32_t *out_mb)
{
    uint64_t val = 0;
    if (!parse_u64_strict(arg, 1, KRAY_RINGBUF_MAX_MB, &val) || ((val & (val - 1)) != 0)) {
        fprintf(stderr, "%s: invalid ringbuf-mb value '%s' (must be a power-of-2 integer in 1..%u MB)\n",
                prog_name, arg, KRAY_RINGBUF_MAX_MB);
        return false;
    }
    long page_size = sysconf(_SC_PAGESIZE);
    uint64_t rb_bytes = val * 1024ULL * 1024ULL;
    if (page_size <= 0 || (rb_bytes % (uint64_t)page_size) != 0) {
        fprintf(stderr, "%s: invalid ringbuf-mb value '%s' (%llu bytes is not a multiple of PAGE_SIZE=%ld)\n",
                prog_name, arg, (unsigned long long)rb_bytes, page_size);
        return false;
    }
    *out_mb = (uint32_t)val;
    return true;
}

enum kray_cli_long_opt {
    OPT_RINGBUF_MB   = 256,
    OPT_ALWAYS_ON    = 257,
    OPT_INSTANCE     = 258,
    OPT_METRICS_FILE = 259,
};

static bool is_instance_id_char(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
}

static bool is_valid_instance_id(const char *s)
{
    if (!s || s[0] == '\0' || strlen(s) > 64)
        return false;
    if (s[0] == '.' || s[0] == '-')
        return false;
    for (const char *p = s; *p != '\0'; p++) {
        if (!is_instance_id_char(*p))
            return false;
    }
    return true;
}

static bool parse_cli_numeric_opt(int opt, const char *arg, const char *prog_name)
{
    uint64_t val = 0;
    switch (opt) {
        case 'p':
            if (!parse_u64_strict(arg, 0, 65535, &val)) {
                fprintf(stderr, "%s: invalid port value '%s' (must be 0..65535)\n", prog_name, arg);
                return false;
            }
            config.target_port = (uint16_t)val;
            return true;
        case 't':
            if (!parse_u64_strict(arg, 0, INT32_MAX, &val)) {
                fprintf(stderr, "%s: invalid PID value '%s' (must be 0..%d)\n", prog_name, arg, INT32_MAX);
                return false;
            }
            config.target_pid = (uint32_t)val;
            return true;
        case 'm':
            if (!parse_u64_strict(arg, 0, UINT64_MAX / 1000ULL, &val)) {
                fprintf(stderr, "%s: invalid min-latency-us value '%s'\n", prog_name, arg);
                return false;
            }
            config.min_latency_ns = val * 1000ULL;
            config.min_latency_set = true;
            return true;
        case 'd':
            if (!parse_u64_strict(arg, 1, 86400, &val)) {
                fprintf(stderr, "%s: invalid duration value '%s' (must be 1..86400 seconds)\n", prog_name, arg);
                return false;
            }
            config.duration_sec = (uint32_t)val;
            return true;
        case 'c':
            if (!parse_u64_strict(arg, 1, UINT64_MAX, &val)) {
                fprintf(stderr, "%s: invalid max-events value '%s' (must be >= 1)\n", prog_name, arg);
                return false;
            }
            config.max_events = val;
            return true;
        case OPT_RINGBUF_MB:
            return parse_ringbuf_mb_arg(arg, prog_name, &config.ringbuf_mb);
        default:
            return false;
    }
}

static void report_cli_parse_error(int opt, int argc, char **argv)
{
    const char *bad_arg = (optind > 0 && optind <= argc) ? argv[optind - 1] : "unknown";
    if (opt == ':') {
        if (optopt == OPT_RINGBUF_MB)
            fprintf(stderr, "%s: option '--ringbuf-mb' requires an argument\n", argv[0]);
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

static bool apply_cli_flag_or_info_opt(
    int opt, const char *prog_name, int *early_exit_code, bool *out_handled)
{
    *out_handled = true;
    switch (opt) {
        case OPT_ALWAYS_ON:
            config.always_on = true;
            return true;
        case 'P':
            config.capture_packets = true;
            return true;
        case 'j':
            config.json_output = true;
            return true;
        case 'v':
            config.verbose = true;
            return true;
        case 'V':
            fprintf(stdout, "tracer_daemon v%s (Linux CO-RE %s)\n",
                    KRAY_DAEMON_VERSION, KRAY_BUILD_ARCH);
            *early_exit_code = EX_OK;
            return false;
        case 'h':
            print_usage(prog_name);
            *early_exit_code = EX_OK;
            return false;
        default:
            *out_handled = false;
            return true;
    }
}

static bool apply_cli_string_opt(int opt, const char *arg)
{
    switch (opt) {
        case 'i':
            config.iface = arg;
            return true;
        case 'b':
            config.binary_path = arg;
            return true;
        case 's':
            config.symbol_name = arg;
            return true;
        case OPT_METRICS_FILE:
            config.metrics_file = arg;
            return true;
        default:
            return false;
    }
}

static bool is_cli_numeric_opt(int opt)
{
    return (opt == 'p' || opt == 't' || opt == 'm' ||
            opt == 'd' || opt == 'c' || opt == OPT_RINGBUF_MB);
}

static bool apply_single_cli_opt(int opt, int argc, char **argv, int *early_exit_code)
{
    bool handled = false;
    bool keep_parsing = apply_cli_flag_or_info_opt(opt, argv[0], early_exit_code, &handled);
    if (handled)
        return keep_parsing;
    if (apply_cli_string_opt(opt, optarg))
        return true;
    if (is_cli_numeric_opt(opt)) {
        if (!parse_cli_numeric_opt(opt, optarg, argv[0])) {
            *early_exit_code = EX_USAGE;
            return false;
        }
        return true;
    }

    switch (opt) {
        case 'L':
            if (!parse_layer_spec(optarg, &config.filter_layer)) {
                fprintf(stderr, "%s: invalid layer '%s' (valid range: 2..7 or names: l2..l7)\n", argv[0], optarg);
                *early_exit_code = EX_USAGE;
                return false;
            }
            return true;
        case 'o':
            if (!parse_uprobe_offset_list(optarg, argv[0])) {
                *early_exit_code = EX_USAGE;
                return false;
            }
            return true;
        case OPT_INSTANCE:
            if (!is_valid_instance_id(optarg)) {
                fprintf(stderr, "%s: invalid --instance '%s' (expected 1..64 chars of [A-Za-z0-9._-])\n", argv[0], optarg);
                *early_exit_code = EX_USAGE;
                return false;
            }
            config.instance_id = optarg;
            return true;
        default:
            report_cli_parse_error(opt, argc, argv);
            *early_exit_code = EX_USAGE;
            return false;
    }
}

static bool parse_cli_args(int argc, char **argv, int *early_exit_code)
{
    static const struct option long_options[] = {
        {"port",           required_argument, NULL, 'p'},
        {"pid",            required_argument, NULL, 't'},
        {"layer",          required_argument, NULL, 'L'},
        {"iface",          required_argument, NULL, 'i'},
        {"binary",         required_argument, NULL, 'b'},
        {"symbol",         required_argument, NULL, 's'},
        {"offset",         required_argument, NULL, 'o'},
        {"min-latency-us", required_argument, NULL, 'm'},
        {"duration",       required_argument, NULL, 'd'},
        {"max-events",     required_argument, NULL, 'c'},
        {"ringbuf-mb",     required_argument, NULL, OPT_RINGBUF_MB},
        {"always-on",      no_argument,       NULL, OPT_ALWAYS_ON},
        {"instance",       required_argument, NULL, OPT_INSTANCE},
        {"metrics-file",   required_argument, NULL, OPT_METRICS_FILE},
        {"packets",        no_argument,       NULL, 'P'},
        {"json",           no_argument,       NULL, 'j'},
        {"verbose",        no_argument,       NULL, 'v'},
        {"version",        no_argument,       NULL, 'V'},
        {"help",           no_argument,       NULL, 'h'},
        {NULL,             0,                 NULL,  0 }
    };

    /*
     * Leading colon (":") in optstring enables Kerrisk TLPI error discrimination:
     * - opt == ':' : Option requires an argument but none was supplied
     * - opt == '?' : Unrecognized option
     */
    int opt;
    while ((opt = getopt_long(argc, argv, ":p:t:L:i:b:s:o:m:d:c:PjvVh", long_options, NULL)) != -1) {
        if (!apply_single_cli_opt(opt, argc, argv, early_exit_code))
            return false;
    }

    if (config.always_on && !config.min_latency_set) {
        config.min_latency_ns = KRAY_ALWAYS_ON_DEFAULT_THRESH_NS;
    }
    return true;
}

static void print_startup_banner(void)
{
    if (config.json_output)
        return;
    fprintf(stderr, "================================================================================\n");
    fprintf(stderr, " [tracer_daemon] Starting 7-Layer Wire-to-Code eBPF Telemetry Collector\n");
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

static bool append_unique_uprobe_offset(
    uint64_t *uprobe_offsets, size_t max_offsets, size_t *cnt, uint64_t off)
{
    if (*cnt >= max_offsets)
        return false;
    for (size_t ui = 0; ui < *cnt; ui++) {
        if (uprobe_offsets[ui] == off)
            return false;
    }
    uprobe_offsets[(*cnt)++] = off;
    if (config.uprobe_offset == 0)
        config.uprobe_offset = off;
    return true;
}

static int resolve_symbol_list_offsets(
    uint64_t *uprobe_offsets, size_t max_offsets, size_t *cnt)
{
    char sym_list_buf[2048] = {0};
    snprintf(sym_list_buf, sizeof(sym_list_buf), "%s", config.symbol_name);
    char *saveptr = NULL;
    char *tok = strtok_r(sym_list_buf, ",", &saveptr);
    while (tok && *cnt < max_offsets) {
        while (*tok == ' ')
            tok++;
        if (*tok != '\0') {
            uint64_t resolved_off = 0;
            char resolved_sym[256] = {0};
            const char *sym_table = ".symtab";
            if (resolve_elf_symbol_offset(
                    config.binary_path, tok, &resolved_off,
                    resolved_sym, sizeof(resolved_sym), &sym_table) &&
                resolved_off > 0 &&
                append_unique_uprobe_offset(uprobe_offsets, max_offsets, cnt, resolved_off) &&
                !config.json_output) {
                fprintf(stderr, "[+] Auto-resolved ELF symbol '%s' -> '%s' (%s) at file offset 0x%llx\n",
                        tok, resolved_sym, sym_table, (unsigned long long)resolved_off);
            }
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
    if (*cnt == 0) {
        fprintf(stderr, "[-] Error: ELF symbol '%s' not found in .symtab or .dynsym of '%s'\n",
                config.symbol_name, config.binary_path);
        return EX_DATAERR;
    }
    return EX_OK;
}

static void warn_stripped_binary(const char *binary_path)
{
    fprintf(stderr, "================================================================================\n");
    fprintf(stderr, " [!] WARNING: Binary '%s' is stripped (no .symtab found).\n", binary_path);
    fprintf(stderr, "     Dynamic function symbol resolution is impossible on stripped binaries.\n");
    fprintf(stderr, " [!] Remediation:\n");
    fprintf(stderr, "     Pass explicit instruction file offset via -o / --offset (e.g. -o 0x1180),\n");
    fprintf(stderr, "     pass -s / --symbol <name> to query .dynsym exported symbols,\n");
    fprintf(stderr, "     or recompile target binary with debug symbols (-g).\n");
    fprintf(stderr, "================================================================================\n");
}

static int resolve_target_uprobe_offsets(uint64_t *uprobe_offsets, size_t max_offsets, size_t *out_cnt)
{
    *out_cnt = 0;
    if (!config.binary_path)
        return EX_OK;

    if (access(config.binary_path, R_OK) != 0) {
        fprintf(stderr, "[-] Target binary '%s' does not exist or is not readable: %s\n",
                config.binary_path, strerror(errno));
        return EX_NOINPUT;
    }

    size_t cnt = 0;
    if (config.uprobe_offset_cnt > 0) {
        for (size_t oi = 0; oi < config.uprobe_offset_cnt && cnt < max_offsets; oi++)
            uprobe_offsets[cnt++] = config.uprobe_offsets[oi];
    } else if (config.uprobe_offset > 0 && cnt < max_offsets) {
        uprobe_offsets[cnt++] = config.uprobe_offset;
    }

    if (config.symbol_name) {
        int rc = resolve_symbol_list_offsets(uprobe_offsets, max_offsets, &cnt);
        if (rc != EX_OK)
            return rc;
    } else if (cnt == 0 && check_elf_stripped(config.binary_path)) {
        warn_stripped_binary(config.binary_path);
    }

    *out_cnt = cnt;
    return EX_OK;
}

static int apply_bpf_map_sizing(struct tracer_kernel_bpf *skel)
{
    /* Dynamic BPF map & RingBuf sizing (cgroup low-memory guard + --ringbuf-mb CLI override) */
    uint32_t effective_rb_mb = (config.ringbuf_mb > 0) ? config.ringbuf_mb : KRAY_RINGBUF_DEFAULT_MB;
    bool apply_rb_resize = (config.ringbuf_mb > 0);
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
        };
        for (size_t mi = 0; mi < sizeof(lru_maps) / sizeof(lru_maps[0]); mi++) {
            int m_err = bpf_map__set_max_entries(lru_maps[mi], 2048);
            if (m_err != 0) {
                const char *mname = bpf_map__name(lru_maps[mi]);
                fprintf(stderr, "[!] WARNING: Failed to scale LRU map '%s' to 2048 entries: %d (%s)\n",
                        mname ? mname : "unknown", m_err, strerror(-m_err));
            }
        }
        if (effective_rb_mb > KRAY_RINGBUF_LOW_HEADROOM_CAP_MB) {
            effective_rb_mb = KRAY_RINGBUF_LOW_HEADROOM_MB;
        }
        apply_rb_resize = true;
    }
    if (apply_rb_resize) {
        uint32_t ringbuf_bytes = effective_rb_mb * 1024U * 1024U;
        int rb_err = bpf_map__set_max_entries(skel->maps.__bpf_rb_events, ringbuf_bytes);
        if (rb_err != 0) {
            fprintf(stderr, "[-] Failed to set BPF ringbuf (__bpf_rb_events) max_entries=%u: %d (%s)\n",
                    ringbuf_bytes, rb_err, strerror(-rb_err));
            return EX_SOFTWARE;
        }
        if (s_cgroup_low_headroom) {
            if (config.json_output) {
                fprintf(stderr,
                        "{\"info\":\"ADAPTIVE_BPF_MAP_SIZING\",\"lru_max_entries\":2048,\"ringbuf_mb\":%u,\"ringbuf_bytes\":%u}\n",
                        effective_rb_mb, ringbuf_bytes);
            } else {
                fprintf(stderr,
                        "[*] Adaptive dynamic BPF map sizing: scaled 8 LRU maps to 2048 entries and __bpf_rb_events to %u MB (%u bytes) to avoid container OOM\n",
                        effective_rb_mb, ringbuf_bytes);
            }
        } else if (!config.json_output) {
            fprintf(stderr,
                    "[*] Configured BPF RingBuf (__bpf_rb_events) max_entries to %u MB (%u bytes)\n",
                    effective_rb_mb, ringbuf_bytes);
        }
    }
    return EX_OK;
}

static bool should_disable_prog_for_layer_filter(const char *sec, int *skipped_sched)
{
    if (config.filter_layer > 0 && config.filter_layer != 6) {
        /* Keep sched_switch active under -L 7 so L7 Uprobe On-CPU vs Off-CPU delta remains accurate */
        if (config.filter_layer == 7 && strcmp(sec, "tp/sched/sched_switch") == 0)
            return false;
        if (strstr(sec, "sched/") != NULL || strstr(sec, "futex") != NULL) {
            (*skipped_sched)++;
            return true;
        }
    }
    if (config.filter_layer >= 2 && config.filter_layer <= 4) {
        return (strstr(sec, "block/") != NULL ||
                strstr(sec, "handle_mm_fault") != NULL ||
                strstr(sec, "epoll") != NULL);
    }
    return false;
}

static void apply_bpf_autoload_filters(
    struct tracer_kernel_bpf *skel,
    size_t uprobe_offset_cnt,
    int *out_skipped_sched)
{
    /* Disable verifier load for BPF programs not needed by active CLI flags / -L layer filter */
    struct bpf_program *prog;
    int skipped_sched = 0;
    bool need_uprobes = (config.binary_path != NULL && uprobe_offset_cnt > 0);
    bpf_object__for_each_program(prog, skel->obj) {
        const char *sec = bpf_program__section_name(prog);
        if (!sec)
            continue;
        if (strncmp(sec, "xdp", 3) == 0) {
            if (!config.iface)
                bpf_program__set_autoload(prog, false);
            continue;
        }
        if (strncmp(sec, "uprobe", 6) == 0 || strncmp(sec, "uretprobe", 9) == 0) {
            if (!need_uprobes)
                bpf_program__set_autoload(prog, false);
            continue;
        }
        if (strcmp(sec, "tp/syscalls/sys_exit_write") == 0 ||
            should_disable_prog_for_layer_filter(sec, &skipped_sched)) {
            bpf_program__set_autoload(prog, false);
        }
    }

    if (out_skipped_sched)
        *out_skipped_sched = skipped_sched;
}

static int configure_bpf_maps_and_autoload(
    struct tracer_kernel_bpf *skel,
    size_t uprobe_offset_cnt,
    int *out_skipped_sched)
{
    int rc = apply_bpf_map_sizing(skel);
    if (rc != EX_OK)
        return rc;
    apply_bpf_autoload_filters(skel, uprobe_offset_cnt, out_skipped_sched);
    return EX_OK;
}

static int write_initial_bpf_configs(struct tracer_kernel_bpf *skel)
{
    int cfg_fd = bpf_map__fd(skel->maps.__bpf_map_runtime_config_map);
    if (cfg_fd < 0) {
        fprintf(stderr, "[-] Failed to obtain runtime_config_map fd\n");
        return EX_SOFTWARE;
    }
    uint32_t zero = 0;
    struct kray_runtime_cfg_t cfg = {
        .target_pid = config.target_pid,
        .target_port = config.target_port,
        .capture_enabled = 1,
        .filter_flags = config.capture_packets ? (uint8_t)KRAY_FILTER_CAPTURE_PACKETS : 0U,
        .config_epoch = 1,
    };
    int cfg_err = bpf_map_update_elem(cfg_fd, &zero, &cfg, BPF_ANY);
    if (cfg_err != 0) {
        int err_no = (cfg_err < 0 && cfg_err != -1) ? -cfg_err : errno;
        fprintf(stderr, "[-] Failed to update runtime_config_map: %d (%s)\n",
                cfg_err, strerror(err_no));
        return EX_SOFTWARE;
    }

    int ao_cfg_fd = bpf_map__fd(skel->maps.__bpf_map_always_on_cfg_map);
    if (ao_cfg_fd < 0) {
        fprintf(stderr, "[-] Failed to obtain always_on_cfg_map fd\n");
        return EX_SOFTWARE;
    }
    struct kray_always_on_cfg_t ao_cfg = {
        .min_latency_ns = config.always_on ? config.min_latency_ns : 0ULL,
        .enabled = config.always_on ? 1U : 0U,
        .exemplar_flags_mask = KRAY_EXEMPLAR_FLAGS_DEFAULT,
    };
    int ao_err = bpf_map_update_elem(ao_cfg_fd, &zero, &ao_cfg, BPF_ANY);
    if (ao_err != 0) {
        int err_no = (ao_err < 0 && ao_err != -1) ? -ao_err : errno;
        fprintf(stderr, "[-] Failed to update always_on_cfg_map: %d (%s)\n",
                ao_err, strerror(err_no));
        return EX_SOFTWARE;
    }

    return EX_OK;
}

static void attach_kernel_programs(struct kray_daemon_state *st, int *out_attached)
{
    int attached = 0;
    kray_init_kretprobe_registry(&st->kret_reg);
    uint32_t kret_maxactive = s_cgroup_low_headroom ? KRAY_KRETPROBE_MAXACTIVE_LOWMEM : KRAY_KRETPROBE_MAXACTIVE_DEFAULT;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, st->skel->obj) {
        if (!bpf_program__autoload(prog))
            continue;
        const char *sec = bpf_program__section_name(prog);
        if (!sec || strncmp(sec, "xdp", 3) == 0 || strncmp(sec, "uprobe", 6) == 0 || strncmp(sec, "uretprobe", 9) == 0)
            continue;
        struct bpf_link *link = kray_attach_kernel_program(prog, sec, &st->kret_reg, kret_maxactive);
        if (libbpf_get_error(link) == 0) {
            if (st->prog_link_cnt < 64) {
                st->prog_links[st->prog_link_cnt++] = link;
            } else {
                bpf_link__destroy(link);
            }
            attached++;
            if (config.verbose && !config.json_output) {
                fprintf(stderr, "[verbose] Attached BPF program '%s' (section '%s')\n",
                        bpf_program__name(prog), sec);
            }
        }
    }
    if (out_attached)
        *out_attached = attached;
}

static void attach_optional_xdp(struct kray_daemon_state *st)
{
    if (!config.iface)
        return;

    int ifindex = (int)if_nametoindex(config.iface);
    if (ifindex == 0) {
        fprintf(stderr, "[!] WARNING: Interface '%s' not found; continuing without XDP link attachment.\n", config.iface);
        return;
    }
    if (ifindex < 0)
        return;

    flush_orphan_xdp(ifindex);

    st->xdp_link = bpf_program__attach_xdp(st->skel->progs.xdp_ingress_filter, ifindex);
    long xdp_err = libbpf_get_error(st->xdp_link);
    if (xdp_err == 0) {
        if (!config.json_output)
            fprintf(stderr, "[+] Attached XDP ingress filter (Native Driver Mode) to interface '%s' (ifindex %d)\n", config.iface, ifindex);
        return;
    }

    /* Fallback to Generic SKB mode on -EOPNOTSUPP / -ENOTSUPP / -EINVAL or any native driver error */
    st->xdp_link = NULL;
    if (!config.json_output) {
        fprintf(stderr, "================================================================================\n");
        fprintf(stderr, " [!] ADVISORY: Native XDP driver attachment failed on interface '%s' (err: %ld: %s).\n",
                config.iface, xdp_err, strerror(-xdp_err));
        fprintf(stderr, "     Notice: Common on VirtIO-Net, AWS ENA, and cloud NICs on ARM64.\n");
        fprintf(stderr, "     Gracefully falling back to Generic SKB mode (XDP_FLAGS_SKB_MODE)...\n");
        fprintf(stderr, "================================================================================\n");
    }
    int prog_fd = bpf_program__fd(st->skel->progs.xdp_ingress_filter);
    int ret = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, NULL);
    if (ret == 0) {
        st->xdp_generic_ifindex = ifindex;
        if (!config.json_output)
            fprintf(stderr, "[+] Attached XDP ingress filter (Generic SKB Mode) to interface '%s' (ifindex %d)\n", config.iface, ifindex);
    } else {
        fprintf(stderr, "[-] Failed to attach XDP in generic SKB mode: %s (ret: %d)\n", strerror(-ret), ret);
    }
}

static void attach_aarch64_unwind_safe_uprobe(
    struct kray_daemon_state *st,
    pid_t uprobe_pid,
    const char *uprobe_bin,
    uint64_t off_val,
    const uint64_t *ret_offs,
    size_t ret_found,
    bool has_bounds)
{
    if (!has_bounds || ret_found == 0) {
        fprintf(stderr,
                "[!] WARNING: Skipping AArch64 uprobe at offset 0x%llx (no RET bounds found for C++ unwind-safe pair)\n",
                (unsigned long long)off_val);
        return;
    }
    if (st->uprobe_ret_cnt + ret_found > 512) {
        fprintf(stderr,
                "[!] WARNING: Skipping uprobe at offset 0x%llx (RET link capacity 512 reached: %zu + %zu)\n",
                (unsigned long long)off_val, st->uprobe_ret_cnt, ret_found);
        return;
    }
    uint64_t cookie_val = off_val | 1ULL;
    LIBBPF_OPTS(bpf_uprobe_opts, eopts,
        .retprobe = false,
        .bpf_cookie = cookie_val,
    );
    struct bpf_link *el = bpf_program__attach_uprobe_opts(
        st->skel->progs.trace_uprobe_entry, uprobe_pid, uprobe_bin, (size_t)off_val, &eopts);
    if (libbpf_get_error(el) != 0)
        return;

    size_t ret_start = st->uprobe_ret_cnt;
    size_t attached_rets = 0;
    for (size_t ri = 0; ri < ret_found && st->uprobe_ret_cnt < 512; ri++) {
        LIBBPF_OPTS(bpf_uprobe_opts, ropts,
            .retprobe = false,
            .bpf_cookie = cookie_val,
        );
        struct bpf_link *rl = bpf_program__attach_uprobe_opts(
            st->skel->progs.trace_uprobe_ret_insn, uprobe_pid, uprobe_bin, (size_t)ret_offs[ri], &ropts);
        if (libbpf_get_error(rl) == 0) {
            st->uprobe_ret_links[st->uprobe_ret_cnt++] = rl;
            attached_rets++;
        }
    }
    if (attached_rets == 0) {
        bpf_link__destroy(el);
        st->uprobe_ret_cnt = ret_start;
        return;
    }
    st->uprobe_entry_links[st->uprobe_entry_cnt++] = el;
    if (!config.json_output) {
        fprintf(stderr, "[+] Attached Uprobes to %s at offset 0x%llx (%zu RET probe(s), unwind-safe)\n",
                config.binary_path, (unsigned long long)off_val, attached_rets);
    }
}

static void attach_standard_uprobe_pair(
    struct kray_daemon_state *st,
    pid_t uprobe_pid,
    const char *uprobe_bin,
    uint64_t off_val)
{
    if (st->uprobe_ret_cnt >= 512) {
        fprintf(stderr,
                "[!] WARNING: Skipping uprobe at offset 0x%llx (RET link capacity 512 reached)\n",
                (unsigned long long)off_val);
        return;
    }
    struct bpf_link *el = bpf_program__attach_uprobe(
        st->skel->progs.trace_uprobe_entry, false, uprobe_pid, uprobe_bin, off_val);
    struct bpf_link *rl = bpf_program__attach_uprobe(
        st->skel->progs.trace_uprobe_return, true, uprobe_pid, uprobe_bin, off_val);
    if (libbpf_get_error(el) == 0 && libbpf_get_error(rl) == 0) {
        st->uprobe_entry_links[st->uprobe_entry_cnt++] = el;
        st->uprobe_ret_links[st->uprobe_ret_cnt++] = rl;
        if (!config.json_output) {
            fprintf(stderr, "[+] Attached Uprobes to %s at offset 0x%llx\n",
                    config.binary_path, (unsigned long long)off_val);
        }
        return;
    }
    if (libbpf_get_error(el) == 0)
        bpf_link__destroy(el);
    if (libbpf_get_error(rl) == 0)
        bpf_link__destroy(rl);
}

static int attach_optional_uprobes(
    struct kray_daemon_state *st,
    const uint64_t *offsets,
    size_t offset_cnt)
{
    if (!config.binary_path || offset_cnt == 0)
        return EX_OK;

    char real_bin_buf[4096] = {0};
    const char *uprobe_bin = realpath(config.binary_path, real_bin_buf) ? real_bin_buf : config.binary_path;
    pid_t uprobe_pid = (config.target_pid > 0) ? (pid_t)config.target_pid : -1;

    for (size_t ui = 0; ui < offset_cnt && st->uprobe_entry_cnt < 64; ui++) {
        uint64_t off_val = offsets[ui];
        uint64_t ret_offs[64] = {0};
        size_t ret_found = 0;
        bool is_aarch64 = false;
        bool has_cpp_eh = false;
        bool has_bounds = collect_elf_func_ret_offsets(
            uprobe_bin, off_val, ret_offs, 64, &ret_found, &is_aarch64, &has_cpp_eh);

        if (is_aarch64 && (has_bounds || has_cpp_eh)) {
            attach_aarch64_unwind_safe_uprobe(
                st, uprobe_pid, uprobe_bin, off_val, ret_offs, ret_found, has_bounds);
        } else {
            attach_standard_uprobe_pair(st, uprobe_pid, uprobe_bin, off_val);
        }
    }

    if (st->uprobe_entry_cnt == 0) {
        fprintf(stderr, "[-] Error: Failed to attach any uprobes to '%s'\n", config.binary_path);
        return EX_SOFTWARE;
    }
    return EX_OK;
}

static void run_ringbuf_event_loop(struct kray_daemon_state *st)
{
    int loop_cnt = 0;
    int flow_map_fd = bpf_map__fd(st->skel->maps.__bpf_map_ingress_flow_map);
    struct timespec ts_start = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts_start);

    while (!exiting) {
        int polled = ring_buffer__poll(st->rb, 100);
        if (polled < 0 && polled != -EINTR) {
            fprintf(stderr, "[-] Error polling ringbuffer: %d\n", polled);
            break;
        }

        if (config.duration_sec > 0) {
            struct timespec ts_now = {0, 0};
            clock_gettime(CLOCK_MONOTONIC, &ts_now);
            int64_t elapsed_ms = (int64_t)(ts_now.tv_sec - ts_start.tv_sec) * 1000LL +
                                 (int64_t)(ts_now.tv_nsec - ts_start.tv_nsec) / 1000000LL;
            if (elapsed_ms >= (int64_t)config.duration_sec * 1000LL) {
                break;
            }
        }

        /* Periodic stale flow context sweep every ~5 seconds (50 iterations * 100ms) */
        if (++loop_cnt >= 50) {
            loop_cnt = 0;
            sweep_stale_flows(flow_map_fd, 30000000000ULL); /* 30 seconds TTL */
        }
    }
}

static void cleanup_daemon_state(struct kray_daemon_state *st)
{
    if (st->xdp_link) {
        bpf_link__destroy(st->xdp_link);
    } else if (st->xdp_generic_ifindex > 0) {
        bpf_xdp_detach(st->xdp_generic_ifindex, XDP_FLAGS_SKB_MODE, NULL);
    }
    for (size_t ui = 0; ui < st->uprobe_entry_cnt; ui++) {
        if (st->uprobe_entry_links[ui])
            bpf_link__destroy(st->uprobe_entry_links[ui]);
    }
    for (size_t ui = 0; ui < st->uprobe_ret_cnt; ui++) {
        if (st->uprobe_ret_links[ui])
            bpf_link__destroy(st->uprobe_ret_links[ui]);
    }
    for (int i = 0; i < st->prog_link_cnt; i++) {
        if (st->prog_links[i])
            bpf_link__destroy(st->prog_links[i]);
    }
    kray_cleanup_kretprobe_registry(&st->kret_reg);

    if (st->skel) {
        if (st->cfg_map_pinned) {
            (void)bpf_map__unpin(st->skel->maps.__bpf_map_runtime_config_map, st->pinned_cfg_path);
            unlink(st->pinned_cfg_path);
        }
        if (st->ao_cfg_map_pinned) {
            (void)bpf_map__unpin(st->skel->maps.__bpf_map_always_on_cfg_map, st->pinned_ao_cfg_path);
            unlink(st->pinned_ao_cfg_path);
        }
        if (st->rb)
            ring_buffer__free(st->rb);
        tracer_kernel_bpf__destroy(st->skel);
    } else if (st->rb) {
        ring_buffer__free(st->rb);
    }
}

static void finalize_daemon_session_outputs(struct kray_daemon_state *st)
{
    print_production_diagnostic_summary();
    int hist_fd = bpf_map__fd(st->skel->maps.__bpf_map_layer_hist_map);
    int stats_fd = bpf_map__fd(st->skel->maps.__bpf_map_always_on_stats_map);
    if (config.always_on)
        print_always_on_kernel_histogram(hist_fd, stats_fd);
    if (config.metrics_file)
        kray_export_prometheus_metrics(config.metrics_file, hist_fd, stats_fd);
    if (!config.json_output)
        fprintf(stderr, "\n[+] Detaching hooks and stopping tracer_daemon...\n");
}

static int run_daemon_session(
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
    int exit_code = configure_bpf_maps_and_autoload(st->skel, uprobe_offset_cnt, &skipped_sched);
    if (exit_code != EX_OK)
        return exit_code;

    int err = tracer_kernel_bpf__load(st->skel);
    if (err) {
        fprintf(stderr, "[-] BPF Verifier failed to load skeleton: %d (%s)\n", err, strerror(err < 0 ? -err : err));
        return EX_SOFTWARE;
    }

    s_ipv6_addr_map_fd = bpf_map__fd(st->skel->maps.__bpf_map_ipv6_addr_map);
    s_req_meta_map_fd  = bpf_map__fd(st->skel->maps.__bpf_map_req_meta_map);
    s_flow_meta_map_fd = bpf_map__fd(st->skel->maps.__bpf_map_flow_meta_map);

    /* Configure runtime settings in BPF map before hooks attach */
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

    /* Pin runtime & always-on config maps ONLY AFTER all kernel probes, XDP, and uprobes finish attaching
     * so live orchestration never dispatches requests before L7 uprobes are active. */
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

int main(int argc, char **argv)
{
    /* Stream separation: unbuffered stderr for real-time diagnostic emission */
    setvbuf(stderr, NULL, _IONBF, 0);

    int exit_code = EX_OK;
    if (!parse_cli_args(argc, argv, &exit_code))
        return exit_code;

    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = sig_handler;
    sigemptyset(&sa_stop.sa_mask);
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);
    sigaction(SIGHUP, &sa_stop, NULL);
    signal(SIGPIPE, SIG_IGN);

    if (!config.verbose || config.json_output) {
        libbpf_set_print(NULL);
    } else {
        fprintf(stderr, "[verbose] Enabled libbpf verifier & BTF relocation debug logging (-v)\n");
    }

    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    /* Pre-flight system and permission checks BEFORE banner output */
    int prereq_err = check_system_prerequisites(config.json_output);
    if (prereq_err != 0) {
        if (prereq_err == -EPERM)
            return EX_NOPERM;
        if (prereq_err == -ENOENT)
            return EX_UNAVAILABLE;
        return EX_OSERR;
    }

    print_startup_banner();

    uint64_t uprobe_offsets[64] = {0};
    size_t uprobe_offset_cnt = 0;
    exit_code = resolve_target_uprobe_offsets(uprobe_offsets, 64, &uprobe_offset_cnt);
    if (exit_code != EX_OK)
        return exit_code;

    struct kray_daemon_state st;
    memset(&st, 0, sizeof(st));
    if (config.instance_id && config.instance_id[0] != '\0') {
        snprintf(st.pinned_cfg_path, sizeof(st.pinned_cfg_path),
                 "/sys/fs/bpf/kray_runtime_config_map_%s", config.instance_id);
        snprintf(st.pinned_ao_cfg_path, sizeof(st.pinned_ao_cfg_path),
                 "/sys/fs/bpf/kray_always_on_cfg_map_%s", config.instance_id);
    } else {
        snprintf(st.pinned_cfg_path, sizeof(st.pinned_cfg_path),
                 "/sys/fs/bpf/kray_runtime_config_map");
        snprintf(st.pinned_ao_cfg_path, sizeof(st.pinned_ao_cfg_path),
                 "/sys/fs/bpf/kray_always_on_cfg_map");
    }

    exit_code = run_daemon_session(&st, uprobe_offsets, uprobe_offset_cnt);
    cleanup_daemon_state(&st);

    if (exit_code == EX_OK && !config.json_output)
        fprintf(stderr, "[+] All BPF programs safely detached and destroyed. Done.\n");

    return exit_code;
}
