/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_cli.h — POSIX / Kerrisk TLPI Command-Line Parser & Usage
 * ==============================================================================
 * Modern C17 module (forward-declared top-down layout):
 *   Public entrypoint first (parse_cli_args), followed by option dispatchers,
 *   strict numeric/layer/hex validators, and usage/error formatters.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_CLI_H
#define KRAY_DAEMON_CLI_H

#include "daemon_types.h"

enum kray_cli_long_opt {
    OPT_RINGBUF_MB    = 256,
    OPT_ALWAYS_ON     = 257,
    OPT_INSTANCE      = 258,
    OPT_METRICS_FILE  = 259,
    OPT_CAPTURE_STACK = 260,
};

/* Forward declarations (top-down stepdown order) */
static bool apply_single_cli_opt(int opt, int argc, char **argv, int *early_exit_code);
static bool apply_cli_flag_or_info_opt(
    int opt, const char *prog_name, int *early_exit_code, bool *out_handled);
static bool apply_cli_string_opt(int opt, const char *arg);
static bool is_cli_numeric_opt(int opt);
static bool parse_cli_numeric_opt(int opt, const char *arg, const char *prog_name);
static bool parse_layer_spec(const char *arg, uint8_t *out_layer);
static bool parse_uprobe_offset_list(const char *arg, const char *prog_name);
static bool parse_ringbuf_mb_arg(const char *arg, const char *prog_name, uint32_t *out_mb);
static bool is_valid_instance_id(const char *id_str);
static bool is_instance_id_char(char ch);
static bool parse_u64_strict(const char *str, uint64_t min_v, uint64_t max_v, uint64_t *out);
static void report_cli_parse_error(int opt, int argc, char **argv);
static void print_usage(const char *prog);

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
        {"capture-stack",  no_argument,       NULL, OPT_CAPTURE_STACK},
        {"packets",        no_argument,       NULL, 'P'},
        {"json",           no_argument,       NULL, 'j'},
        {"verbose",        no_argument,       NULL, 'v'},
        {"version",        no_argument,       NULL, 'V'},
        {"help",           no_argument,       NULL, 'h'},
        {NULL,             0,                 NULL,  0 },
    };

    /* Leading ':' enables TLPI discrimination between missing-arg (':') and unknown ('?') */
    int opt = 0;
    while ((opt = getopt_long(argc, argv, ":p:t:L:i:b:s:o:m:d:c:PjvVh", long_options, NULL)) != -1) {
        if (!apply_single_cli_opt(opt, argc, argv, early_exit_code))
            return false;
    }

    if (config.always_on && !config.min_latency_set)
        config.min_latency_ns = KRAY_ALWAYS_ON_DEFAULT_THRESH_NS;
    return true;
}

static bool apply_single_cli_opt(int opt, int argc, char **argv, int *early_exit_code)
{
    bool handled = false;
    const bool keep_parsing = apply_cli_flag_or_info_opt(opt, argv[0], early_exit_code, &handled);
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
            fprintf(stderr, "%s: invalid layer '%s' (valid range: 2..7 or names: l2..l7)\n",
                    argv[0], optarg);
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
            fprintf(stderr, "%s: invalid --instance '%s' (expected 1..64 chars of [A-Za-z0-9._-])\n",
                    argv[0], optarg);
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

static bool apply_cli_flag_or_info_opt(
    int opt, const char *prog_name, int *early_exit_code, bool *out_handled)
{
    *out_handled = true;
    switch (opt) {
    case OPT_ALWAYS_ON:
        config.always_on = true;
        return true;
    case OPT_CAPTURE_STACK:
        config.capture_stack = true;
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
    case 'i': config.iface = arg; return true;
    case 'b': config.binary_path = arg; return true;
    case 's': config.symbol_name = arg; return true;
    case OPT_METRICS_FILE: config.metrics_file = arg; return true;
    default: return false;
    }
}

static bool is_cli_numeric_opt(int opt)
{
    return (opt == 'p' || opt == 't' || opt == 'm' ||
            opt == 'd' || opt == 'c' || opt == OPT_RINGBUF_MB);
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

static bool parse_layer_spec(const char *arg, uint8_t *out_layer)
{
    static const struct {
        const char *alias;
        uint8_t layer;
    } k_layer_aliases[] = {
        {"l2", 2}, {"xdp", 2}, {"2", 2},
        {"l3", 3}, {"ip", 3}, {"3", 3},
        {"l4", 4}, {"tcp", 4}, {"4", 4},
        {"l5", 5}, {"socket", 5}, {"syscall", 5}, {"5", 5},
        {"l6", 6}, {"sched", 6}, {"handoff", 6}, {"6", 6},
        {"l7", 7}, {"uprobe", 7}, {"app", 7}, {"7", 7},
    };
    if (!arg || !out_layer)
        return false;
    for (size_t idx = 0; idx < sizeof(k_layer_aliases) / sizeof(k_layer_aliases[0]); idx++) {
        if (strcasecmp(arg, k_layer_aliases[idx].alias) == 0) {
            *out_layer = k_layer_aliases[idx].layer;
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
            const uint64_t val = (*tok != '-') ? strtoull(tok, &endptr, 16) : 0;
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
    const long page_size = sysconf(_SC_PAGESIZE);
    const uint64_t rb_bytes = val * 1024ULL * 1024ULL;
    if (page_size <= 0 || (rb_bytes % (uint64_t)page_size) != 0) {
        fprintf(stderr, "%s: invalid ringbuf-mb value '%s' (%llu bytes is not a multiple of PAGE_SIZE=%ld)\n",
                prog_name, arg, (unsigned long long)rb_bytes, page_size);
        return false;
    }
    *out_mb = (uint32_t)val;
    return true;
}

static bool is_valid_instance_id(const char *id_str)
{
    if (!id_str || id_str[0] == '\0' || strlen(id_str) > 64)
        return false;
    if (id_str[0] == '.' || id_str[0] == '-')
        return false;
    for (const char *ptr = id_str; *ptr != '\0'; ptr++) {
        if (!is_instance_id_char(*ptr))
            return false;
    }
    return true;
}

static bool is_instance_id_char(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
}

static bool parse_u64_strict(const char *str, uint64_t min_v, uint64_t max_v, uint64_t *out)
{
    if (!str || *str == '\0' || *str < '0' || *str > '9')
        return false;
    errno = 0;
    char *endptr = NULL;
    const unsigned long long val = strtoull(str, &endptr, 10);
    if (errno == ERANGE || endptr == str || *endptr != '\0')
        return false;
    if ((uint64_t)val < min_v || (uint64_t)val > max_v)
        return false;
    if (out)
        *out = (uint64_t)val;
    return true;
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
    fprintf(stdout, "      --capture-stack           Enable tail-only/anomaly user-space stack trace capture\n");
    fprintf(stdout, "  -P, --packets                 Capture and display live Ingress/Egress wire & L7 packet previews (up to 160B)\n");
    fprintf(stdout, "  -j, --json                    Output telemetry in JSON Lines format to stdout\n");
    fprintf(stdout, "  -v, --verbose                 Enable libbpf debug prints\n");
    fprintf(stdout, "  -V, --version                 Print daemon version and exit\n");
    fprintf(stdout, "  -h, --help                    Show this help message\n");
}

#endif /* KRAY_DAEMON_CLI_H */
