/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_cli.c — POSIX / Kerrisk TLPI Command-Line Option Parser
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Populates struct kray_daemon_cfg explicitly with strict range, power-of-2
 *   ringbuf, layer alias, and hexadecimal offset validation. Usage and parse
 *   error formatting live in daemon/daemon_cli_usage.c.
 * ==============================================================================
 */
#include "daemon/daemon_cli.h"

/* Forward declarations (top-down stepdown order) */
static bool apply_single_cli_opt(
    struct kray_daemon_cfg *cfg, int opt, int argc, char **argv, int *early_exit_code);
static bool apply_cli_flag_or_info_opt(
    struct kray_daemon_cfg *cfg,
    int opt,
    const char *prog_name,
    int *early_exit_code,
    bool *out_handled);
static bool apply_cli_string_opt(struct kray_daemon_cfg *cfg, int opt, const char *arg);
static bool is_cli_numeric_opt(int opt);
static bool parse_cli_numeric_opt(
    struct kray_daemon_cfg *cfg, int opt, const char *arg, const char *prog_name);
static bool parse_layer_spec(const char *arg, uint8_t *out_layer);
static bool parse_profile_spec(const char *arg, uint8_t *out_profile);
static bool parse_uprobe_offset_list(
    struct kray_daemon_cfg *cfg, const char *arg, const char *prog_name);
static bool parse_ringbuf_mb_arg(const char *arg, const char *prog_name, uint32_t *out_mb);
static bool is_valid_instance_id(const char *id_str);
static bool is_instance_id_char(char ch);
static bool parse_u64_strict(const char *str, uint64_t min_val, uint64_t max_val, uint64_t *out);

bool parse_cli_args(
    struct kray_daemon_cfg *cfg, int argc, char **argv, int *early_exit_code)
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
        {"profile",        required_argument, NULL, OPT_PROFILE},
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
        if (!apply_single_cli_opt(cfg, opt, argc, argv, early_exit_code))
            return false;
    }

    if (cfg->always_on && !cfg->min_latency_set)
        cfg->min_latency_ns = KRAY_ALWAYS_ON_DEFAULT_THRESH_NS;
    return true;
}

static bool apply_single_cli_opt(
    struct kray_daemon_cfg *cfg, int opt, int argc, char **argv, int *early_exit_code)
{
    bool handled = false;
    const bool keep_parsing =
        apply_cli_flag_or_info_opt(cfg, opt, argv[0], early_exit_code, &handled);
    if (handled)
        return keep_parsing;
    if (apply_cli_string_opt(cfg, opt, optarg))
        return true;
    if (is_cli_numeric_opt(opt)) {
        if (!parse_cli_numeric_opt(cfg, opt, optarg, argv[0])) {
            *early_exit_code = EX_USAGE;
            return false;
        }
        return true;
    }

    switch (opt) {
    case 'L':
        if (!parse_layer_spec(optarg, &cfg->filter_layer)) {
            fprintf(stderr, "%s: invalid layer '%s' (valid range: 2..7 or names: l2..l7)\n",
                    argv[0], optarg);
            *early_exit_code = EX_USAGE;
            return false;
        }
        return true;
    case 'o':
        if (!parse_uprobe_offset_list(cfg, optarg, argv[0])) {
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
        cfg->instance_id = optarg;
        return true;
    case OPT_PROFILE:
        if (!parse_profile_spec(optarg, &cfg->hook_profile)) {
            fprintf(stderr, "%s: invalid --profile '%s' (expected 'full' or 'low-overhead')\n",
                    argv[0], optarg);
            *early_exit_code = EX_USAGE;
            return false;
        }
        return true;
    default:
        report_cli_parse_error(opt, argc, argv);
        *early_exit_code = EX_USAGE;
        return false;
    }
}

static bool apply_cli_flag_or_info_opt(
    struct kray_daemon_cfg *cfg,
    int opt,
    const char *prog_name,
    int *early_exit_code,
    bool *out_handled)
{
    *out_handled = true;
    switch (opt) {
    case OPT_ALWAYS_ON:
        cfg->always_on = true;
        return true;
    case OPT_CAPTURE_STACK:
        cfg->capture_stack = true;
        return true;
    case 'P':
        cfg->capture_packets = true;
        return true;
    case 'j':
        cfg->json_output = true;
        return true;
    case 'v':
        cfg->verbose = true;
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

static bool apply_cli_string_opt(struct kray_daemon_cfg *cfg, int opt, const char *arg)
{
    switch (opt) {
    case 'i': cfg->iface = arg; return true;
    case 'b': cfg->binary_path = arg; return true;
    case 's': cfg->symbol_name = arg; return true;
    case OPT_METRICS_FILE: cfg->metrics_file = arg; return true;
    default: return false;
    }
}

static bool is_cli_numeric_opt(int opt)
{
    return (opt == 'p' || opt == 't' || opt == 'm' ||
            opt == 'd' || opt == 'c' || opt == OPT_RINGBUF_MB);
}

static bool parse_cli_numeric_opt(
    struct kray_daemon_cfg *cfg, int opt, const char *arg, const char *prog_name)
{
    uint64_t parsed_val = 0;
    switch (opt) {
    case 'p':
        if (!parse_u64_strict(arg, 0, 65535, &parsed_val)) {
            fprintf(stderr, "%s: invalid port value '%s' (must be 0..65535)\n", prog_name, arg);
            return false;
        }
        cfg->target_port = (uint16_t)parsed_val;
        return true;
    case 't':
        if (!parse_u64_strict(arg, 0, INT32_MAX, &parsed_val)) {
            fprintf(stderr, "%s: invalid PID value '%s' (must be 0..%d)\n",
                    prog_name, arg, INT32_MAX);
            return false;
        }
        cfg->target_pid = (uint32_t)parsed_val;
        return true;
    case 'm':
        if (!parse_u64_strict(arg, 0, UINT64_MAX / 1000ULL, &parsed_val)) {
            fprintf(stderr, "%s: invalid min-latency-us value '%s'\n", prog_name, arg);
            return false;
        }
        cfg->min_latency_ns = parsed_val * 1000ULL;
        cfg->min_latency_set = true;
        return true;
    case 'd':
        if (!parse_u64_strict(arg, 1, 86400, &parsed_val)) {
            fprintf(stderr, "%s: invalid duration value '%s' (must be 1..86400 seconds)\n",
                    prog_name, arg);
            return false;
        }
        cfg->duration_sec = (uint32_t)parsed_val;
        return true;
    case 'c':
        if (!parse_u64_strict(arg, 1, UINT64_MAX, &parsed_val)) {
            fprintf(stderr, "%s: invalid max-events value '%s' (must be >= 1)\n", prog_name, arg);
            return false;
        }
        cfg->max_events = parsed_val;
        return true;
    case OPT_RINGBUF_MB:
        return parse_ringbuf_mb_arg(arg, prog_name, &cfg->ringbuf_mb);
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
    uint64_t parsed_val = 0;
    if (!parse_u64_strict(arg, 2, 7, &parsed_val))
        return false;
    *out_layer = (uint8_t)parsed_val;
    return true;
}

static bool parse_profile_spec(const char *arg, uint8_t *out_profile)
{
    if (!arg || !out_profile)
        return false;
    if (strcasecmp(arg, "full") == 0) {
        *out_profile = KRAY_PROFILE_FULL;
        return true;
    }
    if (strcasecmp(arg, "low-overhead") == 0 || strcasecmp(arg, "low") == 0) {
        *out_profile = KRAY_PROFILE_LOW_OVERHEAD;
        return true;
    }
    return false;
}

static bool parse_uprobe_offset_list(
    struct kray_daemon_cfg *cfg, const char *arg, const char *prog_name)
{
    char off_list_buf[2048] = {0};
    snprintf(off_list_buf, sizeof(off_list_buf), "%s", arg);
    char *saveptr = NULL;
    char *token = strtok_r(off_list_buf, ",", &saveptr);
    while (token && cfg->uprobe_offset_cnt < 64) {
        while (*token == ' ')
            token++;
        if (*token != '\0') {
            errno = 0;
            char *endptr = NULL;
            const uint64_t offset_val = (*token != '-') ? strtoull(token, &endptr, 16) : 0;
            if (*token == '-' || errno == ERANGE || endptr == token || *endptr != '\0') {
                fprintf(stderr, "%s: invalid hex offset '%s'\n", prog_name, token);
                return false;
            }
            if (offset_val > 0) {
                bool duplicate = false;
                for (size_t idx = 0; idx < cfg->uprobe_offset_cnt; idx++) {
                    if (cfg->uprobe_offsets[idx] == offset_val) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate) {
                    cfg->uprobe_offsets[cfg->uprobe_offset_cnt++] = offset_val;
                    if (cfg->uprobe_offset == 0)
                        cfg->uprobe_offset = offset_val;
                }
            }
        }
        token = strtok_r(NULL, ",", &saveptr);
    }
    return true;
}

static bool parse_ringbuf_mb_arg(const char *arg, const char *prog_name, uint32_t *out_mb)
{
    uint64_t parsed_mb = 0;
    if (!parse_u64_strict(arg, 1, KRAY_RINGBUF_MAX_MB, &parsed_mb) ||
        ((parsed_mb & (parsed_mb - 1)) != 0)) {
        fprintf(stderr, "%s: invalid ringbuf-mb value '%s' (must be a power-of-2 integer in 1..%u MB)\n",
                prog_name, arg, KRAY_RINGBUF_MAX_MB);
        return false;
    }
    const long page_size = sysconf(_SC_PAGESIZE);
    const uint64_t ringbuf_bytes = parsed_mb * 1024ULL * 1024ULL;
    if (page_size <= 0 || (ringbuf_bytes % (uint64_t)page_size) != 0) {
        fprintf(stderr, "%s: invalid ringbuf-mb value '%s' (%llu bytes is not a multiple of PAGE_SIZE=%ld)\n",
                prog_name, arg, (unsigned long long)ringbuf_bytes, page_size);
        return false;
    }
    *out_mb = (uint32_t)parsed_mb;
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

static bool parse_u64_strict(
    const char *str, uint64_t min_val, uint64_t max_val, uint64_t *out)
{
    if (!str || *str == '\0' || *str < '0' || *str > '9')
        return false;
    errno = 0;
    char *endptr = NULL;
    const unsigned long long parsed = strtoull(str, &endptr, 10);
    if (errno == ERANGE || endptr == str || *endptr != '\0')
        return false;
    if ((uint64_t)parsed < min_val || (uint64_t)parsed > max_val)
        return false;
    if (out)
        *out = (uint64_t)parsed;
    return true;
}
