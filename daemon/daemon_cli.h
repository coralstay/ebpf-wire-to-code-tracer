/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_cli.h — POSIX / Kerrisk TLPI Command-Line Parser Interface
 * ==============================================================================
 * Public C17 header; implementation lives in daemon/daemon_cli.c and
 * daemon/daemon_cli_usage.c.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_CLI_H
#define KRAY_DAEMON_CLI_H

#include "daemon/daemon_types.h"

enum kray_cli_long_opt {
    OPT_RINGBUF_MB    = 256,
    OPT_ALWAYS_ON     = 257,
    OPT_INSTANCE      = 258,
    OPT_METRICS_FILE  = 259,
    OPT_CAPTURE_STACK = 260,
    OPT_PROFILE       = 261,
};

bool parse_cli_args(
    struct kray_daemon_cfg *cfg, int argc, char **argv, int *early_exit_code);
void report_cli_parse_error(int opt, int argc, char **argv);
void print_usage(const char *prog_name);
void print_startup_banner(const struct kray_daemon_cfg *cfg);

#endif /* KRAY_DAEMON_CLI_H */
