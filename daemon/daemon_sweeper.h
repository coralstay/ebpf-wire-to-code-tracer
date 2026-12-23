/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_sweeper.h — Active Orphan Flow TTL Sweeper & XDP Pre-flight Flush
 * ==============================================================================
 * Reference: README.md
 * Prevents map exhaustion under asymmetric connection teardowns (missing FIN/RST)
 * and recovers cleanly when previous instances were terminated by SIGKILL/OOM.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_SWEEPER_H
#define KRAY_DAEMON_SWEEPER_H

#include "daemon_types.h"

static bool kray_is_owned_xdp_prog(int ifindex, uint32_t flags)
{
    uint32_t prog_id = 0;
    if (bpf_xdp_query_id(ifindex, (int)flags, &prog_id) != 0 || prog_id == 0)
        return false;
    int prog_fd = bpf_prog_get_fd_by_id(prog_id);
    if (prog_fd < 0)
        return false;
    struct bpf_prog_info info;
    memset(&info, 0, sizeof(info));
    uint32_t info_len = sizeof(info);
    bool owned = false;
    if (bpf_obj_get_info_by_fd(prog_fd, &info, &info_len) == 0) {
        /* BPF prog name is truncated to BPF_OBJ_NAME_LEN-1 (15 chars): "xdp_ingress_fil" */
        if (strncmp(info.name, "xdp_ingress_fil", 15) == 0) {
            owned = true;
        } else if (!config.json_output) {
            fprintf(stderr,
                    "[!] WARNING: Refusing to detach third-party XDP program '%.*s' (id=%u) on ifindex %d\n",
                    (int)sizeof(info.name), info.name, prog_id, ifindex);
        }
    }
    close(prog_fd);
    return owned;
}

static void flush_orphan_xdp(int ifindex)
{
    if (ifindex <= 0)
        return;
    /* Only detach residual XDP programs owned by kray (xdp_ingress_filter); never detach third-party XDP */
    if (kray_is_owned_xdp_prog(ifindex, XDP_FLAGS_SKB_MODE))
        bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL);
    if (kray_is_owned_xdp_prog(ifindex, 0))
        bpf_xdp_detach(ifindex, 0, NULL);
}

static void sweep_stale_flows(int flow_map_fd, uint64_t max_age_ns)
{
    if (flow_map_fd < 0)
        return;

    struct flow_key_t cur_key, next_key;
    uint32_t evicted = 0;
    uint32_t visited = 0;
    const uint32_t max_sweep_iters = 16384U;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;

    memset(&cur_key, 0, sizeof(cur_key));
    if (bpf_map_get_next_key(flow_map_fd, NULL, &cur_key) != 0)
        return;

    while (!exiting && visited < max_sweep_iters) {
        visited++;
        bool has_next = (bpf_map_get_next_key(flow_map_fd, &cur_key, &next_key) == 0);

        struct flow_state_t state;
        if (bpf_map_lookup_elem(flow_map_fd, &cur_key, &state) == 0) {
            uint64_t ref_ts = state.tcp_rcv_ts ? state.tcp_rcv_ts
                              : (state.ip_rcv_ts ? state.ip_rcv_ts : state.xdp_ts);
            if (ref_ts > 0 && (now_ns > ref_ts) && (now_ns - ref_ts > max_age_ns)) {
                bpf_map_delete_elem(flow_map_fd, &cur_key);
                evicted++;
            }
        }
        if (!has_next)
            break;
        cur_key = next_key;
    }

    if (evicted > 0 && config.verbose) {
        fprintf(stderr, "[+] [TTL Sweeper] Cleaned up %u stranded/orphaned flow context entries\n", evicted);
    }
}

#ifdef __linux__
#include <linux/perf_event.h>
#include <sys/syscall.h>
#endif

#define KRAY_KRETPROBE_MAXACTIVE_DEFAULT 2048U
#define KRAY_KRETPROBE_MAXACTIVE_LOWMEM   256U
#define KRAY_MAX_KRETPROBE_EVENTS          32

struct kray_kretprobe_registry {
    char tracefs_root[64];
    char ev_names[KRAY_MAX_KRETPROBE_EVENTS][80];
    int count;
};

static bool kray_write_kprobe_event_cmd(const char *tracefs_root, const char *cmd)
{
    if (!tracefs_root || tracefs_root[0] == '\0' || !cmd)
        return false;
    char path[128];
    snprintf(path, sizeof(path), "%s/kprobe_events", tracefs_root);
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0)
        return false;
    size_t len = strlen(cmd);
    ssize_t written = write(fd, cmd, len);
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return (written == (ssize_t)len);
}

static bool kray_extract_stale_kretprobe_name(
    const char *line, char *out_name, size_t out_cap)
{
    const char *tag = strstr(line, ":kprobes/kray_rp_");
    if (!tag)
        return false;
    const char *ev_start = tag + strlen(":kprobes/");
    const char *ev_end = ev_start;
    while (*ev_end != '\0' && *ev_end != ' ' && *ev_end != '\t' && *ev_end != '\n')
        ev_end++;
    size_t ev_len = (size_t)(ev_end - ev_start);
    if (ev_len == 0 || ev_len >= out_cap)
        return false;
    const char *pid_str = ev_start + strlen("kray_rp_");
    char *endptr = NULL;
    long old_pid = strtol(pid_str, &endptr, 10);
    if (old_pid <= 0 || endptr == pid_str || *endptr != '_')
        return false;
    if (kill((pid_t)old_pid, 0) != 0 && errno == ESRCH) {
        memcpy(out_name, ev_start, ev_len);
        out_name[ev_len] = '\0';
        return true;
    }
    return false;
}

static void kray_prune_stale_kretprobes(const char *tracefs_root)
{
    if (!tracefs_root || tracefs_root[0] == '\0')
        return;
    char path[128];
    snprintf(path, sizeof(path), "%s/kprobe_events", tracefs_root);
    FILE *fp = fopen(path, "r");
    if (!fp)
        return;

    char stale_names[64][80];
    int stale_cnt = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp) && stale_cnt < 64) {
        if (kray_extract_stale_kretprobe_name(line, stale_names[stale_cnt], sizeof(stale_names[0])))
            stale_cnt++;
    }
    fclose(fp);

    for (int i = 0; i < stale_cnt; i++) {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "-:kprobes/%.79s\n", stale_names[i]);
        (void)kray_write_kprobe_event_cmd(tracefs_root, cmd);
    }
}

static void kray_init_kretprobe_registry(struct kray_kretprobe_registry *reg)
{
    if (!reg)
        return;
    memset(reg, 0, sizeof(*reg));
#ifdef __linux__
    if (access("/sys/kernel/tracing/kprobe_events", W_OK) == 0) {
        snprintf(reg->tracefs_root, sizeof(reg->tracefs_root), "/sys/kernel/tracing");
    } else if (access("/sys/kernel/debug/tracing/kprobe_events", W_OK) == 0) {
        snprintf(reg->tracefs_root, sizeof(reg->tracefs_root), "/sys/kernel/debug/tracing");
    }
    if (reg->tracefs_root[0] != '\0')
        kray_prune_stale_kretprobes(reg->tracefs_root);
#endif
}

/*
 * Attach kretprobe programs via tracefs kprobe_events with explicit r<maxactive>
 * so high-concurrency blocking sockets (e.g., 64..2048 threads blocked inside
 * tcp_recvmsg -> sk_wait_data) never exhaust Linux 5.14's default
 * max(10, 2 * NR_CPUS) kretprobe instance pool (nmissed == 0). Falls back
 * transparently to standard perf-event kprobe attachment if tracefs is unavailable.
 */
#ifdef __linux__
static void kray_sanitize_event_name(char *ev_name)
{
    for (size_t i = 0; ev_name[i] != '\0'; i++) {
        char c = ev_name[i];
        bool is_alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_';
        if (!is_alnum)
            ev_name[i] = '_';
    }
}

static int kray_read_tracepoint_event_id(const char *tracefs_root, const char *ev_name)
{
    char id_path[256];
    snprintf(id_path, sizeof(id_path), "%.63s/events/kprobes/%.63s/id", tracefs_root, ev_name);
    int id_fd = open(id_path, O_RDONLY);
    if (id_fd < 0)
        return -1;
    char id_buf[32] = {0};
    ssize_t n = read(id_fd, id_buf, sizeof(id_buf) - 1);
    close(id_fd);
    return (n > 0) ? (int)strtol(id_buf, NULL, 10) : -1;
}

static struct bpf_link *kray_attach_tracefs_kretprobe(
    struct bpf_program *prog,
    const char *func_name,
    struct kray_kretprobe_registry *reg,
    uint32_t maxactive)
{
    char ev_name[64];
    snprintf(ev_name, sizeof(ev_name), "kray_rp_%ld_%s", (long)getpid(), func_name);
    kray_sanitize_event_name(ev_name);

    char add_cmd[256];
    snprintf(add_cmd, sizeof(add_cmd), "r%u:kprobes/%.63s %.96s\n", maxactive, ev_name, func_name);
    if (!kray_write_kprobe_event_cmd(reg->tracefs_root, add_cmd))
        return NULL;

    int event_id = kray_read_tracepoint_event_id(reg->tracefs_root, ev_name);
    if (event_id > 0) {
        struct perf_event_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.size = sizeof(attr);
        attr.type = PERF_TYPE_TRACEPOINT;
        attr.config = (uint64_t)event_id;
        int pfd = (int)syscall(SYS_perf_event_open, &attr, -1, 0, -1, PERF_FLAG_FD_CLOEXEC);
        if (pfd >= 0) {
            struct bpf_link *link = bpf_program__attach_perf_event(prog, pfd);
            if (libbpf_get_error(link) == 0) {
                snprintf(reg->ev_names[reg->count], sizeof(reg->ev_names[0]), "%.63s", ev_name);
                reg->count++;
                return link;
            }
            close(pfd);
        }
    }

    char del_cmd[128];
    snprintf(del_cmd, sizeof(del_cmd), "-:kprobes/%.63s\n", ev_name);
    (void)kray_write_kprobe_event_cmd(reg->tracefs_root, del_cmd);
    return NULL;
}
#endif

static struct bpf_link *kray_attach_kernel_program(
    struct bpf_program *prog,
    const char *sec,
    struct kray_kretprobe_registry *reg,
    uint32_t maxactive)
{
#ifdef __linux__
    if (sec && strncmp(sec, "kretprobe/", 10) == 0 &&
        reg && reg->tracefs_root[0] != '\0' && reg->count < KRAY_MAX_KRETPROBE_EVENTS &&
        maxactive > 0) {
        struct bpf_link *link = kray_attach_tracefs_kretprobe(prog, sec + 10, reg, maxactive);
        if (link)
            return link;
    }
#else
    (void)sec;
    (void)reg;
    (void)maxactive;
#endif
    return bpf_program__attach(prog);
}

static void kray_cleanup_kretprobe_registry(struct kray_kretprobe_registry *reg)
{
    if (!reg || reg->tracefs_root[0] == '\0')
        return;
    for (int i = 0; i < reg->count; i++) {
        char del_cmd[128];
        snprintf(del_cmd, sizeof(del_cmd), "-:kprobes/%.79s\n", reg->ev_names[i]);
        bool removed = false;
        int last_err = 0;
        for (int attempt = 0; attempt < 20; attempt++) {
            errno = 0;
            if (kray_write_kprobe_event_cmd(reg->tracefs_root, del_cmd)) {
                removed = true;
                break;
            }
            last_err = errno;
            if (last_err == ENOENT) {
                removed = true;
                break;
            }
            if (last_err != EBUSY)
                break;
            if (attempt < 19) {
                struct timespec req_ts = { .tv_sec = 0, .tv_nsec = 10000000L };
                (void)nanosleep(&req_ts, NULL); /* wait 10ms for deferred RCU perf_event release */
            }
        }
        if (!removed && !config.json_output) {
            fprintf(stderr, "Warning: failed to remove tracefs kretprobe 'kprobes/%.79s' (errno=%d)\n",
                    reg->ev_names[i], last_err);
        }
    }
    reg->count = 0;
}

#endif /* KRAY_DAEMON_SWEEPER_H */
