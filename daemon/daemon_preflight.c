/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_preflight.c — Privilege, Kernel BTF & Cgroups v2 Preflight Checks
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Public entrypoints first (check_system_prerequisites, has_ebpf_capabilities,
 *   inspect_cgroup_v2_memory_limit), followed by cgroup v2 & sysfs helpers.
 * ==============================================================================
 */
#include "daemon/daemon_preflight.h"

#include <sys/syscall.h>
#ifdef __linux__
#include <linux/capability.h>
#endif

/* Forward declarations (top-down stepdown order) */
static void check_cgroup_v2_memory_headroom(struct kray_daemon_ctx *daemon_ctx);
static void read_self_cgroup_v2_relpath(char *rel_path, size_t rel_cap);
static bool build_cgroup_v2_memory_paths(
    const char *rel_path, char *max_path, size_t max_cap, char *cur_path, size_t cur_cap);
static bool read_cgroup_v2_dir_headroom(
    const char *max_path, const char *cur_path,
    uint64_t *out_max_bytes, uint64_t *out_cur_bytes, uint64_t *out_headroom);
static bool step_parent_cgroup_relpath(char *rel_path);
static bool read_u64_sysfs_file(const char *path, uint64_t *out_val, bool *out_is_max);

int check_system_prerequisites(struct kray_daemon_ctx *daemon_ctx)
{
    const bool json_output = daemon_ctx->cfg.json_output;
    if (!has_ebpf_capabilities()) {
        if (json_output) {
            fprintf(stderr, "{\"error\":\"EPERM\",\"message\":\"tracer_daemon requires root privileges or CAP_BPF/CAP_NET_ADMIN\"}\n");
        } else {
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, " [-] CRITICAL PRE-FLIGHT ERROR: Insufficient Privileges (geteuid=%d)\n", geteuid());
            fprintf(stderr, "     eBPF telemetry collection requires CAP_BPF, CAP_NET_ADMIN, and CAP_PERFMON.\n");
            fprintf(stderr, " [!] Remediation Options:\n");
            fprintf(stderr, "     1. Run with sudo:       sudo kray trace\n");
            fprintf(stderr, "     2. Grant Capabilities: sudo setcap cap_bpf,cap_net_admin,cap_perfmon+ep /usr/local/bin/kray-daemon\n");
            fprintf(stderr, "================================================================================\n");
        }
        return -EPERM;
    }

    if (access("/sys/kernel/btf/vmlinux", R_OK) != 0) {
        if (json_output) {
            fprintf(stderr, "{\"error\":\"ENOENT\",\"message\":\"Kernel BTF (/sys/kernel/btf/vmlinux) not found\"}\n");
        } else {
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, " [-] CRITICAL PRE-FLIGHT ERROR: Missing Kernel BTF (/sys/kernel/btf/vmlinux)\n");
            fprintf(stderr, "     eBPF CO-RE requires kernel BTF type information enabled.\n");
            fprintf(stderr, " [!] Remediation Options:\n");
            fprintf(stderr, "     1. Verify kernel config: zcat /proc/config.gz | grep CONFIG_DEBUG_INFO_BTF\n");
            fprintf(stderr, "     2. Upgrade to a modern kernel (Rocky Linux 9.8 5.14.0+ supports BTF natively)\n");
            fprintf(stderr, "================================================================================\n");
        }
        return -ENOENT;
    }

    if (access("/sys/fs/bpf", F_OK) != 0) {
        if (json_output) {
            fprintf(stderr, "{\"warning\":\"ENODEV\",\"message\":\"BPF filesystem /sys/fs/bpf not found\"}\n");
        } else {
            fprintf(stderr, " [!] WARNING: /sys/fs/bpf is not accessible. Pinning maps may fail.\n");
            fprintf(stderr, "     Remediation: sudo mount -t bpf bpf /sys/fs/bpf\n");
        }
    }

    check_cgroup_v2_memory_headroom(daemon_ctx);
    return 0;
}

bool has_ebpf_capabilities(void)
{
    if (geteuid() == 0)
        return true;
#if defined(__linux__) && defined(SYS_capget)
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {{0}};
    if (syscall(SYS_capget, &hdr, data) == 0) {
        /* CAP_SYS_ADMIN (21), or least-privilege CAP_BPF (39) + CAP_PERFMON (38) + CAP_NET_ADMIN (12) */
        const bool has_sys_admin = (data[0].effective & (1U << 21)) != 0;
        const bool has_net_admin = (data[0].effective & (1U << 12)) != 0;
        const bool has_perfmon   = (data[1].effective & (1U << (38 - 32))) != 0;
        const bool has_cap_bpf   = (data[1].effective & (1U << (39 - 32))) != 0;
        if (has_sys_admin || (has_cap_bpf && has_perfmon && has_net_admin))
            return true;
    }
#endif
    return false;
}

bool inspect_cgroup_v2_memory_limit(
    uint64_t *out_max_bytes, uint64_t *out_cur_bytes, uint64_t *out_headroom_bytes)
{
    char rel_path[512] = {0};
    read_self_cgroup_v2_relpath(rel_path, sizeof(rel_path));

    bool found = false;
    uint64_t best_max = 0;
    uint64_t best_cur = 0;
    uint64_t best_headroom = 0;

    for (;;) {
        char max_path[768] = {0};
        char cur_path[768] = {0};
        if (!build_cgroup_v2_memory_paths(
                rel_path, max_path, sizeof(max_path), cur_path, sizeof(cur_path))) {
            break;
        }

        uint64_t max_bytes = 0, cur_bytes = 0, headroom = 0;
        if (read_cgroup_v2_dir_headroom(max_path, cur_path, &max_bytes, &cur_bytes, &headroom)) {
            if (!found || headroom < best_headroom ||
                (headroom == best_headroom && max_bytes < best_max)) {
                found = true;
                best_max = max_bytes;
                best_cur = cur_bytes;
                best_headroom = headroom;
            }
        }
        if (!step_parent_cgroup_relpath(rel_path))
            break;
    }

    if (found) {
        *out_max_bytes = best_max;
        *out_cur_bytes = best_cur;
        *out_headroom_bytes = best_headroom;
    }
    return found;
}

static void check_cgroup_v2_memory_headroom(struct kray_daemon_ctx *daemon_ctx)
{
    uint64_t cg_max_bytes = 0;
    uint64_t cg_cur_bytes = 0;
    uint64_t cg_headroom = 0;
    if (!inspect_cgroup_v2_memory_limit(&cg_max_bytes, &cg_cur_bytes, &cg_headroom))
        return;

    const uint64_t threshold_headroom_64mb = 64ULL * 1024ULL * 1024ULL;
    const uint64_t threshold_limit_128mb = 128ULL * 1024ULL * 1024ULL;

    if (cg_headroom < threshold_headroom_64mb || cg_max_bytes <= threshold_limit_128mb) {
        daemon_ctx->cgroup_low_headroom = true;
        if (daemon_ctx->cfg.json_output) {
            fprintf(stderr,
                    "{\"warning\":\"LOW_CGROUP_MEMORY\",\"headroom_mb\":%llu,\"current_mb\":%llu,\"max_mb\":%llu}\n",
                    (unsigned long long)(cg_headroom / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_cur_bytes / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_max_bytes / (1024ULL * 1024ULL)));
        } else {
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, " [!] WARNING: Cgroups v2 Memory Guard triggered (headroom < 64MB or limit <= 128MB)\n");
            fprintf(stderr, "     Available Headroom: %llu MB (Current: %llu MB, Max Limit: %llu MB)\n",
                    (unsigned long long)(cg_headroom / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_cur_bytes / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_max_bytes / (1024ULL * 1024ULL)));
            fprintf(stderr, "     Action: Dynamically scaling LRU maps to 2048 entries, __bpf_rb_events to <= 2 MB, and __bpf_rb_pkt_events to 256 KB.\n");
            fprintf(stderr, "================================================================================\n");
        }
    }
}

static void read_self_cgroup_v2_relpath(char *rel_path, size_t rel_cap)
{
    if (!rel_path || rel_cap == 0)
        return;
    rel_path[0] = '\0';

    FILE *fp = fopen("/proc/self/cgroup", "r");
    if (!fp)
        return;

    char line[512] = {0};
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "0::/", 4) == 0) {
            const char *sub = line + 3;
            size_t len = strlen(sub);
            while (len > 0 && (sub[len - 1] == '\n' || sub[len - 1] == '\r'))
                len--;
            while (len > 1 && sub[len - 1] == '/')
                len--;
            if (len < rel_cap) {
                memcpy(rel_path, sub, len);
                rel_path[len] = '\0';
            }
            break;
        }
    }
    fclose(fp);
}

static bool build_cgroup_v2_memory_paths(
    const char *rel_path, char *max_path, size_t max_cap, char *cur_path, size_t cur_cap)
{
    if (rel_path[0] == '\0' || strcmp(rel_path, "/") == 0) {
        snprintf(max_path, max_cap, "/sys/fs/cgroup/memory.max");
        snprintf(cur_path, cur_cap, "/sys/fs/cgroup/memory.current");
        return true;
    }
    const int nm = snprintf(max_path, max_cap, "/sys/fs/cgroup%s/memory.max", rel_path);
    const int nc = snprintf(cur_path, cur_cap, "/sys/fs/cgroup%s/memory.current", rel_path);
    return (nm > 0 && (size_t)nm < max_cap && nc > 0 && (size_t)nc < cur_cap);
}

static bool read_cgroup_v2_dir_headroom(
    const char *max_path, const char *cur_path,
    uint64_t *out_max_bytes, uint64_t *out_cur_bytes, uint64_t *out_headroom)
{
    uint64_t max_bytes = 0, cur_bytes = 0;
    bool is_max = false, cur_is_max = false;
    if (!read_u64_sysfs_file(max_path, &max_bytes, &is_max) || is_max || max_bytes == 0)
        return false;
    if (!read_u64_sysfs_file(cur_path, &cur_bytes, &cur_is_max) || cur_is_max)
        return false;
    *out_max_bytes = max_bytes;
    *out_cur_bytes = cur_bytes;
    *out_headroom = (max_bytes > cur_bytes) ? (max_bytes - cur_bytes) : 0;
    return true;
}

static bool step_parent_cgroup_relpath(char *rel_path)
{
    if (rel_path[0] == '\0' || strcmp(rel_path, "/") == 0)
        return false;
    char *slash = strrchr(rel_path, '/');
    if (!slash || slash == rel_path)
        rel_path[0] = '\0';
    else
        *slash = '\0';
    return true;
}

static bool read_u64_sysfs_file(const char *path, uint64_t *out_val, bool *out_is_max)
{
    if (out_is_max)
        *out_is_max = false;
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    char buf[64] = {0};
    ssize_t bytes_read = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (bytes_read <= 0)
        return false;
    while (bytes_read > 0 &&
           (buf[bytes_read - 1] == '\n' || buf[bytes_read - 1] == ' ' || buf[bytes_read - 1] == '\r')) {
        buf[--bytes_read] = '\0';
    }
    if (bytes_read == 0)
        return false;
    if (strcmp(buf, "max") == 0) {
        if (out_is_max)
            *out_is_max = true;
        return true;
    }
    errno = 0;
    char *endptr = NULL;
    const unsigned long long parsed = strtoull(buf, &endptr, 10);
    if (endptr == buf || *endptr != '\0' || errno == ERANGE)
        return false;
    *out_val = (uint64_t)parsed;
    return true;
}
