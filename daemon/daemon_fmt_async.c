/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_fmt_async.c — ADR-02 Phase 1 M:N & Tail User Stack Formatting
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Looks up req_async_meta_map + user_stack_map via daemon_ctx->map_fds,
 *   resolves user IPs via the 16-slot multi-PID perf-map LRU cache inside
 *   daemon_ctx->perfmap_lru (falling back to /proc/<pid>/maps), and emits
 *   additive JSON/text fields without altering the 64B event ABI.
 * ==============================================================================
 */
#include "daemon/daemon_formatter.h"

/* Forward declarations (top-down stepdown order) */
static const char *kray_attr_mode_label(uint8_t mode);
static const char *kray_osi_short_label(uint8_t osi);
static void kray_resolve_user_stack_ip(
    struct kray_daemon_ctx *daemon_ctx,
    uint32_t pid,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz,
    const char **out_source);
static bool kray_lookup_proc_maps_offset(
    uint32_t pid, uint64_t instruction_ip, char *out_sym, size_t out_sz);
static void kray_print_json_escaped(const char *str);

bool kray_lookup_async_meta(
    const struct kray_daemon_ctx *daemon_ctx,
    uint64_t req_id,
    struct kray_async_meta_t *out_meta)
{
    const int async_meta_fd = daemon_ctx->map_fds.req_async_meta_map_fd;
    if (req_id == 0ULL || async_meta_fd < 0 || !out_meta)
        return false;
    return bpf_map_lookup_elem(async_meta_fd, &req_id, out_meta) == 0;
}

void kray_emit_async_json_fields(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_async_meta_t *meta)
{
    if (!meta)
        return;
    printf(",\"attribution_mode\":\"%s\",\"inflight_socks\":%u",
           kray_attr_mode_label(meta->attribution_mode),
           (unsigned int)(meta->inflight_socks ? meta->inflight_socks : 1U));

    const int stack_map_fd = daemon_ctx->map_fds.user_stack_map_fd;
    if (meta->user_stack_id < 0 || stack_map_fd < 0)
        return;
    uint32_t stack_key = (uint32_t)meta->user_stack_id;
    uint64_t frame_ips[KRAY_MAX_USER_STACK_DEPTH] = {0};
    if (bpf_map_lookup_elem(stack_map_fd, &stack_key, frame_ips) != 0)
        return;

    printf(",\"user_stack_trigger_layer\":\"%s\",\"user_stack_trigger_us\":%llu,\"user_stack\":[",
           kray_osi_short_label(meta->stack_trigger_layer),
           (unsigned long long)(meta->stack_trigger_dur_ns / 1000ULL));
    bool first = true;
    for (uint32_t idx = 0; idx < KRAY_MAX_USER_STACK_DEPTH; idx++) {
        if (frame_ips[idx] == 0ULL)
            break;
        char sym[KRAY_PERFMAP_SYM_MAX] = {0};
        const char *source = "raw";
        kray_resolve_user_stack_ip(
            daemon_ctx, meta->stack_pid, frame_ips[idx], sym, sizeof(sym), &source);
        if (!first)
            printf(",");
        first = false;
        printf("{\"ip\":\"0x%llx\",\"symbol\":\"", (unsigned long long)frame_ips[idx]);
        kray_print_json_escaped(sym);
        printf("\",\"source\":\"%s\"}", source);
    }
    printf("]");
}

void kray_emit_async_text_suffix(
    struct kray_daemon_ctx *daemon_ctx, const struct kray_async_meta_t *meta)
{
    if (!meta)
        return;
    if (meta->attribution_mode == KRAY_ATTR_MULTIPLEXED_TID) {
        printf(" [MULTIPLEXED_TID socks=%u]",
               (unsigned int)(meta->inflight_socks ? meta->inflight_socks : 2U));
    }
    const int stack_map_fd = daemon_ctx->map_fds.user_stack_map_fd;
    if (meta->user_stack_id < 0 || stack_map_fd < 0)
        return;
    uint32_t stack_key = (uint32_t)meta->user_stack_id;
    uint64_t frame_ips[KRAY_MAX_USER_STACK_DEPTH] = {0};
    if (bpf_map_lookup_elem(stack_map_fd, &stack_key, frame_ips) != 0 || frame_ips[0] == 0ULL)
        return;

    printf("\n  stack(%s %lluus):",
           kray_osi_short_label(meta->stack_trigger_layer),
           (unsigned long long)(meta->stack_trigger_dur_ns / 1000ULL));
    for (uint32_t idx = 0; idx < KRAY_MAX_USER_STACK_DEPTH && idx < 8U; idx++) {
        if (frame_ips[idx] == 0ULL)
            break;
        char sym[KRAY_PERFMAP_SYM_MAX] = {0};
        const char *source = "raw";
        kray_resolve_user_stack_ip(
            daemon_ctx, meta->stack_pid, frame_ips[idx], sym, sizeof(sym), &source);
        printf("%s%s", (idx == 0U) ? " " : " <- ", sym);
    }
}

static const char *kray_attr_mode_label(uint8_t mode)
{
    if (mode == KRAY_ATTR_MULTIPLEXED_TID)
        return "MULTIPLEXED_TID";
    if (mode == KRAY_ATTR_USER_CTX_EXACT)
        return "USER_CTX_EXACT";
    return "EXACT_1_TO_1";
}

static const char *kray_osi_short_label(uint8_t osi)
{
    switch (osi) {
    case OSI_L4_SOCKET:      return "L4.5";
    case OSI_L5_SYSCALL_MEM: return "L5";
    case OSI_L6_PRE_COMPUTE: return "L6";
    case OSI_L7_APP:         return "L7";
    default:                 return "L5";
    }
}

static void kray_resolve_user_stack_ip(
    struct kray_daemon_ctx *daemon_ctx,
    uint32_t pid,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz,
    const char **out_source)
{
    if (pid != 0U) {
        if (kray_perfmap_lru_resolve_and_lookup(
                &daemon_ctx->perfmap_lru, pid, instruction_ip, out_sym, out_sz)) {
            *out_source = "perf_map";
            return;
        }
        if (kray_lookup_proc_maps_offset(pid, instruction_ip, out_sym, out_sz)) {
            *out_source = "offset";
            return;
        }
    }
    snprintf(out_sym, out_sz, "0x%llx", (unsigned long long)instruction_ip);
    *out_source = "raw";
}

static bool kray_lookup_proc_maps_offset(
    uint32_t pid, uint64_t instruction_ip, char *out_sym, size_t out_sz)
{
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%u/maps", pid);
    FILE *fp = fopen(maps_path, "r");
    if (!fp)
        return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long lo = 0, hi = 0, file_off = 0;
        char perms[8] = {0};
        char path_buf[256] = {0};
        const int parsed = sscanf(line, "%llx-%llx %7s %llx %*s %*s %255[^\n]",
                                  &lo, &hi, perms, &file_off, path_buf);
        if (parsed >= 4 && instruction_ip >= lo && instruction_ip < hi) {
            const char *base = (parsed >= 5 && path_buf[0] != '\0') ? strrchr(path_buf, '/') : NULL;
            const char *mod = base ? (base + 1)
                                   : ((parsed >= 5 && path_buf[0] != '\0') ? path_buf : "anon");
            char clean_mod[80];
            kray_perfmap_sanitize_sym(mod, clean_mod, sizeof(clean_mod));
            snprintf(out_sym, out_sz, "%s+0x%llx",
                     clean_mod[0] ? clean_mod : "anon",
                     (unsigned long long)((instruction_ip - lo) + file_off));
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

static void kray_print_json_escaped(const char *str)
{
    if (!str)
        return;
    for (size_t idx = 0; str[idx] != '\0'; idx++) {
        const unsigned char byte_char = (unsigned char)str[idx];
        if (byte_char == '"' || byte_char == '\\') {
            putchar('\\');
            putchar((int)byte_char);
        } else if (byte_char >= 0x20U && byte_char != 0x7FU) {
            putchar((int)byte_char);
        }
    }
}
