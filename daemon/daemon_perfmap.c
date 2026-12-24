/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_perfmap.c — Secure /tmp/perf-<pid>.map I/O, NSpid & Lookup
 * ==============================================================================
 * Modern C17 standalone translation unit (forward-declared top-down layout).
 * Zero libbpf dependency so both Linux tracer_daemon and macOS/Linux C test
 * harnesses compile and exercise the exact production perf-map loader.
 * Multi-PID 16-slot LRU caching lives in daemon/daemon_perfmap_lru.c.
 * Security: O_NOFOLLOW (CWE-59), S_ISREG + UID match, 16 MiB / 262,144 caps,
 * NSpid container resolution, hot-reload on (ino, size, mtime_ns).
 * ==============================================================================
 */
#include "daemon/daemon_perfmap.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Forward declarations (top-down stepdown order) */
static bool validate_perfmap_fd_stat(
    int file_fd,
    uint32_t target_uid,
    int64_t proc_start_ns,
    struct stat *out_stat,
    int64_t *out_mtime_ns);
static size_t find_upper_bound_entry(
    const struct kray_perfmap_cache_t *cache, uint64_t instruction_ip);
static int64_t extract_stat_mtime_ns(const struct stat *file_stat);
static bool read_entire_perfmap_fd(
    int file_fd, size_t file_size_bytes, char **out_buffer, size_t *out_len);

void kray_perfmap_free(struct kray_perfmap_cache_t *cache)
{
    if (!cache)
        return;
    free(cache->entries);
    memset(cache, 0, sizeof(*cache));
}

bool kray_perfmap_load_file_ex(
    const char *path,
    uint32_t target_uid,
    int64_t proc_start_ns,
    struct kray_perfmap_cache_t *cache,
    bool *out_reloaded)
{
    if (out_reloaded)
        *out_reloaded = false;
    if (!path || !cache || path[0] == '\0')
        return false;

    int open_flags = O_RDONLY;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    const int file_fd = open(path, open_flags);
    if (file_fd < 0)
        return false;

    struct stat file_stat = {0};
    int64_t mtime_ns = 0;
    if (!validate_perfmap_fd_stat(file_fd, target_uid, proc_start_ns, &file_stat, &mtime_ns)) {
        close(file_fd);
        return false;
    }
    if (cache->entries && cache->ino == (uint64_t)file_stat.st_ino &&
        cache->size == (uint64_t)file_stat.st_size && cache->mtime_ns == mtime_ns) {
        close(file_fd);
        return true;
    }

    char *buffer = NULL;
    size_t read_len = 0;
    const bool read_ok =
        read_entire_perfmap_fd(file_fd, (size_t)file_stat.st_size, &buffer, &read_len);
    close(file_fd);
    if (!read_ok)
        return false;

    cache->count = 0;
    kray_perfmap_parse_buffer(buffer, read_len, cache);
    free(buffer);
    if (cache->count > 1)
        qsort(cache->entries, cache->count, sizeof(cache->entries[0]), kray_perfmap_cmp_entries);
    cache->ino      = (uint64_t)file_stat.st_ino;
    cache->size     = (uint64_t)file_stat.st_size;
    cache->mtime_ns = mtime_ns;
    if (out_reloaded)
        *out_reloaded = true;
    return true;
}

bool kray_perfmap_load_file(
    const char *path,
    uint32_t target_uid,
    int64_t proc_start_ns,
    struct kray_perfmap_cache_t *cache)
{
    return kray_perfmap_load_file_ex(path, target_uid, proc_start_ns, cache, NULL);
}

bool kray_perfmap_lookup(
    const struct kray_perfmap_cache_t *cache,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz)
{
    if (!cache || !cache->entries || cache->count == 0 || !out_sym || out_sz == 0)
        return false;
    const size_t upper_idx = find_upper_bound_entry(cache, instruction_ip);
    if (upper_idx == 0)
        return false;

    const struct kray_perfmap_entry_t *best_match = NULL;
    const size_t scan_floor = (upper_idx > 64U) ? (upper_idx - 64U) : 0U;
    for (size_t idx = upper_idx; idx > scan_floor; idx--) {
        const struct kray_perfmap_entry_t *candidate = &cache->entries[idx - 1U];
        if (instruction_ip >= candidate->start && instruction_ip < candidate->end &&
            (!best_match || candidate->seq > best_match->seq)) {
            best_match = candidate;
        }
    }
    if (!best_match)
        return false;
    snprintf(out_sym, out_sz, "%s", best_match->name);
    return true;
}

bool kray_perfmap_parse_nspid_status(const char *status_text, uint32_t *out_ns_pid)
{
    if (!status_text || !out_ns_pid)
        return false;
    const char *cursor = strstr(status_text, "NSpid:");
    if (!cursor)
        return false;
    cursor += 6;
    uint32_t innermost_pid = 0;
    bool found = false;
    while (*cursor != '\0' && *cursor != '\n') {
        while (*cursor == ' ' || *cursor == '\t')
            cursor++;
        if (!isdigit((unsigned char)*cursor))
            break;
        char *endptr = NULL;
        const unsigned long parsed = strtoul(cursor, &endptr, 10);
        if (endptr == cursor || parsed == 0UL || parsed > UINT32_MAX)
            break;
        innermost_pid = (uint32_t)parsed;
        found = true;
        cursor = endptr;
    }
    if (found)
        *out_ns_pid = innermost_pid;
    return found;
}

bool kray_perfmap_resolve_pid_path(
    uint32_t host_pid, char *out_path, size_t out_sz, uint32_t *out_uid)
{
    if (host_pid == 0U || !out_path || out_sz == 0)
        return false;
    uint32_t target_uid = (uint32_t)geteuid();
    uint32_t namespace_pid = host_pid;
    char status_path[96];
    snprintf(status_path, sizeof(status_path), "/proc/%u/status", host_pid);
    FILE *status_fp = fopen(status_path, "r");
    if (status_fp) {
        char status_buf[4096];
        const size_t read_n = fread(status_buf, 1, sizeof(status_buf) - 1U, status_fp);
        fclose(status_fp);
        status_buf[read_n] = '\0';
        (void)kray_perfmap_parse_nspid_status(status_buf, &namespace_pid);
        const char *uid_line = strstr(status_buf, "Uid:");
        unsigned long parsed_uid = 0;
        if (uid_line && sscanf(uid_line + 4, "%lu", &parsed_uid) == 1 && parsed_uid <= UINT32_MAX)
            target_uid = (uint32_t)parsed_uid;
    }
    if (out_uid)
        *out_uid = target_uid;

    if (namespace_pid != host_pid) {
        char container_path[160];
        snprintf(container_path, sizeof(container_path),
                 "/proc/%u/root/tmp/perf-%u.map", host_pid, namespace_pid);
        struct stat container_stat = {0};
        if (lstat(container_path, &container_stat) == 0 && S_ISREG(container_stat.st_mode)) {
            snprintf(out_path, out_sz, "%s", container_path);
            return true;
        }
    }
    snprintf(out_path, out_sz, "/tmp/perf-%u.map", host_pid);
    return true;
}

static bool validate_perfmap_fd_stat(
    int file_fd,
    uint32_t target_uid,
    int64_t proc_start_ns,
    struct stat *out_stat,
    int64_t *out_mtime_ns)
{
    if (fstat(file_fd, out_stat) != 0 || !S_ISREG(out_stat->st_mode))
        return false;
    if (out_stat->st_uid != target_uid && out_stat->st_uid != 0U)
        return false;
    if (out_stat->st_size < 0 ||
        (uint64_t)out_stat->st_size > (uint64_t)KRAY_PERFMAP_MAX_FILE_BYTES) {
        return false;
    }
    const int64_t mtime_ns = extract_stat_mtime_ns(out_stat);
    if (proc_start_ns > 0 && mtime_ns > 0 && mtime_ns < proc_start_ns)
        return false;
    *out_mtime_ns = mtime_ns;
    return true;
}

static size_t find_upper_bound_entry(
    const struct kray_perfmap_cache_t *cache, uint64_t instruction_ip)
{
    size_t low = 0;
    size_t high = cache->count;
    while (low < high) {
        const size_t mid = low + (high - low) / 2U;
        if (cache->entries[mid].start <= instruction_ip)
            low = mid + 1U;
        else
            high = mid;
    }
    return low;
}

static int64_t extract_stat_mtime_ns(const struct stat *file_stat)
{
#if defined(__APPLE__)
    return (int64_t)file_stat->st_mtimespec.tv_sec * 1000000000LL +
           (int64_t)file_stat->st_mtimespec.tv_nsec;
#else
    return (int64_t)file_stat->st_mtim.tv_sec * 1000000000LL +
           (int64_t)file_stat->st_mtim.tv_nsec;
#endif
}

static bool read_entire_perfmap_fd(
    int file_fd, size_t file_size_bytes, char **out_buffer, size_t *out_len)
{
    char *buffer = malloc(file_size_bytes + 1U);
    if (!buffer)
        return false;
    size_t total_read = 0;
    while (total_read < file_size_bytes) {
        const ssize_t bytes_read = read(file_fd, buffer + total_read, file_size_bytes - total_read);
        if (bytes_read < 0) {
            if (errno == EINTR)
                continue;
            free(buffer);
            return false;
        }
        if (bytes_read == 0)
            break;
        total_read += (size_t)bytes_read;
    }
    buffer[total_read] = '\0';
    *out_buffer = buffer;
    *out_len = total_read;
    return true;
}
