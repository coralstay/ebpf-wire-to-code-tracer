/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_perfmap.h — Secure /tmp/perf-<pid>.map I/O, NSpid & Lookup Cache
 * ==============================================================================
 * Modern C17 standalone module (forward-declared top-down layout).
 * Zero libbpf dependency so both Linux tracer_daemon and macOS/Linux C test
 * harnesses compile and exercise the exact production perf-map resolver.
 * Security: O_NOFOLLOW (CWE-59), S_ISREG + UID match, 16 MiB / 262,144 caps,
 * NSpid container resolution, hot-reload on (ino, size, mtime_ns).
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_PERFMAP_H
#define KRAY_DAEMON_PERFMAP_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include "daemon_perfmap_parse.h"

/* Forward declarations (top-down stepdown order) */
static void kray_perfmap_free(struct kray_perfmap_cache_t *cache);
static bool kray_perfmap_load_file(
    const char *path, uint32_t target_uid, int64_t proc_start_ns,
    struct kray_perfmap_cache_t *cache);
static bool kray_perfmap_lookup(
    const struct kray_perfmap_cache_t *cache, uint64_t ip, char *out_sym, size_t out_sz);
static bool kray_perfmap_parse_nspid_status(const char *status_text, uint32_t *out_ns_pid);
static inline bool kray_perfmap_resolve_pid_path(
    uint32_t host_pid, char *out_path, size_t out_sz, uint32_t *out_uid);
static bool kray_perfmap_validate_fd_stat(
    int fd, uint32_t target_uid, int64_t proc_start_ns,
    struct stat *out_st, int64_t *out_mtime_ns);
static size_t kray_perfmap_upper_bound(const struct kray_perfmap_cache_t *cache, uint64_t ip);
static int64_t kray_perfmap_stat_mtime_ns(const struct stat *st);
static bool kray_perfmap_read_all(int fd, size_t file_size, char **out_buf, size_t *out_len);

static void kray_perfmap_free(struct kray_perfmap_cache_t *cache)
{
    if (!cache)
        return;
    free(cache->entries);
    memset(cache, 0, sizeof(*cache));
}

static bool kray_perfmap_load_file(
    const char *path, uint32_t target_uid, int64_t proc_start_ns,
    struct kray_perfmap_cache_t *cache)
{
    if (!path || !cache || path[0] == '\0')
        return false;
    int open_flags = O_RDONLY;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    const int fd = open(path, open_flags);
    if (fd < 0)
        return false;

    struct stat file_stat = {0};
    int64_t mtime_ns = 0;
    if (!kray_perfmap_validate_fd_stat(fd, target_uid, proc_start_ns, &file_stat, &mtime_ns)) {
        close(fd);
        return false;
    }
    if (cache->entries && cache->ino == (uint64_t)file_stat.st_ino &&
        cache->size == (uint64_t)file_stat.st_size && cache->mtime_ns == mtime_ns) {
        close(fd);
        return true;
    }

    char *buf = NULL;
    size_t read_len = 0;
    const bool read_ok = kray_perfmap_read_all(fd, (size_t)file_stat.st_size, &buf, &read_len);
    close(fd);
    if (!read_ok)
        return false;

    cache->count = 0;
    kray_perfmap_parse_buffer(buf, read_len, cache);
    free(buf);
    if (cache->count > 1)
        qsort(cache->entries, cache->count, sizeof(cache->entries[0]), kray_perfmap_cmp_entries);
    cache->ino      = (uint64_t)file_stat.st_ino;
    cache->size     = (uint64_t)file_stat.st_size;
    cache->mtime_ns = mtime_ns;
    return true;
}

static bool kray_perfmap_lookup(
    const struct kray_perfmap_cache_t *cache, uint64_t ip, char *out_sym, size_t out_sz)
{
    if (!cache || !cache->entries || cache->count == 0 || !out_sym || out_sz == 0)
        return false;
    const size_t upper = kray_perfmap_upper_bound(cache, ip);
    if (upper == 0)
        return false;

    const struct kray_perfmap_entry_t *best = NULL;
    const size_t scan_floor = (upper > 64U) ? (upper - 64U) : 0U;
    for (size_t idx = upper; idx > scan_floor; idx--) {
        const struct kray_perfmap_entry_t *cur = &cache->entries[idx - 1U];
        if (ip >= cur->start && ip < cur->end && (!best || cur->seq > best->seq))
            best = cur;
    }
    if (!best)
        return false;
    snprintf(out_sym, out_sz, "%s", best->name);
    return true;
}

static bool kray_perfmap_parse_nspid_status(const char *status_text, uint32_t *out_ns_pid)
{
    if (!status_text || !out_ns_pid)
        return false;
    const char *cursor = strstr(status_text, "NSpid:");
    if (!cursor)
        return false;
    cursor += 6;
    uint32_t last_pid = 0;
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
        last_pid = (uint32_t)parsed;
        found = true;
        cursor = endptr;
    }
    if (found)
        *out_ns_pid = last_pid;
    return found;
}

static inline bool kray_perfmap_resolve_pid_path(
    uint32_t host_pid, char *out_path, size_t out_sz, uint32_t *out_uid)
{
    if (host_pid == 0U || !out_path || out_sz == 0)
        return false;
    uint32_t target_uid = (uint32_t)geteuid();
    uint32_t ns_pid = host_pid;
    char status_path[96];
    snprintf(status_path, sizeof(status_path), "/proc/%u/status", host_pid);
    FILE *status_fp = fopen(status_path, "r");
    if (status_fp) {
        char buf[4096];
        const size_t read_n = fread(buf, 1, sizeof(buf) - 1U, status_fp);
        fclose(status_fp);
        buf[read_n] = '\0';
        (void)kray_perfmap_parse_nspid_status(buf, &ns_pid);
        const char *uid_line = strstr(buf, "Uid:");
        unsigned long parsed_uid = 0;
        if (uid_line && sscanf(uid_line + 4, "%lu", &parsed_uid) == 1 && parsed_uid <= UINT32_MAX)
            target_uid = (uint32_t)parsed_uid;
    }
    if (out_uid)
        *out_uid = target_uid;

    if (ns_pid != host_pid) {
        char ns_path[160];
        snprintf(ns_path, sizeof(ns_path), "/proc/%u/root/tmp/perf-%u.map", host_pid, ns_pid);
        struct stat ns_stat = {0};
        if (lstat(ns_path, &ns_stat) == 0 && S_ISREG(ns_stat.st_mode)) {
            snprintf(out_path, out_sz, "%s", ns_path);
            return true;
        }
    }
    snprintf(out_path, out_sz, "/tmp/perf-%u.map", host_pid);
    return true;
}

static bool kray_perfmap_validate_fd_stat(
    int fd, uint32_t target_uid, int64_t proc_start_ns,
    struct stat *out_st, int64_t *out_mtime_ns)
{
    if (fstat(fd, out_st) != 0 || !S_ISREG(out_st->st_mode))
        return false;
    if (out_st->st_uid != target_uid && out_st->st_uid != 0U)
        return false;
    if (out_st->st_size < 0 || (uint64_t)out_st->st_size > (uint64_t)KRAY_PERFMAP_MAX_FILE_BYTES)
        return false;
    const int64_t mtime_ns = kray_perfmap_stat_mtime_ns(out_st);
    if (proc_start_ns > 0 && mtime_ns > 0 && mtime_ns < proc_start_ns)
        return false;
    *out_mtime_ns = mtime_ns;
    return true;
}

static size_t kray_perfmap_upper_bound(const struct kray_perfmap_cache_t *cache, uint64_t ip)
{
    size_t lo = 0;
    size_t hi = cache->count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2U;
        if (cache->entries[mid].start <= ip)
            lo = mid + 1U;
        else
            hi = mid;
    }
    return lo;
}

static int64_t kray_perfmap_stat_mtime_ns(const struct stat *st)
{
#if defined(__APPLE__)
    return (int64_t)st->st_mtimespec.tv_sec * 1000000000LL + (int64_t)st->st_mtimespec.tv_nsec;
#else
    return (int64_t)st->st_mtim.tv_sec * 1000000000LL + (int64_t)st->st_mtim.tv_nsec;
#endif
}

static bool kray_perfmap_read_all(int fd, size_t file_size, char **out_buf, size_t *out_len)
{
    char *buf = malloc(file_size + 1U);
    if (!buf)
        return false;
    size_t total = 0;
    while (total < file_size) {
        const ssize_t read_n = read(fd, buf + total, file_size - total);
        if (read_n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            return false;
        }
        if (read_n == 0)
            break;
        total += (size_t)read_n;
    }
    buf[total] = '\0';
    *out_buf = buf;
    *out_len = total;
    return true;
}

#endif /* KRAY_DAEMON_PERFMAP_H */
