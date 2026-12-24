/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_perfmap_parse.h — Pure Perf-Map Entry Types & Parser Interface
 * ==============================================================================
 * Public C17 header (zero OS I/O, zero libbpf dependency).
 * Implementation lives in daemon/daemon_perfmap_parse.c.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_PERFMAP_PARSE_H
#define KRAY_DAEMON_PERFMAP_PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    KRAY_PERFMAP_MAX_FILE_BYTES = 16U * 1024U * 1024U,
    KRAY_PERFMAP_MAX_ENTRIES    = 262144U,
    KRAY_PERFMAP_SYM_MAX        = 128U,
};

struct kray_perfmap_entry_t {
    uint64_t start;
    uint64_t end;
    uint32_t seq;
    char name[KRAY_PERFMAP_SYM_MAX];
};

struct kray_perfmap_cache_t {
    uint32_t pid;
    uint64_t ino;
    uint64_t size;
    int64_t mtime_ns;
    size_t count;
    size_t cap;
    struct kray_perfmap_entry_t *entries;
};

void kray_perfmap_parse_buffer(
    const char *buffer, size_t buffer_len, struct kray_perfmap_cache_t *cache);
void kray_perfmap_sanitize_sym(const char *raw_symbol, char *clean_out, size_t clean_out_sz);
int kray_perfmap_cmp_entries(const void *lhs, const void *rhs);

#endif /* KRAY_DAEMON_PERFMAP_PARSE_H */
