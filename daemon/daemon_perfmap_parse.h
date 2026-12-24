/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_perfmap_parse.h — Pure Perf-Map Line, Hex & CWE-117 Parser
 * ==============================================================================
 * Modern C17 pure parser (forward-declared top-down layout, zero OS I/O):
 *   Parses complete newline-terminated `<hex_start> <hex_size> <symbol>` lines,
 *   guards uint64 overflow, strips ANSI CSI/C0/C1 control sequences (CWE-117),
 *   and sorts entries for O(log N) binary search with latest-overlap priority.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_PERFMAP_PARSE_H
#define KRAY_DAEMON_PERFMAP_PARSE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

/* Forward declarations (top-down stepdown order) */
static void kray_perfmap_parse_buffer(
    const char *buf, size_t len, struct kray_perfmap_cache_t *cache);
static void kray_perfmap_sanitize_sym(const char *src, char *dst, size_t dst_sz);
static int kray_perfmap_cmp_entries(const void *lhs, const void *rhs);
static bool kray_perfmap_parse_line(
    const char *line, size_t line_len, uint32_t seq, struct kray_perfmap_entry_t *out_entry);
static const char *kray_perfmap_skip_ws(const char *ptr, const char *end);
static bool kray_perfmap_parse_hex_token(
    const char **cursor, const char *end, uint64_t *out_val);
static bool kray_perfmap_hex_digit(unsigned char ch, uint64_t *out_digit);
static size_t kray_perfmap_skip_ansi_csi(const char *src, size_t index);
static bool kray_perfmap_is_ctrl_byte(unsigned char byte_val);
static bool kray_perfmap_push_entry(
    struct kray_perfmap_cache_t *cache, const struct kray_perfmap_entry_t *entry);

static void kray_perfmap_parse_buffer(
    const char *buf, size_t len, struct kray_perfmap_cache_t *cache)
{
    size_t pos = 0;
    uint32_t seq = 1U;
    while (pos < len) {
        const char *nl = memchr(buf + pos, '\n', len - pos);
        if (!nl)
            break; /* Ignore incomplete trailing line from concurrent JIT writer */
        const size_t line_len = (size_t)(nl - (buf + pos));
        struct kray_perfmap_entry_t entry = {0};
        if (kray_perfmap_parse_line(buf + pos, line_len, seq, &entry)) {
            if (!kray_perfmap_push_entry(cache, &entry))
                break;
            seq++;
        }
        pos = (size_t)(nl - buf) + 1U;
    }
}

static void kray_perfmap_sanitize_sym(const char *src, char *dst, size_t dst_sz)
{
    if (!dst || dst_sz == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t out_idx = 0;
    for (size_t src_idx = 0; src[src_idx] != '\0' && out_idx + 1U < dst_sz; src_idx++) {
        const unsigned char byte_val = (unsigned char)src[src_idx];
        if (byte_val == 0x1BU && src[src_idx + 1U] == '[') {
            src_idx = kray_perfmap_skip_ansi_csi(src, src_idx);
            if (src[src_idx] == '\0')
                break;
            continue;
        }
        if (kray_perfmap_is_ctrl_byte(byte_val))
            continue;
        dst[out_idx++] = (char)byte_val;
    }
    while (out_idx > 0 && dst[out_idx - 1U] == ' ')
        out_idx--;
    dst[out_idx] = '\0';
}

static int kray_perfmap_cmp_entries(const void *lhs, const void *rhs)
{
    const struct kray_perfmap_entry_t *a = (const struct kray_perfmap_entry_t *)lhs;
    const struct kray_perfmap_entry_t *b = (const struct kray_perfmap_entry_t *)rhs;
    if (a->start < b->start)
        return -1;
    if (a->start > b->start)
        return 1;
    return (a->seq > b->seq) ? -1 : ((a->seq < b->seq) ? 1 : 0);
}

static bool kray_perfmap_parse_line(
    const char *line, size_t line_len, uint32_t seq, struct kray_perfmap_entry_t *out_entry)
{
    while (line_len > 0 && (line[line_len - 1U] == '\r' || line[line_len - 1U] == ' '))
        line_len--;
    const char *cur = line;
    const char *end = line + line_len;
    uint64_t start = 0;
    uint64_t size = 0;
    if (!kray_perfmap_parse_hex_token(&cur, end, &start) ||
        !kray_perfmap_parse_hex_token(&cur, end, &size))
        return false;
    if (size == 0ULL || start > UINT64_MAX - size)
        return false;
    cur = kray_perfmap_skip_ws(cur, end);
    if (cur >= end)
        return false;

    char raw_sym[KRAY_PERFMAP_SYM_MAX];
    size_t sym_len = (size_t)(end - cur);
    if (sym_len >= sizeof(raw_sym))
        sym_len = sizeof(raw_sym) - 1U;
    memcpy(raw_sym, cur, sym_len);
    raw_sym[sym_len] = '\0';

    out_entry->start = start;
    out_entry->end   = start + size;
    out_entry->seq   = seq;
    kray_perfmap_sanitize_sym(raw_sym, out_entry->name, sizeof(out_entry->name));
    return out_entry->name[0] != '\0';
}

static const char *kray_perfmap_skip_ws(const char *ptr, const char *end)
{
    while (ptr < end && (*ptr == ' ' || *ptr == '\t'))
        ptr++;
    return ptr;
}

static bool kray_perfmap_parse_hex_token(
    const char **cursor, const char *end, uint64_t *out_val)
{
    const char *ptr = kray_perfmap_skip_ws(*cursor, end);
    if (ptr + 2 <= end && ptr[0] == '0' && (ptr[1] == 'x' || ptr[1] == 'X'))
        ptr += 2;
    uint64_t digit = 0;
    if (ptr >= end || !kray_perfmap_hex_digit((unsigned char)*ptr, &digit))
        return false;
    uint64_t val = 0;
    while (ptr < end && kray_perfmap_hex_digit((unsigned char)*ptr, &digit)) {
        if (val > (UINT64_MAX >> 4))
            return false;
        val = (val << 4) | digit;
        ptr++;
    }
    if (ptr < end && *ptr != ' ' && *ptr != '\t')
        return false;
    *cursor = ptr;
    *out_val = val;
    return true;
}

static bool kray_perfmap_hex_digit(unsigned char ch, uint64_t *out_digit)
{
    if (ch >= '0' && ch <= '9') {
        *out_digit = (uint64_t)(ch - '0');
        return true;
    }
    if (ch >= 'a' && ch <= 'f') {
        *out_digit = (uint64_t)(ch - 'a' + 10);
        return true;
    }
    if (ch >= 'A' && ch <= 'F') {
        *out_digit = (uint64_t)(ch - 'A' + 10);
        return true;
    }
    return false;
}

static size_t kray_perfmap_skip_ansi_csi(const char *src, size_t index)
{
    size_t pos = index + 2U;
    while (src[pos] != '\0') {
        const unsigned char ch = (unsigned char)src[pos];
        if (ch >= 0x40U && ch <= 0x7EU)
            break;
        pos++;
    }
    return pos;
}

static bool kray_perfmap_is_ctrl_byte(unsigned char byte_val)
{
    return byte_val < 0x20U || byte_val == 0x7FU || (byte_val >= 0x80U && byte_val <= 0x9FU);
}

static bool kray_perfmap_push_entry(
    struct kray_perfmap_cache_t *cache, const struct kray_perfmap_entry_t *entry)
{
    if (cache->count >= KRAY_PERFMAP_MAX_ENTRIES)
        return false;
    if (cache->count == cache->cap) {
        size_t next_cap = cache->cap ? (cache->cap * 2U) : 64U;
        if (next_cap > KRAY_PERFMAP_MAX_ENTRIES)
            next_cap = KRAY_PERFMAP_MAX_ENTRIES;
        struct kray_perfmap_entry_t *grown = realloc(cache->entries, next_cap * sizeof(*grown));
        if (!grown)
            return false;
        cache->entries = grown;
        cache->cap = next_cap;
    }
    cache->entries[cache->count++] = *entry;
    return true;
}

#endif /* KRAY_DAEMON_PERFMAP_PARSE_H */
