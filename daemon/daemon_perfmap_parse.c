/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_perfmap_parse.c — Pure Perf-Map Line, Hex & CWE-117 Parser
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout, zero OS I/O):
 *   Parses complete newline-terminated `<hex_start> <hex_size> <symbol>` lines,
 *   guards uint64 overflow, strips ANSI CSI/C0/C1 control sequences (CWE-117),
 *   and orders entries for O(log N) binary search with latest-overlap priority.
 * ==============================================================================
 */
#include "daemon/daemon_perfmap_parse.h"

#include <stdlib.h>
#include <string.h>

/* Forward declarations (top-down stepdown order) */
static bool parse_perfmap_line(
    const char *line_start,
    size_t line_len,
    uint32_t sequence_number,
    struct kray_perfmap_entry_t *out_entry);
static const char *skip_horizontal_whitespace(const char *cursor, const char *limit);
static bool parse_hex_u64_token(const char **cursor, const char *limit, uint64_t *out_value);
static bool decode_hex_nibble(unsigned char byte_char, uint64_t *out_digit);
static size_t skip_ansi_csi_sequence(const char *text, size_t escape_index);
static bool is_unsafe_control_byte(unsigned char byte_value);
static bool append_perfmap_entry(
    struct kray_perfmap_cache_t *cache, const struct kray_perfmap_entry_t *entry);

void kray_perfmap_parse_buffer(
    const char *buffer, size_t buffer_len, struct kray_perfmap_cache_t *cache)
{
    if (!buffer || !cache)
        return;

    size_t offset = 0;
    uint32_t sequence_number = 1U;
    while (offset < buffer_len) {
        const char *newline_ptr = memchr(buffer + offset, '\n', buffer_len - offset);
        if (!newline_ptr)
            break; /* Ignore incomplete trailing line from concurrent JIT writer */
        const size_t line_len = (size_t)(newline_ptr - (buffer + offset));
        struct kray_perfmap_entry_t entry = {0};
        if (parse_perfmap_line(buffer + offset, line_len, sequence_number, &entry)) {
            if (!append_perfmap_entry(cache, &entry))
                break;
            sequence_number++;
        }
        offset = (size_t)(newline_ptr - buffer) + 1U;
    }
}

void kray_perfmap_sanitize_sym(const char *raw_symbol, char *clean_out, size_t clean_out_sz)
{
    if (!clean_out || clean_out_sz == 0)
        return;
    if (!raw_symbol) {
        clean_out[0] = '\0';
        return;
    }

    size_t write_idx = 0;
    for (size_t read_idx = 0; raw_symbol[read_idx] != '\0' && write_idx + 1U < clean_out_sz; read_idx++) {
        const unsigned char byte_value = (unsigned char)raw_symbol[read_idx];
        if (byte_value == 0x1BU && raw_symbol[read_idx + 1U] == '[') {
            read_idx = skip_ansi_csi_sequence(raw_symbol, read_idx);
            if (raw_symbol[read_idx] == '\0')
                break;
            continue;
        }
        if (is_unsafe_control_byte(byte_value))
            continue;
        clean_out[write_idx++] = (char)byte_value;
    }
    while (write_idx > 0 && clean_out[write_idx - 1U] == ' ')
        write_idx--;
    clean_out[write_idx] = '\0';
}

int kray_perfmap_cmp_entries(const void *lhs, const void *rhs)
{
    const struct kray_perfmap_entry_t *left = (const struct kray_perfmap_entry_t *)lhs;
    const struct kray_perfmap_entry_t *right = (const struct kray_perfmap_entry_t *)rhs;
    if (left->start < right->start)
        return -1;
    if (left->start > right->start)
        return 1;
    return (left->seq > right->seq) ? -1 : ((left->seq < right->seq) ? 1 : 0);
}

static bool parse_perfmap_line(
    const char *line_start,
    size_t line_len,
    uint32_t sequence_number,
    struct kray_perfmap_entry_t *out_entry)
{
    while (line_len > 0 && (line_start[line_len - 1U] == '\r' || line_start[line_len - 1U] == ' '))
        line_len--;

    const char *cursor = line_start;
    const char *limit = line_start + line_len;
    uint64_t code_start_addr = 0;
    uint64_t code_size_bytes = 0;
    if (!parse_hex_u64_token(&cursor, limit, &code_start_addr) ||
        !parse_hex_u64_token(&cursor, limit, &code_size_bytes)) {
        return false;
    }
    if (code_size_bytes == 0ULL || code_start_addr > UINT64_MAX - code_size_bytes)
        return false;

    cursor = skip_horizontal_whitespace(cursor, limit);
    if (cursor >= limit)
        return false;

    char raw_symbol[KRAY_PERFMAP_SYM_MAX];
    size_t symbol_len = (size_t)(limit - cursor);
    if (symbol_len >= sizeof(raw_symbol))
        symbol_len = sizeof(raw_symbol) - 1U;
    memcpy(raw_symbol, cursor, symbol_len);
    raw_symbol[symbol_len] = '\0';

    out_entry->start = code_start_addr;
    out_entry->end   = code_start_addr + code_size_bytes;
    out_entry->seq   = sequence_number;
    kray_perfmap_sanitize_sym(raw_symbol, out_entry->name, sizeof(out_entry->name));
    return out_entry->name[0] != '\0';
}

static const char *skip_horizontal_whitespace(const char *cursor, const char *limit)
{
    while (cursor < limit && (*cursor == ' ' || *cursor == '\t'))
        cursor++;
    return cursor;
}

static bool parse_hex_u64_token(const char **cursor, const char *limit, uint64_t *out_value)
{
    const char *ptr = skip_horizontal_whitespace(*cursor, limit);
    if (ptr + 2 <= limit && ptr[0] == '0' && (ptr[1] == 'x' || ptr[1] == 'X'))
        ptr += 2;

    uint64_t digit = 0;
    if (ptr >= limit || !decode_hex_nibble((unsigned char)*ptr, &digit))
        return false;

    uint64_t parsed_value = 0;
    while (ptr < limit && decode_hex_nibble((unsigned char)*ptr, &digit)) {
        if (parsed_value > (UINT64_MAX >> 4))
            return false;
        parsed_value = (parsed_value << 4) | digit;
        ptr++;
    }
    if (ptr < limit && *ptr != ' ' && *ptr != '\t')
        return false;

    *cursor = ptr;
    *out_value = parsed_value;
    return true;
}

static bool decode_hex_nibble(unsigned char byte_char, uint64_t *out_digit)
{
    if (byte_char >= '0' && byte_char <= '9') {
        *out_digit = (uint64_t)(byte_char - '0');
        return true;
    }
    if (byte_char >= 'a' && byte_char <= 'f') {
        *out_digit = (uint64_t)(byte_char - 'a' + 10);
        return true;
    }
    if (byte_char >= 'A' && byte_char <= 'F') {
        *out_digit = (uint64_t)(byte_char - 'A' + 10);
        return true;
    }
    return false;
}

static size_t skip_ansi_csi_sequence(const char *text, size_t escape_index)
{
    size_t pos = escape_index + 2U;
    while (text[pos] != '\0') {
        const unsigned char byte_char = (unsigned char)text[pos];
        if (byte_char >= 0x40U && byte_char <= 0x7EU)
            break;
        pos++;
    }
    return pos;
}

static bool is_unsafe_control_byte(unsigned char byte_value)
{
    return byte_value < 0x20U || byte_value == 0x7FU ||
           (byte_value >= 0x80U && byte_value <= 0x9FU);
}

static bool append_perfmap_entry(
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
