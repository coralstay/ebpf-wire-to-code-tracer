/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_dwarf_decode.c — DWARF LEB128 & Pointer Encoding Decoders
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Pure byte-stream decoders for ULEB128, SLEB128, unaligned little-endian
 *   integers, and DWARF .eh_frame pointer encodings (DW_EH_PE_*).
 * ==============================================================================
 */
#include "daemon/daemon_elf_ehframe.h"

#ifdef __linux__
/* Forward declarations (top-down stepdown order) */
static bool eh_read_unsigned_fmt(
    const uint8_t *buf, size_t len, size_t *pos, uint8_t fmt, uint64_t *out_uval);
static bool eh_read_signed_fmt(
    const uint8_t *buf, size_t len, size_t *pos, uint8_t fmt, int64_t *out_sval);

bool eh_read_encoded(
    const uint8_t *buf, size_t len, size_t *pos, uint8_t enc,
    uint64_t field_vaddr, uint64_t sec_vaddr, bool apply_rel, uint64_t *out)
{
    if (enc == KRAY_DW_EH_PE_OMIT) {
        if (out)
            *out = 0;
        return true;
    }
    const uint8_t fmt = enc & 0x0fU;
    const uint8_t app = enc & 0x70U;
    uint64_t val = 0;

    if ((fmt & 0x08U) == 0) {
        if (!eh_read_unsigned_fmt(buf, len, pos, fmt, &val))
            return false;
    } else {
        int64_t sval = 0;
        if (!eh_read_signed_fmt(buf, len, pos, fmt, &sval))
            return false;
        val = (uint64_t)sval;
    }

    if (apply_rel) {
        if (app == KRAY_DW_EH_PE_PCREL)
            val += field_vaddr;
        else if (app == KRAY_DW_EH_PE_DATAREL)
            val += sec_vaddr;
    }
    if (out)
        *out = val;
    return true;
}

bool eh_read_uleb128(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out)
{
    uint64_t result = 0;
    unsigned shift = 0;
    while (*pos < len && shift < 64) {
        const uint8_t byte_val = buf[(*pos)++];
        result |= ((uint64_t)(byte_val & 0x7fU)) << shift;
        if ((byte_val & 0x80U) == 0) {
            if (out)
                *out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

bool eh_read_sleb128(const uint8_t *buf, size_t len, size_t *pos, int64_t *out)
{
    uint64_t result = 0;
    unsigned shift = 0;
    while (*pos < len && shift < 64) {
        const uint8_t byte_val = buf[(*pos)++];
        result |= ((uint64_t)(byte_val & 0x7fU)) << shift;
        shift += 7;
        if ((byte_val & 0x80U) == 0) {
            if (shift < 64 && (byte_val & 0x40U) != 0)
                result |= (~0ULL) << shift;
            if (out)
                *out = (int64_t)result;
            return true;
        }
    }
    return false;
}

uint16_t eh_read_u16(const uint8_t *ptr)
{
    uint16_t val = 0;
    memcpy(&val, ptr, sizeof(val));
    return val;
}

uint32_t eh_read_u32(const uint8_t *ptr)
{
    uint32_t val = 0;
    memcpy(&val, ptr, sizeof(val));
    return val;
}

uint64_t eh_read_u64(const uint8_t *ptr)
{
    uint64_t val = 0;
    memcpy(&val, ptr, sizeof(val));
    return val;
}

static bool eh_read_unsigned_fmt(
    const uint8_t *buf, size_t len, size_t *pos, uint8_t fmt, uint64_t *out_uval)
{
    switch (fmt) {
    case KRAY_DW_EH_PE_ABSPTR:
    case KRAY_DW_EH_PE_UDATA8:
        if (*pos + 8 > len) return false;
        *out_uval = eh_read_u64(buf + *pos);
        *pos += 8;
        return true;
    case KRAY_DW_EH_PE_ULEB128:
        return eh_read_uleb128(buf, len, pos, out_uval);
    case KRAY_DW_EH_PE_UDATA2:
        if (*pos + 2 > len) return false;
        *out_uval = eh_read_u16(buf + *pos);
        *pos += 2;
        return true;
    case KRAY_DW_EH_PE_UDATA4:
        if (*pos + 4 > len) return false;
        *out_uval = eh_read_u32(buf + *pos);
        *pos += 4;
        return true;
    default:
        return false;
    }
}

static bool eh_read_signed_fmt(
    const uint8_t *buf, size_t len, size_t *pos, uint8_t fmt, int64_t *out_sval)
{
    switch (fmt) {
    case KRAY_DW_EH_PE_SLEB128:
        return eh_read_sleb128(buf, len, pos, out_sval);
    case KRAY_DW_EH_PE_SDATA2:
        if (*pos + 2 > len) return false;
        *out_sval = (int16_t)eh_read_u16(buf + *pos);
        *pos += 2;
        return true;
    case KRAY_DW_EH_PE_SDATA4:
        if (*pos + 4 > len) return false;
        *out_sval = (int32_t)eh_read_u32(buf + *pos);
        *pos += 4;
        return true;
    case KRAY_DW_EH_PE_SDATA8:
        if (*pos + 8 > len) return false;
        *out_sval = (int64_t)eh_read_u64(buf + *pos);
        *pos += 8;
        return true;
    default:
        return false;
    }
}
#endif
