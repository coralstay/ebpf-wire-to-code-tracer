/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_elf_ehframe.h — ELF Symbols, DWARF .eh_frame & AArch64 RET API
 * ==============================================================================
 * Public C17 header unifying the 4 ELF/DWARF/AArch64 translation units:
 *   - daemon/daemon_elf_symbols.c  : ELF .symtab/.dynsym symbol & strip resolver
 *   - daemon/daemon_dwarf_decode.c : ULEB128/SLEB128 & DW_EH_PE_* decoders
 *   - daemon/daemon_dwarf_ehframe.c: DWARF .eh_frame CIE/FDE bounds parser
 *   - daemon/daemon_aarch64_ret.c  : AArch64 unwind-safe RET/tail-call scanner
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_ELF_EHFRAME_H
#define KRAY_DAEMON_ELF_EHFRAME_H

#include "daemon/daemon_types.h"

#ifdef __linux__
enum kray_dwarf_pe_e {
    KRAY_DW_EH_PE_ABSPTR   = 0x00U,
    KRAY_DW_EH_PE_ULEB128  = 0x01U,
    KRAY_DW_EH_PE_UDATA2   = 0x02U,
    KRAY_DW_EH_PE_UDATA4   = 0x03U,
    KRAY_DW_EH_PE_UDATA8   = 0x04U,
    KRAY_DW_EH_PE_SLEB128  = 0x09U,
    KRAY_DW_EH_PE_SDATA2   = 0x0aU,
    KRAY_DW_EH_PE_SDATA4   = 0x0bU,
    KRAY_DW_EH_PE_SDATA8   = 0x0cU,
    KRAY_DW_EH_PE_PCREL    = 0x10U,
    KRAY_DW_EH_PE_DATAREL  = 0x30U,
    KRAY_DW_EH_PE_INDIRECT = 0x80U,
    KRAY_DW_EH_PE_OMIT     = 0xffU,
};

/* Shared internal ELF/DWARF helpers across the 4 ELF translation units */
Elf *open_readable_elf(const char *path, int *out_fd);
bool eh_read_encoded(
    const uint8_t *buf, size_t len, size_t *pos, uint8_t enc,
    uint64_t field_vaddr, uint64_t sec_vaddr, bool apply_rel, uint64_t *out);
bool eh_read_uleb128(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out);
bool eh_read_sleb128(const uint8_t *buf, size_t len, size_t *pos, int64_t *out);
uint16_t eh_read_u16(const uint8_t *ptr);
uint32_t eh_read_u32(const uint8_t *ptr);
uint64_t eh_read_u64(const uint8_t *ptr);
bool eh_find_func_bounds_from_eh_frame(
    Elf *elf_handle,
    size_t shstrndx,
    uint64_t func_file_off,
    uint64_t *out_func_size,
    uint64_t *out_sec_end);
#endif

/* Public ELF symbol & AArch64 RET-offset resolver API */
bool check_elf_stripped(const char *path);
bool resolve_elf_symbol_offset(
    const char *path,
    const char *symbol_name,
    uint64_t *out_offset,
    char *resolved_name,
    size_t name_len,
    const char **out_table_name);
bool collect_elf_func_ret_offsets(
    const char *path,
    uint64_t func_file_off,
    uint64_t *ret_offs,
    size_t max_ret_offs,
    size_t *out_cnt,
    bool *out_is_aarch64,
    bool *out_has_cpp_eh);

#endif /* KRAY_DAEMON_ELF_EHFRAME_H */
