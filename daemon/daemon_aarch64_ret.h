/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_aarch64_ret.h — AArch64 Unwind-Safe RET & Tail-Call Scanner
 * ==============================================================================
 * Modern C17 module (forward-declared top-down layout):
 *   Public entrypoint first (collect_elf_func_ret_offsets), followed by
 *   function-bound lookup and AArch64 instruction classification helpers.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_AARCH64_RET_H
#define KRAY_DAEMON_AARCH64_RET_H

#include "daemon_dwarf_ehframe.h"

#ifdef __linux__
enum {
    KRAY_AARCH64_SCAN_MAX_BYTES   = 262144U,
    KRAY_AARCH64_INSN_WIDTH_BYTES = 4U,
};

/* Forward declarations (top-down stepdown order) */
static bool resolve_elf_func_scan_len(
    Elf *elf_handle,
    uint64_t func_file_off,
    uint64_t *out_scan_len,
    bool *out_is_aarch64,
    bool *out_has_cpp_eh);
static void elf_scan_symbols_for_func_bounds(
    Elf *elf_handle,
    size_t shstrndx,
    uint64_t func_file_off,
    bool *out_found_bounds,
    uint64_t *out_func_size,
    uint64_t *out_sec_end_off,
    bool *out_has_cpp_eh);
static bool elf_sym_matches_func_offset(
    Elf *elf_handle,
    const GElf_Sym *symbol,
    uint64_t func_file_off,
    uint64_t *out_func_size,
    uint64_t *out_sec_end_off);
static bool is_cpp_eh_runtime_symbol(const char *symbol_name);
static void scan_aarch64_ret_offsets(
    int fd,
    uint64_t func_file_off,
    uint64_t scan_len,
    uint64_t *ret_offs,
    size_t max_ret_offs,
    size_t *out_cnt);
static bool is_aarch64_ret_or_tail_call(
    uint32_t insn,
    uint64_t insn_off,
    uint64_t func_start,
    uint64_t func_end,
    const uint32_t prev_insns[3]);
static bool is_aarch64_oob_branch(
    uint32_t insn, uint64_t insn_off, uint64_t func_start, uint64_t func_end);
static bool is_aarch64_epilogue_br_tail_call(uint32_t insn, const uint32_t prev_insns[3]);
#endif

static bool collect_elf_func_ret_offsets(
    const char *path,
    uint64_t func_file_off,
    uint64_t *ret_offs,
    size_t max_ret_offs,
    size_t *out_cnt,
    bool *out_is_aarch64,
    bool *out_has_cpp_eh)
{
    if (out_cnt) *out_cnt = 0;
    if (out_is_aarch64) *out_is_aarch64 = false;
    if (out_has_cpp_eh) *out_has_cpp_eh = false;
#ifdef __linux__
    if (!ret_offs || !out_cnt || max_ret_offs == 0)
        return false;

    int fd = -1;
    Elf *elf_handle = open_readable_elf(path, &fd);
    if (!elf_handle)
        return false;

    uint64_t scan_len = 0;
    const bool ok = resolve_elf_func_scan_len(
        elf_handle, func_file_off, &scan_len, out_is_aarch64, out_has_cpp_eh);
    elf_end(elf_handle);
    if (!ok) {
        close(fd);
        return false;
    }

    scan_aarch64_ret_offsets(fd, func_file_off, scan_len, ret_offs, max_ret_offs, out_cnt);
    close(fd);
    return true;
#else
    (void)path;
    (void)func_file_off;
    (void)ret_offs;
    (void)max_ret_offs;
    return false;
#endif
}

#ifdef __linux__
static bool resolve_elf_func_scan_len(
    Elf *elf_handle,
    uint64_t func_file_off,
    uint64_t *out_scan_len,
    bool *out_is_aarch64,
    bool *out_has_cpp_eh)
{
    GElf_Ehdr ehdr = {0};
    const bool is_arm64 = (gelf_getehdr(elf_handle, &ehdr) != NULL &&
                           ehdr.e_machine == EM_AARCH64);
    if (out_is_aarch64)
        *out_is_aarch64 = is_arm64;

    size_t shstrndx = 0;
    (void)elf_getshdrstrndx(elf_handle, &shstrndx);

    bool found_bounds = false;
    uint64_t func_size = 0;
    uint64_t sec_end_off = 0;
    bool has_cpp_eh = false;
    elf_scan_symbols_for_func_bounds(
        elf_handle, shstrndx, func_file_off,
        &found_bounds, &func_size, &sec_end_off, &has_cpp_eh);

    if (!found_bounds && is_arm64) {
        found_bounds = eh_find_func_bounds_from_eh_frame(
            elf_handle, shstrndx, func_file_off, &func_size, &sec_end_off);
    }

    if (out_has_cpp_eh)
        *out_has_cpp_eh = has_cpp_eh;

    if (!is_arm64 || !found_bounds ||
        func_size < KRAY_AARCH64_INSN_WIDTH_BYTES || func_file_off >= sec_end_off) {
        return false;
    }

    uint64_t scan_len = func_size;
    if (func_file_off + scan_len > sec_end_off)
        scan_len = sec_end_off - func_file_off;
    if (scan_len > KRAY_AARCH64_SCAN_MAX_BYTES)
        scan_len = KRAY_AARCH64_SCAN_MAX_BYTES;
    *out_scan_len = scan_len;
    return true;
}

static void elf_scan_symbols_for_func_bounds(
    Elf *elf_handle,
    size_t shstrndx,
    uint64_t func_file_off,
    bool *out_found_bounds,
    uint64_t *out_func_size,
    uint64_t *out_sec_end_off,
    bool *out_has_cpp_eh)
{
    bool found_bounds = false;
    uint64_t func_size = 0;
    uint64_t sec_end_off = 0;
    bool has_cpp_eh = false;

    Elf_Scn *section = NULL;
    GElf_Shdr shdr = {0};
    while ((section = elf_nextscn(elf_handle, section)) != NULL) {
        if (gelf_getshdr(section, &shdr) == NULL)
            continue;
        const char *sec_name = (shstrndx != 0) ? elf_strptr(elf_handle, shstrndx, shdr.sh_name) : NULL;
        if (sec_name && strcmp(sec_name, ".gcc_except_table") == 0)
            has_cpp_eh = true;

        if ((shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM) || shdr.sh_entsize == 0)
            continue;
        Elf_Data *data = elf_getdata(section, NULL);
        if (!data)
            continue;

        const size_t num_syms = shdr.sh_size / shdr.sh_entsize;
        for (size_t idx = 0; idx < num_syms; idx++) {
            GElf_Sym sym = {0};
            if (gelf_getsym(data, (int)idx, &sym) == NULL)
                continue;
            if (is_cpp_eh_runtime_symbol(elf_strptr(elf_handle, shdr.sh_link, sym.st_name)))
                has_cpp_eh = true;
            if (!found_bounds &&
                elf_sym_matches_func_offset(elf_handle, &sym, func_file_off, &func_size, &sec_end_off)) {
                found_bounds = true;
            }
        }
    }

    *out_found_bounds = found_bounds;
    *out_func_size = func_size;
    *out_sec_end_off = sec_end_off;
    *out_has_cpp_eh = has_cpp_eh;
}

static bool elf_sym_matches_func_offset(
    Elf *elf_handle,
    const GElf_Sym *symbol,
    uint64_t func_file_off,
    uint64_t *out_func_size,
    uint64_t *out_sec_end_off)
{
    if (symbol->st_value == 0 || symbol->st_size == 0 || symbol->st_shndx == SHN_UNDEF)
        return false;
    if (GELF_ST_TYPE(symbol->st_info) != STT_FUNC)
        return false;

    Elf_Scn *target_scn = elf_getscn(elf_handle, symbol->st_shndx);
    GElf_Shdr target_shdr = {0};
    if (!target_scn || gelf_getshdr(target_scn, &target_shdr) == NULL)
        return false;
    if (target_shdr.sh_type != SHT_PROGBITS || (target_shdr.sh_flags & SHF_EXECINSTR) == 0)
        return false;

    const uint64_t f_off = (symbol->st_value >= target_shdr.sh_addr)
                               ? (symbol->st_value - target_shdr.sh_addr + target_shdr.sh_offset)
                               : symbol->st_value;
    if (f_off != func_file_off)
        return false;

    *out_func_size = symbol->st_size;
    *out_sec_end_off = target_shdr.sh_offset + target_shdr.sh_size;
    return true;
}

static bool is_cpp_eh_runtime_symbol(const char *symbol_name)
{
    if (!symbol_name)
        return false;
    return (strstr(symbol_name, "__cxa_throw") != NULL ||
            strstr(symbol_name, "__gxx_personality_v0") != NULL ||
            strstr(symbol_name, "_Unwind_Resume") != NULL);
}

static void scan_aarch64_ret_offsets(
    int fd,
    uint64_t func_file_off,
    uint64_t scan_len,
    uint64_t *ret_offs,
    size_t max_ret_offs,
    size_t *out_cnt)
{
    uint8_t buf[1024] = {0};
    uint32_t prev_insns[3] = {0, 0, 0};
    const uint64_t func_end = func_file_off + scan_len;
    uint64_t effective_end = func_end;
    uint64_t pos = 0;

    while (pos + 4 <= scan_len && (func_file_off + pos) < effective_end && *out_cnt < max_ret_offs) {
        const uint64_t rem = effective_end - (func_file_off + pos);
        size_t to_read = (size_t)((rem > sizeof(buf)) ? sizeof(buf) : rem);
        to_read &= ~(size_t)3;
        if (to_read < 4)
            break;
        const ssize_t nread = pread(fd, buf, to_read, (off_t)(func_file_off + pos));
        if (nread < 4)
            break;

        const size_t aligned_n = ((size_t)nread) & ~(size_t)3;
        for (size_t byte_off = 0; byte_off + 4 <= aligned_n && *out_cnt < max_ret_offs; byte_off += 4) {
            const uint64_t insn_off = func_file_off + pos + byte_off;
            if (insn_off >= effective_end)
                break;
            const uint32_t insn = eh_read_u32(buf + byte_off);
            if ((insn & 0x3b000000U) == 0x18000000U) {
                int32_t imm19 = (int32_t)((insn >> 5) & 0x7ffffU);
                if (imm19 & 0x40000)
                    imm19 |= ~0x7ffff;
                const int64_t lit_off = (int64_t)insn_off + ((int64_t)imm19 * 4LL);
                if (lit_off > (int64_t)insn_off && (uint64_t)lit_off < effective_end)
                    effective_end = (uint64_t)lit_off;
            }
            if (is_aarch64_ret_or_tail_call(insn, insn_off, func_file_off, func_end, prev_insns))
                ret_offs[(*out_cnt)++] = insn_off;
            prev_insns[0] = prev_insns[1];
            prev_insns[1] = prev_insns[2];
            prev_insns[2] = insn;
        }
        pos += aligned_n;
    }
}

static bool is_aarch64_ret_or_tail_call(
    uint32_t insn,
    uint64_t insn_off,
    uint64_t func_start,
    uint64_t func_end,
    const uint32_t prev_insns[3])
{
    if ((insn & 0xfffffc1fU) == 0xd65f0000U || /* RET [Xn] */
        insn == 0xd65f0bffU ||                 /* RETAA */
        insn == 0xd65f0fffU) {                 /* RETAB */
        return true;
    }
    if (is_aarch64_oob_branch(insn, insn_off, func_start, func_end))
        return true;
    return is_aarch64_epilogue_br_tail_call(insn, prev_insns);
}

static bool is_aarch64_oob_branch(
    uint32_t insn, uint64_t insn_off, uint64_t func_start, uint64_t func_end)
{
    int32_t imm = 0;
    if ((insn & 0xfc000000U) == 0x14000000U) {
        imm = (int32_t)(insn << 6) >> 6;
    } else if ((insn & 0xff000010U) == 0x54000000U || (insn & 0x7e000000U) == 0x34000000U) {
        imm = (int32_t)((insn >> 5) & 0x7ffffU);
        if (imm & 0x40000)
            imm |= ~0x7ffff;
    } else if ((insn & 0x7e000000U) == 0x36000000U) {
        imm = (int32_t)((insn >> 5) & 0x3fffU);
        if (imm & 0x2000)
            imm |= ~0x3fff;
    } else {
        return false;
    }
    const int64_t target_off = (int64_t)insn_off + ((int64_t)imm * 4LL);
    return (target_off < (int64_t)func_start || target_off >= (int64_t)func_end);
}

static bool is_aarch64_epilogue_br_tail_call(uint32_t insn, const uint32_t prev_insns[3])
{
    if ((insn & 0xfffffc1fU) != 0xd61f0000U)
        return false;
    const uint32_t rn = (insn >> 5) & 0x1fU;
    if (rn == 16U || rn == 17U)
        return true;
    for (int pi = 0; pi < 3; pi++) {
        const uint32_t prev = prev_insns[pi];
        if ((prev & 0xfe407fffU) == 0xa8407bfdU || /* LDP X29, X30, [SP, ...] */
            (prev & 0xffc003ffU) == 0xf94003feU || /* LDR X30, [SP, #imm] */
            (prev & 0xffe00fffU) == 0xf84007feU || /* LDR X30, [SP], #imm */
            prev == 0xd50323bfU ||                 /* AUTIASP */
            prev == 0xd50323ffU) {                 /* AUTIBSP */
            return true;
        }
    }
    return false;
}
#endif

#endif /* KRAY_DAEMON_AARCH64_RET_H */
