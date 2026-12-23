/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_elf_ehframe.h — ELF Symbol Resolver, .eh_frame & AArch64 RET Scan
 * ==============================================================================
 * Resolves .symtab/.dynsym function offsets, recovers stripped function bounds
 * from DWARF .eh_frame FDEs, and scans AArch64 RET/tail-call exit offsets for
 * unwind-safe uprobe return instrumentation.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_ELF_EHFRAME_H
#define KRAY_DAEMON_ELF_EHFRAME_H

#include "daemon_types.h"

static bool check_elf_stripped(const char *path)
{
#ifdef __linux__
    if (!path || access(path, R_OK) != 0)
        return false;

    if (elf_version(EV_CURRENT) == EV_NONE)
        return false;

    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;

    Elf *e = elf_begin(fd, ELF_C_READ, NULL);
    if (!e) { close(fd); return false; }

    bool has_symtab = false;
    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) != NULL) {
        if (gelf_getshdr(scn, &shdr) != NULL) {
            if (shdr.sh_type == SHT_SYMTAB) {
                has_symtab = true;
                break;
            }
        }
    }
    elf_end(e);
    close(fd);
    return !has_symtab;
#else
    (void)path;
    return false;
#endif
}

/*
 * Production ELF Symbol & Dynamic Symbol (.symtab + .dynsym) Auto-Resolver:
 * Resolves a human function name (exact C/Rust/Go name or C++ mangled substring)
 * into a precise instruction file offset for Uprobe/Uretprobe attachment, working
 * seamlessly even on stripped production shared libraries (.so) via SHT_DYNSYM.
 */
#ifdef __linux__
static uint64_t elf_sym_to_file_offset(Elf *e, const GElf_Sym *sym)
{
    Elf_Scn *target_scn = elf_getscn(e, sym->st_shndx);
    GElf_Shdr target_shdr;
    if (target_scn && gelf_getshdr(target_scn, &target_shdr) != NULL &&
        sym->st_value >= target_shdr.sh_addr) {
        return sym->st_value - target_shdr.sh_addr + target_shdr.sh_offset;
    }
    return sym->st_value;
}

struct elf_symbol_match_state {
    bool found_exact;
    bool found_fuzzy;
    uint64_t best_offset;
    char *resolved_name;
    size_t name_len;
    const char **out_table_name;
};

static void record_matched_elf_symbol(
    Elf *e,
    const GElf_Sym *sym,
    const GElf_Shdr *shdr,
    const char *sname,
    bool is_exact,
    struct elf_symbol_match_state *state)
{
    state->best_offset = elf_sym_to_file_offset(e, sym);
    if (state->resolved_name && state->name_len > 0)
        snprintf(state->resolved_name, state->name_len, "%s", sname);
    if (state->out_table_name)
        *state->out_table_name = (shdr->sh_type == SHT_SYMTAB) ? ".symtab" : ".dynsym";
    if (is_exact)
        state->found_exact = true;
    else
        state->found_fuzzy = true;
}

static bool is_defined_elf_func_sym(const GElf_Sym *sym)
{
    return (sym->st_value != 0 &&
            sym->st_shndx != SHN_UNDEF &&
            sym->st_shndx < SHN_LORESERVE &&
            GELF_ST_TYPE(sym->st_info) == STT_FUNC);
}

static void scan_symtab_section_for_symbol(
    Elf *e,
    Elf_Scn *scn,
    const GElf_Shdr *shdr,
    const char *symbol_name,
    struct elf_symbol_match_state *state)
{
    Elf_Data *data = elf_getdata(scn, NULL);
    if (!data)
        return;

    size_t num_syms = shdr->sh_size / shdr->sh_entsize;
    for (size_t i = 0; i < num_syms; i++) {
        GElf_Sym sym;
        if (gelf_getsym(data, (int)i, &sym) == NULL || !is_defined_elf_func_sym(&sym))
            continue;

        const char *sname = elf_strptr(e, shdr->sh_link, sym.st_name);
        if (!sname || sname[0] == '\0')
            continue;

        bool is_exact = (strcmp(sname, symbol_name) == 0);
        bool is_fuzzy = (!is_exact && !state->found_fuzzy && strstr(sname, symbol_name) != NULL);
        if (!is_exact && !is_fuzzy)
            continue;

        record_matched_elf_symbol(e, &sym, shdr, sname, is_exact, state);
        if (state->found_exact)
            return;
    }
}

static Elf *open_readable_elf(const char *path, int *out_fd)
{
    if (!path || access(path, R_OK) != 0 || elf_version(EV_CURRENT) == EV_NONE)
        return NULL;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return NULL;
    Elf *e = elf_begin(fd, ELF_C_READ, NULL);
    if (!e) {
        close(fd);
        return NULL;
    }
    *out_fd = fd;
    return e;
}
#endif

static bool resolve_elf_symbol_offset(
    const char *path,
    const char *symbol_name,
    uint64_t *out_offset,
    char *resolved_name,
    size_t name_len,
    const char **out_table_name)
{
#ifdef __linux__
    if (!symbol_name || !out_offset)
        return false;
    int fd = -1;
    Elf *e = open_readable_elf(path, &fd);
    if (!e)
        return false;

    struct elf_symbol_match_state state = {
        .found_exact = false,
        .found_fuzzy = false,
        .best_offset = 0,
        .resolved_name = resolved_name,
        .name_len = name_len,
        .out_table_name = out_table_name,
    };

    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) != NULL && !state.found_exact) {
        if (gelf_getshdr(scn, &shdr) == NULL)
            continue;
        if ((shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM) || shdr.sh_entsize == 0)
            continue;
        scan_symtab_section_for_symbol(e, scn, &shdr, symbol_name, &state);
    }

    elf_end(e);
    close(fd);

    if (state.found_exact || state.found_fuzzy) {
        *out_offset = state.best_offset;
        return true;
    }
    return false;
#else
    (void)path;
    (void)symbol_name;
    (void)out_offset;
    (void)resolved_name;
    (void)name_len;
    (void)out_table_name;
    return false;
#endif
}

#ifdef __linux__
static uint16_t eh_read_u16(const uint8_t *p)
{
    uint16_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint32_t eh_read_u32(const uint8_t *p)
{
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t eh_read_u64(const uint8_t *p)
{
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static bool eh_read_uleb128(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out)
{
    uint64_t res = 0;
    unsigned shift = 0;
    while (*pos < len && shift < 64) {
        uint8_t b = buf[(*pos)++];
        res |= ((uint64_t)(b & 0x7fU)) << shift;
        if ((b & 0x80U) == 0) {
            if (out) *out = res;
            return true;
        }
        shift += 7;
    }
    return false;
}

static bool eh_read_sleb128(const uint8_t *buf, size_t len, size_t *pos, int64_t *out)
{
    uint64_t res = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    while (*pos < len && shift < 64) {
        b = buf[(*pos)++];
        res |= ((uint64_t)(b & 0x7fU)) << shift;
        shift += 7;
        if ((b & 0x80U) == 0) {
            if (shift < 64 && (b & 0x40U) != 0)
                res |= (~0ULL) << shift;
            if (out) *out = (int64_t)res;
            return true;
        }
    }
    return false;
}

static bool eh_read_unsigned_fmt(
    const uint8_t *buf, size_t len, size_t *pos, uint8_t fmt, uint64_t *out_uval)
{
    switch (fmt) {
        case 0x00U: /* DW_EH_PE_absptr (64-bit ELF) */
        case 0x04U: /* DW_EH_PE_udata8 */
            if (*pos + 8 > len) return false;
            *out_uval = eh_read_u64(buf + *pos);
            *pos += 8;
            return true;
        case 0x01U: /* DW_EH_PE_uleb128 */
            return eh_read_uleb128(buf, len, pos, out_uval);
        case 0x02U: /* DW_EH_PE_udata2 */
            if (*pos + 2 > len) return false;
            *out_uval = eh_read_u16(buf + *pos);
            *pos += 2;
            return true;
        case 0x03U: /* DW_EH_PE_udata4 */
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
        case 0x09U: /* DW_EH_PE_sleb128 */
            return eh_read_sleb128(buf, len, pos, out_sval);
        case 0x0aU: /* DW_EH_PE_sdata2 */
            if (*pos + 2 > len) return false;
            *out_sval = (int16_t)eh_read_u16(buf + *pos);
            *pos += 2;
            return true;
        case 0x0bU: /* DW_EH_PE_sdata4 */
            if (*pos + 4 > len) return false;
            *out_sval = (int32_t)eh_read_u32(buf + *pos);
            *pos += 4;
            return true;
        case 0x0cU: /* DW_EH_PE_sdata8 */
            if (*pos + 8 > len) return false;
            *out_sval = (int64_t)eh_read_u64(buf + *pos);
            *pos += 8;
            return true;
        default:
            return false;
    }
}

static bool eh_read_encoded(
    const uint8_t *buf,
    size_t len,
    size_t *pos,
    uint8_t enc,
    uint64_t field_vaddr,
    uint64_t sec_vaddr,
    bool apply_rel,
    uint64_t *out)
{
    if (enc == 0xffU) {
        if (out) *out = 0;
        return true;
    }
    uint8_t fmt = enc & 0x0fU;
    uint8_t app = enc & 0x70U;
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
        if (app == 0x10U) /* DW_EH_PE_pcrel */
            val += field_vaddr;
        else if (app == 0x30U) /* DW_EH_PE_datarel */
            val += sec_vaddr;
    }
    if (out) *out = val;
    return true;
}

static bool eh_read_record_header(
    const uint8_t *buf, size_t len, size_t rec_off,
    size_t *out_body_off, size_t *out_rec_end)
{
    if (rec_off + 4 > len)
        return false;
    uint32_t len32 = eh_read_u32(buf + rec_off);
    if (len32 == 0)
        return false;
    size_t body = rec_off + 4;
    uint64_t rec_len = len32;
    if (len32 == 0xffffffffU) {
        if (rec_off + 12 > len)
            return false;
        rec_len = eh_read_u64(buf + rec_off + 4);
        body = rec_off + 12;
    }
    if (rec_len < 4 || rec_len > len - body)
        return false;
    *out_body_off = body;
    *out_rec_end = body + (size_t)rec_len;
    return true;
}

static bool eh_parse_cie_augmentation_encoding(
    const uint8_t *buf,
    size_t cie_end,
    size_t *pos,
    const char *aug,
    uint64_t sec_vaddr,
    uint8_t *out_fde_enc)
{
    uint8_t fde_enc = 0x00U; /* DW_EH_PE_absptr default */
    if (aug[0] != 'z') {
        *out_fde_enc = fde_enc;
        return true;
    }
    uint64_t aug_len = 0;
    if (!eh_read_uleb128(buf, cie_end, pos, &aug_len))
        return false;
    size_t aug_end = (aug_len <= cie_end - *pos) ? (*pos + (size_t)aug_len) : cie_end;
    for (const char *ap = aug + 1; *ap != '\0' && *pos < aug_end; ap++) {
        if (*ap == 'R') {
            fde_enc = buf[(*pos)++];
        } else if (*ap == 'L') {
            (*pos)++;
        } else if (*ap == 'P') {
            uint8_t penc = buf[(*pos)++];
            uint64_t pval = 0;
            if (!eh_read_encoded(buf, aug_end, pos, penc, sec_vaddr + *pos, sec_vaddr, true, &pval))
                break;
        } else if (*ap != 'S' && *ap != 'B' && *ap != 'G') {
            break;
        }
    }
    *out_fde_enc = fde_enc;
    return true;
}

static bool eh_parse_cie_fde_encoding(
    const uint8_t *buf,
    size_t len,
    size_t cie_off,
    uint64_t sec_vaddr,
    uint8_t *out_fde_enc)
{
    size_t body = 0, cie_end = 0;
    if (!eh_read_record_header(buf, len, cie_off, &body, &cie_end))
        return false;
    if (eh_read_u32(buf + body) != 0)
        return false;

    size_t p = body + 4;
    if (p >= cie_end)
        return false;
    uint8_t version = buf[p++];
    const char *aug = (const char *)(buf + p);
    while (p < cie_end && buf[p] != '\0')
        p++;
    if (p >= cie_end)
        return false;
    p++; /* skip NUL */

    if (version >= 4) {
        if (p + 2 > cie_end)
            return false;
        p += 2; /* address_size + segment_selector_size */
    }

    uint64_t dummy_u = 0;
    int64_t dummy_s = 0;
    if (!eh_read_uleb128(buf, cie_end, &p, &dummy_u) ||
        !eh_read_sleb128(buf, cie_end, &p, &dummy_s))
        return false;
    if (version == 1) {
        if (p >= cie_end) return false;
        p++;
    } else if (!eh_read_uleb128(buf, cie_end, &p, &dummy_u)) {
        return false;
    }

    return eh_parse_cie_augmentation_encoding(buf, cie_end, &p, aug, sec_vaddr, out_fde_enc);
}

static bool eh_vaddr_to_file_off_phdr(
    Elf *e, uint64_t vaddr, uint64_t *out_file_off, uint64_t *out_seg_end)
{
    size_t phnum = 0;
    if (elf_getphdrnum(e, &phnum) != 0)
        return false;
    for (size_t i = 0; i < phnum; i++) {
        GElf_Phdr phdr;
        if (gelf_getphdr(e, (int)i, &phdr) == NULL)
            continue;
        if (phdr.p_type != PT_LOAD || (phdr.p_flags & PF_X) == 0 || phdr.p_filesz == 0)
            continue;
        if (vaddr >= phdr.p_vaddr && vaddr < phdr.p_vaddr + phdr.p_filesz) {
            *out_file_off = (vaddr - phdr.p_vaddr) + phdr.p_offset;
            *out_seg_end = phdr.p_offset + phdr.p_filesz;
            return true;
        }
    }
    return false;
}

static bool eh_vaddr_to_file_off(
    Elf *e,
    uint64_t vaddr,
    uint64_t *out_file_off,
    uint64_t *out_seg_end)
{
    if (eh_vaddr_to_file_off_phdr(e, vaddr, out_file_off, out_seg_end))
        return true;

    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) != NULL) {
        if (gelf_getshdr(scn, &shdr) == NULL)
            continue;
        if (shdr.sh_type != SHT_PROGBITS || (shdr.sh_flags & SHF_EXECINSTR) == 0 || shdr.sh_size == 0)
            continue;
        if (vaddr >= shdr.sh_addr && vaddr < shdr.sh_addr + shdr.sh_size) {
            *out_file_off = (vaddr - shdr.sh_addr) + shdr.sh_offset;
            *out_seg_end = shdr.sh_offset + shdr.sh_size;
            return true;
        }
    }
    return false;
}

static Elf_Scn *eh_find_eh_frame_section(Elf *e, size_t shstrndx, GElf_Shdr *out_shdr)
{
    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) != NULL) {
        if (gelf_getshdr(scn, &shdr) == NULL)
            continue;
        const char *sec_name = (shstrndx != 0) ? elf_strptr(e, shstrndx, shdr.sh_name) : NULL;
        if (sec_name && strcmp(sec_name, ".eh_frame") == 0) {
            *out_shdr = shdr;
            return scn;
        }
    }
    return NULL;
}

static bool eh_decode_fde_pc_range(
    const uint8_t *eh_buf,
    size_t eh_len,
    size_t rec_start,
    size_t next_pos,
    uint64_t sec_vaddr,
    uint64_t *out_pc_begin,
    uint64_t *out_pc_range)
{
    uint32_t cie_ptr = eh_read_u32(eh_buf + rec_start);
    if (cie_ptr == 0 || (size_t)cie_ptr > rec_start)
        return false;
    size_t cie_off = rec_start - (size_t)cie_ptr;
    uint8_t fde_enc = 0;
    if (!eh_parse_cie_fde_encoding(eh_buf, eh_len, cie_off, sec_vaddr, &fde_enc))
        return false;
    if (fde_enc == 0xffU || (fde_enc & 0x80U) != 0)
        return false;

    size_t fp = rec_start + 4;
    uint64_t pc_begin = 0, pc_range = 0;
    if (!eh_read_encoded(eh_buf, next_pos, &fp, fde_enc,
                         sec_vaddr + fp, sec_vaddr, true, &pc_begin))
        return false;
    if (!eh_read_encoded(eh_buf, next_pos, &fp, (uint8_t)(fde_enc & 0x07U),
                         0, 0, false, &pc_range))
        return false;
    if (pc_range < 4 || pc_range > (256ULL * 1024ULL))
        return false;
    *out_pc_begin = pc_begin;
    *out_pc_range = pc_range;
    return true;
}

static bool eh_find_func_bounds_from_eh_frame(
    Elf *e,
    size_t shstrndx,
    uint64_t func_file_off,
    uint64_t *out_func_size,
    uint64_t *out_sec_end)
{
    GElf_Shdr eh_shdr;
    Elf_Scn *eh_scn = eh_find_eh_frame_section(e, shstrndx, &eh_shdr);
    if (!eh_scn || eh_shdr.sh_size < 8)
        return false;

    Elf_Data *eh_data = elf_getdata(eh_scn, NULL);
    if (!eh_data || !eh_data->d_buf || eh_data->d_size < 8)
        return false;

    const uint8_t *eh_buf = (const uint8_t *)eh_data->d_buf;
    size_t eh_len = eh_data->d_size;
    bool found_containing = false;
    uint64_t best_size = 0;
    uint64_t best_end = 0;

    size_t pos = 0, rec_start = 0, next_pos = 0;
    while (eh_read_record_header(eh_buf, eh_len, pos, &rec_start, &next_pos)) {
        uint64_t pc_begin = 0, pc_range = 0;
        uint64_t f_off = 0, seg_end = 0;
        if (eh_decode_fde_pc_range(eh_buf, eh_len, rec_start, next_pos,
                                   eh_shdr.sh_addr, &pc_begin, &pc_range) &&
            eh_vaddr_to_file_off(e, pc_begin, &f_off, &seg_end)) {
            if (f_off == func_file_off) {
                *out_func_size = pc_range;
                *out_sec_end = seg_end;
                return true;
            }
            if (!found_containing && func_file_off > f_off && func_file_off < f_off + pc_range) {
                found_containing = true;
                best_size = (f_off + pc_range) - func_file_off;
                best_end = seg_end;
            }
        }
        pos = next_pos;
    }

    if (found_containing) {
        *out_func_size = best_size;
        *out_sec_end = best_end;
        return true;
    }
    return false;
}

static bool is_cpp_eh_runtime_symbol(const char *sname)
{
    if (!sname)
        return false;
    return (strstr(sname, "__cxa_throw") != NULL ||
            strstr(sname, "__gxx_personality_v0") != NULL ||
            strstr(sname, "_Unwind_Resume") != NULL);
}

static bool elf_sym_matches_func_offset(
    Elf *e,
    const GElf_Sym *sym,
    uint64_t func_file_off,
    uint64_t *out_func_size,
    uint64_t *out_sec_end_off)
{
    if (sym->st_value == 0 || sym->st_size == 0 || sym->st_shndx == SHN_UNDEF)
        return false;
    if (GELF_ST_TYPE(sym->st_info) != STT_FUNC)
        return false;

    Elf_Scn *target_scn = elf_getscn(e, sym->st_shndx);
    GElf_Shdr target_shdr;
    if (!target_scn || gelf_getshdr(target_scn, &target_shdr) == NULL)
        return false;
    if (target_shdr.sh_type != SHT_PROGBITS || (target_shdr.sh_flags & SHF_EXECINSTR) == 0)
        return false;

    uint64_t f_off = (sym->st_value >= target_shdr.sh_addr)
                         ? (sym->st_value - target_shdr.sh_addr + target_shdr.sh_offset)
                         : sym->st_value;
    if (f_off != func_file_off)
        return false;

    *out_func_size = sym->st_size;
    *out_sec_end_off = target_shdr.sh_offset + target_shdr.sh_size;
    return true;
}

static void elf_scan_symbols_for_func_bounds(
    Elf *e,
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

    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) != NULL) {
        if (gelf_getshdr(scn, &shdr) == NULL)
            continue;
        const char *sec_name = (shstrndx != 0) ? elf_strptr(e, shstrndx, shdr.sh_name) : NULL;
        if (sec_name && strcmp(sec_name, ".gcc_except_table") == 0)
            has_cpp_eh = true;

        if ((shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM) || shdr.sh_entsize == 0)
            continue;
        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data)
            continue;

        size_t num_syms = shdr.sh_size / shdr.sh_entsize;
        for (size_t i = 0; i < num_syms; i++) {
            GElf_Sym sym;
            if (gelf_getsym(data, (int)i, &sym) == NULL)
                continue;
            if (is_cpp_eh_runtime_symbol(elf_strptr(e, shdr.sh_link, sym.st_name)))
                has_cpp_eh = true;
            if (!found_bounds &&
                elf_sym_matches_func_offset(e, &sym, func_file_off, &func_size, &sec_end_off)) {
                found_bounds = true;
            }
        }
    }

    *out_found_bounds = found_bounds;
    *out_func_size = func_size;
    *out_sec_end_off = sec_end_off;
    *out_has_cpp_eh = has_cpp_eh;
}

static bool is_aarch64_oob_branch(
    uint32_t insn, uint64_t insn_off, uint64_t func_start, uint64_t func_end)
{
    int32_t imm = 0;
    if ((insn & 0xfc000000U) == 0x14000000U) {
        /* B #imm26 tail-call */
        imm = (int32_t)(insn << 6) >> 6;
    } else if ((insn & 0xff000010U) == 0x54000000U || (insn & 0x7e000000U) == 0x34000000U) {
        /* B.cond / CBZ / CBNZ #imm19 conditional tail-call */
        imm = (int32_t)((insn >> 5) & 0x7ffffU);
        if (imm & 0x40000)
            imm |= ~0x7ffff;
    } else if ((insn & 0x7e000000U) == 0x36000000U) {
        /* TBZ / TBNZ #imm14 conditional tail-call */
        imm = (int32_t)((insn >> 5) & 0x3fffU);
        if (imm & 0x2000)
            imm |= ~0x3fff;
    } else {
        return false;
    }
    int64_t target_off = (int64_t)insn_off + ((int64_t)imm * 4LL);
    return (target_off < (int64_t)func_start || target_off >= (int64_t)func_end);
}

static bool is_aarch64_epilogue_br_tail_call(uint32_t insn, const uint32_t prev_insns[3])
{
    if ((insn & 0xfffffc1fU) != 0xd61f0000U)
        return false;
    uint32_t rn = (insn >> 5) & 0x1fU;
    if (rn == 16U || rn == 17U)
        return true;
    for (int pi = 0; pi < 3; pi++) {
        uint32_t p = prev_insns[pi];
        if ((p & 0xfe407fffU) == 0xa8407bfdU || /* LDP X29, X30, [SP, ...] */
            (p & 0xffc003ffU) == 0xf94003feU || /* LDR X30, [SP, #imm] */
            (p & 0xffe00fffU) == 0xf84007feU || /* LDR X30, [SP], #imm */
            p == 0xd50323bfU ||                 /* AUTIASP */
            p == 0xd50323ffU) {                 /* AUTIBSP */
            return true;
        }
    }
    return false;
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
        insn == 0xd65f0fffU)                   /* RETAB */
        return true;
    if (is_aarch64_oob_branch(insn, insn_off, func_start, func_end))
        return true;
    return is_aarch64_epilogue_br_tail_call(insn, prev_insns);
}

static void scan_aarch64_ret_offsets(
    int fd,
    uint64_t func_file_off,
    uint64_t scan_len,
    uint64_t *ret_offs,
    size_t max_ret_offs,
    size_t *out_cnt)
{
    uint8_t buf[1024];
    uint32_t prev_insns[3] = {0, 0, 0};
    uint64_t func_end = func_file_off + scan_len;
    uint64_t effective_end = func_end;
    uint64_t pos = 0;

    while (pos + 4 <= scan_len && (func_file_off + pos) < effective_end && *out_cnt < max_ret_offs) {
        uint64_t rem = effective_end - (func_file_off + pos);
        size_t to_read = (size_t)((rem > sizeof(buf)) ? sizeof(buf) : rem);
        to_read &= ~(size_t)3;
        if (to_read < 4)
            break;
        ssize_t nread = pread(fd, buf, to_read, (off_t)(func_file_off + pos));
        if (nread < 4)
            break;
        size_t aligned_n = ((size_t)nread) & ~(size_t)3;
        for (size_t b = 0; b + 4 <= aligned_n && *out_cnt < max_ret_offs; b += 4) {
            uint64_t insn_off = func_file_off + pos + b;
            if (insn_off >= effective_end)
                break;
            uint32_t insn = (uint32_t)buf[b] |
                            ((uint32_t)buf[b + 1] << 8) |
                            ((uint32_t)buf[b + 2] << 16) |
                            ((uint32_t)buf[b + 3] << 24);
            /* Detect PC-relative LDR (literal) targeting trailing constant pool inside this function */
            if ((insn & 0x3b000000U) == 0x18000000U) {
                int32_t imm19 = (int32_t)((insn >> 5) & 0x7ffffU);
                if (imm19 & 0x40000)
                    imm19 |= ~0x7ffff;
                int64_t lit_off = (int64_t)insn_off + ((int64_t)imm19 * 4LL);
                if (lit_off > (int64_t)insn_off && (uint64_t)lit_off < effective_end) {
                    effective_end = (uint64_t)lit_off;
                }
            }
            if (is_aarch64_ret_or_tail_call(insn, insn_off, func_file_off, func_end, prev_insns)) {
                ret_offs[(*out_cnt)++] = insn_off;
            }
            prev_insns[0] = prev_insns[1];
            prev_insns[1] = prev_insns[2];
            prev_insns[2] = insn;
        }
        pos += aligned_n;
    }
}
#endif

#ifdef __linux__
static bool resolve_elf_func_scan_len(
    Elf *e,
    uint64_t func_file_off,
    uint64_t *out_scan_len,
    bool *out_is_aarch64,
    bool *out_has_cpp_eh)
{
    GElf_Ehdr ehdr;
    bool is_arm64 = (gelf_getehdr(e, &ehdr) != NULL && ehdr.e_machine == EM_AARCH64);
    if (out_is_aarch64)
        *out_is_aarch64 = is_arm64;

    size_t shstrndx = 0;
    (void)elf_getshdrstrndx(e, &shstrndx);

    bool found_bounds = false;
    uint64_t func_size = 0;
    uint64_t sec_end_off = 0;
    bool has_cpp_eh = false;
    elf_scan_symbols_for_func_bounds(
        e, shstrndx, func_file_off,
        &found_bounds, &func_size, &sec_end_off, &has_cpp_eh);

    /* Stripped binary fallback: recover exact [pc_begin, pc_begin + pc_range) from .eh_frame FDEs */
    if (!found_bounds && is_arm64) {
        found_bounds = eh_find_func_bounds_from_eh_frame(
            e, shstrndx, func_file_off, &func_size, &sec_end_off);
    }

    if (out_has_cpp_eh)
        *out_has_cpp_eh = has_cpp_eh;

    if (!is_arm64 || !found_bounds || func_size < 4 || func_file_off >= sec_end_off)
        return false;

    uint64_t scan_len = func_size;
    if (func_file_off + scan_len > sec_end_off)
        scan_len = sec_end_off - func_file_off;
    if (scan_len > 262144ULL)
        scan_len = 262144ULL;
    *out_scan_len = scan_len;
    return true;
}
#endif

/*
 * Scan AArch64 ELF function bytes for hardware RET/RETAA/RETAB and tail-call
 * exit instruction offsets so return instrumentation can use standard
 * unwind-safe uprobes instead of LR-hijacking uretprobes (which break C++
 * DWARF/libgcc unwinding). Supports stripped binaries via .eh_frame FDE bounds.
 */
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
    if (!path || !ret_offs || !out_cnt || max_ret_offs == 0 || access(path, R_OK) != 0)
        return false;
    if (elf_version(EV_CURRENT) == EV_NONE)
        return false;

    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;

    Elf *e = elf_begin(fd, ELF_C_READ, NULL);
    if (!e) {
        close(fd);
        return false;
    }

    uint64_t scan_len = 0;
    bool ok = resolve_elf_func_scan_len(e, func_file_off, &scan_len, out_is_aarch64, out_has_cpp_eh);
    elf_end(e);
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

#endif /* KRAY_DAEMON_ELF_EHFRAME_H */
