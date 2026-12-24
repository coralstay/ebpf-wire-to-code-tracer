/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_dwarf_ehframe.c — DWARF .eh_frame CIE/FDE Bounds Parser
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Recovers exact [pc_begin, pc_begin + pc_range) function bounds for stripped
 *   binaries directly from .eh_frame FDE records without needing .symtab.
 * ==============================================================================
 */
#include "daemon/daemon_elf_ehframe.h"

#ifdef __linux__
enum { KRAY_EH_MAX_FUNC_RANGE_BYTES = 256U * 1024U };

/* Forward declarations (top-down stepdown order) */
static Elf_Scn *eh_find_eh_frame_section(Elf *elf_handle, size_t shstrndx, GElf_Shdr *out_shdr);
static bool eh_read_record_header(
    const uint8_t *buf, size_t len, size_t rec_off,
    size_t *out_body_off, size_t *out_rec_end);
static bool eh_decode_fde_pc_range(
    const uint8_t *eh_buf, size_t eh_len, size_t rec_start, size_t next_pos,
    uint64_t sec_vaddr, uint64_t *out_pc_begin, uint64_t *out_pc_range);
static bool eh_parse_cie_fde_encoding(
    const uint8_t *buf, size_t len, size_t cie_off,
    uint64_t sec_vaddr, uint8_t *out_fde_enc);
static bool eh_parse_cie_augmentation_encoding(
    const uint8_t *buf, size_t cie_end, size_t *pos, const char *aug,
    uint64_t sec_vaddr, uint8_t *out_fde_enc);
static bool eh_vaddr_to_file_off(
    Elf *elf_handle, uint64_t vaddr, uint64_t *out_file_off, uint64_t *out_seg_end);
static bool eh_vaddr_to_file_off_phdr(
    Elf *elf_handle, uint64_t vaddr, uint64_t *out_file_off, uint64_t *out_seg_end);

bool eh_find_func_bounds_from_eh_frame(
    Elf *elf_handle,
    size_t shstrndx,
    uint64_t func_file_off,
    uint64_t *out_func_size,
    uint64_t *out_sec_end)
{
    GElf_Shdr eh_shdr = {0};
    Elf_Scn *eh_scn = eh_find_eh_frame_section(elf_handle, shstrndx, &eh_shdr);
    if (!eh_scn || eh_shdr.sh_size < 8)
        return false;

    Elf_Data *eh_data = elf_getdata(eh_scn, NULL);
    if (!eh_data || !eh_data->d_buf || eh_data->d_size < 8)
        return false;

    const uint8_t *eh_buf = (const uint8_t *)eh_data->d_buf;
    const size_t eh_len = eh_data->d_size;
    bool found_containing = false;
    uint64_t best_size = 0;
    uint64_t best_end = 0;

    size_t pos = 0, rec_start = 0, next_pos = 0;
    while (eh_read_record_header(eh_buf, eh_len, pos, &rec_start, &next_pos)) {
        uint64_t pc_begin = 0, pc_range = 0;
        uint64_t file_off = 0, seg_end = 0;
        if (eh_decode_fde_pc_range(eh_buf, eh_len, rec_start, next_pos,
                                   eh_shdr.sh_addr, &pc_begin, &pc_range) &&
            eh_vaddr_to_file_off(elf_handle, pc_begin, &file_off, &seg_end)) {
            if (file_off == func_file_off) {
                *out_func_size = pc_range;
                *out_sec_end = seg_end;
                return true;
            }
            if (!found_containing && func_file_off > file_off &&
                func_file_off < file_off + pc_range) {
                found_containing = true;
                best_size = (file_off + pc_range) - func_file_off;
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

static Elf_Scn *eh_find_eh_frame_section(Elf *elf_handle, size_t shstrndx, GElf_Shdr *out_shdr)
{
    Elf_Scn *section = NULL;
    GElf_Shdr shdr = {0};
    while ((section = elf_nextscn(elf_handle, section)) != NULL) {
        if (gelf_getshdr(section, &shdr) == NULL)
            continue;
        const char *sec_name =
            (shstrndx != 0) ? elf_strptr(elf_handle, shstrndx, shdr.sh_name) : NULL;
        if (sec_name && strcmp(sec_name, ".eh_frame") == 0) {
            *out_shdr = shdr;
            return section;
        }
    }
    return NULL;
}

static bool eh_read_record_header(
    const uint8_t *buf, size_t len, size_t rec_off,
    size_t *out_body_off, size_t *out_rec_end)
{
    if (rec_off + 4 > len)
        return false;
    const uint32_t len32 = eh_read_u32(buf + rec_off);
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

static bool eh_decode_fde_pc_range(
    const uint8_t *eh_buf, size_t eh_len, size_t rec_start, size_t next_pos,
    uint64_t sec_vaddr, uint64_t *out_pc_begin, uint64_t *out_pc_range)
{
    const uint32_t cie_ptr = eh_read_u32(eh_buf + rec_start);
    if (cie_ptr == 0 || (size_t)cie_ptr > rec_start)
        return false;

    const size_t cie_off = rec_start - (size_t)cie_ptr;
    uint8_t fde_enc = 0;
    if (!eh_parse_cie_fde_encoding(eh_buf, eh_len, cie_off, sec_vaddr, &fde_enc))
        return false;
    if (fde_enc == KRAY_DW_EH_PE_OMIT || (fde_enc & KRAY_DW_EH_PE_INDIRECT) != 0)
        return false;

    size_t fde_pos = rec_start + 4;
    uint64_t pc_begin = 0, pc_range = 0;
    if (!eh_read_encoded(eh_buf, next_pos, &fde_pos, fde_enc,
                         sec_vaddr + fde_pos, sec_vaddr, true, &pc_begin)) {
        return false;
    }
    if (!eh_read_encoded(eh_buf, next_pos, &fde_pos, (uint8_t)(fde_enc & 0x07U),
                         0, 0, false, &pc_range)) {
        return false;
    }
    if (pc_range < 4 || pc_range > KRAY_EH_MAX_FUNC_RANGE_BYTES)
        return false;
    *out_pc_begin = pc_begin;
    *out_pc_range = pc_range;
    return true;
}

static bool eh_parse_cie_fde_encoding(
    const uint8_t *buf, size_t len, size_t cie_off,
    uint64_t sec_vaddr, uint8_t *out_fde_enc)
{
    size_t body = 0, cie_end = 0;
    if (!eh_read_record_header(buf, len, cie_off, &body, &cie_end))
        return false;
    if (eh_read_u32(buf + body) != 0)
        return false;

    size_t pos = body + 4;
    if (pos >= cie_end)
        return false;
    const uint8_t version = buf[pos++];
    const char *aug = (const char *)(buf + pos);
    while (pos < cie_end && buf[pos] != '\0')
        pos++;
    if (pos >= cie_end)
        return false;
    pos++; /* skip NUL terminator */

    if (version >= 4) {
        if (pos + 2 > cie_end)
            return false;
        pos += 2;
    }

    uint64_t dummy_u = 0;
    int64_t dummy_s = 0;
    if (!eh_read_uleb128(buf, cie_end, &pos, &dummy_u) ||
        !eh_read_sleb128(buf, cie_end, &pos, &dummy_s)) {
        return false;
    }
    if (version == 1) {
        if (pos >= cie_end)
            return false;
        pos++;
    } else if (!eh_read_uleb128(buf, cie_end, &pos, &dummy_u)) {
        return false;
    }
    return eh_parse_cie_augmentation_encoding(buf, cie_end, &pos, aug, sec_vaddr, out_fde_enc);
}

static bool eh_parse_cie_augmentation_encoding(
    const uint8_t *buf, size_t cie_end, size_t *pos, const char *aug,
    uint64_t sec_vaddr, uint8_t *out_fde_enc)
{
    uint8_t fde_enc = KRAY_DW_EH_PE_ABSPTR;
    if (aug[0] != 'z') {
        *out_fde_enc = fde_enc;
        return true;
    }
    uint64_t aug_len = 0;
    if (!eh_read_uleb128(buf, cie_end, pos, &aug_len))
        return false;

    const size_t aug_end = (aug_len <= cie_end - *pos) ? (*pos + (size_t)aug_len) : cie_end;
    for (const char *aug_ptr = aug + 1; *aug_ptr != '\0' && *pos < aug_end; aug_ptr++) {
        if (*aug_ptr == 'R') {
            fde_enc = buf[(*pos)++];
        } else if (*aug_ptr == 'L') {
            (*pos)++;
        } else if (*aug_ptr == 'P') {
            const uint8_t penc = buf[(*pos)++];
            uint64_t pval = 0;
            if (!eh_read_encoded(buf, aug_end, pos, penc,
                                 sec_vaddr + *pos, sec_vaddr, true, &pval)) {
                break;
            }
        } else if (*aug_ptr != 'S' && *aug_ptr != 'B' && *aug_ptr != 'G') {
            break;
        }
    }
    *out_fde_enc = fde_enc;
    return true;
}

static bool eh_vaddr_to_file_off(
    Elf *elf_handle, uint64_t vaddr, uint64_t *out_file_off, uint64_t *out_seg_end)
{
    if (eh_vaddr_to_file_off_phdr(elf_handle, vaddr, out_file_off, out_seg_end))
        return true;

    Elf_Scn *section = NULL;
    GElf_Shdr shdr = {0};
    while ((section = elf_nextscn(elf_handle, section)) != NULL) {
        if (gelf_getshdr(section, &shdr) == NULL)
            continue;
        if (shdr.sh_type != SHT_PROGBITS ||
            (shdr.sh_flags & SHF_EXECINSTR) == 0 ||
            shdr.sh_size == 0) {
            continue;
        }
        if (vaddr >= shdr.sh_addr && vaddr < shdr.sh_addr + shdr.sh_size) {
            *out_file_off = (vaddr - shdr.sh_addr) + shdr.sh_offset;
            *out_seg_end = shdr.sh_offset + shdr.sh_size;
            return true;
        }
    }
    return false;
}

static bool eh_vaddr_to_file_off_phdr(
    Elf *elf_handle, uint64_t vaddr, uint64_t *out_file_off, uint64_t *out_seg_end)
{
    size_t phnum = 0;
    if (elf_getphdrnum(elf_handle, &phnum) != 0)
        return false;
    for (size_t idx = 0; idx < phnum; idx++) {
        GElf_Phdr phdr = {0};
        if (gelf_getphdr(elf_handle, (int)idx, &phdr) == NULL)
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
#endif
