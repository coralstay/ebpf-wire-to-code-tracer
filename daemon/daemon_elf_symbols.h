/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_elf_symbols.h — ELF .symtab / .dynsym Symbol & Strip Resolver
 * ==============================================================================
 * Modern C17 module (forward-declared top-down layout):
 *   Public entrypoints first (check_elf_stripped, resolve_elf_symbol_offset),
 *   followed by single-responsibility internal ELF helpers.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_ELF_SYMBOLS_H
#define KRAY_DAEMON_ELF_SYMBOLS_H

#include "daemon_types.h"

#ifdef __linux__
struct elf_symbol_match_state {
    bool found_exact;
    bool found_fuzzy;
    uint64_t best_offset;
    char *resolved_name;
    size_t name_len;
    const char **out_table_name;
};

/* Forward declarations (top-down stepdown order) */
static Elf *open_readable_elf(const char *path, int *out_fd);
static void scan_symtab_section_for_symbol(
    Elf *elf_handle,
    Elf_Scn *section,
    const GElf_Shdr *section_header,
    const char *symbol_name,
    struct elf_symbol_match_state *state);
static bool is_defined_elf_func_sym(const GElf_Sym *symbol);
static void record_matched_elf_symbol(
    Elf *elf_handle,
    const GElf_Sym *symbol,
    const GElf_Shdr *section_header,
    const char *symbol_text,
    bool is_exact,
    struct elf_symbol_match_state *state);
static uint64_t elf_sym_to_file_offset(Elf *elf_handle, const GElf_Sym *symbol);
#endif

static bool check_elf_stripped(const char *path)
{
#ifdef __linux__
    int fd = -1;
    Elf *elf_handle = open_readable_elf(path, &fd);
    if (!elf_handle)
        return false;

    bool has_symtab = false;
    Elf_Scn *section = NULL;
    GElf_Shdr section_header = {0};
    while ((section = elf_nextscn(elf_handle, section)) != NULL) {
        if (gelf_getshdr(section, &section_header) != NULL &&
            section_header.sh_type == SHT_SYMTAB) {
            has_symtab = true;
            break;
        }
    }
    elf_end(elf_handle);
    close(fd);
    return !has_symtab;
#else
    (void)path;
    return false;
#endif
}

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
    Elf *elf_handle = open_readable_elf(path, &fd);
    if (!elf_handle)
        return false;

    struct elf_symbol_match_state state = {
        .found_exact = false,
        .found_fuzzy = false,
        .best_offset = 0,
        .resolved_name = resolved_name,
        .name_len = name_len,
        .out_table_name = out_table_name,
    };

    Elf_Scn *section = NULL;
    GElf_Shdr section_header = {0};
    while ((section = elf_nextscn(elf_handle, section)) != NULL && !state.found_exact) {
        if (gelf_getshdr(section, &section_header) == NULL)
            continue;
        if ((section_header.sh_type != SHT_SYMTAB &&
             section_header.sh_type != SHT_DYNSYM) ||
            section_header.sh_entsize == 0) {
            continue;
        }
        scan_symtab_section_for_symbol(
            elf_handle, section, &section_header, symbol_name, &state);
    }

    elf_end(elf_handle);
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
static Elf *open_readable_elf(const char *path, int *out_fd)
{
    if (!path || access(path, R_OK) != 0 || elf_version(EV_CURRENT) == EV_NONE)
        return NULL;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;

    Elf *elf_handle = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf_handle) {
        close(fd);
        return NULL;
    }
    *out_fd = fd;
    return elf_handle;
}

static void scan_symtab_section_for_symbol(
    Elf *elf_handle,
    Elf_Scn *section,
    const GElf_Shdr *section_header,
    const char *symbol_name,
    struct elf_symbol_match_state *state)
{
    Elf_Data *section_data = elf_getdata(section, NULL);
    if (!section_data)
        return;

    const size_t symbol_count = section_header->sh_size / section_header->sh_entsize;
    for (size_t idx = 0; idx < symbol_count; idx++) {
        GElf_Sym symbol = {0};
        if (gelf_getsym(section_data, (int)idx, &symbol) == NULL ||
            !is_defined_elf_func_sym(&symbol)) {
            continue;
        }

        const char *symbol_text = elf_strptr(elf_handle, section_header->sh_link, symbol.st_name);
        if (!symbol_text || symbol_text[0] == '\0')
            continue;

        const bool is_exact = (strcmp(symbol_text, symbol_name) == 0);
        const bool is_fuzzy = (!is_exact && !state->found_fuzzy &&
                               strstr(symbol_text, symbol_name) != NULL);
        if (!is_exact && !is_fuzzy)
            continue;

        record_matched_elf_symbol(
            elf_handle, &symbol, section_header, symbol_text, is_exact, state);
        if (state->found_exact)
            return;
    }
}

static bool is_defined_elf_func_sym(const GElf_Sym *symbol)
{
    return (symbol->st_value != 0 &&
            symbol->st_shndx != SHN_UNDEF &&
            symbol->st_shndx < SHN_LORESERVE &&
            GELF_ST_TYPE(symbol->st_info) == STT_FUNC);
}

static void record_matched_elf_symbol(
    Elf *elf_handle,
    const GElf_Sym *symbol,
    const GElf_Shdr *section_header,
    const char *symbol_text,
    bool is_exact,
    struct elf_symbol_match_state *state)
{
    state->best_offset = elf_sym_to_file_offset(elf_handle, symbol);
    if (state->resolved_name && state->name_len > 0)
        snprintf(state->resolved_name, state->name_len, "%s", symbol_text);
    if (state->out_table_name)
        *state->out_table_name = (section_header->sh_type == SHT_SYMTAB) ? ".symtab" : ".dynsym";
    if (is_exact)
        state->found_exact = true;
    else
        state->found_fuzzy = true;
}

static uint64_t elf_sym_to_file_offset(Elf *elf_handle, const GElf_Sym *symbol)
{
    Elf_Scn *target_section = elf_getscn(elf_handle, symbol->st_shndx);
    GElf_Shdr target_header = {0};
    if (target_section && gelf_getshdr(target_section, &target_header) != NULL &&
        symbol->st_value >= target_header.sh_addr) {
        return symbol->st_value - target_header.sh_addr + target_header.sh_offset;
    }
    return symbol->st_value;
}
#endif

#endif /* KRAY_DAEMON_ELF_SYMBOLS_H */
