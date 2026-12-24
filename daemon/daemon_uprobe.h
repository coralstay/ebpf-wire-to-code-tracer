/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_uprobe.h — ELF Uprobe Offset Resolution & Unwind-Safe Attachment
 * ==============================================================================
 * Modern C17 module (forward-declared top-down layout):
 *   Resolves user-space target symbol/offset lists and attaches uprobe/uretprobe
 *   pairs, automatically switching to AArch64 RET-instruction probes when C++
 *   exception unwinding metadata is detected.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_UPROBE_H
#define KRAY_DAEMON_UPROBE_H

#include "daemon_types.h"
#include "daemon_elf_ehframe.h"

enum {
    KRAY_MAX_UPROBE_ENTRIES = 64U,
    KRAY_MAX_UPROBE_RETS    = 512U,
};

struct kray_uprobe_links {
    struct bpf_link *entry_links[KRAY_MAX_UPROBE_ENTRIES];
    struct bpf_link *ret_links[KRAY_MAX_UPROBE_RETS];
    size_t entry_cnt;
    size_t ret_cnt;
};

/* Forward declarations (top-down stepdown order) */
static int resolve_symbol_list_offsets(uint64_t *uprobe_offsets, size_t max_offsets, size_t *cnt);
static bool append_unique_uprobe_offset(
    uint64_t *uprobe_offsets, size_t max_offsets, size_t *cnt, uint64_t off);
static void warn_stripped_binary(const char *binary_path);
static void attach_aarch64_unwind_safe_uprobe(
    struct tracer_kernel_bpf *skel, struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid, const char *uprobe_bin, uint64_t off_val,
    const uint64_t *ret_offs, size_t ret_found, bool has_bounds);
static void attach_standard_uprobe_pair(
    struct tracer_kernel_bpf *skel, struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid, const char *uprobe_bin, uint64_t off_val);

static int resolve_target_uprobe_offsets(
    uint64_t *uprobe_offsets, size_t max_offsets, size_t *out_cnt)
{
    *out_cnt = 0;
    if (!config.binary_path)
        return EX_OK;

    if (access(config.binary_path, R_OK) != 0) {
        fprintf(stderr, "[-] Target binary '%s' does not exist or is not readable: %s\n",
                config.binary_path, strerror(errno));
        return EX_NOINPUT;
    }

    size_t cnt = 0;
    if (config.uprobe_offset_cnt > 0) {
        for (size_t oi = 0; oi < config.uprobe_offset_cnt && cnt < max_offsets; oi++)
            uprobe_offsets[cnt++] = config.uprobe_offsets[oi];
    } else if (config.uprobe_offset > 0 && cnt < max_offsets) {
        uprobe_offsets[cnt++] = config.uprobe_offset;
    }

    if (config.symbol_name) {
        const int rc = resolve_symbol_list_offsets(uprobe_offsets, max_offsets, &cnt);
        if (rc != EX_OK)
            return rc;
    } else if (cnt == 0 && check_elf_stripped(config.binary_path)) {
        warn_stripped_binary(config.binary_path);
    }

    *out_cnt = cnt;
    return EX_OK;
}

static int attach_uprobe_set(
    struct tracer_kernel_bpf *skel,
    struct kray_uprobe_links *uprobes,
    const uint64_t *offsets,
    size_t offset_cnt)
{
    if (!config.binary_path || offset_cnt == 0)
        return EX_OK;

    char real_bin_buf[4096] = {0};
    const char *uprobe_bin = realpath(config.binary_path, real_bin_buf) ? real_bin_buf : config.binary_path;
    const pid_t uprobe_pid = (config.target_pid > 0) ? (pid_t)config.target_pid : -1;

    for (size_t ui = 0; ui < offset_cnt && uprobes->entry_cnt < KRAY_MAX_UPROBE_ENTRIES; ui++) {
        const uint64_t off_val = offsets[ui];
        uint64_t ret_offs[64] = {0};
        size_t ret_found = 0;
        bool is_aarch64 = false;
        bool has_cpp_eh = false;
        const bool has_bounds = collect_elf_func_ret_offsets(
            uprobe_bin, off_val, ret_offs, 64, &ret_found, &is_aarch64, &has_cpp_eh);

        if (is_aarch64 && (has_bounds || has_cpp_eh)) {
            attach_aarch64_unwind_safe_uprobe(
                skel, uprobes, uprobe_pid, uprobe_bin, off_val, ret_offs, ret_found, has_bounds);
        } else {
            attach_standard_uprobe_pair(skel, uprobes, uprobe_pid, uprobe_bin, off_val);
        }
    }

    if (uprobes->entry_cnt == 0) {
        fprintf(stderr, "[-] Error: Failed to attach any uprobes to '%s'\n", config.binary_path);
        return EX_SOFTWARE;
    }
    return EX_OK;
}

static void cleanup_uprobe_links(struct kray_uprobe_links *uprobes)
{
    for (size_t ui = 0; ui < uprobes->entry_cnt; ui++) {
        if (uprobes->entry_links[ui])
            bpf_link__destroy(uprobes->entry_links[ui]);
    }
    for (size_t ui = 0; ui < uprobes->ret_cnt; ui++) {
        if (uprobes->ret_links[ui])
            bpf_link__destroy(uprobes->ret_links[ui]);
    }
    uprobes->entry_cnt = 0;
    uprobes->ret_cnt = 0;
}

static int resolve_symbol_list_offsets(uint64_t *uprobe_offsets, size_t max_offsets, size_t *cnt)
{
    char sym_list_buf[2048] = {0};
    snprintf(sym_list_buf, sizeof(sym_list_buf), "%s", config.symbol_name);
    char *saveptr = NULL;
    char *tok = strtok_r(sym_list_buf, ",", &saveptr);
    while (tok && *cnt < max_offsets) {
        while (*tok == ' ')
            tok++;
        if (*tok != '\0') {
            uint64_t resolved_off = 0;
            char resolved_sym[256] = {0};
            const char *sym_table = ".symtab";
            if (resolve_elf_symbol_offset(
                    config.binary_path, tok, &resolved_off,
                    resolved_sym, sizeof(resolved_sym), &sym_table) &&
                resolved_off > 0 &&
                append_unique_uprobe_offset(uprobe_offsets, max_offsets, cnt, resolved_off) &&
                !config.json_output) {
                fprintf(stderr, "[+] Auto-resolved ELF symbol '%s' -> '%s' (%s) at file offset 0x%llx\n",
                        tok, resolved_sym, sym_table, (unsigned long long)resolved_off);
            }
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
    if (*cnt == 0) {
        fprintf(stderr, "[-] Error: ELF symbol '%s' not found in .symtab or .dynsym of '%s'\n",
                config.symbol_name, config.binary_path);
        return EX_DATAERR;
    }
    return EX_OK;
}

static bool append_unique_uprobe_offset(
    uint64_t *uprobe_offsets, size_t max_offsets, size_t *cnt, uint64_t off)
{
    if (*cnt >= max_offsets)
        return false;
    for (size_t ui = 0; ui < *cnt; ui++) {
        if (uprobe_offsets[ui] == off)
            return false;
    }
    uprobe_offsets[(*cnt)++] = off;
    if (config.uprobe_offset == 0)
        config.uprobe_offset = off;
    return true;
}

static void warn_stripped_binary(const char *binary_path)
{
    fprintf(stderr, "================================================================================\n");
    fprintf(stderr, " [!] WARNING: Binary '%s' is stripped (no .symtab found).\n", binary_path);
    fprintf(stderr, "     Dynamic function symbol resolution is impossible on stripped binaries.\n");
    fprintf(stderr, " [!] Remediation:\n");
    fprintf(stderr, "     Pass explicit instruction file offset via -o / --offset (e.g. -o 0x1180),\n");
    fprintf(stderr, "     pass -s / --symbol <name> to query .dynsym exported symbols,\n");
    fprintf(stderr, "     or recompile target binary with debug symbols (-g).\n");
    fprintf(stderr, "================================================================================\n");
}

static void attach_aarch64_unwind_safe_uprobe(
    struct tracer_kernel_bpf *skel, struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid, const char *uprobe_bin, uint64_t off_val,
    const uint64_t *ret_offs, size_t ret_found, bool has_bounds)
{
    if (!has_bounds || ret_found == 0) {
        fprintf(stderr,
                "[!] WARNING: Skipping AArch64 uprobe at offset 0x%llx (no RET bounds found for C++ unwind-safe pair)\n",
                (unsigned long long)off_val);
        return;
    }
    if (uprobes->ret_cnt + ret_found > KRAY_MAX_UPROBE_RETS) {
        fprintf(stderr,
                "[!] WARNING: Skipping uprobe at offset 0x%llx (RET link capacity %u reached: %zu + %zu)\n",
                (unsigned long long)off_val, KRAY_MAX_UPROBE_RETS, uprobes->ret_cnt, ret_found);
        return;
    }
    const uint64_t cookie_val = off_val | 1ULL;
    LIBBPF_OPTS(bpf_uprobe_opts, eopts, .retprobe = false, .bpf_cookie = cookie_val);
    struct bpf_link *el = bpf_program__attach_uprobe_opts(
        skel->progs.trace_uprobe_entry, uprobe_pid, uprobe_bin, (size_t)off_val, &eopts);
    if (libbpf_get_error(el) != 0)
        return;

    const size_t ret_start = uprobes->ret_cnt;
    size_t attached_rets = 0;
    for (size_t ri = 0; ri < ret_found && uprobes->ret_cnt < KRAY_MAX_UPROBE_RETS; ri++) {
        LIBBPF_OPTS(bpf_uprobe_opts, ropts, .retprobe = false, .bpf_cookie = cookie_val);
        struct bpf_link *rl = bpf_program__attach_uprobe_opts(
            skel->progs.trace_uprobe_ret_insn, uprobe_pid, uprobe_bin, (size_t)ret_offs[ri], &ropts);
        if (libbpf_get_error(rl) == 0) {
            uprobes->ret_links[uprobes->ret_cnt++] = rl;
            attached_rets++;
        }
    }
    if (attached_rets == 0) {
        bpf_link__destroy(el);
        uprobes->ret_cnt = ret_start;
        return;
    }
    uprobes->entry_links[uprobes->entry_cnt++] = el;
    if (!config.json_output) {
        fprintf(stderr, "[+] Attached Uprobes to %s at offset 0x%llx (%zu RET probe(s), unwind-safe)\n",
                config.binary_path, (unsigned long long)off_val, attached_rets);
    }
}

static void attach_standard_uprobe_pair(
    struct tracer_kernel_bpf *skel, struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid, const char *uprobe_bin, uint64_t off_val)
{
    if (uprobes->ret_cnt >= KRAY_MAX_UPROBE_RETS) {
        fprintf(stderr,
                "[!] WARNING: Skipping uprobe at offset 0x%llx (RET link capacity %u reached)\n",
                (unsigned long long)off_val, KRAY_MAX_UPROBE_RETS);
        return;
    }
    struct bpf_link *el = bpf_program__attach_uprobe(
        skel->progs.trace_uprobe_entry, false, uprobe_pid, uprobe_bin, off_val);
    struct bpf_link *rl = bpf_program__attach_uprobe(
        skel->progs.trace_uprobe_return, true, uprobe_pid, uprobe_bin, off_val);
    if (libbpf_get_error(el) == 0 && libbpf_get_error(rl) == 0) {
        uprobes->entry_links[uprobes->entry_cnt++] = el;
        uprobes->ret_links[uprobes->ret_cnt++] = rl;
        if (!config.json_output) {
            fprintf(stderr, "[+] Attached Uprobes to %s at offset 0x%llx\n",
                    config.binary_path, (unsigned long long)off_val);
        }
        return;
    }
    if (libbpf_get_error(el) == 0)
        bpf_link__destroy(el);
    if (libbpf_get_error(rl) == 0)
        bpf_link__destroy(rl);
}

#endif /* KRAY_DAEMON_UPROBE_H */
