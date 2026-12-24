/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_uprobe.c — ELF Uprobe Offset Resolution & Unwind-Safe Attachment
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout):
 *   Resolves user-space target symbol/offset lists and attaches uprobe/uretprobe
 *   pairs, automatically switching to AArch64 RET-instruction probes when C++
 *   exception unwinding metadata is detected.
 * ==============================================================================
 */
#include "daemon/daemon_uprobe.h"
#include "daemon/daemon_elf_ehframe.h"

/* Forward declarations (top-down stepdown order) */
static int resolve_symbol_list_offsets(
    struct kray_daemon_ctx *daemon_ctx,
    uint64_t *uprobe_offsets,
    size_t max_offsets,
    size_t *cnt);
static bool append_unique_uprobe_offset(
    struct kray_daemon_cfg *cfg,
    uint64_t *uprobe_offsets,
    size_t max_offsets,
    size_t *cnt,
    uint64_t offset_val);
static void warn_stripped_binary(const char *binary_path);
static void attach_aarch64_unwind_safe_uprobe(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid,
    const char *uprobe_bin,
    uint64_t off_val,
    const uint64_t *ret_offs,
    size_t ret_found,
    bool has_bounds);
static void attach_standard_uprobe_pair(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid,
    const char *uprobe_bin,
    uint64_t off_val);

int resolve_target_uprobe_offsets(
    struct kray_daemon_ctx *daemon_ctx,
    uint64_t *uprobe_offsets,
    size_t max_offsets,
    size_t *out_cnt)
{
    const struct kray_daemon_cfg *cfg = &daemon_ctx->cfg;
    *out_cnt = 0;
    if (!cfg->binary_path)
        return EX_OK;

    if (access(cfg->binary_path, R_OK) != 0) {
        fprintf(stderr, "[-] Target binary '%s' does not exist or is not readable: %s\n",
                cfg->binary_path, strerror(errno));
        return EX_NOINPUT;
    }

    size_t cnt = 0;
    if (cfg->uprobe_offset_cnt > 0) {
        for (size_t idx = 0; idx < cfg->uprobe_offset_cnt && cnt < max_offsets; idx++)
            uprobe_offsets[cnt++] = cfg->uprobe_offsets[idx];
    } else if (cfg->uprobe_offset > 0 && cnt < max_offsets) {
        uprobe_offsets[cnt++] = cfg->uprobe_offset;
    }

    if (cfg->symbol_name) {
        const int rc = resolve_symbol_list_offsets(daemon_ctx, uprobe_offsets, max_offsets, &cnt);
        if (rc != EX_OK)
            return rc;
    } else if (cnt == 0 && check_elf_stripped(cfg->binary_path)) {
        warn_stripped_binary(cfg->binary_path);
    }

    *out_cnt = cnt;
    return EX_OK;
}

int attach_uprobe_set(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    struct kray_uprobe_links *uprobes,
    const uint64_t *offsets,
    size_t offset_cnt)
{
    const struct kray_daemon_cfg *cfg = &daemon_ctx->cfg;
    if (!cfg->binary_path || offset_cnt == 0)
        return EX_OK;

    char real_bin_buf[4096] = {0};
    const char *uprobe_bin = realpath(cfg->binary_path, real_bin_buf)
                                 ? real_bin_buf
                                 : cfg->binary_path;
    const pid_t uprobe_pid = (cfg->target_pid > 0) ? (pid_t)cfg->target_pid : -1;

    for (size_t idx = 0; idx < offset_cnt && uprobes->entry_cnt < KRAY_MAX_UPROBE_ENTRIES; idx++) {
        const uint64_t off_val = offsets[idx];
        uint64_t ret_offs[64] = {0};
        size_t ret_found = 0;
        bool is_aarch64 = false;
        bool has_cpp_eh = false;
        const bool has_bounds = collect_elf_func_ret_offsets(
            uprobe_bin, off_val, ret_offs, 64, &ret_found, &is_aarch64, &has_cpp_eh);

        if (is_aarch64 && (has_bounds || has_cpp_eh)) {
            attach_aarch64_unwind_safe_uprobe(
                daemon_ctx, skel, uprobes, uprobe_pid, uprobe_bin,
                off_val, ret_offs, ret_found, has_bounds);
        } else {
            attach_standard_uprobe_pair(
                daemon_ctx, skel, uprobes, uprobe_pid, uprobe_bin, off_val);
        }
    }

    if (uprobes->entry_cnt == 0) {
        fprintf(stderr, "[-] Error: Failed to attach any uprobes to '%s'\n", cfg->binary_path);
        return EX_SOFTWARE;
    }
    return EX_OK;
}

void cleanup_uprobe_links(struct kray_uprobe_links *uprobes)
{
    for (size_t idx = 0; idx < uprobes->entry_cnt; idx++) {
        if (uprobes->entry_links[idx])
            bpf_link__destroy(uprobes->entry_links[idx]);
    }
    for (size_t idx = 0; idx < uprobes->ret_cnt; idx++) {
        if (uprobes->ret_links[idx])
            bpf_link__destroy(uprobes->ret_links[idx]);
    }
    uprobes->entry_cnt = 0;
    uprobes->ret_cnt = 0;
}

static int resolve_symbol_list_offsets(
    struct kray_daemon_ctx *daemon_ctx,
    uint64_t *uprobe_offsets,
    size_t max_offsets,
    size_t *cnt)
{
    struct kray_daemon_cfg *cfg = &daemon_ctx->cfg;
    char sym_list_buf[2048] = {0};
    snprintf(sym_list_buf, sizeof(sym_list_buf), "%s", cfg->symbol_name);
    char *saveptr = NULL;
    char *token = strtok_r(sym_list_buf, ",", &saveptr);
    while (token && *cnt < max_offsets) {
        while (*token == ' ')
            token++;
        if (*token != '\0') {
            uint64_t resolved_off = 0;
            char resolved_sym[256] = {0};
            const char *sym_table = ".symtab";
            if (resolve_elf_symbol_offset(
                    cfg->binary_path, token, &resolved_off,
                    resolved_sym, sizeof(resolved_sym), &sym_table) &&
                resolved_off > 0 &&
                append_unique_uprobe_offset(cfg, uprobe_offsets, max_offsets, cnt, resolved_off) &&
                !cfg->json_output) {
                fprintf(stderr, "[+] Auto-resolved ELF symbol '%s' -> '%s' (%s) at file offset 0x%llx\n",
                        token, resolved_sym, sym_table, (unsigned long long)resolved_off);
            }
        }
        token = strtok_r(NULL, ",", &saveptr);
    }
    if (*cnt == 0) {
        fprintf(stderr, "[-] Error: ELF symbol '%s' not found in .symtab or .dynsym of '%s'\n",
                cfg->symbol_name, cfg->binary_path);
        return EX_DATAERR;
    }
    return EX_OK;
}

static bool append_unique_uprobe_offset(
    struct kray_daemon_cfg *cfg,
    uint64_t *uprobe_offsets,
    size_t max_offsets,
    size_t *cnt,
    uint64_t offset_val)
{
    if (*cnt >= max_offsets)
        return false;
    for (size_t idx = 0; idx < *cnt; idx++) {
        if (uprobe_offsets[idx] == offset_val)
            return false;
    }
    uprobe_offsets[(*cnt)++] = offset_val;
    if (cfg->uprobe_offset == 0)
        cfg->uprobe_offset = offset_val;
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
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid,
    const char *uprobe_bin,
    uint64_t off_val,
    const uint64_t *ret_offs,
    size_t ret_found,
    bool has_bounds)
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
    LIBBPF_OPTS(bpf_uprobe_opts, entry_opts, .retprobe = false, .bpf_cookie = cookie_val);
    struct bpf_link *entry_link = bpf_program__attach_uprobe_opts(
        skel->progs.trace_uprobe_entry, uprobe_pid, uprobe_bin, (size_t)off_val, &entry_opts);
    if (libbpf_get_error(entry_link) != 0)
        return;

    const size_t ret_start = uprobes->ret_cnt;
    size_t attached_rets = 0;
    for (size_t idx = 0; idx < ret_found && uprobes->ret_cnt < KRAY_MAX_UPROBE_RETS; idx++) {
        LIBBPF_OPTS(bpf_uprobe_opts, ret_opts, .retprobe = false, .bpf_cookie = cookie_val);
        struct bpf_link *ret_link = bpf_program__attach_uprobe_opts(
            skel->progs.trace_uprobe_ret_insn, uprobe_pid, uprobe_bin, (size_t)ret_offs[idx], &ret_opts);
        if (libbpf_get_error(ret_link) == 0) {
            uprobes->ret_links[uprobes->ret_cnt++] = ret_link;
            attached_rets++;
        }
    }
    if (attached_rets == 0) {
        bpf_link__destroy(entry_link);
        uprobes->ret_cnt = ret_start;
        return;
    }
    uprobes->entry_links[uprobes->entry_cnt++] = entry_link;
    if (!daemon_ctx->cfg.json_output) {
        fprintf(stderr, "[+] Attached Uprobes to %s at offset 0x%llx (%zu RET probe(s), unwind-safe)\n",
                daemon_ctx->cfg.binary_path, (unsigned long long)off_val, attached_rets);
    }
}

static void attach_standard_uprobe_pair(
    const struct kray_daemon_ctx *daemon_ctx,
    struct tracer_kernel_bpf *skel,
    struct kray_uprobe_links *uprobes,
    pid_t uprobe_pid,
    const char *uprobe_bin,
    uint64_t off_val)
{
    if (uprobes->ret_cnt >= KRAY_MAX_UPROBE_RETS) {
        fprintf(stderr,
                "[!] WARNING: Skipping uprobe at offset 0x%llx (RET link capacity %u reached)\n",
                (unsigned long long)off_val, KRAY_MAX_UPROBE_RETS);
        return;
    }
    struct bpf_link *entry_link = bpf_program__attach_uprobe(
        skel->progs.trace_uprobe_entry, false, uprobe_pid, uprobe_bin, off_val);
    struct bpf_link *ret_link = bpf_program__attach_uprobe(
        skel->progs.trace_uprobe_return, true, uprobe_pid, uprobe_bin, off_val);
    if (libbpf_get_error(entry_link) == 0 && libbpf_get_error(ret_link) == 0) {
        uprobes->entry_links[uprobes->entry_cnt++] = entry_link;
        uprobes->ret_links[uprobes->ret_cnt++] = ret_link;
        if (!daemon_ctx->cfg.json_output) {
            fprintf(stderr, "[+] Attached Uprobes to %s at offset 0x%llx\n",
                    daemon_ctx->cfg.binary_path, (unsigned long long)off_val);
        }
        return;
    }
    if (libbpf_get_error(entry_link) == 0)
        bpf_link__destroy(entry_link);
    if (libbpf_get_error(ret_link) == 0)
        bpf_link__destroy(ret_link);
}
