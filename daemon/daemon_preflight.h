/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_preflight.h — Privilege, Kernel BTF, Cgroups v2 & ELF Checks
 * ==============================================================================
 * Reference Check:
 * - Pre-flight privilege verification: Michael Kerrisk TLPI Chapter 38 (Capabilities)
 * - sysexits status codes: <sysexits.h> EX_NOPERM (77) & EX_UNAVAILABLE (69)
 * - BTF availability: references/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/
 * - Cgroups v2 memory limits: README.md#section-5
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_PREFLIGHT_H
#define KRAY_DAEMON_PREFLIGHT_H

#include "daemon_types.h"
#include <sys/syscall.h>
#ifdef __linux__
#include <linux/capability.h>
#endif

static bool has_ebpf_capabilities(void)
{
    if (geteuid() == 0)
        return true;
#if defined(__linux__) && defined(SYS_capget)
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {{0}};
    if (syscall(SYS_capget, &hdr, data) == 0) {
        /* CAP_SYS_ADMIN (21) in data[0], or CAP_BPF (39) in data[1] + CAP_NET_ADMIN (12) in data[0] */
        bool has_sys_admin = (data[0].effective & (1U << 21)) != 0;
        bool has_cap_bpf   = (data[1].effective & (1U << (39 - 32))) != 0;
        if (has_sys_admin || has_cap_bpf)
            return true;
    }
#endif
    return false;
}

static bool read_u64_sysfs_file(const char *path, uint64_t *out_val, bool *out_is_max)
{
    if (out_is_max)
        *out_is_max = false;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;
    char buf[64] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return false;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
    if (n == 0)
        return false;
    if (strcmp(buf, "max") == 0) {
        if (out_is_max)
            *out_is_max = true;
        return true;
    }
    errno = 0;
    char *endptr = NULL;
    unsigned long long val = strtoull(buf, &endptr, 10);
    if (endptr == buf || *endptr != '\0' || errno == ERANGE)
        return false;
    *out_val = (uint64_t)val;
    return true;
}

static void read_self_cgroup_v2_relpath(char *rel_path, size_t rel_cap)
{
    if (!rel_path || rel_cap == 0)
        return;
    rel_path[0] = '\0';

    FILE *fp = fopen("/proc/self/cgroup", "r");
    if (!fp)
        return;

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "0::/", 4) == 0) {
            const char *sub = line + 3;
            size_t len = strlen(sub);
            while (len > 0 && (sub[len - 1] == '\n' || sub[len - 1] == '\r'))
                len--;
            while (len > 1 && sub[len - 1] == '/')
                len--;
            if (len < rel_cap) {
                memcpy(rel_path, sub, len);
                rel_path[len] = '\0';
            }
            break;
        }
    }
    fclose(fp);
}

static bool inspect_cgroup_v2_memory_limit(
    uint64_t *out_max_bytes,
    uint64_t *out_cur_bytes,
    uint64_t *out_headroom_bytes)
{
    char rel_path[512] = {0};
    read_self_cgroup_v2_relpath(rel_path, sizeof(rel_path));

    bool found = false;
    uint64_t best_max = 0;
    uint64_t best_cur = 0;
    uint64_t best_headroom = 0;

    /* Walk from the process's leaf cgroup v2 path up through ancestors to /sys/fs/cgroup */
    for (;;) {
        char max_path[768];
        char cur_path[768];
        if (rel_path[0] != '\0' && strcmp(rel_path, "/") != 0) {
            int nm = snprintf(max_path, sizeof(max_path), "/sys/fs/cgroup%s/memory.max", rel_path);
            int nc = snprintf(cur_path, sizeof(cur_path), "/sys/fs/cgroup%s/memory.current", rel_path);
            if (nm <= 0 || (size_t)nm >= sizeof(max_path) || nc <= 0 || (size_t)nc >= sizeof(cur_path))
                break;
        } else {
            snprintf(max_path, sizeof(max_path), "/sys/fs/cgroup/memory.max");
            snprintf(cur_path, sizeof(cur_path), "/sys/fs/cgroup/memory.current");
        }

        uint64_t max_bytes = 0;
        uint64_t cur_bytes = 0;
        bool is_max = false;
        bool cur_is_max = false;
        if (read_u64_sysfs_file(max_path, &max_bytes, &is_max) && !is_max && max_bytes > 0 &&
            read_u64_sysfs_file(cur_path, &cur_bytes, &cur_is_max) && !cur_is_max) {
            uint64_t headroom = (max_bytes > cur_bytes) ? (max_bytes - cur_bytes) : 0;
            if (!found || headroom < best_headroom || (headroom == best_headroom && max_bytes < best_max)) {
                found = true;
                best_max = max_bytes;
                best_cur = cur_bytes;
                best_headroom = headroom;
            }
        }

        if (rel_path[0] == '\0' || strcmp(rel_path, "/") == 0)
            break;
        char *slash = strrchr(rel_path, '/');
        if (!slash || slash == rel_path) {
            rel_path[0] = '\0';
        } else {
            *slash = '\0';
        }
    }

    if (found) {
        *out_max_bytes = best_max;
        *out_cur_bytes = best_cur;
        *out_headroom_bytes = best_headroom;
    }
    return found;
}

static void check_cgroup_v2_memory_headroom(bool json_output)
{
    uint64_t cg_max_bytes = 0;
    uint64_t cg_cur_bytes = 0;
    uint64_t cg_headroom = 0;
    if (!inspect_cgroup_v2_memory_limit(&cg_max_bytes, &cg_cur_bytes, &cg_headroom))
        return;

    const uint64_t threshold_headroom_64mb = 64ULL * 1024ULL * 1024ULL;
    const uint64_t threshold_limit_128mb = 128ULL * 1024ULL * 1024ULL;

    if (cg_headroom < threshold_headroom_64mb || cg_max_bytes <= threshold_limit_128mb) {
        s_cgroup_low_headroom = true;
        if (json_output) {
            fprintf(stderr,
                    "{\"warning\":\"LOW_CGROUP_MEMORY\",\"headroom_mb\":%llu,\"current_mb\":%llu,\"max_mb\":%llu}\n",
                    (unsigned long long)(cg_headroom / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_cur_bytes / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_max_bytes / (1024ULL * 1024ULL)));
        } else {
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, " [!] WARNING: Cgroups v2 Memory Guard triggered (headroom < 64MB or limit <= 128MB)!\n");
            fprintf(stderr, "     Available Headroom: %llu MB (Current: %llu MB, Max Limit: %llu MB)\n",
                    (unsigned long long)(cg_headroom / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_cur_bytes / (1024ULL * 1024ULL)),
                    (unsigned long long)(cg_max_bytes / (1024ULL * 1024ULL)));
            fprintf(stderr, "     Action: Dynamically scaling 8 LRU maps to 2048 entries and __bpf_rb_events to <= 2 MB.\n");
            fprintf(stderr, "================================================================================\n");
        }
    }
}

static int check_system_prerequisites(bool json_output)
{
    /* 1. Check Root Privileges or CAP_BPF / CAP_SYS_ADMIN */
    if (!has_ebpf_capabilities()) {
        if (json_output) {
            fprintf(stderr, "{\"error\":\"EPERM\",\"message\":\"tracer_daemon requires root privileges or CAP_BPF/CAP_NET_ADMIN\"}\n");
        } else {
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, " [-] CRITICAL PRE-FLIGHT ERROR: Insufficient Privileges (geteuid=%d)\n", geteuid());
            fprintf(stderr, "     eBPF telemetry collection requires CAP_BPF, CAP_NET_ADMIN, and CAP_PERFMON.\n");
            fprintf(stderr, " [!] Remediation Options:\n");
            fprintf(stderr, "     1. Run with sudo:       sudo krayctl trace\n");
            fprintf(stderr, "     2. Grant Capabilities: sudo setcap cap_bpf,cap_net_admin,cap_sys_admin+ep /usr/local/bin/tracer_daemon\n");
            fprintf(stderr, "================================================================================\n");
        }
        return -EPERM;
    }

    /* 2. Check BTF vmlinux Availability */
    if (access("/sys/kernel/btf/vmlinux", R_OK) != 0) {
        if (json_output) {
            fprintf(stderr, "{\"error\":\"ENOENT\",\"message\":\"Kernel BTF (/sys/kernel/btf/vmlinux) not found\"}\n");
        } else {
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, " [-] CRITICAL PRE-FLIGHT ERROR: Missing Kernel BTF (/sys/kernel/btf/vmlinux)\n");
            fprintf(stderr, "     eBPF CO-RE requires kernel BTF type information enabled.\n");
            fprintf(stderr, " [!] Remediation Options:\n");
            fprintf(stderr, "     1. Verify kernel config: zcat /proc/config.gz | grep CONFIG_DEBUG_INFO_BTF\n");
            fprintf(stderr, "     2. Upgrade to a modern kernel (Rocky Linux 9.8 5.14.0+ supports BTF natively)\n");
            fprintf(stderr, "================================================================================\n");
        }
        return -ENOENT;
    }

    /* 3. Check BPF Filesystem Mount */
    if (access("/sys/fs/bpf", F_OK) != 0) {
        if (json_output) {
            fprintf(stderr, "{\"warning\":\"ENODEV\",\"message\":\"BPF filesystem /sys/fs/bpf not found\"}\n");
        } else {
            fprintf(stderr, " [!] WARNING: /sys/fs/bpf is not accessible. Pinning maps may fail.\n");
            fprintf(stderr, "     Remediation: sudo mount -t bpf bpf /sys/fs/bpf\n");
        }
    }

    /* 4. Check Cgroups v2 Memory Headroom Guard (headroom < 64MB or memory.max <= 128MB) */
    check_cgroup_v2_memory_headroom(json_output);

    return 0;
}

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
static bool resolve_elf_symbol_offset(
    const char *path,
    const char *symbol_name,
    uint64_t *out_offset,
    char *resolved_name,
    size_t name_len,
    const char **out_table_name)
{
#ifdef __linux__
    if (!path || !symbol_name || !out_offset || access(path, R_OK) != 0)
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

    bool found_exact = false;
    bool found_fuzzy = false;
    uint64_t best_offset = 0;

    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) != NULL && !found_exact) {
        if (gelf_getshdr(scn, &shdr) == NULL)
            continue;
        if (shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM)
            continue;
        if (shdr.sh_entsize == 0)
            continue;

        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data)
            continue;

        size_t num_syms = shdr.sh_size / shdr.sh_entsize;
        for (size_t i = 0; i < num_syms; i++) {
            GElf_Sym sym;
            if (gelf_getsym(data, (int)i, &sym) == NULL)
                continue;
            if (sym.st_value == 0 || sym.st_shndx == SHN_UNDEF)
                continue;

            const char *sname = elf_strptr(e, shdr.sh_link, sym.st_name);
            if (!sname || sname[0] == '\0')
                continue;

            bool is_exact = (strcmp(sname, symbol_name) == 0);
            bool is_fuzzy = (!is_exact && GELF_ST_TYPE(sym.st_info) == STT_FUNC && strstr(sname, symbol_name) != NULL);

            if (is_exact || (is_fuzzy && !found_fuzzy)) {
                Elf_Scn *target_scn = elf_getscn(e, sym.st_shndx);
                GElf_Shdr target_shdr;
                uint64_t f_off = sym.st_value;
                if (target_scn && gelf_getshdr(target_scn, &target_shdr) != NULL) {
                    if (sym.st_value >= target_shdr.sh_addr)
                        f_off = sym.st_value - target_shdr.sh_addr + target_shdr.sh_offset;
                }
                best_offset = f_off;
                if (resolved_name && name_len > 0) {
                    snprintf(resolved_name, name_len, "%s", sname);
                }
                if (out_table_name) {
                    *out_table_name = (shdr.sh_type == SHT_SYMTAB) ? ".symtab" : ".dynsym";
                }
                if (is_exact) {
                    found_exact = true;
                    break;
                }
                found_fuzzy = true;
            }
        }
    }

    elf_end(e);
    close(fd);

    if (found_exact || found_fuzzy) {
        *out_offset = best_offset;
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
    bool is_signed = false;
    uint64_t uval = 0;
    int64_t sval = 0;

    switch (fmt) {
        case 0x00U: /* DW_EH_PE_absptr (64-bit ELF) */
        case 0x04U: /* DW_EH_PE_udata8 */
            if (*pos + 8 > len) return false;
            uval = eh_read_u64(buf + *pos);
            *pos += 8;
            break;
        case 0x01U: /* DW_EH_PE_uleb128 */
            if (!eh_read_uleb128(buf, len, pos, &uval)) return false;
            break;
        case 0x02U: /* DW_EH_PE_udata2 */
            if (*pos + 2 > len) return false;
            uval = eh_read_u16(buf + *pos);
            *pos += 2;
            break;
        case 0x03U: /* DW_EH_PE_udata4 */
            if (*pos + 4 > len) return false;
            uval = eh_read_u32(buf + *pos);
            *pos += 4;
            break;
        case 0x09U: /* DW_EH_PE_sleb128 */
            is_signed = true;
            if (!eh_read_sleb128(buf, len, pos, &sval)) return false;
            break;
        case 0x0aU: /* DW_EH_PE_sdata2 */
            if (*pos + 2 > len) return false;
            is_signed = true;
            sval = (int16_t)eh_read_u16(buf + *pos);
            *pos += 2;
            break;
        case 0x0bU: /* DW_EH_PE_sdata4 */
            if (*pos + 4 > len) return false;
            is_signed = true;
            sval = (int32_t)eh_read_u32(buf + *pos);
            *pos += 4;
            break;
        case 0x0cU: /* DW_EH_PE_sdata8 */
            if (*pos + 8 > len) return false;
            is_signed = true;
            sval = (int64_t)eh_read_u64(buf + *pos);
            *pos += 8;
            break;
        default:
            return false;
    }

    uint64_t val = is_signed ? (uint64_t)sval : uval;
    if (apply_rel) {
        if (app == 0x10U) { /* DW_EH_PE_pcrel */
            val = is_signed ? (uint64_t)((int64_t)field_vaddr + sval) : (field_vaddr + uval);
        } else if (app == 0x30U) { /* DW_EH_PE_datarel */
            val = is_signed ? (uint64_t)((int64_t)sec_vaddr + sval) : (sec_vaddr + uval);
        }
    }
    if (out) *out = val;
    return true;
}

static bool eh_parse_cie_fde_encoding(
    const uint8_t *buf,
    size_t len,
    size_t cie_off,
    uint64_t sec_vaddr,
    uint8_t *out_fde_enc)
{
    if (cie_off + 4 > len)
        return false;
    uint32_t len32 = eh_read_u32(buf + cie_off);
    if (len32 == 0)
        return false;
    size_t body = cie_off + 4;
    uint64_t rec_len = len32;
    if (len32 == 0xffffffffU) {
        if (cie_off + 12 > len)
            return false;
        rec_len = eh_read_u64(buf + cie_off + 4);
        body = cie_off + 12;
    }
    if (rec_len < 4 || rec_len > len - body)
        return false;
    size_t cie_end = body + (size_t)rec_len;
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
    if (!eh_read_uleb128(buf, cie_end, &p, &dummy_u))
        return false;
    if (!eh_read_sleb128(buf, cie_end, &p, &dummy_s))
        return false;
    if (version == 1) {
        if (p >= cie_end) return false;
        p++;
    } else {
        if (!eh_read_uleb128(buf, cie_end, &p, &dummy_u))
            return false;
    }

    uint8_t fde_enc = 0x00U; /* DW_EH_PE_absptr default */
    if (aug[0] == 'z') {
        uint64_t aug_len = 0;
        if (!eh_read_uleb128(buf, cie_end, &p, &aug_len))
            return false;
        size_t aug_end = (aug_len <= cie_end - p) ? (p + (size_t)aug_len) : cie_end;
        for (const char *ap = aug + 1; *ap != '\0' && p < aug_end; ap++) {
            if (*ap == 'R') {
                fde_enc = buf[p++];
            } else if (*ap == 'L') {
                p++;
            } else if (*ap == 'P') {
                uint8_t penc = buf[p++];
                uint64_t pval = 0;
                if (!eh_read_encoded(buf, aug_end, &p, penc, sec_vaddr + p, sec_vaddr, true, &pval))
                    break;
            } else if (*ap == 'S' || *ap == 'B' || *ap == 'G') {
                /* 0-byte augmentation markers (signal frame / AArch64 B-key PAC / MTE) */
            } else {
                break;
            }
        }
    }
    *out_fde_enc = fde_enc;
    return true;
}

static bool eh_vaddr_to_file_off(
    Elf *e,
    uint64_t vaddr,
    uint64_t *out_file_off,
    uint64_t *out_seg_end)
{
    size_t phnum = 0;
    if (elf_getphdrnum(e, &phnum) == 0) {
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
    }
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

static bool eh_find_func_bounds_from_eh_frame(
    Elf *e,
    size_t shstrndx,
    uint64_t func_file_off,
    uint64_t *out_func_size,
    uint64_t *out_sec_end)
{
    Elf_Scn *eh_scn = NULL;
    GElf_Shdr eh_shdr;
    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    while ((scn = elf_nextscn(e, scn)) != NULL) {
        if (gelf_getshdr(scn, &shdr) == NULL)
            continue;
        const char *sec_name = (shstrndx != 0) ? elf_strptr(e, shstrndx, shdr.sh_name) : NULL;
        if (sec_name && strcmp(sec_name, ".eh_frame") == 0) {
            eh_scn = scn;
            eh_shdr = shdr;
            break;
        }
    }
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

    size_t pos = 0;
    while (pos + 4 <= eh_len) {
        uint32_t len32 = eh_read_u32(eh_buf + pos);
        if (len32 == 0)
            break;
        size_t rec_start = pos + 4;
        uint64_t rec_len = len32;
        if (len32 == 0xffffffffU) {
            if (pos + 12 > eh_len)
                break;
            rec_len = eh_read_u64(eh_buf + pos + 4);
            rec_start = pos + 12;
        }
        if (rec_len < 4 || rec_len > eh_len - rec_start)
            break;
        size_t next_pos = rec_start + (size_t)rec_len;
        uint32_t cie_ptr = eh_read_u32(eh_buf + rec_start);
        if (cie_ptr != 0 && (size_t)cie_ptr <= rec_start) {
            size_t cie_off = rec_start - (size_t)cie_ptr;
            uint8_t fde_enc = 0;
            if (eh_parse_cie_fde_encoding(eh_buf, eh_len, cie_off, eh_shdr.sh_addr, &fde_enc) &&
                fde_enc != 0xffU && (fde_enc & 0x80U) == 0) {
                size_t fp = rec_start + 4;
                uint64_t pc_begin = 0, pc_range = 0;
                if (eh_read_encoded(eh_buf, next_pos, &fp, fde_enc,
                                    eh_shdr.sh_addr + fp, eh_shdr.sh_addr, true, &pc_begin) &&
                    eh_read_encoded(eh_buf, next_pos, &fp, (uint8_t)(fde_enc & 0x0fU),
                                    0, 0, false, &pc_range) &&
                    pc_range >= 4) {
                    uint64_t f_off = 0, seg_end = 0;
                    if (eh_vaddr_to_file_off(e, pc_begin, &f_off, &seg_end)) {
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
                }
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

        if (shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM)
            continue;
        if (shdr.sh_entsize == 0)
            continue;

        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data)
            continue;

        size_t num_syms = shdr.sh_size / shdr.sh_entsize;
        for (size_t i = 0; i < num_syms; i++) {
            GElf_Sym sym;
            if (gelf_getsym(data, (int)i, &sym) == NULL)
                continue;
            const char *sname = elf_strptr(e, shdr.sh_link, sym.st_name);
            if (sname && (strstr(sname, "__cxa_throw") != NULL ||
                          strstr(sname, "__gxx_personality_v0") != NULL ||
                          strstr(sname, "_Unwind_Resume") != NULL)) {
                has_cpp_eh = true;
            }
            if (found_bounds)
                continue;
            if (sym.st_value == 0 || sym.st_size == 0 || sym.st_shndx == SHN_UNDEF)
                continue;
            if (GELF_ST_TYPE(sym.st_info) != STT_FUNC)
                continue;

            Elf_Scn *target_scn = elf_getscn(e, sym.st_shndx);
            GElf_Shdr target_shdr;
            if (!target_scn || gelf_getshdr(target_scn, &target_shdr) == NULL)
                continue;
            if (target_shdr.sh_type != SHT_PROGBITS || (target_shdr.sh_flags & SHF_EXECINSTR) == 0)
                continue;
            uint64_t f_off = sym.st_value;
            if (sym.st_value >= target_shdr.sh_addr)
                f_off = sym.st_value - target_shdr.sh_addr + target_shdr.sh_offset;
            if (f_off == func_file_off) {
                found_bounds = true;
                func_size = sym.st_size;
                sec_end_off = target_shdr.sh_offset + target_shdr.sh_size;
            }
        }
    }

    *out_found_bounds = found_bounds;
    *out_func_size = func_size;
    *out_sec_end_off = sec_end_off;
    *out_has_cpp_eh = has_cpp_eh;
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

    /* Out-of-bounds B #imm26 tail-call */
    if ((insn & 0xfc000000U) == 0x14000000U) {
        int32_t imm26 = (int32_t)(insn << 6) >> 6;
        int64_t target_off = (int64_t)insn_off + ((int64_t)imm26 * 4LL);
        if (target_off < (int64_t)func_start || target_off >= (int64_t)func_end)
            return true;
    }

    /* Out-of-bounds B.cond #imm19 or CBZ/CBNZ #imm19 conditional tail-call */
    if ((insn & 0xff000010U) == 0x54000000U || (insn & 0x7e000000U) == 0x34000000U) {
        int32_t imm19 = (int32_t)((insn >> 5) & 0x7ffffU);
        if (imm19 & 0x40000)
            imm19 |= ~0x7ffff;
        int64_t target_off = (int64_t)insn_off + ((int64_t)imm19 * 4LL);
        if (target_off < (int64_t)func_start || target_off >= (int64_t)func_end)
            return true;
    }

    /* Out-of-bounds TBZ/TBNZ #imm14 conditional tail-call */
    if ((insn & 0x7e000000U) == 0x36000000U) {
        int32_t imm14 = (int32_t)((insn >> 5) & 0x3fffU);
        if (imm14 & 0x2000)
            imm14 |= ~0x3fff;
        int64_t target_off = (int64_t)insn_off + ((int64_t)imm14 * 4LL);
        if (target_off < (int64_t)func_start || target_off >= (int64_t)func_end)
            return true;
    }

    /* Indirect tail-call BR Xn (IP0/IP1 or epilogue-preceded only, excluding switch tables) */
    if ((insn & 0xfffffc1fU) == 0xd61f0000U) {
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
    }

    return false;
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
    uint64_t pos = 0;

    while (pos + 4 <= scan_len && *out_cnt < max_ret_offs) {
        size_t to_read = (size_t)((scan_len - pos > sizeof(buf)) ? sizeof(buf) : (scan_len - pos));
        to_read &= ~(size_t)3;
        if (to_read < 4)
            break;
        ssize_t nread = pread(fd, buf, to_read, (off_t)(func_file_off + pos));
        if (nread < 4)
            break;
        size_t aligned_n = ((size_t)nread) & ~(size_t)3;
        for (size_t b = 0; b + 4 <= aligned_n && *out_cnt < max_ret_offs; b += 4) {
            uint32_t insn = (uint32_t)buf[b] |
                            ((uint32_t)buf[b + 1] << 8) |
                            ((uint32_t)buf[b + 2] << 16) |
                            ((uint32_t)buf[b + 3] << 24);
            uint64_t insn_off = func_file_off + pos + b;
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

    elf_end(e);

    if (!is_arm64 || !found_bounds || func_size < 4 || func_file_off >= sec_end_off) {
        close(fd);
        return false;
    }

    uint64_t scan_len = func_size;
    if (func_file_off + scan_len > sec_end_off)
        scan_len = sec_end_off - func_file_off;
    if (scan_len > 262144ULL)
        scan_len = 262144ULL;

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

#endif /* KRAY_DAEMON_PREFLIGHT_H */
