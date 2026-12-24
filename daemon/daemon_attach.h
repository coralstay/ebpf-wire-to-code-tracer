/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_attach.h — BPF Program Autoload, Kernel/XDP Attach & Teardown
 * ==============================================================================
 * Modern C17 module (forward-declared top-down layout):
 *   Owns struct kray_daemon_state, autoload pruning, BPF map initial
 *   configuration, kernel/XDP attachment, and deterministic teardown.
 *   User-space uprobe resolution and attachment live in daemon_uprobe.h.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_ATTACH_H
#define KRAY_DAEMON_ATTACH_H

#include "daemon_types.h"
#include "daemon_preflight.h"
#include "daemon_sweeper.h"
#include "daemon_uprobe.h"

enum { KRAY_MAX_PROG_LINKS = 64U };

struct kray_daemon_state {
    struct tracer_kernel_bpf *skel;
    struct bpf_link *prog_links[KRAY_MAX_PROG_LINKS];
    int prog_link_cnt;
    struct kray_kretprobe_registry kret_reg;
    struct bpf_link *xdp_link;
    int xdp_generic_ifindex;
    struct kray_uprobe_links uprobes;
    char pinned_cfg_path[256];
    bool cfg_map_pinned;
    char pinned_ao_cfg_path[256];
    bool ao_cfg_map_pinned;
    struct ring_buffer *rb;
};

/* Forward declarations (top-down stepdown order) */
static bool should_disable_prog_for_layer_filter(const char *sec, int *skipped_sched);

static void apply_bpf_autoload_filters(
    struct tracer_kernel_bpf *skel, size_t uprobe_offset_cnt, int *out_skipped_sched)
{
    struct bpf_program *prog = NULL;
    int skipped_sched = 0;
    const bool need_uprobes = (config.binary_path != NULL && uprobe_offset_cnt > 0);

    bpf_object__for_each_program(prog, skel->obj) {
        const char *sec = bpf_program__section_name(prog);
        if (!sec)
            continue;
        if (strncmp(sec, "xdp", 3) == 0) {
            if (!config.iface)
                bpf_program__set_autoload(prog, false);
            continue;
        }
        if (strncmp(sec, "uprobe", 6) == 0 || strncmp(sec, "uretprobe", 9) == 0) {
            if (!need_uprobes)
                bpf_program__set_autoload(prog, false);
            continue;
        }
        if (strcmp(sec, "tp/syscalls/sys_exit_write") == 0 ||
            should_disable_prog_for_layer_filter(sec, &skipped_sched)) {
            bpf_program__set_autoload(prog, false);
        }
    }

    if (out_skipped_sched)
        *out_skipped_sched = skipped_sched;
}

static int write_initial_bpf_configs(struct tracer_kernel_bpf *skel)
{
    const int cfg_fd = bpf_map__fd(skel->maps.__bpf_map_runtime_config_map);
    if (cfg_fd < 0) {
        fprintf(stderr, "[-] Failed to obtain runtime_config_map fd\n");
        return EX_SOFTWARE;
    }
    uint32_t zero = 0;
    const uint8_t filter_flags =
        (uint8_t)((config.capture_packets ? KRAY_FILTER_CAPTURE_PACKETS : 0U) |
                  (config.capture_stack ? KRAY_FILTER_CAPTURE_STACK : 0U));
    const struct kray_runtime_cfg_t cfg = {
        .target_pid = config.target_pid,
        .target_port = config.target_port,
        .capture_enabled = 1,
        .filter_flags = filter_flags,
        .config_epoch = 1,
    };
    const int cfg_err = bpf_map_update_elem(cfg_fd, &zero, &cfg, BPF_ANY);
    if (cfg_err != 0) {
        const int err_no = (cfg_err < 0 && cfg_err != -1) ? -cfg_err : errno;
        fprintf(stderr, "[-] Failed to update runtime_config_map: %d (%s)\n",
                cfg_err, strerror(err_no));
        return EX_SOFTWARE;
    }

    const int ao_cfg_fd = bpf_map__fd(skel->maps.__bpf_map_always_on_cfg_map);
    if (ao_cfg_fd < 0) {
        fprintf(stderr, "[-] Failed to obtain always_on_cfg_map fd\n");
        return EX_SOFTWARE;
    }
    const struct kray_always_on_cfg_t ao_cfg = {
        .min_latency_ns = (config.always_on || config.min_latency_set) ? config.min_latency_ns : 0ULL,
        .enabled = config.always_on ? 1U : 0U,
        .exemplar_flags_mask = KRAY_EXEMPLAR_FLAGS_DEFAULT,
    };
    const int ao_err = bpf_map_update_elem(ao_cfg_fd, &zero, &ao_cfg, BPF_ANY);
    if (ao_err != 0) {
        const int err_no = (ao_err < 0 && ao_err != -1) ? -ao_err : errno;
        fprintf(stderr, "[-] Failed to update always_on_cfg_map: %d (%s)\n",
                ao_err, strerror(err_no));
        return EX_SOFTWARE;
    }
    return EX_OK;
}

static void attach_kernel_programs(struct kray_daemon_state *st, int *out_attached)
{
    int attached = 0;
    kray_init_kretprobe_registry(&st->kret_reg);
    const uint32_t kret_maxactive = s_cgroup_low_headroom
                                        ? KRAY_KRETPROBE_MAXACTIVE_LOWMEM
                                        : KRAY_KRETPROBE_MAXACTIVE_DEFAULT;
    struct bpf_program *prog = NULL;
    bpf_object__for_each_program(prog, st->skel->obj) {
        if (!bpf_program__autoload(prog))
            continue;
        const char *sec = bpf_program__section_name(prog);
        if (!sec || strncmp(sec, "xdp", 3) == 0 ||
            strncmp(sec, "uprobe", 6) == 0 || strncmp(sec, "uretprobe", 9) == 0) {
            continue;
        }
        struct bpf_link *link = kray_attach_kernel_program(prog, sec, &st->kret_reg, kret_maxactive);
        if (libbpf_get_error(link) == 0) {
            if (st->prog_link_cnt < (int)KRAY_MAX_PROG_LINKS)
                st->prog_links[st->prog_link_cnt++] = link;
            else
                bpf_link__destroy(link);
            attached++;
            if (config.verbose && !config.json_output) {
                fprintf(stderr, "[verbose] Attached BPF program '%s' (section '%s')\n",
                        bpf_program__name(prog), sec);
            }
        }
    }
    if (out_attached)
        *out_attached = attached;
}

static void attach_optional_xdp(struct kray_daemon_state *st)
{
    if (!config.iface)
        return;

    const int ifindex = (int)if_nametoindex(config.iface);
    if (ifindex == 0) {
        fprintf(stderr, "[!] WARNING: Interface '%s' not found; continuing without XDP link attachment.\n",
                config.iface);
        return;
    }
    if (ifindex < 0)
        return;

    flush_orphan_xdp(ifindex);

    st->xdp_link = bpf_program__attach_xdp(st->skel->progs.xdp_ingress_filter, ifindex);
    const long xdp_err = libbpf_get_error(st->xdp_link);
    if (xdp_err == 0) {
        if (!config.json_output) {
            fprintf(stderr, "[+] Attached XDP ingress filter (Native Driver Mode) to interface '%s' (ifindex %d)\n",
                    config.iface, ifindex);
        }
        return;
    }

    st->xdp_link = NULL;
    if (!config.json_output) {
        fprintf(stderr, "================================================================================\n");
        fprintf(stderr, " [!] ADVISORY: Native XDP driver attachment failed on interface '%s' (err: %ld: %s).\n",
                config.iface, xdp_err, strerror(-(int)xdp_err));
        fprintf(stderr, "     Notice: Common on VirtIO-Net, AWS ENA, and cloud NICs on ARM64.\n");
        fprintf(stderr, "     Gracefully falling back to Generic SKB mode (XDP_FLAGS_SKB_MODE)...\n");
        fprintf(stderr, "================================================================================\n");
    }
    const int prog_fd = bpf_program__fd(st->skel->progs.xdp_ingress_filter);
    const int ret = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, NULL);
    if (ret == 0) {
        st->xdp_generic_ifindex = ifindex;
        if (!config.json_output) {
            fprintf(stderr, "[+] Attached XDP ingress filter (Generic SKB Mode) to interface '%s' (ifindex %d)\n",
                    config.iface, ifindex);
        }
    } else {
        fprintf(stderr, "[-] Failed to attach XDP in generic SKB mode: %s (ret: %d)\n",
                strerror(-ret), ret);
    }
}

static int attach_optional_uprobes(
    struct kray_daemon_state *st, const uint64_t *offsets, size_t offset_cnt)
{
    return attach_uprobe_set(st->skel, &st->uprobes, offsets, offset_cnt);
}

static void cleanup_daemon_state(struct kray_daemon_state *st)
{
    if (st->xdp_link)
        bpf_link__destroy(st->xdp_link);
    else if (st->xdp_generic_ifindex > 0)
        bpf_xdp_detach(st->xdp_generic_ifindex, XDP_FLAGS_SKB_MODE, NULL);

    cleanup_uprobe_links(&st->uprobes);
    for (int idx = 0; idx < st->prog_link_cnt; idx++) {
        if (st->prog_links[idx])
            bpf_link__destroy(st->prog_links[idx]);
    }
    kray_cleanup_kretprobe_registry(&st->kret_reg);

    if (st->skel) {
        if (st->cfg_map_pinned) {
            (void)bpf_map__unpin(st->skel->maps.__bpf_map_runtime_config_map, st->pinned_cfg_path);
            unlink(st->pinned_cfg_path);
        }
        if (st->ao_cfg_map_pinned) {
            (void)bpf_map__unpin(st->skel->maps.__bpf_map_always_on_cfg_map, st->pinned_ao_cfg_path);
            unlink(st->pinned_ao_cfg_path);
        }
        if (st->rb)
            ring_buffer__free(st->rb);
        tracer_kernel_bpf__destroy(st->skel);
    } else if (st->rb) {
        ring_buffer__free(st->rb);
    }
}

static bool should_disable_prog_for_layer_filter(const char *sec, int *skipped_sched)
{
    if (config.filter_layer > 0 && config.filter_layer != 6) {
        if (config.filter_layer == 7 && strcmp(sec, "tp/sched/sched_switch") == 0)
            return false;
        if (strstr(sec, "sched/") != NULL || strstr(sec, "futex") != NULL) {
            (*skipped_sched)++;
            return true;
        }
    }
    if (config.filter_layer >= 2 && config.filter_layer <= 4) {
        return (strstr(sec, "block/") != NULL ||
                strstr(sec, "handle_mm_fault") != NULL ||
                strstr(sec, "epoll") != NULL);
    }
    return false;
}

#endif /* KRAY_DAEMON_ATTACH_H */
