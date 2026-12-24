/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * test_progs.c — Upstream-Style Native C BPF Test Runner
 * ==============================================================================
 * Authoritative References:
 *   - Linux Upstream Selftests: ref/local/upstream-kernel-bpf-docs/selftests/
 *   - Upstream BPF Skeleton Architecture: ref/oss/oss_libbpf_bootstrap/examples/c/
 *   - Target Platform: Rocky Linux 9.8 aarch64 (5.14.0-687.10.1.el9_8.0.1.aarch64)
 * ==============================================================================
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define KRAY_USER_DAEMON
#include "progs/kray_common.h"

#undef BPF_SKEL_SUPPORTS_MAP_AUTO_ATTACH
#include "progs/tracer_l2_xdp.skel.h"

#undef BPF_SKEL_SUPPORTS_MAP_AUTO_ATTACH
#include "progs/tracer_l3_ip.skel.h"

#undef BPF_SKEL_SUPPORTS_MAP_AUTO_ATTACH
#include "progs/tracer_l4_tcp.skel.h"

#undef BPF_SKEL_SUPPORTS_MAP_AUTO_ATTACH
#include "progs/tracer_l5_syscall.skel.h"

#undef BPF_SKEL_SUPPORTS_MAP_AUTO_ATTACH
#include "progs/tracer_l6_sched.skel.h"

#undef BPF_SKEL_SUPPORTS_MAP_AUTO_ATTACH
#include "progs/tracer_l7_uprobe.skel.h"

#undef BPF_SKEL_SUPPORTS_MAP_AUTO_ATTACH
#include "tracer_kernel.skel.h"

static int share_maps_from_base(struct bpf_object *base_obj, struct bpf_object *target_obj)
{
    struct bpf_map *m;
    bpf_object__for_each_map(m, target_obj) {
        const char *name = bpf_map__name(m);
        struct bpf_map *base_m = bpf_object__find_map_by_name(base_obj, name);
        if (base_m && bpf_map__fd(base_m) >= 0) {
            int err = bpf_map__reuse_fd(m, bpf_map__fd(base_m));
            if (err)
                return err;
        }
    }
    return 0;
}

static uint32_t get_map_kernel_id(struct bpf_object *obj, const char *map_name)
{
    struct bpf_map *m = bpf_object__find_map_by_name(obj, map_name);
    if (!m || bpf_map__fd(m) < 0)
        return 0;
    struct bpf_map_info info = {};
    uint32_t info_len = sizeof(info);
    if (bpf_obj_get_info_by_fd(bpf_map__fd(m), &info, &info_len) != 0)
        return 0;
    return info.id;
}

static int maps_share_id(struct bpf_object *a, struct bpf_object *b, const char *name)
{
    uint32_t ida = get_map_kernel_id(a, name);
    uint32_t idb = get_map_kernel_id(b, name);
    return (ida > 0 && ida == idb) ? 0 : -1;
}

static int verify_shared_map_ids(
    struct bpf_object *obj2,
    struct bpf_object *obj3,
    struct bpf_object *obj4,
    struct bpf_object *obj5,
    struct bpf_object *obj7)
{
    static const char *const kL2ToL7SharedMaps[] = {
        "__bpf_rb_events",
        "__bpf_rb_pkt_events",
        "__bpf_map_layer_hist_map",
        "__bpf_map_always_on_cfg_map",
        "__bpf_map_req_exemplar_map",
        "__bpf_map_tid_inflight_map",
        "__bpf_map_req_async_meta_map",
        "__bpf_map_user_stack_map",
    };
    if (maps_share_id(obj2, obj3, "__bpf_map_ingress_flow_map") != 0 ||
        maps_share_id(obj2, obj4, "__bpf_map_ingress_flow_map") != 0 ||
        maps_share_id(obj2, obj5, "__bpf_map_ingress_flow_map") != 0) {
        return -1;
    }
    for (size_t i = 0; i < sizeof(kL2ToL7SharedMaps) / sizeof(kL2ToL7SharedMaps[0]); i++) {
        if (maps_share_id(obj2, obj7, kL2ToL7SharedMaps[i]) != 0)
            return -1;
    }
    return 0;
}

static int load_shared_modular_skels(
    struct tracer_l2_xdp_bpf *s2,
    struct tracer_l3_ip_bpf *s3,
    struct tracer_l4_tcp_bpf *s4,
    struct tracer_l5_syscall_bpf *s5,
    struct tracer_l6_sched_bpf *s6,
    struct tracer_l7_uprobe_bpf *s7)
{
    if (share_maps_from_base(s2->obj, s3->obj) || tracer_l3_ip_bpf__load(s3))
        return -1;
    if (share_maps_from_base(s2->obj, s4->obj) || tracer_l4_tcp_bpf__load(s4))
        return -1;
    if (share_maps_from_base(s2->obj, s5->obj) || tracer_l5_syscall_bpf__load(s5))
        return -1;
    if (share_maps_from_base(s2->obj, s6->obj) || tracer_l6_sched_bpf__load(s6))
        return -1;
    if (share_maps_from_base(s2->obj, s7->obj) || tracer_l7_uprobe_bpf__load(s7))
        return -1;
    return 0;
}

static int verify_modular_map_sharing(void)
{
    int ret = -1;
    struct tracer_l2_xdp_bpf *s2 = tracer_l2_xdp_bpf__open_and_load();
    struct tracer_l3_ip_bpf *s3 = tracer_l3_ip_bpf__open();
    struct tracer_l4_tcp_bpf *s4 = tracer_l4_tcp_bpf__open();
    struct tracer_l5_syscall_bpf *s5 = tracer_l5_syscall_bpf__open();
    struct tracer_l6_sched_bpf *s6 = tracer_l6_sched_bpf__open();
    struct tracer_l7_uprobe_bpf *s7 = tracer_l7_uprobe_bpf__open();
    if (!s2 || !s3 || !s4 || !s5 || !s6 || !s7)
        goto cleanup;

    if (load_shared_modular_skels(s2, s3, s4, s5, s6, s7) != 0)
        goto cleanup;

    ret = verify_shared_map_ids(s2->obj, s3->obj, s4->obj, s5->obj, s7->obj);

cleanup:
    if (s7) tracer_l7_uprobe_bpf__destroy(s7);
    if (s6) tracer_l6_sched_bpf__destroy(s6);
    if (s5) tracer_l5_syscall_bpf__destroy(s5);
    if (s4) tracer_l4_tcp_bpf__destroy(s4);
    if (s3) tracer_l3_ip_bpf__destroy(s3);
    if (s2) tracer_l2_xdp_bpf__destroy(s2);
    return ret;
}

static int attach_and_verify_obj(struct bpf_object *obj, int min_expected)
{
    struct bpf_program *prog;
    struct bpf_link *links[64] = {};
    int attached_count = 0;

    bpf_object__for_each_program(prog, obj) {
        const char *sec = bpf_program__section_name(prog);
        if (strncmp(sec, "xdp", 3) == 0 || strncmp(sec, "uprobe", 6) == 0 || strncmp(sec, "uretprobe", 9) == 0)
            continue;

        struct bpf_link *link = bpf_program__attach(prog);
        long err_code = libbpf_get_error(link);
        if (!err_code && link) {
            if (attached_count < 64) {
                links[attached_count++] = link;
            } else {
                bpf_link__destroy(link);
            }
        }
    }

    for (int i = 0; i < attached_count; i++) {
        bpf_link__destroy(links[i]);
    }
    return (attached_count >= min_expected) ? 0 : -1;
}

static bool test_is_owned_xdp_prog(int ifindex, uint32_t flags)
{
    uint32_t prog_id = 0;
    if (bpf_xdp_query_id(ifindex, (int)flags, &prog_id) != 0 || prog_id == 0)
        return false;
    int prog_fd = bpf_prog_get_fd_by_id(prog_id);
    if (prog_fd < 0)
        return false;
    struct bpf_prog_info info;
    memset(&info, 0, sizeof(info));
    uint32_t info_len = sizeof(info);
    bool owned = false;
    if (bpf_obj_get_info_by_fd(prog_fd, &info, &info_len) == 0 &&
        strncmp(info.name, "xdp_ingress_fil", 15) == 0) {
        owned = true;
    }
    close(prog_fd);
    return owned;
}

static int run_xdp_test_frame(int xdp_fd, const unsigned char *frame, uint32_t frame_len, const char *label)
{
    LIBBPF_OPTS(bpf_test_run_opts, topts,
        .data_in = frame,
        .data_size_in = frame_len,
        .repeat = 1,
    );
    if (bpf_prog_test_run_opts(xdp_fd, &topts) != 0 || topts.retval != 2 /* XDP_PASS */) {
        fprintf(stderr, "[-] test_l2_xdp: bpf_prog_test_run_opts(%s) failed (retval=%u)\n", label, topts.retval);
        return -1;
    }
    return 0;
}

static int verify_xdp_six_wire_frames(struct tracer_l2_xdp_bpf *skel, int xdp_fd)
{
    /* Enable packet-capture flag so XDP live sample copy loop executes inside kernel */
    int cfg_fd = bpf_map__fd(skel->maps.__bpf_map_runtime_config_map);
    if (cfg_fd >= 0) {
        uint32_t zero = 0;
        struct {
            uint32_t target_pid;
            uint16_t target_port;
            uint8_t  capture_enabled;
            uint8_t  filter_flags;
            uint64_t config_epoch;
        } __attribute__((packed)) cfg = { 0, 0, 1, 0x01, 1 };
        (void)bpf_map_update_elem(cfg_fd, &zero, &cfg, BPF_ANY);
    }

    /* 1) Ethernet + IPv4 + TCP (port 8080, 10B payload) */
    unsigned char v4_tcp[64] = {0};
    v4_tcp[12] = 0x08; v4_tcp[13] = 0x00;
    v4_tcp[14] = 0x45; v4_tcp[16] = 0x00; v4_tcp[17] = 50;
    v4_tcp[22] = 64;   v4_tcp[23] = 6;
    v4_tcp[34] = 0x30; v4_tcp[35] = 0x39;
    v4_tcp[36] = 0x1f; v4_tcp[37] = 0x90;
    v4_tcp[46] = 0x50; v4_tcp[47] = 0x18;
    memcpy(v4_tcp + 54, "GET / HTTP", 10);
    if (run_xdp_test_frame(xdp_fd, v4_tcp, sizeof(v4_tcp), "ipv4_tcp") != 0)
        return -1;

    /* 2) Ethernet + IPv6 + TCP (port 8080, 10B payload) */
    unsigned char v6_tcp[84] = {0};
    v6_tcp[12] = 0x86; v6_tcp[13] = 0xDD;
    v6_tcp[14] = 0x60; v6_tcp[18] = 0x00; v6_tcp[19] = 30;
    v6_tcp[20] = 6;    v6_tcp[21] = 64;
    v6_tcp[37] = 1;    v6_tcp[53] = 1; /* ::1 -> ::1 */
    v6_tcp[54] = 0x30; v6_tcp[55] = 0x39;
    v6_tcp[56] = 0x1f; v6_tcp[57] = 0x90;
    v6_tcp[66] = 0x50; v6_tcp[67] = 0x18;
    memcpy(v6_tcp + 74, "GET / HTTP", 10);
    if (run_xdp_test_frame(xdp_fd, v6_tcp, sizeof(v6_tcp), "ipv6_tcp") != 0)
        return -1;

    /* 3) Ethernet + IPv4 + UDP (port 5353, 8B payload) */
    unsigned char v4_udp[50] = {0};
    v4_udp[12] = 0x08; v4_udp[13] = 0x00;
    v4_udp[14] = 0x45; v4_udp[16] = 0x00; v4_udp[17] = 36;
    v4_udp[22] = 64;   v4_udp[23] = 17;
    v4_udp[34] = 0x99; v4_udp[35] = 0x00;
    v4_udp[36] = 0x14; v4_udp[37] = 0xe9;
    v4_udp[38] = 0x00; v4_udp[39] = 16;
    if (run_xdp_test_frame(xdp_fd, v4_udp, sizeof(v4_udp), "ipv4_udp") != 0)
        return -1;

    /* 4) Ethernet + IEEE 802.1Q VLAN(100) + IPv4 + TCP */
    unsigned char vlan_tcp[68] = {0};
    vlan_tcp[12] = 0x81; vlan_tcp[13] = 0x00; /* 802.1Q */
    vlan_tcp[14] = 0x00; vlan_tcp[15] = 100;  /* VID 100 */
    vlan_tcp[16] = 0x08; vlan_tcp[17] = 0x00; /* IPv4 */
    memcpy(vlan_tcp + 18, v4_tcp + 14, 50);
    if (run_xdp_test_frame(xdp_fd, vlan_tcp, sizeof(vlan_tcp), "vlan100_ipv4_tcp") != 0)
        return -1;

    /* 5) Ethernet + ARP Request (42B) */
    unsigned char arp_frame[42] = {0};
    arp_frame[12] = 0x08; arp_frame[13] = 0x06;
    arp_frame[15] = 0x01; arp_frame[16] = 0x08;
    arp_frame[18] = 0x06; arp_frame[19] = 0x04;
    arp_frame[21] = 0x01;
    arp_frame[28] = 10; arp_frame[29] = 200; arp_frame[30] = 0; arp_frame[31] = 1;
    arp_frame[38] = 10; arp_frame[39] = 200; arp_frame[40] = 0; arp_frame[41] = 2;
    if (run_xdp_test_frame(xdp_fd, arp_frame, sizeof(arp_frame), "arp") != 0)
        return -1;

    /* 6) Fragmented IPv4 (MF flag set: frag_off=0x2000) cleanly passes XDP */
    unsigned char frag_v4[64] = {0};
    memcpy(frag_v4, v4_tcp, sizeof(frag_v4));
    frag_v4[20] = 0x20; frag_v4[21] = 0x00;
    return run_xdp_test_frame(xdp_fd, frag_v4, sizeof(frag_v4), "ipv4_fragment");
}

static int test_l2_xdp(void)
{
    struct tracer_l2_xdp_bpf *skel = tracer_l2_xdp_bpf__open();
    if (!skel) {
        fprintf(stderr, "[-] test_l2_xdp: open failed: %s\n", strerror(errno));
        return -1;
    }
    int err = tracer_l2_xdp_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[-] test_l2_xdp: verifier load failed: %d\n", err);
        tracer_l2_xdp_bpf__destroy(skel);
        return -1;
    }
    err = attach_and_verify_obj(skel->obj, 3);
    int lo_ifindex = (int)if_nametoindex("lo");
    if (lo_ifindex <= 0) {
        fprintf(stderr, "[-] test_l2_xdp: loopback interface 'lo' not found\n");
        tracer_l2_xdp_bpf__destroy(skel);
        return -1;
    }
    if (err == 0) {
        int xdp_fd = bpf_program__fd(skel->progs.xdp_ingress_filter);
        err = verify_xdp_six_wire_frames(skel, xdp_fd);
        if (err == 0) {
            if (test_is_owned_xdp_prog(lo_ifindex, XDP_FLAGS_SKB_MODE))
                (void)bpf_xdp_detach(lo_ifindex, XDP_FLAGS_SKB_MODE, NULL);
            if (bpf_xdp_attach(lo_ifindex, xdp_fd, XDP_FLAGS_SKB_MODE, NULL) == 0) {
                (void)bpf_xdp_detach(lo_ifindex, XDP_FLAGS_SKB_MODE, NULL);
            } else {
                fprintf(stderr, "[-] test_l2_xdp: XDP generic attach on lo failed\n");
                err = -1;
            }
        }
    }
    tracer_l2_xdp_bpf__destroy(skel);
    return err;
}

static int test_l3_ip(void)
{
    struct tracer_l3_ip_bpf *skel = tracer_l3_ip_bpf__open();
    if (!skel) {
        fprintf(stderr, "[-] test_l3_ip: open failed: %s\n", strerror(errno));
        return -1;
    }
    int err = tracer_l3_ip_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[-] test_l3_ip: verifier load failed: %d\n", err);
        tracer_l3_ip_bpf__destroy(skel);
        return -1;
    }
    err = attach_and_verify_obj(skel->obj, 4);
    if (err) {
        fprintf(stderr, "[-] test_l3_ip: attach failed\n");
        tracer_l3_ip_bpf__destroy(skel);
        return -1;
    }
    tracer_l3_ip_bpf__destroy(skel);
    return 0;
}

static int test_l4_tcp(void)
{
    struct tracer_l4_tcp_bpf *skel = tracer_l4_tcp_bpf__open();
    if (!skel) {
        fprintf(stderr, "[-] test_l4_tcp: open failed: %s\n", strerror(errno));
        return -1;
    }
    int err = tracer_l4_tcp_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[-] test_l4_tcp: verifier load failed: %d\n", err);
        tracer_l4_tcp_bpf__destroy(skel);
        return -1;
    }
    err = attach_and_verify_obj(skel->obj, 6);
    if (err) {
        fprintf(stderr, "[-] test_l4_tcp: attach failed\n");
        tracer_l4_tcp_bpf__destroy(skel);
        return -1;
    }
    tracer_l4_tcp_bpf__destroy(skel);
    return 0;
}

static int test_l5_syscall(void)
{
    struct tracer_l5_syscall_bpf *skel = tracer_l5_syscall_bpf__open();
    if (!skel) {
        fprintf(stderr, "[-] test_l5_syscall: open failed: %s\n", strerror(errno));
        return -1;
    }
    int err = tracer_l5_syscall_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[-] test_l5_syscall: verifier load failed: %d\n", err);
        tracer_l5_syscall_bpf__destroy(skel);
        return -1;
    }
    err = attach_and_verify_obj(skel->obj, 10);
    if (err) {
        fprintf(stderr, "[-] test_l5_syscall: attach failed\n");
        tracer_l5_syscall_bpf__destroy(skel);
        return -1;
    }
    tracer_l5_syscall_bpf__destroy(skel);
    return 0;
}

static int test_l6_sched(void)
{
    struct tracer_l6_sched_bpf *skel = tracer_l6_sched_bpf__open();
    if (!skel) {
        fprintf(stderr, "[-] test_l6_sched: open failed: %s\n", strerror(errno));
        return -1;
    }
    int err = tracer_l6_sched_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[-] test_l6_sched: verifier load failed: %d\n", err);
        tracer_l6_sched_bpf__destroy(skel);
        return -1;
    }
    err = attach_and_verify_obj(skel->obj, 5);
    if (err) {
        fprintf(stderr, "[-] test_l6_sched: attach failed\n");
        tracer_l6_sched_bpf__destroy(skel);
        return -1;
    }
    tracer_l6_sched_bpf__destroy(skel);
    return 0;
}

static int test_l7_uprobe(void)
{
    struct tracer_l7_uprobe_bpf *skel = tracer_l7_uprobe_bpf__open();
    if (!skel) {
        fprintf(stderr, "[-] test_l7_uprobe: open failed: %s\n", strerror(errno));
        return -1;
    }
    int err = tracer_l7_uprobe_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[-] test_l7_uprobe: verifier load failed: %d\n", err);
        tracer_l7_uprobe_bpf__destroy(skel);
        return -1;
    }
    struct bpf_link *entry_link = bpf_program__attach_uprobe(
        skel->progs.trace_uprobe_entry, false, getpid(), "/proc/self/exe", 0);
    if (!entry_link || libbpf_get_error(entry_link) != 0) {
        fprintf(stderr, "[-] test_l7_uprobe: trace_uprobe_entry attach failed\n");
        tracer_l7_uprobe_bpf__destroy(skel);
        return -1;
    }
    struct bpf_link *ret_insn_link = bpf_program__attach_uprobe(
        skel->progs.trace_uprobe_ret_insn, false, getpid(), "/proc/self/exe", 0);
    if (!ret_insn_link || libbpf_get_error(ret_insn_link) != 0) {
        fprintf(stderr, "[-] test_l7_uprobe: trace_uprobe_ret_insn attach failed\n");
        bpf_link__destroy(entry_link);
        tracer_l7_uprobe_bpf__destroy(skel);
        return -1;
    }
    struct bpf_link *ret_link = bpf_program__attach_uprobe(
        skel->progs.trace_uprobe_return, true, getpid(), "/proc/self/exe", 0);
    if (!ret_link || libbpf_get_error(ret_link) != 0) {
        fprintf(stderr, "[-] test_l7_uprobe: trace_uprobe_return attach failed\n");
        bpf_link__destroy(ret_insn_link);
        bpf_link__destroy(entry_link);
        tracer_l7_uprobe_bpf__destroy(skel);
        return -1;
    }
    bpf_link__destroy(ret_link);
    bpf_link__destroy(ret_insn_link);
    bpf_link__destroy(entry_link);
    tracer_l7_uprobe_bpf__destroy(skel);
    return 0;
}

static void attach_and_detach_unified_programs(
    struct bpf_object *obj, int *out_attached, int *out_skipped)
{
    struct bpf_program *prog;
    struct bpf_link *links[64] = {};
    int attached_count = 0;
    int skipped_count = 0;

    bpf_object__for_each_program(prog, obj) {
        const char *sec = bpf_program__section_name(prog);
        if (strncmp(sec, "xdp", 3) == 0 || strncmp(sec, "uprobe", 6) == 0 || strncmp(sec, "uretprobe", 9) == 0) {
            skipped_count++;
            continue;
        }
        struct bpf_link *link = bpf_program__attach(prog);
        if (libbpf_get_error(link) || !link) {
            skipped_count++;
        } else if (attached_count < 64) {
            links[attached_count++] = link;
        } else {
            bpf_link__destroy(link);
            skipped_count++;
        }
    }

    for (int i = 0; i < attached_count && i < 64; i++) {
        if (links[i])
            bpf_link__destroy(links[i]);
    }
    *out_attached = attached_count;
    *out_skipped = skipped_count;
}

static int verify_phase1_async_and_stack_maps(struct tracer_kernel_bpf *skel)
{
    int inf_fd   = bpf_map__fd(skel->maps.__bpf_map_tid_inflight_map);
    int ameta_fd = bpf_map__fd(skel->maps.__bpf_map_req_async_meta_map);
    int stack_fd = bpf_map__fd(skel->maps.__bpf_map_user_stack_map);
    int pkt_rb   = bpf_map__fd(skel->maps.__bpf_rb_pkt_events);
    if (inf_fd < 0 || ameta_fd < 0 || stack_fd < 0 || pkt_rb < 0)
        return 0;
    struct bpf_map_info stack_info = {};
    uint32_t stack_info_len = sizeof(stack_info);
    if (bpf_obj_get_info_by_fd(stack_fd, &stack_info, &stack_info_len) != 0 ||
        stack_info.type != BPF_MAP_TYPE_STACK_TRACE) {
        return 0;
    }
    struct bpf_map_info pkt_rb_info = {};
    uint32_t pkt_rb_info_len = sizeof(pkt_rb_info);
    if (bpf_obj_get_info_by_fd(pkt_rb, &pkt_rb_info, &pkt_rb_info_len) != 0)
        return 0;
    return (pkt_rb_info.type == BPF_MAP_TYPE_RINGBUF) ? 1 : 0;
}

static int verify_always_on_maps_abi(struct tracer_kernel_bpf *skel)
{
    int ao_cfg_fd  = bpf_map__fd(skel->maps.__bpf_map_always_on_cfg_map);
    int ao_stat_fd = bpf_map__fd(skel->maps.__bpf_map_always_on_stats_map);
    int hist_fd    = bpf_map__fd(skel->maps.__bpf_map_layer_hist_map);
    int ex_fd      = bpf_map__fd(skel->maps.__bpf_map_req_exemplar_map);
    int ncpus      = libbpf_num_possible_cpus();
    if (ao_cfg_fd < 0 || ao_stat_fd < 0 || hist_fd < 0 || ex_fd < 0 || ncpus <= 0)
        return 0;
    if (!verify_phase1_async_and_stack_maps(skel))
        return 0;

    uint32_t zero = 0;
    struct kray_always_on_cfg_t ao_cfg = {
        .min_latency_ns = 10000000ULL,
        .enabled = 1U,
        .exemplar_flags_mask = KRAY_EXEMPLAR_FLAGS_DEFAULT,
    };
    struct kray_always_on_cfg_t ao_readback = {0};
    int maps_ok = (bpf_map_update_elem(ao_cfg_fd, &zero, &ao_cfg, BPF_ANY) == 0 &&
                   bpf_map_lookup_elem(ao_cfg_fd, &zero, &ao_readback) == 0 &&
                   ao_readback.enabled == 1U &&
                   ao_readback.min_latency_ns == 10000000ULL &&
                   ao_readback.exemplar_flags_mask == KRAY_EXEMPLAR_FLAGS_DEFAULT);
    ao_cfg.enabled = 0U;
    (void)bpf_map_update_elem(ao_cfg_fd, &zero, &ao_cfg, BPF_ANY);
    if (!maps_ok)
        return 0;

    struct kray_layer_hist_t *percpu_buf = calloc((size_t)ncpus, sizeof(*percpu_buf));
    if (!percpu_buf)
        return 0;
    for (uint32_t l = 0; l < KRAY_HIST_LAYERS; l++) {
        if (bpf_map_lookup_elem(hist_fd, &l, percpu_buf) != 0) {
            maps_ok = 0;
            break;
        }
    }
    free(percpu_buf);
    return maps_ok;
}

static int test_unified_composite(void)
{
    struct tracer_kernel_bpf *skel = tracer_kernel_bpf__open();
    if (!skel) {
        fprintf(stderr, "[-] test_unified: open failed: %s\n", strerror(errno));
        return -1;
    }
    int err = tracer_kernel_bpf__load(skel);
    if (err) {
        fprintf(stderr, "[-] test_unified: verifier load failed: %d (%s)\n", err, strerror(-err));
        tracer_kernel_bpf__destroy(skel);
        return -1;
    }

    int attached_count = 0;
    int skipped_count = 0;
    attach_and_detach_unified_programs(skel->obj, &attached_count, &skipped_count);

    int maps_ok = verify_always_on_maps_abi(skel);
    printf("    [Attached: %d hooks, Deferred: %d dynamic hooks]\n", attached_count, skipped_count);
    tracer_kernel_bpf__destroy(skel);
    if (!maps_ok) {
        fprintf(stderr, "[-] Always-On histogram/exemplar BPF map verification failed\n");
        return -1;
    }
    if (verify_modular_map_sharing() != 0) {
        fprintf(stderr, "[-] verify_modular_map_sharing failed\n");
        return -1;
    }
    return (attached_count >= 35) ? 0 : -1;
}

int main(int argc, char **argv)
{
    printf("================================================================================\n");
    printf("[test_progs] Linux Upstream Selftest Harness for eBPF-WireToCode-Tracer\n");
    printf("================================================================================\n");

    libbpf_set_print(NULL);

    const char *filter = (argc > 1) ? argv[1] : NULL;
    int total = 0;
    int passed = 0;

#define RUN_TEST(num, name, desc, fn) do { \
    if (!filter || strcmp(filter, "all") == 0 || strstr(#name, filter) || (filter[0] == '0' + num && filter[1] == '\0')) { \
        total++; \
        printf("#%d/7 %s: ", num, #name); \
        if (fn() == 0) { printf("OK ([PASS] %s)\n", desc); passed++; } else { printf("FAILED ([FAIL] %s)\n", desc); } \
    } \
} while (0)

    RUN_TEST(1, l2_xdp, "L2 NIC", test_l2_xdp);
    RUN_TEST(2, l3_ip, "L3 IP", test_l3_ip);
    RUN_TEST(3, l4_tcp, "L4 TCP", test_l4_tcp);
    RUN_TEST(4, l5_syscall, "L5 Syscall", test_l5_syscall);
    RUN_TEST(5, l6_sched, "L6 Sched", test_l6_sched);
    RUN_TEST(6, l7_uprobe, "L7 Uprobe", test_l7_uprobe);
    RUN_TEST(7, unified_composite, "Unified Composite", test_unified_composite);

#undef RUN_TEST

    printf("================================================================================\n");
    printf("[test_progs] Summary: %d/%d PASSED, %d/%d FAILED (%s)\n",
           passed, total, total - passed, total,
           (passed == total && total > 0) ? "100% VERIFIED" : "FAILED");
    if (passed == total && total > 0) {
        printf("[test_progs] ALL KERNEL BPF SELFTESTS PASSED\n");
    }
    printf("================================================================================\n");

    return (passed == total && total > 0) ? 0 : 1;
}
