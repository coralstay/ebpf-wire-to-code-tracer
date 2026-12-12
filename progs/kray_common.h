/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_common.h — Common Header & BPF Map Declarations for Micro-BPF Modules
 * ==============================================================================
 * Architectural Reference & Upstream Kernel Alignments:
 *
 * 1. Linux Upstream Selftests BPF Architecture:
 *    - Structure & Macro Conventions: [selftests/bpf/progs](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/upstream-kernel-bpf-docs/selftests/)
 *    - Modern CO-RE Helpers: [bpf_core_read.h](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/libbpf-bootstrap/examples/c/)
 *
 * 2. Target Linux Kernel Sources & Data Structures:
 *    - Rocky Linux 9.8 aarch64 (5.14.0-687.10.1.el9_8.0.1.aarch64)
 *    - SKB Definitions & Ingress Paths: [rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/net/core/dev.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/)
 *    - TCP State Engine & Retransmit: [rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/net/ipv4/tcp.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/)
 *    - Scheduler Core & Runqueue: [rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/kernel/sched/core.c](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/references/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/)
 *
 * 3. Network & Transport Layer RFC / IEEE Standards:
 *    - IEEE 802.3 (Ethernet) & IEEE 802.1Q / 802.1ad (VLAN QinQ Tagging)
 *    - RFC 791 (IPv4), RFC 8200 (IPv6), RFC 826 (ARP), RFC 792 (ICMP)
 *    - RFC 793 (TCP State Machine), RFC 768 (UDP)
 *
 * 4. Production Postmortem & ARM64 Architecture Invariants:
 *    - Reference Specification: [ebpf-production-postmortems-and-arm64-limits.md](file:///Users/flynn_macpro/githubs/dev-tools/ebpf-wire-to-code-tracer/README.md)
 *    - 64-Byte Packed Alignment: Zero compiler padding, 1:1 C/Python ctypes ABI stability
 *    - 64-Slot Lock-Free FIFO Ring (HANDOFF_RING_SIZE = 64): Cross-thread context handoff without kernel mutex locks
 *    - 16-Slot Shadow Stack: Resolves Uretprobe trampoline IP corruption & 512B BPF stack overflow
 * ==============================================================================
 */
#ifndef PROGS_KRAY_COMMON_H
#define PROGS_KRAY_COMMON_H

#if !defined(__TARGET_ARCH_arm64) && !defined(__TARGET_ARCH_x86) && \
    !defined(__TARGET_ARCH_riscv) && !defined(__TARGET_ARCH_s390) && \
    !defined(__TARGET_ARCH_powerpc)
#if defined(__x86_64__)
#define __TARGET_ARCH_x86
#else
#define __TARGET_ARCH_arm64
#endif
#endif

#ifdef KRAY_BPF_CORE
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#endif
#include "vmlinux.h"
#ifdef __clang__
#pragma clang diagnostic pop
#endif
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "../kray_bpf_core_compat.h"
#elif defined(KRAY_USER_SIM)
#include "../mock_bpf_runtime.h"
#ifndef SEC
#define SEC(name)
#endif
#elif defined(KRAY_USER_DAEMON)
#include <stdint.h>
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#else
#include <uapi/linux/ptrace.h>
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/ipv6.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/udp.h>
#include <uapi/linux/icmp.h>
#include <uapi/linux/if_arp.h>
#include <uapi/linux/futex.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/sched.h>
#include <net/sock.h>
#include <net/af_unix.h>
#include <bcc/proto.h>
#ifndef SEC
#define SEC(name)
#endif
#endif

#ifndef __TARGET_PID__
#define __TARGET_PID__ 0
#endif

#ifndef __TARGET_PORT__
#define __TARGET_PORT__ 8080
#endif

#define MAX_CALL_DEPTH 16
#define HANDOFF_RING_SIZE 64
#define HANDOFF_RING_MASK (HANDOFF_RING_SIZE - 1)
#define ETH_P_IP_HOST   0x0800
#define ETH_P_IPV6_HOST 0x86DD
#define ETH_P_ARP_HOST  0x0806

#define KRAY_AF_UNIX   1
#define KRAY_AF_INET   2
#define KRAY_AF_INET6  10

#ifndef AF_UNIX
#define AF_UNIX KRAY_AF_UNIX
#endif
#ifndef AF_INET
#define AF_INET KRAY_AF_INET
#endif
#ifndef AF_INET6
#define AF_INET6 KRAY_AF_INET6
#endif

#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP 1
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

#define PROTO_ARP_TAG  0xFE
#define PROTO_UNIX_TAG 0xFF

enum kray_layer_e {
    LAYER_INGRESS_NIC = 1,
    LAYER_KERNEL_NET  = 2,
    LAYER_USER_ENTRY  = 3,
    LAYER_USER_FUNC   = 4,
    LAYER_USER_EXIT   = 5,
    LAYER_EGRESS_NIC  = 6
};

enum kray_osi_layer_e {
    OSI_L2_DATALINK    = 2,  // NIC DMA / XDP / netif_receive_skb / Qdisc / net_dev_xmit
    OSI_L3_IP          = 3,  // IPv4 & IPv6 Routing & Netfilter (ip_rcv / ip_output / ipv6_rcv / ip6_output)
    OSI_L4_TCP         = 4,  // L4 Transport (tcp_v4_rcv / tcp_v6_rcv / udp_rcv / __tcp_transmit_skb / kfree_skb)
    OSI_L4_SOCKET      = 5,  // Socket Buffer Queue (sk_rcvbuf tcp_recvmsg / sk_sndbuf tcp_sendmsg)
    OSI_L5_SYSCALL_MEM = 6,  // Syscall / skb_copy_datagram_iovec / handle_mm_fault / block_rq_complete
    OSI_L7_APP         = 7,  // Compute Unit (ALU) On-CPU User Function & Stripped .so Execution
    OSI_L6_PRE_COMPUTE = 8   // Pre-Compute Gate: Futex Lock + CPU Runqueue (sched_wakeup->sched_switch) + Core Dispatch
};

enum kray_flags_e {
    FLAG_NONE            = 0x00,
    FLAG_THREAD_HANDOFF  = 0x01,  // Cross-thread wakeup/fork handoff
    FLAG_STRIPPED_SYMBOL = 0x02,  // Stripped binary/library offset
    FLAG_TCP_RETRANSMIT  = 0x04,  // TCP retransmission detected (tcp_retransmit_skb)
    FLAG_SKB_DROP        = 0x08,  // Kernel skb drop detected (kfree_skb, reason > 2)
    FLAG_TCP_SYN         = 0x10,
    FLAG_TCP_ACK         = 0x20,
    FLAG_TCP_PSH         = 0x40,
    FLAG_TCP_FIN         = 0x80
};

#ifndef FLAG_TCP_RST
#define FLAG_TCP_RST 0x02
#endif

/* 16-Byte Hot-Reloadable Runtime Configuration Struct (Zero Recompile) */
struct __attribute__((packed)) kray_runtime_cfg_t {
    u32 target_pid;       // [Bytes 0..3]   Dynamic target TGID (falls back to __TARGET_PID__ if 0)
    u16 target_port;      // [Bytes 4..5]   Dynamic target port in host byte order (0 = All ports 0..65535)
    u8  capture_enabled;  // [Byte  6]      1: Active, 0: Paused
    u8  filter_flags;     // [Byte  7]      [Bits 0..3]: Proto mask; [Bits 4..7]: Layer mask
    u64 config_epoch;     // [Bytes 8..15]  Monotonic version counter incremented on REST/MCP update
};

/* 64-Byte Shared Telemetry Event Struct (C <-> Python ctypes 1:1 ABI) */
struct __attribute__((packed)) kray_event_t {
    u64 req_id;        // [Bytes 0..7]   Unique 64-bit correlated request ID
    u64 ip;            // [Bytes 8..15]  Instruction Pointer (or encoded pkt_len/cpu_id/hook metadata)
    u64 timestamp;     // [Bytes 16..23] bpf_ktime_get_ns() monotonic nanoseconds
    u64 duration_ns;   // [Bytes 24..31] Stage delta, runqueue latency, block I/O wait, or function duration in ns
    u32 pid;           // [Bytes 32..35] Process ID (TGID)
    u32 tid;           // [Bytes 36..39] Thread ID (PID)
    u32 parent_tid;    // [Bytes 40..43] Dispatcher/Waker TID if handed off across threads (0 otherwise)
    u32 src_ip;        // [Bytes 44..47] IPv4 Source Address (network byte order) or folded hash
    u32 dst_ip;        // [Bytes 48..51] IPv4 Destination Address (network byte order) or folded hash
    u16 src_port;      // [Bytes 52..53] Source Port (host byte order)
    u16 dst_port;      // [Bytes 54..55] Destination Port (host byte order)
    u8  layer_type;    // [Byte  56]     1..6 (enum kray_layer_e)
    u8  is_return;     // [Byte  57]     0: Entry / Point Event, 1: Function Return (uretprobe)
    u8  call_depth;    // [Byte  58]     Call depth (0..15) ONLY when layer_type==LAYER_USER_FUNC; OSI layer otherwise
    u8  flags;         // [Byte  59]     Bitmask (enum kray_flags_e)
    u32 drop_count;    // [Bytes 60..63] Cumulative ring-buffer drop counter snapshot
};

struct flow_key_t {
    u32 saddr;         // IPv4 addr / folded IPv6 hash / AF_UNIX local sk low32
    u32 daddr;         // IPv4 addr / folded IPv6 hash / AF_UNIX peer sk low32
    u16 sport;         // Source port (host order) or ICMP (type<<8)|code
    u16 dport;         // Dest port (host order) or ICMP echo_id / 0 for AF_UNIX
    u8  proto;         // IPPROTO_TCP(6), IPPROTO_UDP(17), IPPROTO_ICMP(1), 0xFE(ARP), 0xFF(AF_UNIX)
    u8  family;        // AF_INET(2), AF_INET6(10), AF_UNIX(1)
    u16 pad;           // Explicit zero-padding for 16-byte verifier alignment (sizeof == 16)
};

struct flow_state_t {
    u64 req_id;
    u64 xdp_ts;        // L2 Ingress timestamp (xdp_ingress_filter / netif_receive_skb)
    u64 ip_rcv_ts;     // L3 Ingress timestamp (kprobe:ip_rcv / kprobe:ipv6_rcv)
    u64 tcp_rcv_ts;    // L4 Ingress timestamp (kprobe:tcp_v4_rcv / tcp_v6_rcv / udp_rcv)
    u64 sendmsg_ts;    // L4.5 Socket Egress timestamp (kprobe:tcp_sendmsg / udp_sendmsg)
    u64 tcp_tx_ts;     // L4 TCP Egress timestamp (kprobe:__tcp_transmit_skb)
    u64 ip_out_ts;     // L3 IP Egress timestamp (kprobe:ip_output / ip6_output)
    u64 qdisc_enq_ts;  // L2 Qdisc Enqueue timestamp (tracepoint:net:net_dev_queue)
    u32 pid;
    u32 tid;
    u16 pkt_len;
    u8  tcp_flags;
    u8  retransmits;
    u8  rx_cpu_id;
    u8  consumed;      // 1 once tcp_recvmsg consumes this req_id (prevents 0-byte ACK overwrite)
    u8  flow_proto;    // Transport protocol (IPPROTO_TCP=6, IPPROTO_UDP=17, ...)
    u8  flow_family;   // Address family (AF_INET=2, AF_INET6=10, AF_UNIX=1)
};

struct kray_ipv6_addr_t {
    u32 addr[4];
};

struct kray_flow_meta_t {
    u8  family;        // AF_INET=2, AF_INET6=10, AF_UNIX=1, 0=L2/ARP
    u8  proto;         // IPPROTO_TCP=6, IPPROTO_UDP=17, IPPROTO_ICMP=1, IPPROTO_ICMPV6=58
    u16 pad;
};

struct kray_flow_tuple_t {
    u32 src_ip;
    u32 dst_ip;
    u16 src_port;
    u16 dst_port;
    u32 pad;
};

struct tid_ctx_t {
    u64 req_id;
    u64 last_stage_ts;
    u64 send_enter_ts;      // L4.5 Socket Egress: dedicated kprobe:tcp_sendmsg entry timestamp (immune to net_dev_xmit overwrite)
    u64 futex_enter_ts;     // L6 Pre-Compute: sys_enter_futex lock wait start timestamp
    u64 wakeup_ts;          // L6 Pre-Compute: sched:sched_wakeup timestamp (for runqlat = t_switch - t_wakeup)
    u64 off_cpu_enter_ts;   // L6/L7 Off-CPU: sched_switch (prev_pid == tid) timestamp
    u64 acc_off_cpu_ns;     // Cumulative Off-CPU sleep/preemption/I/O wait ns for this thread
    u64 acc_block_io_ns;    // Cumulative Block I/O wait ns (block_rq_issue -> block_rq_complete)
    u64 copy_enter_ts;      // L5 MM/SKB: skb_copy_datagram_iter entry timestamp
    u64 epoll_enter_ts;     // L5 Event Multiplexing: sys_enter_epoll_pwait entry timestamp
    u64 epoll_wait_ns;      // L5 Event Multiplexing: duration spent inside epoll_pwait
    u32 epoll_ready_rem;    // L5 Event Multiplexing: count of ready FDs returned by epoll_pwait
    u64 active_sk_ptr;      // L4.5 Socket: Stashed struct sock *sk across blocking sk_wait_data() -> kretprobe__tcp_recvmsg
    u64 active_msg_name;    // L4.5 UDP Socket: Stashed msg->msg_name across udp_recvmsg -> kretprobe__udp_recvmsg
    u32 pid;
    u32 tid;
    u32 parent_tid;
    u32 origin_tid;         // Acceptor / initial ingress TID for deterministic teardown on completion
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u16 page_faults;        // L5 MM: Count of handle_mm_fault events
    u16 copied_bytes;       // L5 SKB: Accumulated bytes in skb_copy_datagram_iovec / skb_copy_datagram_iter
    u8  prev_cpu_id;        // L6 Pre-Compute: Previous CPU core ID before sched_switch
    u8  target_cpu_id;      // L6 Pre-Compute: Dispatched CPU core ID on sched_switch
    u8  call_depth;
    u8  flags;
    u8  in_target_sendmsg;  // 1 while inside server-socket tcp_sendmsg (guards kretprobe__tcp_sendmsg context teardown)
    u8  flow_proto;         // Active request transport protocol (IPPROTO_TCP/UDP/...)
    u8  flow_family;        // Active request address family (AF_INET/AF_INET6/AF_UNIX)
    u8  recv_is_ipv6;       // 1 if active recvmsg is udpv6_recvmsg vs udp_recvmsg
    u8  handoff_state;      // 0: not yet published, 1: in pending_handoff_map, 2: claimed/retired
    u8  handoff_unconfirmed;// 1 while req_id came from sched/futex handoff and awaits sock_req_map confirmation
    u8  pad_ctx[2];
    u32 deferred_uprobe_mask; // Bitmask of slots entered before req_id was bound by inner recv()
    u64 req_start_ts;       // Request entry timestamp (filters pre-request idle worker futex sleeps)
    u64 send_bytes;         // L4.5 Socket Egress: full 64-bit write size for active tcp_sendmsg
    u64 fn_entry_ip[MAX_CALL_DEPTH];      // Per-depth uprobe entry IP
    u64 fn_entry_ts[MAX_CALL_DEPTH];      // Per-depth uprobe entry timestamp
    u64 fn_off_cpu_snap[MAX_CALL_DEPTH];  // Per-depth snapshot of acc_off_cpu_ns
    u64 fn_cookie[MAX_CALL_DEPTH];        // Per-depth ELF function offset cookie for unwind-safe matching
    u64 fn_sp[MAX_CALL_DEPTH];            // Per-depth stack pointer on entry
};

struct sock_req_state_t {
    u64 req_id;
    u64 ts;
    u32 pid;
    u32 tid;
    u32 parent_tid;
    u32 origin_tid;
    u8  flow_proto;
    u8  flow_family;
    u8  pad_sreq[6];
};

struct handoff_slot_t {
    u64 req_id;
    u64 wakeup_ts;
    u64 req_start_ts;
    u32 waker_tid;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u8  prev_cpu_id;
    u8  flow_proto;
    u8  flow_family;
    u8  pad_slot[1];
    u32 claimed;
};

struct handoff_ring_t {
    u32 write_idx;
    u32 read_idx;
    struct handoff_slot_t slots[HANDOFF_RING_SIZE];
};

struct bio_key_t {
    u32 dev;
    u32 pad;
    u64 sector;
};

struct bio_state_t {
    u64 issue_ts;
    u64 req_id;
    u32 tid;
    u32 bytes;
};

#ifndef KRAY_USER_DAEMON
#ifndef KRAY_COMMON_MAPS_DECLARED
#define KRAY_COMMON_MAPS_DECLARED

BPF_ARRAY(runtime_config_map, struct kray_runtime_cfg_t, 1);
BPF_LRU_HASH(ingress_flow_map, struct flow_key_t, struct flow_state_t, 8192);
BPF_LRU_HASH(active_ctx_map, u32, struct tid_ctx_t, 8192);
BPF_PERCPU_ARRAY(zero_ctx_map, struct tid_ctx_t, 1);
BPF_LRU_HASH(pending_handoff_map, u32, struct handoff_ring_t, 1024);
BPF_PERCPU_ARRAY(zero_ring_map, struct handoff_ring_t, 1);
BPF_LRU_HASH(egress_flow_map, struct flow_key_t, struct flow_state_t, 8192);
BPF_LRU_HASH(skb_egress_map, u64, struct flow_key_t, 8192);
BPF_LRU_HASH(inflight_bio_map, struct bio_key_t, struct bio_state_t, 4096);
BPF_LRU_HASH(ipv6_addr_map, u32, struct kray_ipv6_addr_t, 4096);
BPF_LRU_HASH(req_meta_map, u64, struct kray_flow_meta_t, 8192);
BPF_LRU_HASH(flow_meta_map, struct kray_flow_tuple_t, struct kray_flow_meta_t, 8192);
#define SOCK_ROLE_SERVER 1
#define SOCK_ROLE_CLIENT 2

BPF_LRU_HASH(sock_req_map, u64, struct sock_req_state_t, 8192);
BPF_LRU_HASH(sock_role_map, u64, u8, 8192);
BPF_RINGBUF_OUTPUT(events, 1 << 10); /* 4 MiB default (1024 * 4096 B); override via --ringbuf-mb */
BPF_ARRAY(drop_cnt_map, u64, 1);

struct uprobe_rate_limiter_t {
    u64 window_start_ns;
    u32 call_count;
    u32 throttle_active;
};

BPF_ARRAY(uprobe_rate_limit_map, struct uprobe_rate_limiter_t, 1);
BPF_PERCPU_ARRAY(kprobe_recursion_guard, u32, 1);
#endif /* KRAY_COMMON_MAPS_DECLARED */
#endif /* !KRAY_USER_DAEMON */

/* ============================================================================
 * Always-On In-Kernel log2 Latency Histogram & Tail Exemplar Types (DRAFT-3)
 * Visible to BPF programs, KRAY_USER_SIM harness, and KRAY_USER_DAEMON.
 * ============================================================================ */
#define KRAY_HIST_LAYERS   7
#define KRAY_HIST_BUCKETS  32

#define KRAY_EXEMPLAR_FLAG_DROP     0x08U /* FLAG_SKB_DROP */
#define KRAY_EXEMPLAR_FLAG_RETRANS  0x04U /* FLAG_TCP_RETRANSMIT */
#define KRAY_EXEMPLAR_FLAG_RST      0x02U /* FLAG_TCP_RST (network layers only) */
#define KRAY_EXEMPLAR_FLAGS_DEFAULT (KRAY_EXEMPLAR_FLAG_DROP | KRAY_EXEMPLAR_FLAG_RETRANS | KRAY_EXEMPLAR_FLAG_RST)

struct kray_always_on_cfg_t {
    u64 min_latency_ns;      /* Tail-latency threshold in ns (default: 10,000,000 ns = 10 ms) */
    u32 enabled;             /* 0: full-streaming mode, 1: Always-On histogram + Exemplar mode */
    u32 exemplar_flags_mask; /* Anomaly flags bypassing latency gate (DROP | RETRANS | RST) */
};

struct kray_always_on_stats_t {
    u64 total_observed;      /* Total telemetry events observed in-kernel under Always-On */
    u64 suppressed_events;   /* Normal fast events suppressed (0 B RingBuf submission) */
    u64 exemplar_emitted;    /* Total RingBuf events submitted for triggered tail/anomaly exemplars */
    u64 anomaly_emitted;     /* Subset of emitted events carrying anomaly flags (DROP/RETRANS/RST) */
};

struct kray_layer_hist_t {
    u64 buckets[KRAY_HIST_BUCKETS]; /* log2(us): b[0]=<1us, b[k]=[2^(k-1),2^k)us, b[31]>=2^30us */
    u64 count;
    u64 sum_ns;
    u64 max_ns;
};

struct kray_req_exemplar_t {
    u64 stage_ns[KRAY_HIST_LAYERS]; /* Accumulated stage duration (ns) for L2..L7 indices 0..6 */
    u64 l7_ip;                      /* Last L7 uprobe IP so exemplar preserves bottleneck symbol */
    u32 pid;
    u32 tid;
    u32 parent_tid;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u8  triggered;                  /* 1 once this req_id exceeded threshold or hit an anomaly */
    u8  anomaly_flags;              /* Observed anomaly flag bits */
    u8  stage_mask;                 /* Bitmask (1 << layer_idx) of recorded stages */
    u8  pad;
};

struct kray_always_on_scratch_t {
    struct kray_event_t slots[4];
    u32 seq;
    u32 pad;
};

#ifndef KRAY_NOINLINE
#if defined(__clang__) || defined(__GNUC__)
#define KRAY_NOINLINE __attribute__((noinline))
#else
#define KRAY_NOINLINE
#endif
#endif

#ifndef KRAY_USER_DAEMON
#ifndef KRAY_ALWAYS_ON_MAPS_DECLARED
#define KRAY_ALWAYS_ON_MAPS_DECLARED

BPF_ARRAY(always_on_cfg_map, struct kray_always_on_cfg_t, 1);
BPF_PERCPU_ARRAY(always_on_stats_map, struct kray_always_on_stats_t, 1);
BPF_PERCPU_ARRAY(layer_hist_map, struct kray_layer_hist_t, KRAY_HIST_LAYERS);
BPF_LRU_HASH(req_exemplar_map, u64, struct kray_req_exemplar_t, 8192);
BPF_PERCPU_ARRAY(zero_exemplar_map, struct kray_req_exemplar_t, 1);
BPF_PERCPU_ARRAY(always_on_scratch_map, struct kray_always_on_scratch_t, 1);

static __always_inline int kprobe_enter_guard(void) {
    u32 zero = 0;
    u32 *val = kprobe_recursion_guard.lookup(&zero);
    if (!val) return 0;
    if (*val >= 4) return -1;
    (*val)++;
    return 0;
}

static __always_inline void kprobe_exit_guard(void) {
    u32 zero = 0;
    u32 *val = kprobe_recursion_guard.lookup(&zero);
    if (val && *val > 0) (*val)--;
}

static __always_inline u16 get_target_port(void) {
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (cfg && cfg->capture_enabled == 0 && cfg->config_epoch > 0)
        return 0xFFFF;
    if (cfg && cfg->config_epoch > 0)
        return cfg->target_port;
    return (u16)__TARGET_PORT__;
}

static __always_inline u32 get_target_pid(void) {
    u32 idx = 0;
    struct kray_runtime_cfg_t *cfg = runtime_config_map.lookup(&idx);
    if (cfg && cfg->target_pid != 0)
        return cfg->target_pid;
    return (u32)__TARGET_PID__;
}

static __always_inline u8 extract_tcp_flags(struct tcphdr *tcph) {
    u8 flags = 0;
    if (tcph->syn) flags |= FLAG_TCP_SYN;
    if (tcph->ack) flags |= FLAG_TCP_ACK;
    if (tcph->psh) flags |= FLAG_TCP_PSH;
    if (tcph->fin) flags |= FLAG_TCP_FIN;
    if (tcph->rst) flags |= FLAG_TCP_RST;
    return flags;
}

#define fold_ipv6_addr32(addr) ((u32)((addr)[0] ^ (addr)[1] ^ (addr)[2] ^ (addr)[3]))

static __always_inline void record_meta_maps(
    u64 req_id, u32 saddr, u32 daddr, u16 sport, u16 dport, u8 family, u8 proto)
{
    struct kray_flow_meta_t meta = {
        .family = family,
        .proto  = proto,
        .pad    = 0,
    };
    if (req_id != 0)
        req_meta_map.update(&req_id, &meta);
    if ((saddr | daddr) != 0 || (sport | dport) != 0) {
        struct kray_flow_tuple_t t = {
            .src_ip   = saddr,
            .dst_ip   = daddr,
            .src_port = sport,
            .dst_port = dport,
            .pad      = 0,
        };
        flow_meta_map.update(&t, &meta);
    }
}

static __always_inline void populate_sock_flow_key(
    struct sock *sk, struct flow_key_t *key, u8 proto, int is_egress)
{
    u16 family = 0, local_port = 0, rem_port_be = 0;
    u32 rem_ip4 = 0, loc_ip4 = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&rem_port_be, sizeof(rem_port_be), &sk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&rem_ip4, sizeof(rem_ip4), &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&loc_ip4, sizeof(loc_ip4), &sk->__sk_common.skc_rcv_saddr);

    u16 rem_port = bpf_ntohs(rem_port_be);
    key->proto = proto;

    if (family == AF_INET6) {
        struct kray_ipv6_addr_t rem6 = {};
        struct kray_ipv6_addr_t loc6 = {};
        bpf_probe_read_kernel(rem6.addr, sizeof(rem6.addr), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(loc6.addr, sizeof(loc6.addr), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        int v6_non_zero = (rem6.addr[0] | rem6.addr[1] | rem6.addr[2] | rem6.addr[3]) != 0;
        int is_v4_mapped = (rem6.addr[0] == 0 && rem6.addr[1] == 0 && rem6.addr[2] == bpf_htonl(0x0000ffff));
        if (rem_ip4 == 0 || rem_ip4 == bpf_htonl(0x7f000006) || (v6_non_zero && !is_v4_mapped)) {
            u32 rem_hash = fold_ipv6_addr32(rem6.addr);
            u32 loc_hash = fold_ipv6_addr32(loc6.addr);
            if ((rem6.addr[0] | rem6.addr[1] | rem6.addr[2] | rem6.addr[3]) != 0)
                ipv6_addr_map.update(&rem_hash, &rem6);
            if ((loc6.addr[0] | loc6.addr[1] | loc6.addr[2] | loc6.addr[3]) != 0)
                ipv6_addr_map.update(&loc_hash, &loc6);
            key->saddr  = is_egress ? loc_hash : rem_hash;
            key->daddr  = is_egress ? rem_hash : loc_hash;
            key->family = AF_INET6;
        } else {
            key->saddr  = is_egress ? loc_ip4 : rem_ip4;
            key->daddr  = is_egress ? rem_ip4 : loc_ip4;
            key->family = AF_INET;
        }
    } else {
        key->saddr  = is_egress ? loc_ip4 : rem_ip4;
        key->daddr  = is_egress ? rem_ip4 : loc_ip4;
        key->family = AF_INET;
    }
    key->sport = is_egress ? local_port : rem_port;
    key->dport = is_egress ? rem_port : local_port;
}

static __always_inline u32 kray_log2_u64(u64 v)
{
    u32 r = 0;
    if (v >> 32) { v >>= 32; r += 32; }
    if (v >> 16) { v >>= 16; r += 16; }
    if (v >> 8)  { v >>= 8;  r += 8;  }
    if (v >> 4)  { v >>= 4;  r += 4;  }
    if (v >> 2)  { v >>= 2;  r += 2;  }
    if (v >> 1)  {           r += 1;  }
    return r;
}

static __always_inline u32 kray_latency_bucket(u64 dur_ns)
{
    u64 dur_us = dur_ns / 1000ULL;
    if (dur_us == 0)
        return 0U;
    u32 b = kray_log2_u64(dur_us) + 1U;
    if (b >= KRAY_HIST_BUCKETS)
        b = KRAY_HIST_BUCKETS - 1U;
    return b;
}

static __always_inline u32 kray_hist_layer_idx(u8 layer_type, u8 call_depth)
{
    if (layer_type == LAYER_USER_FUNC)
        return 6U; /* L7_APP */
    if (call_depth == OSI_L2_DATALINK)
        return 0U; /* L2_DATALINK */
    if (call_depth == OSI_L3_IP)
        return 1U; /* L3_IP */
    if (call_depth == OSI_L4_TCP)
        return 2U; /* L4_TRANSPORT */
    if (call_depth == OSI_L4_SOCKET)
        return 3U; /* L4.5_SOCKET */
    if (call_depth == OSI_L5_SYSCALL_MEM)
        return 4U; /* L5_SYSCALL */
    if (call_depth == OSI_L6_PRE_COMPUTE)
        return 5U; /* L6_SCHED */
    if (call_depth == OSI_L7_APP)
        return 6U; /* L7_APP */
    if (layer_type == LAYER_INGRESS_NIC || layer_type == LAYER_EGRESS_NIC)
        return 0U;
    if (layer_type == LAYER_USER_ENTRY || layer_type == LAYER_USER_EXIT)
        return 3U;
    return 2U;
}

static __always_inline int kray_ringbuf_emit_raw(const struct kray_event_t *src)
{
    u32 zero = 0;
    struct kray_event_t *ev = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return 0;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
    ev->req_id      = src->req_id;
    ev->ip          = src->ip;
    ev->timestamp   = src->timestamp;
    ev->duration_ns = src->duration_ns;
    ev->pid         = src->pid;
    ev->tid         = src->tid;
    ev->parent_tid  = src->parent_tid;
    ev->src_ip      = src->src_ip;
    ev->dst_ip      = src->dst_ip;
    ev->src_port    = src->src_port;
    ev->dst_port    = src->dst_port;
    ev->layer_type  = src->layer_type;
    ev->is_return   = src->is_return;
    ev->call_depth  = src->call_depth;
    ev->flags       = src->flags;
    ev->drop_count  = cnt ? (u32)(*cnt) : 0;
    events.ringbuf_submit(ev, 0);
    return 1;
}

static __always_inline int kray_emit_backfill_stage(
    u64 req_id, u64 ts, u32 stage_idx, u64 stage_dur, const struct kray_req_exemplar_t *ex)
{
    if (stage_dur == 0)
        return 0;
    u32 zero = 0;
    struct kray_event_t *ev = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return 0;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
    u8 ltype = LAYER_KERNEL_NET;
    u8 is_ret = 0;
    u8 cdepth = OSI_L4_TCP;
    u64 ip_val = 0;
    if (stage_idx == 0) {
        ltype = LAYER_INGRESS_NIC; cdepth = OSI_L2_DATALINK;
    } else if (stage_idx == 1) {
        ltype = LAYER_KERNEL_NET;  cdepth = OSI_L3_IP;
    } else if (stage_idx == 2) {
        ltype = LAYER_KERNEL_NET;  cdepth = OSI_L4_TCP;
    } else if (stage_idx == 3) {
        ltype = LAYER_USER_ENTRY;  cdepth = OSI_L4_SOCKET;
    } else if (stage_idx == 4) {
        ltype = LAYER_USER_ENTRY;  cdepth = OSI_L5_SYSCALL_MEM;
    } else if (stage_idx == 5) {
        ltype = LAYER_USER_ENTRY;  cdepth = OSI_L6_PRE_COMPUTE;
    } else {
        ltype = LAYER_USER_FUNC;   is_ret = 1; cdepth = 0; ip_val = ex->l7_ip;
    }
    ev->req_id      = req_id;
    ev->ip          = ip_val;
    ev->timestamp   = ts;
    ev->duration_ns = stage_dur;
    ev->pid         = ex->pid;
    ev->tid         = ex->tid;
    ev->parent_tid  = ex->parent_tid;
    ev->src_ip      = ex->saddr;
    ev->dst_ip      = ex->daddr;
    ev->src_port    = ex->sport;
    ev->dst_port    = ex->dport;
    ev->layer_type  = ltype;
    ev->is_return   = is_ret;
    ev->call_depth  = cdepth;
    ev->flags       = 0;
    ev->drop_count  = cnt ? (u32)(*cnt) : 0;
    events.ringbuf_submit(ev, 0);
    return 1;
}

static KRAY_NOINLINE int kray_always_on_handle(u32 slot)
{
    u32 zero = 0;
    struct kray_always_on_cfg_t *acfg = always_on_cfg_map.lookup(&zero);
    struct kray_always_on_scratch_t *sc = always_on_scratch_map.lookup(&zero);
    if (!acfg || !sc)
        return 0;

    slot &= 3U;
    struct kray_event_t *ev = &sc->slots[slot];

    struct kray_always_on_stats_t *st = always_on_stats_map.lookup(&zero);
    if (st)
        st->total_observed++;

    u32 layer_idx = kray_hist_layer_idx(ev->layer_type, ev->call_depth);
    if (layer_idx >= KRAY_HIST_LAYERS)
        layer_idx = 0U;

    u64 dur_ns = ev->duration_ns;
    if (dur_ns > 0) {
        struct kray_layer_hist_t *hist = layer_hist_map.lookup(&layer_idx);
        if (hist) {
            u32 b = kray_latency_bucket(dur_ns) & (KRAY_HIST_BUCKETS - 1U);
            hist->buckets[b]++;
            hist->count++;
            hist->sum_ns += dur_ns;
            if (dur_ns > hist->max_ns)
                hist->max_ns = dur_ns;
        }
    }

    u32 flag_mask = acfg->exemplar_flags_mask ? acfg->exemplar_flags_mask : KRAY_EXEMPLAR_FLAGS_DEFAULT;
    u8 eff_flags = ev->flags;
    /* Bit 0x02 is FLAG_TCP_RST only on L2/L3/L4 network layers (on L7 it is FLAG_STRIPPED_SYMBOL) */
    if (ev->layer_type != LAYER_INGRESS_NIC &&
        ev->layer_type != LAYER_KERNEL_NET &&
        ev->layer_type != LAYER_EGRESS_NIC) {
        eff_flags &= (u8)(~FLAG_TCP_RST);
    }
    bool is_anomaly = (((u32)eff_flags & flag_mask) != 0);

    u64 req_id = ev->req_id;
    struct kray_req_exemplar_t *ex = NULL;
    if (req_id != 0) {
        ex = req_exemplar_map.lookup(&req_id);
        if (!ex) {
            struct kray_req_exemplar_t *zex = zero_exemplar_map.lookup(&zero);
            if (zex) {
                req_exemplar_map.update(&req_id, zex);
                ex = req_exemplar_map.lookup(&req_id);
            }
        }
        if (ex) {
            if (layer_idx == 0)      { ex->stage_ns[0] += dur_ns; ex->stage_mask |= (1U << 0); }
            else if (layer_idx == 1) { ex->stage_ns[1] += dur_ns; ex->stage_mask |= (1U << 1); }
            else if (layer_idx == 2) { ex->stage_ns[2] += dur_ns; ex->stage_mask |= (1U << 2); }
            else if (layer_idx == 3) { ex->stage_ns[3] += dur_ns; ex->stage_mask |= (1U << 3); }
            else if (layer_idx == 4) { ex->stage_ns[4] += dur_ns; ex->stage_mask |= (1U << 4); }
            else if (layer_idx == 5) { ex->stage_ns[5] += dur_ns; ex->stage_mask |= (1U << 5); }
            else                     { ex->stage_ns[6] += dur_ns; ex->stage_mask |= (1U << 6); }

            if (ev->layer_type == LAYER_USER_FUNC && ev->ip != 0)
                ex->l7_ip = ev->ip;
            if (ev->pid != 0)        ex->pid = ev->pid;
            if (ev->tid != 0)        ex->tid = ev->tid;
            if (ev->parent_tid != 0) ex->parent_tid = ev->parent_tid;
            if (ev->src_ip != 0)     ex->saddr = ev->src_ip;
            if (ev->dst_ip != 0)     ex->daddr = ev->dst_ip;
            if (ev->src_port != 0)   ex->sport = ev->src_port;
            if (ev->dst_port != 0)   ex->dport = ev->dst_port;
            if (is_anomaly)          ex->anomaly_flags |= eff_flags;
        }
    }

    u64 total_req_ns = dur_ns;
    if (ex) {
        total_req_ns = ex->stage_ns[0] + ex->stage_ns[1] + ex->stage_ns[2] +
                       ex->stage_ns[3] + ex->stage_ns[4] + ex->stage_ns[5] +
                       ex->stage_ns[6];
    }
    u64 thresh = acfg->min_latency_ns;
    bool is_tail_spike = (thresh > 0) &&
                         (dur_ns >= thresh || total_req_ns >= thresh);
    bool already_triggered = (ex != NULL && ex->triggered != 0);
    bool is_final_egress = (ev->layer_type == LAYER_EGRESS_NIC && ev->is_return == 1 && req_id != 0);

    if (!is_anomaly && !is_tail_spike && !already_triggered) {
        if (st)
            st->suppressed_events++;
        if (is_final_egress)
            req_exemplar_map.delete(&req_id);
        return 0;
    }

    if (ex && !ex->triggered) {
        ex->triggered = 1;
        u64 ts = ev->timestamp;
        u8 smask = ex->stage_mask;
        if (layer_idx != 0 && (smask & (1U << 0)) && kray_emit_backfill_stage(req_id, ts, 0, ex->stage_ns[0], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 1 && (smask & (1U << 1)) && kray_emit_backfill_stage(req_id, ts, 1, ex->stage_ns[1], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 2 && (smask & (1U << 2)) && kray_emit_backfill_stage(req_id, ts, 2, ex->stage_ns[2], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 3 && (smask & (1U << 3)) && kray_emit_backfill_stage(req_id, ts, 3, ex->stage_ns[3], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 4 && (smask & (1U << 4)) && kray_emit_backfill_stage(req_id, ts, 4, ex->stage_ns[4], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 5 && (smask & (1U << 5)) && kray_emit_backfill_stage(req_id, ts, 5, ex->stage_ns[5], ex) && st)
            st->exemplar_emitted++;
        if (layer_idx != 6 && (smask & (1U << 6)) && kray_emit_backfill_stage(req_id, ts, 6, ex->stage_ns[6], ex) && st)
            st->exemplar_emitted++;
    }

    if (kray_ringbuf_emit_raw(ev) && st) {
        st->exemplar_emitted++;
        if (is_anomaly)
            st->anomaly_emitted++;
    }

    if (is_final_egress)
        req_exemplar_map.delete(&req_id);
    return 0;
}

static __always_inline void emit_kray_event(
    u64 req_id, u64 ip, u64 ts, u64 dur_ns,
    u32 pid, u32 tid, u32 parent_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport,
    u8 layer_type, u8 is_return, u8 call_depth, u8 flags)
{
    u32 zero = 0;
    struct kray_always_on_cfg_t *acfg = always_on_cfg_map.lookup(&zero);
    if (acfg && acfg->enabled) {
        struct kray_always_on_scratch_t *sc = always_on_scratch_map.lookup(&zero);
        if (sc) {
            u32 slot = __sync_fetch_and_add(&sc->seq, 1) & 3U;
            struct kray_event_t *sev = &sc->slots[slot];
            sev->req_id      = req_id;
            sev->ip          = ip;
            sev->timestamp   = ts;
            sev->duration_ns = dur_ns;
            sev->pid         = pid;
            sev->tid         = tid;
            sev->parent_tid  = parent_tid;
            sev->src_ip      = saddr;
            sev->dst_ip      = daddr;
            sev->src_port    = sport;
            sev->dst_port    = dport;
            sev->layer_type  = layer_type;
            sev->is_return   = is_return;
            sev->call_depth  = call_depth;
            sev->flags       = flags;
            sev->drop_count  = 0;
            (void)kray_always_on_handle(slot);
            return;
        }
    }
    struct kray_event_t *ev = events.ringbuf_reserve(sizeof(struct kray_event_t));
    if (!ev) {
        u64 *cnt = drop_cnt_map.lookup(&zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return;
    }
    u64 *cnt = drop_cnt_map.lookup(&zero);
    ev->req_id      = req_id;
    ev->ip          = ip;
    ev->timestamp   = ts;
    ev->duration_ns = dur_ns;
    ev->pid         = pid;
    ev->tid         = tid;
    ev->parent_tid  = parent_tid;
    ev->src_ip      = saddr;
    ev->dst_ip      = daddr;
    ev->src_port    = sport;
    ev->dst_port    = dport;
    ev->layer_type  = layer_type;
    ev->is_return   = is_return;
    ev->call_depth  = call_depth;
    ev->flags       = flags;
    ev->drop_count  = cnt ? (u32)(*cnt) : 0;
    events.ringbuf_submit(ev, 0);
}

static __always_inline void publish_handoff_slot_ex(
    u32 tgid, u64 req_id, u64 now, u64 req_start_ts, u32 waker_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport, u8 cpu_id,
    u8 flow_proto, u8 flow_family)
{
    struct handoff_ring_t *ring = pending_handoff_map.lookup(&tgid);
    if (!ring) {
        u32 zero_idx = 0;
        struct handoff_ring_t *zero_ring = zero_ring_map.lookup(&zero_idx);
        if (!zero_ring)
            return;
        pending_handoff_map.update(&tgid, zero_ring);
        ring = pending_handoff_map.lookup(&tgid);
        if (!ring)
            return;
    }
    if (ring->write_idx > 0) {
        u32 prev_idx = (ring->write_idx - 1) & HANDOFF_RING_MASK;
        if (ring->slots[prev_idx].req_id == req_id) {
            if (ring->slots[prev_idx].claimed == 0) {
                ring->slots[prev_idx].wakeup_ts    = now;
                ring->slots[prev_idx].req_start_ts = req_start_ts;
                ring->slots[prev_idx].waker_tid    = waker_tid;
                ring->slots[prev_idx].prev_cpu_id  = cpu_id;
                ring->slots[prev_idx].flow_proto   = flow_proto;
                ring->slots[prev_idx].flow_family  = flow_family;
            }
            return;
        }
    }
    u32 w_idx = __sync_fetch_and_add(&ring->write_idx, 1);
    if ((u32)(w_idx + 1 - ring->read_idx) > HANDOFF_RING_SIZE) {
        ring->read_idx = w_idx - (HANDOFF_RING_SIZE - 1);
    }
    u32 slot_idx = w_idx & HANDOFF_RING_MASK;
    ring->slots[slot_idx].claimed      = 1;
    ring->slots[slot_idx].req_id       = req_id;
    ring->slots[slot_idx].wakeup_ts    = now;
    ring->slots[slot_idx].req_start_ts = req_start_ts;
    ring->slots[slot_idx].waker_tid    = waker_tid;
    ring->slots[slot_idx].saddr        = saddr;
    ring->slots[slot_idx].daddr        = daddr;
    ring->slots[slot_idx].sport        = sport;
    ring->slots[slot_idx].dport        = dport;
    ring->slots[slot_idx].prev_cpu_id  = cpu_id;
    ring->slots[slot_idx].flow_proto   = flow_proto;
    ring->slots[slot_idx].flow_family  = flow_family;
    ring->slots[slot_idx].pad_slot[0]  = 0;
#if defined(__aarch64__) && !defined(__BPF__) && !defined(KRAY_BPF_CORE)
    asm volatile("dmb ish" ::: "memory");
#elif defined(__BPF__) || defined(KRAY_BPF_CORE)
    barrier();
#else
    __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
    ring->slots[slot_idx].claimed     = 0;
}

static __always_inline bool claim_handoff_slot(
    u32 tgid, u32 tid, u64 now, bool allow_same_waker, struct handoff_slot_t *out)
{
    struct handoff_ring_t *ring = pending_handoff_map.lookup(&tgid);
    if (!ring || !out)
        return false;
    u32 r_start = ring->read_idx;
    u32 w_snap  = ring->write_idx;
    if ((s32)(w_snap - r_start) <= 0)
        return false;
    if ((u32)(w_snap - r_start) > HANDOFF_RING_SIZE)
        r_start = w_snap - HANDOFF_RING_SIZE;

#ifdef __clang__
    #pragma unroll
#endif
    for (u32 step = 0; step < HANDOFF_RING_SIZE; step++) {
        u32 w = ring->write_idx;
        u32 cur = r_start + step;
        if ((s32)(w - cur) <= 0)
            break;
        u32 idx = cur & HANDOFF_RING_MASK;
        struct handoff_slot_t *sl = &ring->slots[idx];
        u64 wts = sl->wakeup_ts;
        if (sl->req_id == 0 || sl->claimed != 0 || now < wts || (now - wts) >= 2000000000ULL) {
            if (cur == ring->read_idx) {
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1);
            }
            continue;
        }
        if (!allow_same_waker && sl->waker_tid == tid)
            continue;
        if (__sync_fetch_and_add(&sl->claimed, 1) == 0) {
            *out = *sl;
            if (cur == ring->read_idx) {
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur, cur + 1);
            }
            return true;
        }
    }
    return false;
}

static __always_inline void publish_handoff_slot(
    u32 tgid, u64 req_id, u64 now, u32 waker_tid,
    u32 saddr, u32 daddr, u16 sport, u16 dport, u8 cpu_id)
{
    publish_handoff_slot_ex(tgid, req_id, now, now, waker_tid,
                            saddr, daddr, sport, dport, cpu_id, 0, 0);
}

static __always_inline void retire_handoff_slot(u32 tgid, u64 req_id)
{
    if (!req_id)
        return;
    struct handoff_ring_t *ring = pending_handoff_map.lookup(&tgid);
    if (!ring)
        return;
#ifdef __clang__
    #pragma unroll
#endif
    for (int i = 0; i < HANDOFF_RING_SIZE; i++) {
        if (ring->slots[i].req_id == req_id && ring->slots[i].claimed == 0) {
            (void)__sync_fetch_and_add(&ring->slots[i].claimed, 1);
            u32 cur_r = ring->read_idx;
            if ((cur_r & HANDOFF_RING_MASK) == (u32)i && (s32)(ring->write_idx - cur_r) > 0) {
                (void)__sync_val_compare_and_swap(&ring->read_idx, cur_r, cur_r + 1);
            }
        }
    }
}

#endif /* KRAY_ALWAYS_ON_MAPS_DECLARED */
#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_COMMON_H */
