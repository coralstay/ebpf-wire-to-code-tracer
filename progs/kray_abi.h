/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_abi.h — Shared 64B Telemetry ABI, Enums & Map Key/Value Structs
 * ==============================================================================
 * Visible across all three build modes:
 *   1. KRAY_BPF_CORE    — Linux CO-RE eBPF programs (progs/tracer_*.bpf.c)
 *   2. KRAY_USER_SIM    — Cross-platform C simulation harness (kernel_sim_harness.c)
 *   3. KRAY_USER_DAEMON — Userspace libbpf daemon & histogram helpers (daemon/daemon_*.h)
 *
 * Invariants:
 *   - struct kray_event_t MUST remain strictly 64 bytes packed (1:1 Python ctypes ABI)
 *   - struct kray_runtime_cfg_t MUST remain strictly 16 bytes packed
 *   - struct flow_key_t MUST remain strictly 16 bytes aligned
 * ==============================================================================
 */
#ifndef PROGS_KRAY_ABI_H
#define PROGS_KRAY_ABI_H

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
#include "kray_bpf_core_compat.h"
#elif defined(KRAY_USER_SIM)
#include "../tests/native/mock_bpf_runtime.h"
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

#define SOCK_ROLE_SERVER 1
#define SOCK_ROLE_CLIENT 2

#define fold_ipv6_addr32(addr) ((u32)((addr)[0] ^ (addr)[1] ^ (addr)[2] ^ (addr)[3]))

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

#define KRAY_FILTER_CAPTURE_PACKETS  0x01U
#define KRAY_PKT_SAMPLE_MAGIC        0x4B525054U /* 'KRPT' */
#define KRAY_PKT_SAMPLE_MAX_BYTES    160U
#define KRAY_PKT_DIR_INGRESS         0U
#define KRAY_PKT_DIR_EGRESS          1U
#define KRAY_PKT_ENCAP_ETH           1U
#define KRAY_PKT_ENCAP_IP            2U
#define KRAY_PKT_ENCAP_RAW_L7        3U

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

/* 200-Byte Opt-In Wire/Payload Packet Preview Record (emitted ONLY when -P/--packets is enabled) */
struct __attribute__((packed)) kray_pkt_sample_t {
    u32 magic;         // [Bytes  0..3]  KRAY_PKT_SAMPLE_MAGIC (0x4B525054)
    u16 orig_len;      // [Bytes  4..5]  Original packet/payload length (saturated u16)
    u16 cap_len;       // [Bytes  6..7]  Captured byte count in data[] (0..160)
    u64 req_id;        // [Bytes  8..15] Correlated 64-bit request ID
    u64 timestamp;     // [Bytes 16..23] bpf_ktime_get_ns() monotonic nanoseconds
    u32 src_ip;        // [Bytes 24..27] IPv4 addr / folded IPv6 hash / AF_UNIX sk low32
    u32 dst_ip;        // [Bytes 28..31] IPv4 addr / folded IPv6 hash / AF_UNIX peer low32
    u16 src_port;      // [Bytes 32..33] Source port (host order) or ICMP (type<<8)|code
    u16 dst_port;      // [Bytes 34..35] Dest port (host order) or ICMP echo_id
    u8  direction;     // [Byte  36]     0: INGRESS, 1: EGRESS
    u8  encap;         // [Byte  37]     1: ETH (L2), 2: IP (L3), 3: RAW_L7 (L7/AF_UNIX)
    u8  family;        // [Byte  38]     AF_INET(2), AF_INET6(10), AF_UNIX(1)
    u8  proto;         // [Byte  39]     IPPROTO_TCP(6), UDP(17), ICMP(1), ICMPV6(58), ARP(0xFE), UNIX(0xFF)
    u8  data[KRAY_PKT_SAMPLE_MAX_BYTES]; // [Bytes 40..199] Raw wire / payload bytes
};
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct kray_event_t) == 64, "kray_event_t ABI must stay 64 bytes");
_Static_assert(sizeof(struct kray_pkt_sample_t) == 200, "kray_pkt_sample_t ABI must be 200 bytes");
#endif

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
    u64 recv_iov_base;                    // Stashed user recv buffer ptr when -P/--packets is enabled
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

struct uprobe_rate_limiter_t {
    u64 window_start_ns;
    u32 call_count;
    u32 throttle_active;
};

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
    u32 triggered;                  /* Atomic 0->1 once this req_id exceeded threshold or hit an anomaly */
    u8  anomaly_flags;              /* Observed anomaly flag bits */
    u8  stage_mask;                 /* Bitmask (1 << layer_idx) of recorded stages */
    u16 pad;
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

#endif /* PROGS_KRAY_ABI_H */
