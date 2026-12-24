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
 * Compile-time C17 ABI invariants (_Static_assert):
 *   - struct kray_event_t       == 64 bytes packed (1:1 Python ctypes ABI)
 *   - struct kray_pkt_sample_t  == 200 bytes packed (opt-in -P/--packets preview)
 *   - struct kray_runtime_cfg_t == 16 bytes packed
 *   - struct flow_key_t         == 16 bytes aligned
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
typedef int32_t  s32;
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

enum {
    MAX_CALL_DEPTH    = 16U,
    HANDOFF_RING_SIZE = 64U,
    HANDOFF_RING_MASK = HANDOFF_RING_SIZE - 1U,
    ETH_P_IP_HOST     = 0x0800U,
    ETH_P_IPV6_HOST   = 0x86DDU,
    ETH_P_ARP_HOST    = 0x0806U,
    KRAY_AF_UNIX      = 1U,
    KRAY_AF_INET      = 2U,
    KRAY_AF_INET6     = 10U,
    PROTO_ARP_TAG     = 0xFEU,
    PROTO_UNIX_TAG    = 0xFFU,
    SOCK_ROLE_SERVER  = 1U,
    SOCK_ROLE_CLIENT  = 2U,
};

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

#define fold_ipv6_addr32(addr) ((u32)((addr)[0] ^ (addr)[1] ^ (addr)[2] ^ (addr)[3]))

enum kray_layer_e {
    LAYER_INGRESS_NIC = 1,
    LAYER_KERNEL_NET  = 2,
    LAYER_USER_ENTRY  = 3,
    LAYER_USER_FUNC   = 4,
    LAYER_USER_EXIT   = 5,
    LAYER_EGRESS_NIC  = 6,
};

enum kray_osi_layer_e {
    OSI_L2_DATALINK    = 2,  /* NIC DMA / XDP / netif_receive_skb / Qdisc / net_dev_xmit */
    OSI_L3_IP          = 3,  /* IPv4 & IPv6 Routing & Netfilter */
    OSI_L4_TCP         = 4,  /* L4 Transport (tcp_v4_rcv / tcp_v6_rcv / udp_rcv / __tcp_transmit_skb / kfree_skb) */
    OSI_L4_SOCKET      = 5,  /* Socket Buffer Queue (sk_rcvbuf tcp_recvmsg / sk_sndbuf tcp_sendmsg) */
    OSI_L5_SYSCALL_MEM = 6,  /* Syscall / skb_copy_datagram_iovec / handle_mm_fault / block_rq_complete */
    OSI_L7_APP         = 7,  /* Compute Unit (ALU) On-CPU User Function & Stripped .so Execution */
    OSI_L6_PRE_COMPUTE = 8,  /* Pre-Compute Gate: Futex Lock + CPU Runqueue + Core Dispatch */
};

enum kray_flags_e {
    FLAG_NONE            = 0x00,
    FLAG_THREAD_HANDOFF  = 0x01,  /* Cross-thread wakeup/fork handoff */
    FLAG_STRIPPED_SYMBOL = 0x02,  /* Stripped binary/library offset */
    FLAG_TCP_RETRANSMIT  = 0x04,  /* TCP retransmission detected (tcp_retransmit_skb) */
    FLAG_SKB_DROP        = 0x08,  /* Kernel skb drop detected (kfree_skb, reason > 2) */
    FLAG_TCP_SYN         = 0x10,
    FLAG_TCP_ACK         = 0x20,
    FLAG_TCP_PSH         = 0x40,
    FLAG_TCP_FIN         = 0x80,
};

#ifndef FLAG_TCP_RST
#define FLAG_TCP_RST 0x02
#endif

enum {
    KRAY_FILTER_CAPTURE_PACKETS = 0x01U,
    KRAY_FILTER_CAPTURE_STACK   = 0x02U,
    KRAY_PKT_SAMPLE_MAGIC       = 0x4B525054U, /* 'KRPT' */
    KRAY_PKT_SAMPLE_MAX_BYTES   = 160U,
    KRAY_PKT_DIR_INGRESS        = 0U,
    KRAY_PKT_DIR_EGRESS         = 1U,
    KRAY_PKT_ENCAP_ETH          = 1U,
    KRAY_PKT_ENCAP_IP           = 2U,
    KRAY_PKT_ENCAP_RAW_L7       = 3U,
};

/* 16-Byte Hot-Reloadable Runtime Configuration Struct (Zero Recompile) */
struct __attribute__((packed)) kray_runtime_cfg_t {
    u32 target_pid;       /* [Bytes 0..3]   Dynamic target TGID (falls back to __TARGET_PID__ if 0) */
    u16 target_port;      /* [Bytes 4..5]   Dynamic target port in host byte order (0 = All ports) */
    u8  capture_enabled;  /* [Byte  6]      1: Active, 0: Paused */
    u8  filter_flags;     /* [Byte  7]      [Bits 0..3]: Feature/Proto mask; [Bits 4..7]: Layer mask */
    u64 config_epoch;     /* [Bytes 8..15]  Monotonic version counter incremented on REST/MCP update */
};

/* 64-Byte Shared Telemetry Event Struct (C <-> Python ctypes 1:1 ABI) */
struct __attribute__((packed)) kray_event_t {
    u64 req_id;        /* [Bytes 0..7]   Unique 64-bit correlated request ID */
    u64 ip;            /* [Bytes 8..15]  Instruction Pointer or encoded hook metadata */
    u64 timestamp;     /* [Bytes 16..23] bpf_ktime_get_ns() monotonic nanoseconds */
    u64 duration_ns;   /* [Bytes 24..31] Stage delta, runqueue, block I/O, or function duration */
    u32 pid;           /* [Bytes 32..35] Process ID (TGID) */
    u32 tid;           /* [Bytes 36..39] Thread ID (PID) */
    u32 parent_tid;    /* [Bytes 40..43] Dispatcher/Waker TID if handed off across threads */
    u32 src_ip;        /* [Bytes 44..47] IPv4 Source Address (net order) or folded IPv6 hash */
    u32 dst_ip;        /* [Bytes 48..51] IPv4 Destination Address (net order) or folded IPv6 hash */
    u16 src_port;      /* [Bytes 52..53] Source Port (host byte order) */
    u16 dst_port;      /* [Bytes 54..55] Destination Port (host byte order) */
    u8  layer_type;    /* [Byte  56]     1..6 (enum kray_layer_e) */
    u8  is_return;     /* [Byte  57]     0: Entry / Point Event, 1: Function Return */
    u8  call_depth;    /* [Byte  58]     Call depth (0..15) for LAYER_USER_FUNC; OSI layer otherwise */
    u8  flags;         /* [Byte  59]     Bitmask (enum kray_flags_e) */
    u32 drop_count;    /* [Bytes 60..63] Cumulative ring-buffer drop counter snapshot */
};

/* 200-Byte Opt-In Wire/Payload Packet Preview Record (emitted ONLY when -P/--packets is enabled) */
struct __attribute__((packed)) kray_pkt_sample_t {
    u32 magic;         /* [Bytes  0..3]  KRAY_PKT_SAMPLE_MAGIC (0x4B525054) */
    u16 orig_len;      /* [Bytes  4..5]  Original packet/payload length (saturated u16) */
    u16 cap_len;       /* [Bytes  6..7]  Captured byte count in data[] (0..160) */
    u64 req_id;        /* [Bytes  8..15] Correlated 64-bit request ID */
    u64 timestamp;     /* [Bytes 16..23] bpf_ktime_get_ns() monotonic nanoseconds */
    u32 src_ip;        /* [Bytes 24..27] IPv4 addr / folded IPv6 hash / AF_UNIX sk low32 */
    u32 dst_ip;        /* [Bytes 28..31] IPv4 addr / folded IPv6 hash / AF_UNIX peer low32 */
    u16 src_port;      /* [Bytes 32..33] Source port (host order) or ICMP (type<<8)|code */
    u16 dst_port;      /* [Bytes 34..35] Dest port (host order) or ICMP echo_id */
    u8  direction;     /* [Byte  36]     0: INGRESS, 1: EGRESS */
    u8  encap;         /* [Byte  37]     1: ETH (L2), 2: IP (L3), 3: RAW_L7 (L7/AF_UNIX) */
    u8  family;        /* [Byte  38]     AF_INET(2), AF_INET6(10), AF_UNIX(1) */
    u8  proto;         /* [Byte  39]     IPPROTO_TCP(6), UDP(17), ICMP(1), ICMPV6(58), ARP(0xFE), UNIX(0xFF) */
    u8  data[KRAY_PKT_SAMPLE_MAX_BYTES]; /* [Bytes 40..199] Raw wire / payload bytes */
};

struct flow_key_t {
    u32 saddr;         /* IPv4 addr / folded IPv6 hash / AF_UNIX local sk low32 */
    u32 daddr;         /* IPv4 addr / folded IPv6 hash / AF_UNIX peer sk low32 */
    u16 sport;         /* Source port (host order) or ICMP (type<<8)|code */
    u16 dport;         /* Dest port (host order) or ICMP echo_id / 0 for AF_UNIX */
    u8  proto;         /* IPPROTO_TCP(6), IPPROTO_UDP(17), IPPROTO_ICMP(1), 0xFE(ARP), 0xFF(AF_UNIX) */
    u8  family;        /* AF_INET(2), AF_INET6(10), AF_UNIX(1) */
    u16 pad;           /* Explicit zero-padding for 16-byte verifier alignment */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct kray_runtime_cfg_t) == 16, "kray_runtime_cfg_t ABI must stay 16 bytes");
_Static_assert(sizeof(struct kray_event_t) == 64, "kray_event_t ABI must stay 64 bytes");
_Static_assert(sizeof(struct kray_pkt_sample_t) == 200, "kray_pkt_sample_t ABI must be 200 bytes");
_Static_assert(sizeof(struct flow_key_t) == 16, "flow_key_t ABI must stay 16 bytes");
#endif

struct flow_state_t {
    u64 req_id;
    u64 xdp_ts;        /* L2 Ingress timestamp (xdp_ingress_filter / netif_receive_skb) */
    u64 ip_rcv_ts;     /* L3 Ingress timestamp (kprobe:ip_rcv / kprobe:ipv6_rcv) */
    u64 tcp_rcv_ts;    /* L4 Ingress timestamp (kprobe:tcp_v4_rcv / tcp_v6_rcv / udp_rcv) */
    u64 sendmsg_ts;    /* L4.5 Socket Egress timestamp (kprobe:tcp_sendmsg / udp_sendmsg) */
    u64 tcp_tx_ts;     /* L4 TCP Egress timestamp (kprobe:__tcp_transmit_skb) */
    u64 ip_out_ts;     /* L3 IP Egress timestamp (kprobe:ip_output / ip6_output) */
    u64 qdisc_enq_ts;  /* L2 Qdisc Enqueue timestamp (tracepoint:net:net_dev_queue) */
    u32 pid;
    u32 tid;
    u16 pkt_len;
    u8  tcp_flags;
    u8  retransmits;
    u8  rx_cpu_id;
    u8  consumed;      /* 1 once tcp_recvmsg consumes this req_id */
    u8  flow_proto;
    u8  flow_family;
};

struct kray_ipv6_addr_t {
    u32 addr[4];
};

struct kray_flow_meta_t {
    u8  family;
    u8  proto;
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
    u64 send_enter_ts;
    u64 futex_enter_ts;
    u64 wakeup_ts;
    u64 off_cpu_enter_ts;
    u64 acc_off_cpu_ns;
    u64 acc_block_io_ns;
    u64 copy_enter_ts;
    u64 epoll_enter_ts;
    u64 epoll_wait_ns;
    u32 epoll_ready_rem;
    u64 active_sk_ptr;
    u64 active_msg_name;
    u32 pid;
    u32 tid;
    u32 parent_tid;
    u32 origin_tid;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u16 page_faults;
    u16 copied_bytes;
    u8  prev_cpu_id;
    u8  target_cpu_id;
    u8  call_depth;
    u8  flags;
    u8  in_target_sendmsg;
    u8  flow_proto;
    u8  flow_family;
    u8  recv_is_ipv6;
    u8  handoff_state;
    u8  handoff_unconfirmed;
    u8  pad_ctx[2];
    u32 deferred_uprobe_mask;
    u64 req_start_ts;
    u64 send_bytes;
    u64 fn_entry_ip[MAX_CALL_DEPTH];
    u64 fn_entry_ts[MAX_CALL_DEPTH];
    u64 fn_off_cpu_snap[MAX_CALL_DEPTH];
    u64 fn_cookie[MAX_CALL_DEPTH];
    u64 fn_sp[MAX_CALL_DEPTH];
    u64 recv_iov_base;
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
    u8  inflight_counted;
    u8  pad_sreq[5];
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

#include "kray_abi_always_on.h"

#endif /* PROGS_KRAY_ABI_H */
