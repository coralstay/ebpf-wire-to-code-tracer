/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_abi_always_on.h — Always-On Histogram & Tail Exemplar ABI Structs
 * ==============================================================================
 * Shared across KRAY_BPF_CORE, KRAY_USER_SIM, and KRAY_USER_DAEMON build modes.
 * Defines the fixed-size per-CPU log2(us) histogram buckets, tail-latency config,
 * per-request exemplar state, and per-CPU scratch slots for weak BPF subprograms.
 * ==============================================================================
 */
#ifndef PROGS_KRAY_ABI_ALWAYS_ON_H
#define PROGS_KRAY_ABI_ALWAYS_ON_H

enum {
    KRAY_HIST_LAYERS          = 7U,
    KRAY_HIST_BUCKETS         = 32U,
    KRAY_MAX_USER_STACK_DEPTH = 32U,
};

#define KRAY_SOCK_REQ_TTL_NS 60000000000ULL /* 60s async wait TTL (upgraded from 5s) */

enum kray_attr_mode_e {
    KRAY_ATTR_EXACT_1_TO_1    = 0U, /* Single in-flight server socket on TID */
    KRAY_ATTR_MULTIPLEXED_TID = 1U, /* >=2 concurrent in-flight server sockets on same TID */
    KRAY_ATTR_USER_CTX_EXACT  = 2U, /* Reserved for Phase 2 (OTEP 4947 28B slot) */
};

struct tid_inflight_t {
    u64 primary_sk;
    u64 secondary_sk;
    u64 last_update_ns;
    u32 count;             /* Active concurrent server sockets on this TID */
    u32 pad;
};

struct kray_async_meta_t {
    s32 user_stack_id;        /* >=0 index in user_stack_map; -1 when not captured */
    u32 stack_pid;            /* TGID at stack capture time */
    u32 stack_tid;            /* TID at stack capture time */
    u16 inflight_socks;       /* Max concurrent sockets observed on TID during request */
    u8  attribution_mode;     /* enum kray_attr_mode_e */
    u8  stack_trigger_layer;  /* OSI layer that triggered stack capture (0 if none) */
    u64 stack_trigger_dur_ns; /* Latency delta (ns) that triggered stack capture */
    u64 active_sk_ptr;        /* Authoritative struct sock *sk for L2..L5 */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct tid_inflight_t) == 32, "tid_inflight_t ABI must stay 32 bytes");
_Static_assert(sizeof(struct kray_async_meta_t) == 32, "kray_async_meta_t ABI must stay 32 bytes");
#endif

enum kray_exemplar_flag_e {
    KRAY_EXEMPLAR_FLAG_RST      = 0x02U, /* FLAG_TCP_RST (network layers only) */
    KRAY_EXEMPLAR_FLAG_RETRANS  = 0x04U, /* FLAG_TCP_RETRANSMIT */
    KRAY_EXEMPLAR_FLAG_DROP     = 0x08U, /* FLAG_SKB_DROP */
    KRAY_EXEMPLAR_FLAGS_DEFAULT = KRAY_EXEMPLAR_FLAG_DROP |
                                  KRAY_EXEMPLAR_FLAG_RETRANS |
                                  KRAY_EXEMPLAR_FLAG_RST,
};

struct kray_always_on_cfg_t {
    u64 min_latency_ns;      /* Tail-latency threshold in ns (default: 10,000,000 ns = 10 ms) */
    u32 enabled;             /* 0: full-streaming mode, 1: Always-On histogram + Exemplar mode */
    u32 exemplar_flags_mask; /* Anomaly flags bypassing latency gate (DROP | RETRANS | RST) */
};

struct kray_always_on_stats_t {
    u64 total_observed;       /* Total telemetry events observed in-kernel under Always-On */
    u64 suppressed_events;    /* Normal fast events suppressed (0 B RingBuf submission) */
    u64 exemplar_emitted;     /* Total RingBuf events submitted for triggered tail/anomaly exemplars */
    u64 anomaly_emitted;      /* Subset of emitted events carrying anomaly flags (DROP/RETRANS/RST) */
    u64 stack_capture_errors; /* Negative returns (-EEXIST/-EFAULT/etc.) from bpf_get_stackid */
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

#endif /* PROGS_KRAY_ABI_ALWAYS_ON_H */
