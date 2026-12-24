/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_perfmap.h — Secure Perf-Map I/O & Multi-PID 16-Slot LRU Cache
 * ==============================================================================
 * Public C17 header (zero libbpf dependency) compiled into both tracer_daemon
 * and libtracer_kernel_sim so macOS and Linux tests exercise the exact same
 * production perf-map loader and multi-PID LRU cache.
 * Implementation lives in daemon/daemon_perfmap.c.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_PERFMAP_H
#define KRAY_DAEMON_PERFMAP_H

#include "daemon/daemon_perfmap_parse.h"

enum { KRAY_PERFMAP_LRU_SLOTS = 16U };

struct kray_perfmap_lru_slot_t {
    bool occupied;
    uint32_t host_pid;
    uint64_t last_access_tick;
    struct kray_perfmap_cache_t cache;
};

struct kray_perfmap_lru_t {
    struct kray_perfmap_lru_slot_t slots[KRAY_PERFMAP_LRU_SLOTS];
    uint64_t access_clock;
    uint64_t reload_count;
    uint64_t cache_hit_count;
    uint64_t eviction_count;
};

/* Single-file secure perf-map operations */
void kray_perfmap_free(struct kray_perfmap_cache_t *cache);
bool kray_perfmap_load_file_ex(
    const char *path,
    uint32_t target_uid,
    int64_t proc_start_ns,
    struct kray_perfmap_cache_t *cache,
    bool *out_reloaded);
bool kray_perfmap_load_file(
    const char *path,
    uint32_t target_uid,
    int64_t proc_start_ns,
    struct kray_perfmap_cache_t *cache);
bool kray_perfmap_lookup(
    const struct kray_perfmap_cache_t *cache,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz);
bool kray_perfmap_parse_nspid_status(const char *status_text, uint32_t *out_ns_pid);
bool kray_perfmap_resolve_pid_path(
    uint32_t host_pid, char *out_path, size_t out_sz, uint32_t *out_uid);

/* Bounded 16-slot multi-PID LRU cache API (prevents multi-PID thrashing under -t 0) */
void kray_perfmap_lru_init(struct kray_perfmap_lru_t *lru);
void kray_perfmap_lru_destroy(struct kray_perfmap_lru_t *lru);
struct kray_perfmap_cache_t *kray_perfmap_lru_load_path(
    struct kray_perfmap_lru_t *lru,
    uint32_t host_pid,
    const char *path,
    uint32_t target_uid,
    int64_t proc_start_ns);
bool kray_perfmap_lru_lookup(
    struct kray_perfmap_lru_t *lru,
    uint32_t host_pid,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz);
bool kray_perfmap_lru_resolve_and_lookup(
    struct kray_perfmap_lru_t *lru,
    uint32_t host_pid,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz);

#endif /* KRAY_DAEMON_PERFMAP_H */
