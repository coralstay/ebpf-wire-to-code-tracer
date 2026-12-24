/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_perfmap_lru.c — Bounded 16-Slot Multi-PID Perf-Map LRU Cache
 * ==============================================================================
 * Modern C17 translation unit (forward-declared top-down layout, zero libbpf):
 *   Maintains up to KRAY_PERFMAP_LRU_SLOTS (16) concurrent PID perf-map caches
 *   so multi-PID tracing (-t 0) avoids repeated free/open/read/qsort thrashing.
 * ==============================================================================
 */
#include "daemon/daemon_perfmap.h"

#include <string.h>

/* Forward declarations (top-down stepdown order) */
static struct kray_perfmap_lru_slot_t *find_lru_slot_by_pid(
    struct kray_perfmap_lru_t *lru, uint32_t host_pid);
static struct kray_perfmap_lru_slot_t *acquire_lru_slot_for_pid(
    struct kray_perfmap_lru_t *lru, uint32_t host_pid);

void kray_perfmap_lru_init(struct kray_perfmap_lru_t *lru)
{
    if (!lru)
        return;
    memset(lru, 0, sizeof(*lru));
}

void kray_perfmap_lru_destroy(struct kray_perfmap_lru_t *lru)
{
    if (!lru)
        return;
    for (size_t slot_idx = 0; slot_idx < KRAY_PERFMAP_LRU_SLOTS; slot_idx++) {
        kray_perfmap_free(&lru->slots[slot_idx].cache);
    }
    memset(lru, 0, sizeof(*lru));
}

struct kray_perfmap_cache_t *kray_perfmap_lru_load_path(
    struct kray_perfmap_lru_t *lru,
    uint32_t host_pid,
    const char *path,
    uint32_t target_uid,
    int64_t proc_start_ns)
{
    if (!lru || host_pid == 0U || !path || path[0] == '\0')
        return NULL;

    struct kray_perfmap_lru_slot_t *slot = acquire_lru_slot_for_pid(lru, host_pid);
    bool was_reloaded = false;
    if (!kray_perfmap_load_file_ex(path, target_uid, proc_start_ns, &slot->cache, &was_reloaded))
        return NULL;

    slot->cache.pid = host_pid;
    slot->last_access_tick = ++lru->access_clock;
    if (was_reloaded)
        lru->reload_count++;
    else
        lru->cache_hit_count++;
    return &slot->cache;
}

bool kray_perfmap_lru_lookup(
    struct kray_perfmap_lru_t *lru,
    uint32_t host_pid,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz)
{
    if (!lru || host_pid == 0U)
        return false;
    struct kray_perfmap_lru_slot_t *slot = find_lru_slot_by_pid(lru, host_pid);
    if (!slot)
        return false;
    slot->last_access_tick = ++lru->access_clock;
    return kray_perfmap_lookup(&slot->cache, instruction_ip, out_sym, out_sz);
}

bool kray_perfmap_lru_resolve_and_lookup(
    struct kray_perfmap_lru_t *lru,
    uint32_t host_pid,
    uint64_t instruction_ip,
    char *out_sym,
    size_t out_sz)
{
    if (!lru || host_pid == 0U)
        return false;

    char map_path[160] = {0};
    uint32_t target_uid = 0U;
    if (!kray_perfmap_resolve_pid_path(host_pid, map_path, sizeof(map_path), &target_uid))
        return false;

    struct kray_perfmap_cache_t *cache =
        kray_perfmap_lru_load_path(lru, host_pid, map_path, target_uid, 0);
    if (!cache)
        return false;
    return kray_perfmap_lookup(cache, instruction_ip, out_sym, out_sz);
}

static struct kray_perfmap_lru_slot_t *find_lru_slot_by_pid(
    struct kray_perfmap_lru_t *lru, uint32_t host_pid)
{
    for (size_t idx = 0; idx < KRAY_PERFMAP_LRU_SLOTS; idx++) {
        if (lru->slots[idx].occupied && lru->slots[idx].host_pid == host_pid)
            return &lru->slots[idx];
    }
    return NULL;
}

static struct kray_perfmap_lru_slot_t *acquire_lru_slot_for_pid(
    struct kray_perfmap_lru_t *lru, uint32_t host_pid)
{
    struct kray_perfmap_lru_slot_t *existing = find_lru_slot_by_pid(lru, host_pid);
    if (existing)
        return existing;

    for (size_t idx = 0; idx < KRAY_PERFMAP_LRU_SLOTS; idx++) {
        if (!lru->slots[idx].occupied) {
            lru->slots[idx].occupied = true;
            lru->slots[idx].host_pid = host_pid;
            lru->slots[idx].last_access_tick = 0ULL;
            return &lru->slots[idx];
        }
    }

    size_t victim_idx = 0;
    uint64_t oldest_tick = lru->slots[0].last_access_tick;
    for (size_t idx = 1; idx < KRAY_PERFMAP_LRU_SLOTS; idx++) {
        if (lru->slots[idx].last_access_tick < oldest_tick) {
            oldest_tick = lru->slots[idx].last_access_tick;
            victim_idx = idx;
        }
    }
    kray_perfmap_free(&lru->slots[victim_idx].cache);
    lru->slots[victim_idx].occupied = true;
    lru->slots[victim_idx].host_pid = host_pid;
    lru->slots[victim_idx].last_access_tick = 0ULL;
    lru->eviction_count++;
    return &lru->slots[victim_idx];
}
