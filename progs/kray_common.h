/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/kray_common.h — Umbrella Header for Kray eBPF ABI, Maps & Always-On
 * ==============================================================================
 * Modular Sub-Headers:
 *   - progs/kray_abi.h       : Shared 64B kray_event_t ABI, enums & map structs
 *   - progs/kray_maps.h      : 24 BPF maps, socket/flow & handoff ring helpers
 *   - progs/kray_always_on.h : In-kernel log2 latency histogram & RingBuf emit
 *
 * When KRAY_USER_DAEMON is defined, only progs/kray_abi.h is exposed so the
 * userspace daemon receives exact ABI types without kernel BPF map symbols.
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

#include "kray_abi.h"

#ifndef KRAY_USER_DAEMON
#include "kray_maps.h"
#include "kray_always_on.h"
#endif /* !KRAY_USER_DAEMON */

#endif /* PROGS_KRAY_COMMON_H */
