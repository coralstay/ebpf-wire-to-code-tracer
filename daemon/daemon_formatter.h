/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_formatter.h — Umbrella for RingBuf Consumers & Output Formatters
 * ==============================================================================
 * Modular Modern C17 facade combining:
 *   1. daemon_fmt_labels.h  — OSI/protocol labels, flow metadata, IP/ANSI helpers
 *   2. daemon_fmt_packet.h  — Opt-in 200B kray_pkt_sample_t formatter
 *   3. daemon_fmt_event.h   — 64B kray_event_t ringbuf callback & stream emitters
 *   4. daemon_fmt_summary.h — Bottleneck verdict, Always-On histogram & Prometheus
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_FORMATTER_H
#define KRAY_DAEMON_FORMATTER_H

#include "daemon_fmt_labels.h"
#include "daemon_fmt_packet.h"
#include "daemon_fmt_event.h"
#include "daemon_fmt_summary.h"

#endif /* KRAY_DAEMON_FORMATTER_H */
