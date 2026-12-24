/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * progs/tracer_l5_syscall.bpf.c — Layer 5 Socket, Syscall, MM & Block I/O Hooks
 * ==============================================================================
 * Modern C17 top-down eBPF module (21 BPF hooks):
 *   TCP Recv/Copy/MM/Epoll/Write/Send + UDP Recv + Block I/O tracepoints.
 *
 * Supporting helpers live in:
 *   - progs/l5_recv_helpers.h
 *   - progs/l5_send_helpers.h
 *   - progs/l5_udp_recv_helpers.h
 *   - progs/l5_io_epoll_helpers.h
 * ==============================================================================
 */

#include "l5_recv_helpers.h"
#include "l5_send_helpers.h"
#include "l5_udp_recv_helpers.h"
#include "l5_io_epoll_helpers.h"

SEC("kprobe/tcp_recvmsg")
int kprobe__tcp_recvmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len)
{
    (void)len;
#ifdef KRAY_BPF_CORE
    sk  = (struct sock *)PT_REGS_PARM1(ctx);
    msg = (struct msghdr *)PT_REGS_PARM2(ctx);
#endif
    u16 local_port = 0, target_port = 0;
    u32 tgid = 0, tid = 0;
    if (!tcp_recvmsg_match_target(sk, &local_port, &target_port, &tgid, &tid))
        return 0;

    const u64 sk_key = (u64)sk;
    u8 *srole = sock_role_map.lookup(&sk_key);
    if (srole && *srole == SOCK_ROLE_CLIENT)
        return 0;

    if (tcp_recvmsg_is_peek_flags(ctx)) {
        struct tid_ctx_t *peek_ctx = active_ctx_map.lookup(&tid);
        if (peek_ctx && peek_ctx->req_id == 0 && peek_ctx->call_depth == 0)
            active_ctx_map.delete(&tid);
        return 0;
    }

    struct flow_key_t key = {0};
    populate_sock_flow_key(sk, &key, IPPROTO_TCP, 0);
    struct flow_state_t *state = ingress_flow_map.lookup(&key);

    const u64 now_entry = bpf_ktime_get_ns();
    struct tid_ctx_t *existing_ctx = active_ctx_map.lookup(&tid);
    if (tcp_recvmsg_should_ignore_client_call(target_port, local_port, existing_ctx, srole))
        return 0;
    if (tcp_recvmsg_continue_active_read(existing_ctx, state, sk_key, &key, now_entry))
        return 0;
    if (tcp_recvmsg_should_skip_empty_poll(existing_ctx, state))
        return 0;

    const u64 saved_epoll_wait_ns   = existing_ctx ? existing_ctx->epoll_wait_ns : 0;
    const u32 saved_epoll_ready_rem = existing_ctx ? existing_ctx->epoll_ready_rem : 0;
    const u64 saved_copy_enter_ts   = tcp_recvmsg_resolve_copy_enter_ts(existing_ctx, now_entry);

    struct tid_ctx_t *tctx = acquire_or_reset_tid_ctx(tid, existing_ctx);
    if (!tctx)
        return 0;

    tctx->pid             = tgid;
    tctx->tid             = tid;
    tctx->origin_tid      = tid;
    tctx->active_sk_ptr   = sk_key;
    tctx->copy_enter_ts   = saved_copy_enter_ts;
    tctx->epoll_wait_ns   = saved_epoll_wait_ns;
    tctx->epoll_ready_rem = saved_epoll_ready_rem;
    tctx->recv_iov_base   = is_packet_capture_enabled() ? extract_msghdr_user_ptr(msg, NULL) : 0ULL;

    if (state && state->consumed == 0 && state->tcp_rcv_ts != 0) {
        const u64 now = bpf_ktime_get_ns();
        consume_tcp_recvmsg_ingress(ctx, sk, &key, state, tctx, tgid, tid, now, now, (u64)state->pkt_len);
    }
    return 0;
}

SEC("kretprobe/tcp_recvmsg")
int kretprobe__tcp_recvmsg(struct pt_regs *ctx)
{
    const int copied = (int)PT_REGS_RC(ctx);
    if (copied <= 0)
        return 0;

    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || !tctx->active_sk_ptr)
        return 0;

    if (tctx->req_id == 0) {
        struct sock *sk = (struct sock *)tctx->active_sk_ptr;
        struct flow_key_t key = {0};
        populate_sock_flow_key(sk, &key, IPPROTO_TCP, 0);
        struct flow_state_t *state = ingress_flow_map.lookup(&key);
        if (state && state->consumed == 0) {
            const u64 now = bpf_ktime_get_ns();
            consume_tcp_recvmsg_ingress(ctx, sk, &key, state, tctx, tgid, tid, now, now, (u64)copied);
        }
    }
    if (is_packet_capture_enabled() && tctx->req_id != 0 && tctx->recv_iov_base != 0ULL) {
        emit_kray_pkt_sample_user(
            tctx->req_id, bpf_ktime_get_ns(),
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            KRAY_PKT_DIR_INGRESS, tctx->flow_family ? tctx->flow_family : AF_INET,
            IPPROTO_TCP, (const void *)tctx->recv_iov_base, (u32)copied);
        tctx->recv_iov_base = 0ULL;
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_read)
{
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    const u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx) {
        tctx = acquire_or_reset_tid_ctx(tid, NULL);
        if (tctx) {
            tctx->pid = tgid;
            tctx->tid = tid;
        }
    }
    if (tctx && tctx->copy_enter_ts == 0)
        tctx->copy_enter_ts = bpf_ktime_get_ns();
    return 0;
}

TRACEPOINT_PROBE(skb, skb_copy_datagram_iovec)
{
    const u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx)
        return 0;
    if (tctx->copy_enter_ts == 0 || tctx->copied_bytes == 0)
        tctx->copy_enter_ts = bpf_ktime_get_ns();
    const u32 copied_sum = (u32)tctx->copied_bytes + (u32)((args->len > 0) ? args->len : 0);
    tctx->copied_bytes = (copied_sum > 0xFFFFU) ? 0xFFFFU : (u16)copied_sum;
    return 0;
}

SEC("kretprobe/skb_copy_datagram_iter")
int kretprobe__skb_copy_datagram_iter(struct pt_regs *ctx)
{
    (void)ctx;
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->copy_enter_ts == 0)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    if (tctx->req_id == 0 && tctx->active_sk_ptr != 0) {
        struct sock *sk = (struct sock *)tctx->active_sk_ptr;
        struct flow_key_t key = {0};
        populate_sock_flow_key(sk, &key, IPPROTO_TCP, 0);
        struct flow_state_t *state = ingress_flow_map.lookup(&key);
        if (state && state->consumed == 0) {
            if (state->tcp_rcv_ts != 0 && tctx->copy_enter_ts < state->tcp_rcv_ts)
                tctx->copy_enter_ts = now;
            consume_tcp_recvmsg_ingress(
                ctx, sk, &key, state, tctx, tgid, tid, tctx->copy_enter_ts, now, (u64)tctx->copied_bytes);
        }
    }
    if (tctx->req_id == 0)
        return 0;

    const u64 copy_dur = kray_safe_delta_ns(now, tctx->copy_enter_ts);
    const u64 encoded_ip = ((u64)tctx->page_faults << 32) | (u64)tctx->copied_bytes;
    tctx->copy_enter_ts = 0;
    emit_kray_event(
        tctx->req_id, encoded_ip, now, copy_dur,
        tgid, tid, tctx->parent_tid,
        tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
        LAYER_USER_ENTRY, 0, OSI_L5_SYSCALL_MEM, tctx->flags);
    return 0;
}

SEC("kprobe/handle_mm_fault")
int kprobe__handle_mm_fault(struct pt_regs *ctx)
{
    (void)ctx;
    const u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx)
        tctx->page_faults++;
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_epoll_pwait)
{
    (void)args;
    return handle_epoll_enter();
}

TRACEPOINT_PROBE(syscalls, sys_exit_epoll_pwait)
{
    return handle_epoll_exit(args->ret);
}

TRACEPOINT_PROBE(syscalls, sys_enter_epoll_wait)
{
    (void)args;
    return handle_epoll_enter();
}

TRACEPOINT_PROBE(syscalls, sys_exit_epoll_wait)
{
    return handle_epoll_exit(args->ret);
}

TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    (void)args;
    const u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx && tctx->req_id != 0 && tctx->last_stage_ts == 0)
        tctx->last_stage_ts = bpf_ktime_get_ns();
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_write)
{
    (void)args;
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int kprobe__tcp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size)
{
#ifdef KRAY_BPF_CORE
    sk   = (struct sock *)PT_REGS_PARM1(ctx);
    msg  = (struct msghdr *)PT_REGS_PARM2(ctx);
    size = (size_t)PT_REGS_PARM3(ctx);
#endif
    if (!sk || is_capture_paused())
        return 0;

    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    const u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    const u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    struct tid_ctx_t *tctx = tcp_sendmsg_resolve_ctx((u64)sk, local_port, target_port, tgid, tid, now);
    if (!tctx)
        return 0;

    tctx->handoff_unconfirmed = 0;
    tctx->in_target_sendmsg   = 1;

    struct flow_key_t egress_key = {0};
    populate_sock_flow_key(sk, &egress_key, IPPROTO_TCP, 1);

    const u64 dur_ns = kray_safe_delta_ns(now, tctx->last_stage_ts);
    const u16 pkt16  = (size > 0xFFFFUL) ? 0xFFFFU : (u16)size;
    tctx->last_stage_ts = now;
    tctx->send_enter_ts = now;
    tctx->saddr         = egress_key.saddr;
    tctx->daddr         = egress_key.daddr;
    tctx->sport         = egress_key.sport;
    tctx->dport         = egress_key.dport;
    tctx->flow_proto    = IPPROTO_TCP;
    tctx->flow_family   = egress_key.family;
    tctx->copied_bytes  = pkt16;
    tctx->send_bytes    = (u64)size;

    {
        struct flow_state_t estate = {
            .req_id = tctx->req_id, .sendmsg_ts = now,
            .pid = tgid, .tid = tid, .pkt_len = pkt16,
            .flow_proto = IPPROTO_TCP, .flow_family = egress_key.family,
        };
        egress_flow_map.update(&egress_key, &estate);
    }
    record_sock_req(sk, tctx->req_id, now, tgid, tid, tctx->parent_tid, tctx->origin_tid, IPPROTO_TCP, egress_key.family);
    record_meta_maps(tctx->req_id, egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport, egress_key.family, IPPROTO_TCP);
    emit_kray_event(
        tctx->req_id, (u64)size, now, dur_ns,
        tgid, tid, tctx->parent_tid,
        egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport,
        LAYER_USER_EXIT, 0, OSI_L4_SOCKET, tctx->flags);
    kray_maybe_capture_user_stack(ctx, tctx->req_id, tgid, tid, OSI_L4_SOCKET, dur_ns, tctx->flags);
    emit_msghdr_user_sample_if_enabled(
        tctx->req_id, now, egress_key.saddr, egress_key.daddr,
        egress_key.sport, egress_key.dport,
        KRAY_PKT_DIR_EGRESS, egress_key.family, IPPROTO_TCP, msg, size);
    return 0;
}

SEC("kretprobe/tcp_sendmsg")
int kretprobe__tcp_sendmsg(struct pt_regs *ctx)
{
    if ((int)PT_REGS_RC(ctx) < 0)
        return 0;
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    const u32 tgid = (u32)(pid_tgid >> 32);
    const u32 tid  = (u32)pid_tgid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->in_target_sendmsg != 1)
        return 0;

    const u64 now = bpf_ktime_get_ns();
    if (tctx->call_depth > 0 && (tctx->deferred_uprobe_mask & 1U) && tctx->fn_entry_ip[0] != 0) {
        tctx->deferred_uprobe_mask &= ~1U;
        emit_kray_event(
            tctx->req_id, tctx->fn_entry_ip[0],
            tctx->fn_entry_ts[0] ? tctx->fn_entry_ts[0] : now, 0ULL,
            tgid, tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_FUNC, 0, 0, tctx->flags);
    }
    const u64 base_send_ts = tctx->send_enter_ts ? tctx->send_enter_ts : tctx->last_stage_ts;
    const u64 send_wait_ns = kray_safe_delta_ns(now, base_send_ts);
    if (send_wait_ns >= 50000ULL) {
        const u64 stall_bytes = tctx->send_bytes ? tctx->send_bytes : (u64)tctx->copied_bytes;
        emit_kray_event(
            tctx->req_id, stall_bytes, now, send_wait_ns,
            tgid, tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_EXIT, 1, OSI_L4_SOCKET, tctx->flags);
    }
    cleanup_completed_tcp_sendmsg(tctx, tgid, tid);
    return 0;
}

SEC("kprobe/udp_recvmsg")
int kprobe__udp_recvmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len)
{
    (void)len;
#ifdef KRAY_BPF_CORE
    sk  = (struct sock *)PT_REGS_PARM1(ctx);
    msg = (struct msghdr *)PT_REGS_PARM2(ctx);
#endif
    return handle_udp_recvmsg_enter(sk, msg, AF_INET);
}

SEC("kretprobe/udp_recvmsg")
int kretprobe__udp_recvmsg(struct pt_regs *ctx)
{
    return handle_udp_recvmsg_exit(ctx, AF_INET);
}

SEC("kprobe/udpv6_recvmsg")
int kprobe__udpv6_recvmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len)
{
    (void)len;
#ifdef KRAY_BPF_CORE
    sk  = (struct sock *)PT_REGS_PARM1(ctx);
    msg = (struct msghdr *)PT_REGS_PARM2(ctx);
#endif
    return handle_udp_recvmsg_enter(sk, msg, AF_INET6);
}

SEC("kretprobe/udpv6_recvmsg")
int kretprobe__udpv6_recvmsg(struct pt_regs *ctx)
{
    return handle_udp_recvmsg_exit(ctx, AF_INET6);
}

TRACEPOINT_PROBE(block, block_rq_insert)
{
    return handle_block_rq_insert_common(args->dev, args->sector, (u32)args->nr_sector);
}

TRACEPOINT_PROBE(block, block_rq_issue)
{
    return handle_block_rq_issue_common(args->dev, args->sector, (u32)args->nr_sector);
}

TRACEPOINT_PROBE(block, block_rq_complete)
{
#ifdef KRAY_BPF_CORE
    return handle_block_rq_complete_args(args);
#else
    return handle_block_rq_complete_common(args->dev, args->sector, (u32)args->nr_sector);
#endif
}
