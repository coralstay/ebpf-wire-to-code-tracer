/* SPDX-License-Identifier: GPL-2.0 */
/*
 * progs/tracer_l5_syscall.bpf.c — Layer 5 Syscall, Socket Queues, MM Faults & Block I/O
 * Grounded in Rocky Linux 9.8 aarch64 (5.14.0-687.10.1.el9_8.0.1.aarch64)
 * References:
 *   - references/bcc-libbpf-tools/libbpf-tools/syscount.bpf.c
 *   - references/bcc-libbpf-tools/libbpf-tools/biolatency.bpf.c
 *   - references/bcc-libbpf-tools/libbpf-tools/biosnoop.bpf.c
 */

#include "kray_common.h"

static __always_inline void record_sock_req(
    struct sock *sk, u64 req_id, u64 now, u32 tgid, u32 tid,
    u32 ptid, u32 otid, u8 proto, u8 family)
{
    if (!sk || !req_id)
        return;
    u64 sk_key = (u64)sk;
    struct sock_req_state_t sreq = {};
    sreq.req_id      = req_id;
    sreq.ts          = now;
    sreq.pid         = tgid;
    sreq.tid         = tid;
    sreq.parent_tid  = ptid;
    sreq.origin_tid  = otid;
    sreq.flow_proto  = proto;
    sreq.flow_family = family;
    sock_req_map.update(&sk_key, &sreq);
}

SEC("kprobe/tcp_recvmsg")
int kprobe__tcp_recvmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len)
{
#ifdef KRAY_BPF_CORE
    sk  = (struct sock *)PT_REGS_PARM1(ctx);
    msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    len = (size_t)PT_REGS_PARM3(ctx);
#endif
    if (!sk)
        return 0;
    /* Ignore MSG_PEEK (0x2) pre-inspection reads so socket queue state remains intact */
    if (((int)PT_REGS_PARM5(ctx) & 2) != 0) {
        u32 peek_tid = (u32)bpf_get_current_pid_tgid();
        active_ctx_map.delete(&peek_tid);
        return 0;
    }

    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    u64 sk_key = (u64)sk;
    u8 *srole = sock_role_map.lookup(&sk_key);
    if (srole && *srole == SOCK_ROLE_CLIENT)
        return 0;

    struct flow_key_t key = {};
    populate_sock_flow_key(sk, &key, IPPROTO_TCP, 0);
    struct flow_state_t *state = ingress_flow_map.lookup(&key);

    u64 now_entry = bpf_ktime_get_ns();
    struct tid_ctx_t *existing_ctx = active_ctx_map.lookup(&tid);
    if (target_port == 0 && existing_ctx && existing_ctx->req_id != 0 &&
        existing_ctx->call_depth > 0 && local_port != existing_ctx->dport &&
        (!srole || *srole != SOCK_ROLE_SERVER))
        return 0;

    if ((!state || state->consumed == 1) && existing_ctx && existing_ctx->req_id != 0 &&
        existing_ctx->active_sk_ptr == sk_key &&
        existing_ctx->sport == key.sport && existing_ctx->dport == key.dport) {
        existing_ctx->active_sk_ptr = sk_key;
        existing_ctx->copy_enter_ts = now_entry;
        existing_ctx->copied_bytes  = 0;
        existing_ctx->page_faults   = 0;
        return 0;
    }

    u32 zero_idx = 0;
    struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
    if (!zero_template)
        return 0;

    u64 saved_epoll_wait_ns = existing_ctx ? existing_ctx->epoll_wait_ns : 0;
    u32 saved_epoll_ready_rem = existing_ctx ? existing_ctx->epoll_ready_rem : 0;
    u64 saved_copy_enter_ts = (existing_ctx && existing_ctx->req_id == 0 && existing_ctx->copy_enter_ts != 0 &&
                               now_entry >= existing_ctx->copy_enter_ts &&
                               (now_entry - existing_ctx->copy_enter_ts) < 1000000ULL)
                                  ? existing_ctx->copy_enter_ts
                                  : now_entry;

    struct tid_ctx_t *tctx = NULL;
    if (existing_ctx && existing_ctx->req_id == 0 && existing_ctx->call_depth > 0) {
        tctx = existing_ctx;
        tctx->last_stage_ts      = 0;
        tctx->send_enter_ts      = 0;
        tctx->futex_enter_ts     = 0;
        tctx->wakeup_ts          = 0;
        tctx->off_cpu_enter_ts   = 0;
        tctx->acc_off_cpu_ns     = 0;
        tctx->acc_block_io_ns    = 0;
        tctx->epoll_enter_ts     = 0;
        tctx->active_msg_name    = 0;
        tctx->page_faults        = 0;
        tctx->copied_bytes       = 0;
        tctx->flags              = 0;
        tctx->in_target_sendmsg  = 0;
        tctx->handoff_state      = 0;
        tctx->handoff_unconfirmed = 0;
    } else {
        active_ctx_map.update(&tid, zero_template);
        tctx = active_ctx_map.lookup(&tid);
        if (!tctx)
            return 0;
    }

    tctx->pid = tgid;
    tctx->tid = tid;
    tctx->origin_tid = tid;
    tctx->active_sk_ptr = (u64)sk;
    tctx->copy_enter_ts = saved_copy_enter_ts;
    tctx->epoll_wait_ns = saved_epoll_wait_ns;
    tctx->epoll_ready_rem = saved_epoll_ready_rem;

    /* Only consume at entry if tcp_v4_rcv / tcp_v6_rcv has already queued the SKB (tcp_rcv_ts != 0);
     * otherwise the packet is still in L2/L3 SoftIRQ transit (e.g. before do_xdp_generic on loopback),
     * and kretprobe__skb_copy_datagram_iter / kretprobe__tcp_recvmsg will consume it after sk_wait_data(). */
    if (state && state->consumed == 0 && state->tcp_rcv_ts != 0) {
        u64 now = bpf_ktime_get_ns();
        state->consumed = 1;
        state->pid      = tgid;
        state->tid      = tid;
        tctx->req_id        = state->req_id;
        tctx->last_stage_ts = now;
        tctx->req_start_ts  = now;
        tctx->saddr         = key.saddr;
        tctx->daddr         = key.daddr;
        tctx->sport         = key.sport;
        tctx->dport         = key.dport;
        tctx->flow_proto    = IPPROTO_TCP;
        tctx->flow_family   = key.family;
        tctx->handoff_unconfirmed = 0;
        {
            u8 role_s = SOCK_ROLE_SERVER;
            sock_role_map.update(&sk_key, &role_s);
        }

        u64 dwell_ns = state->tcp_rcv_ts ? (now - state->tcp_rcv_ts) : 0ULL;
        if (tctx->call_depth == 0) {
            publish_handoff_slot_ex(
                tgid, state->req_id, now, now, tid,
                key.saddr, key.daddr, key.sport, key.dport,
                (u8)bpf_get_smp_processor_id(), IPPROTO_TCP, key.family);
            tctx->handoff_state = 1;
        } else {
            tctx->handoff_state = 2;
        }

        record_sock_req(sk, state->req_id, now, tgid, tid, 0, tid, IPPROTO_TCP, key.family);
        record_meta_maps(state->req_id, key.saddr, key.daddr, key.sport, key.dport, key.family, IPPROTO_TCP);
        emit_kray_event(
            state->req_id, (u64)state->pkt_len, now, dwell_ns,
            tgid, tid, 0,
            key.saddr, key.daddr, key.sport, key.dport,
            LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, state->tcp_flags);
    }
    return 0;
}

SEC("kretprobe/tcp_recvmsg")
int kretprobe__tcp_recvmsg(struct pt_regs *ctx)
{
    int copied = (int)PT_REGS_RC(ctx);
    if (copied <= 0)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || !tctx->active_sk_ptr)
        return 0;

    if (tctx->req_id == 0) {
        struct sock *sk = (struct sock *)tctx->active_sk_ptr;
        struct flow_key_t key = {};
        populate_sock_flow_key(sk, &key, IPPROTO_TCP, 0);

        struct flow_state_t *state = ingress_flow_map.lookup(&key);
        if (state && state->consumed == 0) {
            u64 now = bpf_ktime_get_ns();
            state->consumed = 1;
            state->pid      = tgid;
            state->tid      = tid;
            tctx->req_id        = state->req_id;
            tctx->last_stage_ts = now;
            tctx->req_start_ts  = now;
            tctx->saddr         = key.saddr;
            tctx->daddr         = key.daddr;
            tctx->sport         = key.sport;
            tctx->dport         = key.dport;
            tctx->flow_proto    = IPPROTO_TCP;
            tctx->flow_family   = key.family;
            tctx->handoff_unconfirmed = 0;
            {
                u64 sk_k = (u64)sk;
                u8 role_s = SOCK_ROLE_SERVER;
                sock_role_map.update(&sk_k, &role_s);
            }

            u64 dwell_ns = state->tcp_rcv_ts ? (now - state->tcp_rcv_ts) : 0ULL;
            if (tctx->call_depth == 0) {
                publish_handoff_slot_ex(
                    tgid, state->req_id, now, now, tid,
                    key.saddr, key.daddr, key.sport, key.dport,
                    (u8)bpf_get_smp_processor_id(), IPPROTO_TCP, key.family);
                tctx->handoff_state = 1;
            } else {
                tctx->handoff_state = 2;
            }

            record_sock_req(sk, state->req_id, now, tgid, tid, 0, tid, IPPROTO_TCP, key.family);
        record_meta_maps(state->req_id, key.saddr, key.daddr, key.sport, key.dport, key.family, IPPROTO_TCP);
            emit_kray_event(
                state->req_id, (u64)copied, now, dwell_ns,
                tgid, tid, 0,
                key.saddr, key.daddr, key.sport, key.dport,
                LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, state->tcp_flags);
        }
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_read)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx) {
        u32 zero_idx = 0;
        struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
        if (!zero_template)
            return 0;
        active_ctx_map.update(&tid, zero_template);
        tctx = active_ctx_map.lookup(&tid);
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
    u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx)
        return 0;

    if (tctx->copy_enter_ts == 0 || tctx->copied_bytes == 0)
        tctx->copy_enter_ts = bpf_ktime_get_ns();
    tctx->copied_bytes += (u16)args->len;
    return 0;
}

SEC("kretprobe/skb_copy_datagram_iter")
int kretprobe__skb_copy_datagram_iter(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->copy_enter_ts == 0)
        return 0;

    u64 now = bpf_ktime_get_ns();
    if (tctx->req_id == 0 && tctx->active_sk_ptr != 0) {
        struct sock *sk = (struct sock *)tctx->active_sk_ptr;
        struct flow_key_t key = {};
        populate_sock_flow_key(sk, &key, IPPROTO_TCP, 0);
        struct flow_state_t *state = ingress_flow_map.lookup(&key);
        if (state && state->consumed == 0) {
            if (state->tcp_rcv_ts != 0 && tctx->copy_enter_ts < state->tcp_rcv_ts)
                tctx->copy_enter_ts = now;
            u64 bind_now = tctx->copy_enter_ts;
            state->consumed     = 1;
            state->pid          = tgid;
            state->tid          = tid;
            tctx->req_id        = state->req_id;
            tctx->last_stage_ts = bind_now;
            tctx->req_start_ts  = bind_now;
            tctx->saddr         = key.saddr;
            tctx->daddr         = key.daddr;
            tctx->sport         = key.sport;
            tctx->dport         = key.dport;
            tctx->flow_proto    = IPPROTO_TCP;
            tctx->flow_family   = key.family;
            tctx->handoff_unconfirmed = 0;
            {
                u64 sk_k = (u64)sk;
                u8 role_s = SOCK_ROLE_SERVER;
                sock_role_map.update(&sk_k, &role_s);
            }

            u64 dwell_ns = (state->tcp_rcv_ts && bind_now > state->tcp_rcv_ts)
                               ? (bind_now - state->tcp_rcv_ts)
                               : 0ULL;
            if (tctx->call_depth == 0) {
                publish_handoff_slot_ex(
                    tgid, state->req_id, bind_now, bind_now, tid,
                    key.saddr, key.daddr, key.sport, key.dport,
                    (u8)bpf_get_smp_processor_id(), IPPROTO_TCP, key.family);
                tctx->handoff_state = 1;
            } else {
                tctx->handoff_state = 2;
            }

            record_sock_req(sk, state->req_id, now, tgid, tid, 0, tid, IPPROTO_TCP, key.family);
        record_meta_maps(state->req_id, key.saddr, key.daddr, key.sport, key.dport, key.family, IPPROTO_TCP);
            emit_kray_event(
                state->req_id, (u64)tctx->copied_bytes, bind_now, dwell_ns,
                tgid, tid, 0,
                key.saddr, key.daddr, key.sport, key.dport,
                LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, state->tcp_flags);
        }
    }

    if (tctx->req_id == 0)
        return 0;

    u64 copy_dur = (now > tctx->copy_enter_ts) ? (now - tctx->copy_enter_ts) : 0ULL;
    u64 encoded_ip = ((u64)tctx->page_faults << 32) | (u64)tctx->copied_bytes;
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
    u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx)
        tctx->page_faults++;
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_epoll_pwait)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u64 now  = bpf_ktime_get_ns();

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx) {
        u32 target_pid = get_target_pid();
        if (target_pid != 0 && tgid != target_pid)
            return 0;
        u32 zero_idx = 0;
        struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
        if (!zero_template)
            return 0;
        active_ctx_map.update(&tid, zero_template);
        tctx = active_ctx_map.lookup(&tid);
        if (tctx) {
            tctx->pid = tgid;
            tctx->tid = tid;
        }
    }
    if (tctx) {
        tctx->epoll_enter_ts = now;
        if (tctx->call_depth == 0) {
            tctx->req_id         = 0;
            tctx->wakeup_ts      = 0;
            tctx->futex_enter_ts = 0;
            tctx->handoff_state  = 0;
        }
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_epoll_pwait)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->epoll_enter_ts == 0)
        return 0;

    if (args->ret <= 0) {
        tctx->epoll_enter_ts  = 0;
        tctx->epoll_wait_ns   = 0;
        tctx->epoll_ready_rem = 0;
        return 0;
    }

    u64 now = bpf_ktime_get_ns();
    tctx->epoll_wait_ns   = (now > tctx->epoll_enter_ts) ? (now - tctx->epoll_enter_ts) : 0;
    tctx->epoll_ready_rem = (u32)args->ret;
    tctx->epoll_enter_ts  = 0;
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_epoll_wait)
{
    return tracepoint__syscalls__sys_enter_epoll_pwait((tp_args_syscalls_sys_enter_epoll_pwait_t *)args);
}

TRACEPOINT_PROBE(syscalls, sys_exit_epoll_wait)
{
    return tracepoint__syscalls__sys_exit_epoll_pwait((tp_args_syscalls_sys_exit_epoll_pwait_t *)args);
}

TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx && tctx->req_id != 0)
        tctx->last_stage_ts = bpf_ktime_get_ns();
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_write)
{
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
    if (!sk)
        return 0;

    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    u64 now = bpf_ktime_get_ns();
    u64 sk_key = (u64)sk;
    u8 *srole = sock_role_map.lookup(&sk_key);
    if (srole && *srole == SOCK_ROLE_CLIENT)
        return 0;
    struct sock_req_state_t *sreq = sock_req_map.lookup(&sk_key);
    bool valid_sreq = (sreq && sreq->req_id != 0 && sreq->pid == tgid &&
                       now >= sreq->ts && (now - sreq->ts) < 5000000000ULL);
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (target_port == 0 && tctx && tctx->req_id != 0 && !valid_sreq &&
        (!srole || *srole != SOCK_ROLE_SERVER) &&
        local_port != tctx->dport && local_port != tctx->sport) {
        u8 role_c = SOCK_ROLE_CLIENT;
        sock_role_map.update(&sk_key, &role_c);
        return 0;
    }
    if (!tctx) {
        if (!valid_sreq)
            return 0;
        u32 zero_idx = 0;
        struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
        if (!zero_template)
            return 0;
        active_ctx_map.update(&tid, zero_template);
        tctx = active_ctx_map.lookup(&tid);
        if (!tctx)
            return 0;
        tctx->req_id        = sreq->req_id;
        tctx->req_start_ts  = sreq->ts;
        tctx->last_stage_ts = sreq->ts;
        tctx->pid           = tgid;
        tctx->tid           = tid;
        tctx->parent_tid    = sreq->parent_tid ? sreq->parent_tid : ((sreq->tid != tid) ? sreq->tid : 0);
        tctx->origin_tid    = sreq->origin_tid;
        tctx->flow_proto    = sreq->flow_proto ? sreq->flow_proto : IPPROTO_TCP;
        tctx->flow_family   = sreq->flow_family;
        if (tctx->parent_tid != 0 && tctx->parent_tid != tid)
            tctx->flags |= FLAG_THREAD_HANDOFF;
    } else if (tctx->req_id == 0 || (valid_sreq && sreq->req_id != tctx->req_id)) {
        if (tctx->req_id == 0 && !valid_sreq)
            return 0;
        if (valid_sreq) {
            tctx->req_id        = sreq->req_id;
            tctx->req_start_ts  = sreq->ts;
            tctx->last_stage_ts = sreq->ts;
            tctx->pid           = tgid;
            tctx->tid           = tid;
            tctx->parent_tid    = sreq->parent_tid ? sreq->parent_tid : ((sreq->tid != tid) ? sreq->tid : 0);
            tctx->origin_tid    = sreq->origin_tid;
            tctx->flow_proto    = sreq->flow_proto ? sreq->flow_proto : IPPROTO_TCP;
            tctx->flow_family   = sreq->flow_family;
            if (tctx->parent_tid != 0 && tctx->parent_tid != tid)
                tctx->flags |= FLAG_THREAD_HANDOFF;
        }
    }

    tctx->handoff_unconfirmed = 0;
    tctx->in_target_sendmsg = 1;

    struct flow_key_t egress_key = {};
    populate_sock_flow_key(sk, &egress_key, IPPROTO_TCP, 1);

    u64 dur_ns = (tctx->last_stage_ts && now > tctx->last_stage_ts) ? (now - tctx->last_stage_ts) : 0ULL;
    u16 pkt16  = (size > 0xFFFFUL) ? 0xFFFFU : (u16)size;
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

    struct flow_state_t estate = {};
    estate.req_id      = tctx->req_id;
    estate.sendmsg_ts  = now;
    estate.pid         = tgid;
    estate.tid         = tid;
    estate.pkt_len     = pkt16;
    estate.flow_proto  = IPPROTO_TCP;
    estate.flow_family = egress_key.family;
    egress_flow_map.update(&egress_key, &estate);

    record_sock_req(sk, tctx->req_id, now, tgid, tid, tctx->parent_tid, tctx->origin_tid, IPPROTO_TCP, egress_key.family);
    record_meta_maps(tctx->req_id, egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport, egress_key.family, IPPROTO_TCP);
    emit_kray_event(
        tctx->req_id, (u64)size, now, dur_ns,
        tgid, tid, tctx->parent_tid,
        egress_key.saddr, egress_key.daddr, egress_key.sport, egress_key.dport,
        LAYER_USER_EXIT, 0, OSI_L4_SOCKET, tctx->flags);
    return 0;
}

SEC("kretprobe/tcp_sendmsg")
int kretprobe__tcp_sendmsg(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (tctx && tctx->in_target_sendmsg == 1) {
        u64 now = bpf_ktime_get_ns();
        if (tctx->call_depth > 0 && (tctx->deferred_uprobe_mask & 1U) && tctx->fn_entry_ip[0] != 0) {
            tctx->deferred_uprobe_mask &= ~1U;
            emit_kray_event(
                tctx->req_id, tctx->fn_entry_ip[0],
                tctx->fn_entry_ts[0] ? tctx->fn_entry_ts[0] : now, 0ULL,
                tgid, tid, tctx->parent_tid,
                tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
                LAYER_USER_FUNC, 0, 0, tctx->flags);
        }
        u64 base_send_ts = tctx->send_enter_ts ? tctx->send_enter_ts : tctx->last_stage_ts;
        u64 send_wait_ns = (base_send_ts && now > base_send_ts)
                               ? (now - base_send_ts)
                               : 0;
        /* If tcp_sendmsg blocked inside sk_stream_wait_memory() due to sk_sndbuf
         * saturation / Slow Consumer backpressure (>100us), emit the exact stall. */
        if (send_wait_ns >= 50000ULL) {
            u64 stall_bytes = tctx->send_bytes ? tctx->send_bytes : (u64)tctx->copied_bytes;
            emit_kray_event(
                tctx->req_id, stall_bytes, now, send_wait_ns,
                tgid, tid, tctx->parent_tid,
                tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
                LAYER_USER_EXIT, 1, OSI_L4_SOCKET, tctx->flags);
        }
        u64 completed_req_id = tctx->req_id;
        u32 ptid = tctx->parent_tid;
        u32 otid = tctx->origin_tid;
        retire_handoff_slot(tgid, completed_req_id);
        if (ptid != 0 && ptid != tid) {
            struct tid_ctx_t *pctx = active_ctx_map.lookup(&ptid);
            if (pctx && pctx->req_id == completed_req_id)
                active_ctx_map.delete(&ptid);
        }
        if (otid != 0 && otid != tid && otid != ptid) {
            struct tid_ctx_t *octx = active_ctx_map.lookup(&otid);
            if (octx && octx->req_id == completed_req_id)
                active_ctx_map.delete(&otid);
        }
        struct flow_key_t eg_key = {};
        eg_key.saddr  = tctx->saddr;
        eg_key.daddr  = tctx->daddr;
        eg_key.sport  = tctx->sport;
        eg_key.dport  = tctx->dport;
        eg_key.proto  = IPPROTO_TCP;
        eg_key.family = tctx->flow_family ? tctx->flow_family : AF_INET;
        egress_flow_map.delete(&eg_key);
        if (!tctx->flow_family) {
            eg_key.family = AF_INET6;
            egress_flow_map.delete(&eg_key);
        }
        if (completed_req_id != 0)
            req_exemplar_map.delete(&completed_req_id);

        struct flow_key_t ing_key = {};
        ing_key.saddr  = tctx->daddr;
        ing_key.daddr  = tctx->saddr;
        ing_key.sport  = tctx->dport;
        ing_key.dport  = tctx->sport;
        ing_key.proto  = IPPROTO_TCP;
        ing_key.family = AF_INET;
        ingress_flow_map.delete(&ing_key);
        ing_key.family = AF_INET6;
        ingress_flow_map.delete(&ing_key);

        if (tctx->call_depth == 0)
            active_ctx_map.delete(&tid);
        else
            tctx->in_target_sendmsg = 2;
    }
    return 0;
}

static __always_inline int handle_udp_recvmsg_enter(struct sock *sk, struct msghdr *msg, u8 default_family)
{
    if (!sk || !msg)
        return 0;
    u16 local_port = 0;
    bpf_probe_read_kernel(&local_port, sizeof(local_port), &sk->__sk_common.skc_num);
    u16 target_port = get_target_port();
    if (target_port != 0 && local_port != target_port)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;
    u32 target_pid = get_target_pid();
    if (target_pid != 0 && tgid != target_pid)
        return 0;

    struct tid_ctx_t *existing_ctx = active_ctx_map.lookup(&tid);
    struct tid_ctx_t *tctx = NULL;
    if (existing_ctx && existing_ctx->req_id == 0 && existing_ctx->call_depth > 0) {
        tctx = existing_ctx;
        tctx->last_stage_ts      = 0;
        tctx->send_enter_ts      = 0;
        tctx->futex_enter_ts     = 0;
        tctx->wakeup_ts          = 0;
        tctx->off_cpu_enter_ts   = 0;
        tctx->acc_off_cpu_ns     = 0;
        tctx->acc_block_io_ns    = 0;
        tctx->copy_enter_ts      = 0;
        tctx->epoll_enter_ts     = 0;
        tctx->page_faults        = 0;
        tctx->copied_bytes       = 0;
        tctx->flags              = 0;
        tctx->in_target_sendmsg  = 0;
        tctx->handoff_state      = 0;
        tctx->handoff_unconfirmed = 0;
    } else {
        u32 zero_idx = 0;
        struct tid_ctx_t *zero_template = zero_ctx_map.lookup(&zero_idx);
        if (!zero_template)
            return 0;
        active_ctx_map.update(&tid, zero_template);
        tctx = active_ctx_map.lookup(&tid);
        if (!tctx)
            return 0;
    }

    u16 sk_fam = 0;
    bpf_probe_read_kernel(&sk_fam, sizeof(sk_fam), &sk->__sk_common.skc_family);
    u32 loc_daddr = 0;
    u8  loc_fam = default_family ? default_family : AF_INET;
    if (sk_fam == AF_INET6 || default_family == AF_INET6) {
        struct kray_ipv6_addr_t loc6 = {};
        bpf_probe_read_kernel(loc6.addr, sizeof(loc6.addr), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        int is_v4_mapped = (loc6.addr[0] == 0 && loc6.addr[1] == 0 && loc6.addr[2] == bpf_htonl(0x0000ffff));
        if (is_v4_mapped) {
            loc_daddr = loc6.addr[3];
            loc_fam   = AF_INET;
        } else {
            loc_daddr = fold_ipv6_addr32(loc6.addr);
            if ((loc6.addr[0] | loc6.addr[1] | loc6.addr[2] | loc6.addr[3]) != 0)
                ipv6_addr_map.update(&loc_daddr, &loc6);
            loc_fam = AF_INET6;
        }
    } else {
        bpf_probe_read_kernel(&loc_daddr, sizeof(loc_daddr), &sk->__sk_common.skc_rcv_saddr);
        loc_fam = AF_INET;
    }

    void *msg_name = NULL;
    bpf_probe_read_kernel(&msg_name, sizeof(msg_name), &msg->msg_name);
    tctx->pid             = tgid;
    tctx->tid             = tid;
    tctx->origin_tid      = tid;
    tctx->daddr           = loc_daddr;
    tctx->dport           = local_port;
    tctx->flow_proto      = IPPROTO_UDP;
    tctx->flow_family     = loc_fam;
    tctx->recv_is_ipv6    = (loc_fam == AF_INET6) ? 1 : 0;
    tctx->active_sk_ptr   = (u64)sk;
    tctx->active_msg_name = (u64)msg_name;
    return 0;
}

static __always_inline int handle_udp_recvmsg_exit(struct pt_regs *ctx, u8 default_family)
{
    int copied = (int)PT_REGS_RC(ctx);
    if (copied <= 0)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid  = (u32)pid_tgid;

    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx)
        return 0;

    struct flow_key_t key = {};
    key.daddr  = tctx->daddr;
    key.dport  = tctx->dport;
    key.proto  = IPPROTO_UDP;
    key.family = tctx->flow_family ? tctx->flow_family : (default_family ? default_family : AF_INET);

    if (tctx->active_msg_name != 0) {
        u16 msg_fam = 0;
        bpf_probe_read_kernel(&msg_fam, sizeof(msg_fam), (void *)tctx->active_msg_name);
        if (msg_fam == AF_INET || (msg_fam == 0 && key.family != AF_INET6)) {
            u16 sin_port_be = 0;
            u32 sin_addr = 0;
            bpf_probe_read_kernel(&sin_port_be, sizeof(sin_port_be), (void *)(tctx->active_msg_name + 2));
            bpf_probe_read_kernel(&sin_addr, sizeof(sin_addr), (void *)(tctx->active_msg_name + 4));
            key.saddr  = sin_addr;
            key.sport  = bpf_ntohs(sin_port_be);
            key.family = AF_INET;
        } else if (msg_fam == AF_INET6) {
            u16 sin6_port_be = 0;
            struct kray_ipv6_addr_t sin6_addr = {};
            bpf_probe_read_kernel(&sin6_port_be, sizeof(sin6_port_be), (void *)(tctx->active_msg_name + 2));
            bpf_probe_read_kernel(sin6_addr.addr, sizeof(sin6_addr.addr), (void *)(tctx->active_msg_name + 8));
            int is_v4_mapped = (sin6_addr.addr[0] == 0 && sin6_addr.addr[1] == 0 &&
                                sin6_addr.addr[2] == bpf_htonl(0x0000ffff));
            if (is_v4_mapped) {
                key.saddr  = sin6_addr.addr[3];
                key.family = AF_INET;
            } else {
                u32 s_hash = fold_ipv6_addr32(sin6_addr.addr);
                if ((sin6_addr.addr[0] | sin6_addr.addr[1] | sin6_addr.addr[2] | sin6_addr.addr[3]) != 0)
                    ipv6_addr_map.update(&s_hash, &sin6_addr);
                key.saddr  = s_hash;
                key.family = AF_INET6;
            }
            key.sport = bpf_ntohs(sin6_port_be);
        }
    }

    if ((key.saddr == 0 || key.sport == 0) && tctx->active_sk_ptr != 0)
        populate_sock_flow_key((struct sock *)tctx->active_sk_ptr, &key, IPPROTO_UDP, 0);

    struct flow_state_t *state = ingress_flow_map.lookup(&key);
    if (!state) {
        struct flow_key_t port_key = {};
        port_key.daddr  = 0;
        port_key.dport  = tctx->dport;
        port_key.proto  = IPPROTO_UDP;
        port_key.family = key.family;
        state = ingress_flow_map.lookup(&port_key);
    }
    if (state) {
        u64 now = bpf_ktime_get_ns();
        state->consumed     = 1;
        state->pid          = tgid;
        state->tid          = tid;
        tctx->req_id        = state->req_id;
        tctx->last_stage_ts = now;
        tctx->req_start_ts  = now;
        tctx->saddr         = key.saddr;
        tctx->daddr         = key.daddr;
        tctx->sport         = key.sport;
        tctx->dport         = key.dport;
        tctx->flow_proto    = IPPROTO_UDP;
        tctx->flow_family   = key.family;
        u64 dwell_ns = state->tcp_rcv_ts ? (now - state->tcp_rcv_ts) : 0ULL;
        if (tctx->call_depth == 0) {
            publish_handoff_slot_ex(
                tgid, state->req_id, now, now, tid,
                key.saddr, key.daddr, key.sport, key.dport,
                (u8)bpf_get_smp_processor_id(), IPPROTO_UDP, key.family);
            tctx->handoff_state = 1;
        } else {
            tctx->handoff_state = 2;
        }
        record_meta_maps(state->req_id, key.saddr, key.daddr, key.sport, key.dport, key.family, IPPROTO_UDP);
        emit_kray_event(
            state->req_id, (u64)copied, now, dwell_ns,
            tgid, tid, 0,
            key.saddr, key.daddr, key.sport, key.dport,
            LAYER_USER_ENTRY, 0, OSI_L4_SOCKET, FLAG_NONE);
    }
    return 0;
}

SEC("kprobe/udp_recvmsg")
int kprobe__udp_recvmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len)
{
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
    u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->req_id == 0)
        return 0;

    struct bio_key_t bkey = {};
    bkey.dev    = args->dev;
    bkey.sector = args->sector;

    struct bio_state_t bstate = {};
    bstate.issue_ts = bpf_ktime_get_ns();
    bstate.req_id   = tctx->req_id;
    bstate.tid      = tid;
    bstate.bytes    = (u32)args->nr_sector * 512;
    inflight_bio_map.update(&bkey, &bstate);
    return 0;
}

TRACEPOINT_PROBE(block, block_rq_issue)
{
    struct bio_key_t bkey = {};
    bkey.dev    = args->dev;
    bkey.sector = args->sector;

    struct bio_state_t *existing = inflight_bio_map.lookup(&bkey);
    if (existing) {
        existing->issue_ts = bpf_ktime_get_ns();
        return 0;
    }

    u32 tid = (u32)bpf_get_current_pid_tgid();
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&tid);
    if (!tctx || tctx->req_id == 0)
        return 0;

    struct bio_state_t bstate = {};
    bstate.issue_ts = bpf_ktime_get_ns();
    bstate.req_id   = tctx->req_id;
    bstate.tid      = tid;
    bstate.bytes    = (u32)args->nr_sector * 512;
    inflight_bio_map.update(&bkey, &bstate);
    return 0;
}

TRACEPOINT_PROBE(block, block_rq_complete)
{
    struct bio_key_t bkey = {};
    bkey.dev    = args->dev;
    bkey.sector = args->sector;

    struct bio_state_t *bstate = inflight_bio_map.lookup(&bkey);
    if (!bstate)
        return 0;

    u64 now = bpf_ktime_get_ns();
    u64 bio_dur = now - bstate->issue_ts;
    u64 bio_bytes = (u64)args->nr_sector * 512;

    u32 orig_tid = bstate->tid;
    struct tid_ctx_t *tctx = active_ctx_map.lookup(&orig_tid);
    if (tctx) {
        tctx->acc_block_io_ns += bio_dur;
        u64 encoded_ip = ((u64)tctx->page_faults << 32) | bio_bytes;
        emit_kray_event(
            bstate->req_id, encoded_ip, now, bio_dur,
            tctx->pid, orig_tid, tctx->parent_tid,
            tctx->saddr, tctx->daddr, tctx->sport, tctx->dport,
            LAYER_USER_ENTRY, 0, OSI_L5_SYSCALL_MEM, tctx->flags);
    }
    inflight_bio_map.delete(&bkey);
    return 0;
}
