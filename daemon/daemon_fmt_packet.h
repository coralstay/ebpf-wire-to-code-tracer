/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_fmt_packet.h — Opt-In 200-Byte Live Packet Sample Formatter
 * ==============================================================================
 * Modern C17 module (forward-declared top-down layout):
 *   Public entrypoint first (handle_pkt_sample), followed by hex/ASCII and
 *   encapsulation/protocol string helpers.
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_FMT_PACKET_H
#define KRAY_DAEMON_FMT_PACKET_H

#include "daemon_fmt_labels.h"

/* Forward declarations (top-down stepdown order) */
static void emit_pkt_sample_text(
    const struct kray_pkt_sample_t *pkt,
    uint16_t cap,
    const char *dir_str,
    const char *encap_str,
    const char *proto_str,
    const char *src_ip_str,
    const char *dst_ip_str,
    const char *hex_buf);
static void encode_hex_bytes(const uint8_t *src, uint16_t len, char *out_hex);
static const char *pkt_encap_name(uint8_t encap);
static const char *pkt_proto_name(uint8_t family, uint8_t proto);

static void handle_pkt_sample(const struct kray_pkt_sample_t *pkt)
{
    if (!config.capture_packets)
        return;

    uint16_t cap = pkt->cap_len;
    if (cap > KRAY_PKT_SAMPLE_MAX_BYTES)
        cap = KRAY_PKT_SAMPLE_MAX_BYTES;
    if (cap == 0)
        return;

    s_captured_pkt_samples++;
    char src_ip_str[INET6_ADDRSTRLEN] = "0.0.0.0";
    char dst_ip_str[INET6_ADDRSTRLEN] = "0.0.0.0";
    format_kray_ip(pkt->src_ip, pkt->family, src_ip_str, sizeof(src_ip_str));
    format_kray_ip(pkt->dst_ip, pkt->family, dst_ip_str, sizeof(dst_ip_str));

    const char *dir_str   = (pkt->direction == KRAY_PKT_DIR_EGRESS) ? "OUT" : "IN";
    const char *encap_str = pkt_encap_name(pkt->encap);
    const char *proto_str = pkt_proto_name(pkt->family, pkt->proto);

    char hex_buf[KRAY_PKT_SAMPLE_MAX_BYTES * 2 + 1] = {0};
    encode_hex_bytes(pkt->data, cap, hex_buf);

    if (config.json_output) {
        printf("{\"type\":\"packet_sample\",\"req_id\":\"0x%llx\",\"ts\":%llu,"
               "\"dir\":\"%s\",\"encap\":\"%s\",\"proto\":\"%s\",\"family\":%u,"
               "\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"src_port\":%u,\"dst_port\":%u,"
               "\"orig_len\":%u,\"cap_len\":%u,\"hex\":\"%s\"}\n",
               (unsigned long long)pkt->req_id,
               (unsigned long long)pkt->timestamp,
               dir_str, encap_str, proto_str, (unsigned int)pkt->family,
               src_ip_str, dst_ip_str, (unsigned int)pkt->src_port, (unsigned int)pkt->dst_port,
               (unsigned int)pkt->orig_len, (unsigned int)cap, hex_buf);
    } else {
        emit_pkt_sample_text(pkt, cap, dir_str, encap_str, proto_str, src_ip_str, dst_ip_str, hex_buf);
    }
    if (fflush(stdout) == EOF || ferror(stdout))
        exiting = 1;
}

static void emit_pkt_sample_text(
    const struct kray_pkt_sample_t *pkt,
    uint16_t cap,
    const char *dir_str,
    const char *encap_str,
    const char *proto_str,
    const char *src_ip_str,
    const char *dst_ip_str,
    const char *hex_buf)
{
    const bool out_color = kray_stream_use_color(STDOUT_FILENO);
    const char *color_dir = out_color
        ? ((pkt->direction == KRAY_PKT_DIR_EGRESS) ? "\033[1;35m" : "\033[1;36m")
        : "";
    const char *color_rst = out_color ? "\033[0m" : "";

    char ascii_buf[KRAY_PKT_SAMPLE_MAX_BYTES + 1] = {0};
    for (uint16_t idx = 0; idx < cap; idx++) {
        const uint8_t byte_val = pkt->data[idx];
        ascii_buf[idx] = (byte_val >= 32U && byte_val <= 126U) ? (char)byte_val : '.';
    }
    ascii_buf[cap] = '\0';

    printf("%s[PKT %-3s %s/%s]%s req:0x%016llx %s:%u -> %s:%u (%u/%u B)\n",
           color_dir, dir_str, proto_str, encap_str, color_rst,
           (unsigned long long)pkt->req_id,
           src_ip_str, (unsigned int)pkt->src_port,
           dst_ip_str, (unsigned int)pkt->dst_port,
           (unsigned int)cap, (unsigned int)pkt->orig_len);
    printf("   ascii: %.96s%s\n", ascii_buf, (cap > 96U) ? "..." : "");
    printf("   hex  : %.96s%s\n", hex_buf, (cap > 48U) ? "..." : "");
}

static void encode_hex_bytes(const uint8_t *src, uint16_t len, char *out_hex)
{
    static const char hex_digits[] = "0123456789abcdef";
    for (uint16_t idx = 0; idx < len; idx++) {
        const uint8_t byte_val = src[idx];
        out_hex[idx * 2]     = hex_digits[(byte_val >> 4) & 0x0FU];
        out_hex[idx * 2 + 1] = hex_digits[byte_val & 0x0FU];
    }
    out_hex[len * 2] = '\0';
}

static const char *pkt_encap_name(uint8_t encap)
{
    if (encap == KRAY_PKT_ENCAP_ETH)
        return "eth";
    if (encap == KRAY_PKT_ENCAP_IP)
        return "ip";
    return "raw";
}

static const char *pkt_proto_name(uint8_t family, uint8_t proto)
{
    if (proto == 0xFEU) return "ARP";
    if (proto == IPPROTO_ICMP) return "ICMP";
    if (proto == IPPROTO_ICMPV6) return "ICMPv6";
    if (proto == IPPROTO_UDP) return "UDP";
    if (proto == PROTO_UNIX_TAG || family == KRAY_AF_UNIX) return "UNIX";
    return "TCP";
}

#endif /* KRAY_DAEMON_FMT_PACKET_H */
