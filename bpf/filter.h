/* SPDX-License-Identifier: MIT */
#ifndef TERRABPF_FILTER_H
#define TERRABPF_FILTER_H

#include "abi.h"

#ifdef _MSC_VER
#define TB_INLINE static __forceinline
#ifndef __clang__
#define __builtin_memcpy memcpy
#endif
#else
#define TB_INLINE static inline __attribute__((always_inline))
#endif

#ifdef __BPF__
#define TB_BOUNDED_LOOP _Pragma("clang loop unroll(disable)")
#else
#define TB_BOUNDED_LOOP
#endif

#define TB_ETH_IP 0x0800
#define TB_ETH_IP6 0x86dd
#define TB_ETH_VLAN 0x8100
#define TB_ETH_QINQ 0x88a8

#define TB_ICMP 1
#define TB_TCP 6
#define TB_UDP 17
#define TB_ICMPV6 58
#define TB_IPV6_NONE 59

struct tb_packet {
    tb_u8 source[16], dest[16];
    tb_u8 source_hw[6], dest_hw[6];
    tb_u16 ether, vlan;
    tb_u16 sport, dport;
    tb_u8 family, protocol, fragment, icmp;
    tb_u8 has_vlan, has_protocol, has_ports, has_icmp;
};

TB_INLINE tb_u16 tb_be16(const tb_u8 *p)
{
    return ((tb_u16)p[0] << 8) | p[1];
}

TB_INLINE int tb_is_vlan(tb_u16 ether)
{
    return ether == TB_ETH_VLAN || ether == TB_ETH_QINQ;
}

TB_INLINE int tb_parse_l2(const tb_u8 *data, const tb_u8 *end,
                          struct tb_packet *packet, tb_u32 *offset)
{
    tb_u32 pos = 14;
    if (data + 14 > end)
        return 0;
    __builtin_memcpy(packet->dest_hw, data, 6);
    __builtin_memcpy(packet->source_hw, data + 6, 6);
    packet->ether = tb_be16(data + 12);
    if (tb_is_vlan(packet->ether)) {
        if (data + 18 > end)
            return 0;
        packet->has_vlan = 1;
        packet->vlan = tb_be16(data + 14) & 0x0fff;
        packet->ether = tb_be16(data + 16);
        pos = 18;
        if (tb_is_vlan(packet->ether)) {
            if (data + 22 > end)
                return 0;
            packet->ether = tb_be16(data + 20);
            pos = 22;
            if (tb_is_vlan(packet->ether))
                return 0;
        }
    }
    if (packet->ether == TB_ETH_IP)
        packet->family = TB_IPV4;
    else if (packet->ether == TB_ETH_IP6)
        packet->family = TB_IPV6;
    *offset = pos;
    return 1;
}

TB_INLINE int tb_ipv6_extension(tb_u8 next)
{
    return next == 0 || next == 43 || next == 44 || next == 51 || next == 60;
}

TB_INLINE int tb_parse_ipv4(const tb_u8 *data, const tb_u8 *end,
                            struct tb_packet *packet, tb_u32 *offset, tb_u32 *limit)
{
    const tb_u8 *ip = data + *offset;
    tb_u32 header, length;
    tb_u16 fragment;
    if (ip + 20 > end || ip[0] >> 4 != 4)
        return 0;
    header = (ip[0] & 15U) * 4;
    length = tb_be16(ip + 2);
    if (header < 20 || length < header || ip + length > end)
        return 0;
    __builtin_memcpy(packet->source, ip + 12, 4);
    __builtin_memcpy(packet->dest, ip + 16, 4);
    packet->protocol = ip[9];
    packet->has_protocol = 1;
    fragment = tb_be16(ip + 6);
    if (fragment & 0x1fff)
        packet->fragment = TB_LATER_FRAGMENT;
    else if (fragment & 0x2000)
        packet->fragment = TB_FIRST_FRAGMENT;
    *limit = *offset + length;
    *offset += header;
    return 1;
}

TB_INLINE int tb_parse_ipv6(const tb_u8 *data, const tb_u8 *end,
                            struct tb_packet *packet, tb_u32 *offset, tb_u32 *limit)
{
    const tb_u8 *ip = data + *offset;
    tb_u32 pos, next_length, payload;
    tb_u8 next;
    int i;
    if (ip + 40 > end || ip[0] >> 4 != 6)
        return 0;
    payload = tb_be16(ip + 4);
    pos = *offset + 40;
    if (ip + 40 + payload > end)
        return 0;
    *limit = pos + payload;
    next = ip[6];
    /* Zero-length IPv6 datagrams can carry No Next Header. Jumbograms are out of scope. */
    if (!payload && next != TB_IPV6_NONE)
        return 0;
    __builtin_memcpy(packet->source, ip + 8, 16);
    __builtin_memcpy(packet->dest, ip + 24, 16);

    TB_BOUNDED_LOOP
    for (i = 0; i < 6; i++) {
        const tb_u8 *ext;
        tb_u8 following;
        if (!tb_ipv6_extension(next))
            break;
        if (pos > 16384 || pos + 8 > *limit)
            return 0;
        ext = data + pos;
        if (ext + 8 > end)
            return 0;
        following = ext[0];
        if (next == 44) {
            tb_u16 fragment = tb_be16(ext + 2);
            if (packet->fragment != TB_UNFRAGMENTED)
                return 0;
            if (fragment & 0xfff8) {
                packet->fragment = TB_LATER_FRAGMENT;
                /* The rest of the extension chain may only exist in the first fragment. */
                packet->protocol = following;
                packet->has_protocol = !tb_ipv6_extension(following);
                return 1;
            }
            packet->fragment = (fragment & 1) ? TB_FIRST_FRAGMENT : TB_ATOMIC_FRAGMENT;
            next_length = 8;
        } else if (next == 51) {
            next_length = ((tb_u32)ext[1] + 2) * 4;
            if (next_length < 12)
                return 0;
        } else {
            next_length = ((tb_u32)ext[1] + 1) * 8;
        }
        if (pos + next_length > *limit)
            return 0;
        pos += next_length;
        next = following;
    }
    if (tb_ipv6_extension(next))
        return 0;
    packet->protocol = next;
    packet->has_protocol = 1;
    *offset = pos;
    return 1;
}

TB_INLINE int tb_parse_transport(const tb_u8 *data, const tb_u8 *end,
                                 struct tb_packet *packet, tb_u32 offset, tb_u32 limit)
{
    const tb_u8 *l4;
    if (packet->fragment == TB_LATER_FRAGMENT)
        return 1;
    if (offset > 16384 || offset > limit)
        return 0;
    l4 = data + offset;
    if (packet->protocol == TB_TCP) {
        tb_u32 header;
        if (offset + 20 > limit || l4 + 20 > end)
            return 0;
        header = (l4[12] >> 4) * 4;
        if (header < 20 || offset + header > limit)
            return 0;
    } else if (packet->protocol == TB_UDP) {
        tb_u16 length;
        if (offset + 8 > limit || l4 + 8 > end)
            return 0;
        length = tb_be16(l4 + 4);
        if (length < 8 || (packet->fragment != TB_FIRST_FRAGMENT && length > limit - offset))
            return 0;
    } else if ((packet->family == TB_IPV4 && packet->protocol == TB_ICMP) ||
               (packet->family == TB_IPV6 && packet->protocol == TB_ICMPV6)) {
        if (offset + 8 > limit || l4 + 8 > end)
            return 0;
        packet->icmp = l4[0];
        packet->has_icmp = 1;
        return 1;
    } else {
        return 1;
    }
    packet->sport = tb_be16(l4);
    packet->dport = tb_be16(l4 + 2);
    packet->has_ports = 1;
    return 1;
}

TB_INLINE int tb_parse_l3(const tb_u8 *data, const tb_u8 *end,
                          struct tb_packet *packet, tb_u32 offset)
{
    tb_u32 limit = 0;
    if (packet->family == TB_IPV4) {
        if (!tb_parse_ipv4(data, end, packet, &offset, &limit))
            return 0;
    } else if (packet->family == TB_IPV6) {
        if (!tb_parse_ipv6(data, end, packet, &offset, &limit))
            return 0;
    } else {
        return 1;
    }
    return tb_parse_transport(data, end, packet, offset, limit);
}

TB_INLINE int tb_in_family(tb_u8 family, tb_u8 actual)
{
    if (family == TB_NETDEV)
        return 1;
    if (family == TB_INET)
        return actual == TB_IPV4 || actual == TB_IPV6;
    return family == actual;
}

TB_INLINE int tb_prefix(const tb_u8 *a, const tb_u8 *b, tb_u8 bits)
{
    unsigned int i;
    TB_BOUNDED_LOOP
    for (i = 0; i < 16; i++) {
        tb_u8 mask;
        if (!bits)
            return 1;
        if (bits >= 8) {
            if (a[i] != b[i])
                return 0;
            bits -= 8;
        } else {
            mask = (tb_u8)(0xffU << (8 - bits));
            return !((a[i] ^ b[i]) & mask);
        }
    }
    return bits == 0;
}

TB_INLINE int tb_mac_equal(const tb_u8 *a, const tb_u8 *b)
{
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] &&
           a[3] == b[3] && a[4] == b[4] && a[5] == b[5];
}

TB_INLINE int tb_matches(const struct tb_entry *rule, const struct tb_packet *p)
{
    tb_u32 flags = rule->flags;
    if (rule->family != TB_NETDEV && rule->family != p->family)
        return 0;
    if ((flags & TB_ETHERTYPE) && p->ether != rule->ether)
        return 0;
    if ((flags & TB_VLAN) && (!p->has_vlan || p->vlan != rule->vlan))
        return 0;
    if ((flags & TB_PROTOCOL) && (!p->has_protocol || p->protocol != rule->protocol))
        return 0;
    if ((flags & TB_FRAGMENT) && (!p->family || p->fragment != rule->fragment))
        return 0;
    if ((flags & TB_ICMP_TYPE) && (!p->has_icmp || p->icmp != rule->icmp))
        return 0;
    if ((flags & TB_SOURCE_PORT) && (!p->has_ports ||
        p->sport < rule->source_low || p->sport > rule->source_high))
        return 0;
    if ((flags & TB_DEST_PORT) && (!p->has_ports ||
        p->dport < rule->dest_low || p->dport > rule->dest_high))
        return 0;
    if ((flags & TB_SOURCE_MAC) && !tb_mac_equal(p->source_hw, rule->source_hw))
        return 0;
    if ((flags & TB_DEST_MAC) && !tb_mac_equal(p->dest_hw, rule->dest_hw))
        return 0;
    if ((flags & TB_SOURCE_IP) && !tb_prefix(p->source, rule->source, rule->source_bits))
        return 0;
    if ((flags & TB_DEST_IP) && !tb_prefix(p->dest, rule->dest, rule->dest_bits))
        return 0;
    return 1;
}

/* The BPF and host paths supply their own map lookup and counter primitives. */
TB_INLINE struct tb_entry *tb_lookup(void *snapshot, tb_u32 key);
TB_INLINE void tb_count(struct tb_entry *entry, tb_u64 bytes);

TB_INLINE int tb_finish(void *snapshot, tb_u32 key, tb_u64 bytes, tb_u8 verdict)
{
    struct tb_entry *count = tb_lookup(snapshot, key);
    if (count)
        tb_count(count, bytes);
    return verdict == TB_PASS ? TB_PASS : TB_DROP;
}

#endif
