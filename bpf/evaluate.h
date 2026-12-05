/* SPDX-License-Identifier: MIT */
#ifndef TERRABPF_EVALUATE_H
#define TERRABPF_EVALUATE_H

#include "filter.h"

#ifdef __BPF__
__attribute__((noinline))
#endif
int tb_rule_matches(const struct tb_entry *rule, const struct tb_packet *packet)
{
    if (!rule || !packet)
        return 0;
    return tb_matches(rule, packet);
}

#ifdef __BPF__
/* Keep packet pointers in the XDP entry function's verifier context. */
static __attribute__((always_inline))
#else
static
#endif
inline int tb_run(void *snapshot, const tb_u8 *data, const tb_u8 *end)
{
    struct tb_entry *header = tb_lookup(snapshot, 0);
    struct tb_packet packet = {0};
    tb_u64 bytes = end - data;
    tb_u32 offset, i, count;
    if (!header || header->flags != TB_MAGIC)
        return TB_DROP;
    if (header->icmp == 1)
        return TB_PASS; /* Pinned first-attach bootstrap, before activation. */
    count = header->index;
    if (count > TB_MAX_RULES)
        return TB_DROP;

    if (!tb_parse_l2(data, end, &packet, &offset))
        return tb_finish(snapshot, TB_BAD_KEY, bytes, header->protocol);
    if (!tb_in_family(header->family, packet.family))
        return tb_finish(snapshot, TB_BYPASS_KEY, bytes, TB_PASS);
    if (!tb_parse_l3(data, end, &packet, offset))
        return tb_finish(snapshot, TB_BAD_KEY, bytes, header->protocol);

    TB_BOUNDED_LOOP
    for (i = 1; i <= TB_MAX_RULES && i <= count; i++) {
        struct tb_entry *rule = tb_lookup(snapshot, i);
        if (rule && tb_rule_matches(rule, &packet))
            return tb_finish(snapshot, rule->index, bytes, rule->verdict);
    }
    return tb_finish(snapshot, TB_POLICY_KEY, bytes, header->verdict);
}

#endif
