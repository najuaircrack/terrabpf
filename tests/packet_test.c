/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../bpf/filter.h"

TB_INLINE struct tb_entry *tb_lookup(void *snapshot, tb_u32 key)
{
    struct tb_entry *entries = snapshot;
    return key < TB_ENTRIES ? &entries[key] : NULL;
}

TB_INLINE void tb_count(struct tb_entry *entry, tb_u64 bytes)
{
    entry->packets++;
    entry->bytes += bytes;
}

#include "../bpf/evaluate.h"

static struct tb_entry table[TB_ENTRIES];

static void setup(tb_u8 family)
{
    memset(table, 0, sizeof(table));
    table[0].flags = TB_MAGIC;
    table[0].family = family;
    table[0].protocol = TB_DROP;
    table[0].verdict = TB_PASS;
}

static void put16(tb_u8 *data, tb_u16 value)
{
    data[0] = (tb_u8)(value >> 8);
    data[1] = (tb_u8)value;
}

static void ipv4_udp(tb_u8 *ip, unsigned int words, tb_u16 fragment)
{
    tb_u8 *udp = ip + 4 * words;
    ip[0] = (tb_u8)(0x40 | words);
    put16(ip + 2, (tb_u16)(4 * words + 8));
    put16(ip + 6, fragment);
    ip[9] = TB_UDP;
    memcpy(ip + 12, (tb_u8[]){192, 0, 2, 121}, 4);
    put16(udp, 11000);
    put16(udp + 2, 5353);
    put16(udp + 4, 8);
}

static void test_order_and_counters(void)
{
    tb_u8 data[128] = {0};
    setup(TB_NETDEV);
    table[0].index = 3;
    table[1] = (struct tb_entry){
        .index = 1, .flags = TB_SOURCE_IP | TB_DEST_PORT | TB_PROTOCOL,
        .family = TB_IPV4, .protocol = TB_UDP, .source_bits = 25,
        .source = {192, 0, 2, 128}, .dest_low = 5300, .dest_high = 5400,
        .verdict = TB_DROP,
    };
    table[2] = table[1];
    table[2].source[3] = 0;
    table[3] = (struct tb_entry){.index = 3, .verdict = TB_PASS};
    put16(data + 12, TB_ETH_IP);
    ipv4_udp(data + 14, 6, 0);
    assert(tb_run(table, data, data + 64) == TB_DROP);
    assert(table[1].packets == 1 && table[1].bytes == 64);
    assert(table[2].packets == 0 && table[3].packets == 0);

    /* Ports remain available in the first fragment. */
    put16(data + 20, 0x2000);
    put16(data + 42, 100);
    assert(tb_run(table, data, data + 64) == TB_DROP);
    /* Non-initial fragments have no usable ports regardless of payload. */
    put16(data + 20, 1);
    assert(tb_run(table, data, data + 64) == TB_PASS);
    assert(table[1].packets == 2 && table[3].packets == 1);
}

static void test_vlans(void)
{
    tb_u8 data[128] = {0};
    setup(TB_NETDEV);
    table[0].index = 1;
    table[1] = (struct tb_entry){
        .index = 1, .flags = TB_VLAN | TB_ETHERTYPE,
        .vlan = 17, .ether = 0x0806, .verdict = TB_DROP,
    };
    put16(data + 12, TB_ETH_QINQ);
    put16(data + 14, 0xe011);
    put16(data + 16, TB_ETH_VLAN);
    put16(data + 18, 91);
    put16(data + 20, 0x0806);
    assert(tb_run(table, data, data + 64) == TB_DROP);
    assert(table[1].packets == 1 && table[TB_BAD_KEY].packets == 0);

    put16(data + 20, TB_ETH_VLAN);
    assert(tb_run(table, data, data + 64) == TB_DROP);
    assert(tb_run(table, data, data + 17) == TB_DROP);
    assert(table[TB_BAD_KEY].packets == 2);
}

static void test_lengths_and_families(void)
{
    tb_u8 data[128] = {0};
    setup(TB_NETDEV);
    put16(data + 12, TB_ETH_IP);
    ipv4_udp(data + 14, 5, 0);
    assert(tb_run(table, data, data + 41) == TB_DROP);
    assert(tb_run(table, data, data + 13) == TB_DROP);
    /* A frame with Ethernet padding still lacks the IP payload. */
    put16(data + 16, 20);
    assert(tb_run(table, data, data + 64) == TB_DROP);
    assert(table[TB_BAD_KEY].packets == 3);

    table[0].family = TB_IPV6;
    table[0].verdict = TB_DROP;
    assert(tb_run(table, data, data + 64) == TB_PASS);
    assert(table[TB_BYPASS_KEY].packets == 1);

    table[0].protocol = TB_PASS;
    assert(tb_run(table, data, data + 13) == TB_PASS);
    assert(table[TB_BAD_KEY].packets == 4);
    table[0].icmp = 1;
    assert(tb_run(table, data, data + 13) == TB_PASS);
    assert(table[TB_BAD_KEY].packets == 4);
}

static void test_ipv6_extensions(void)
{
    tb_u8 data[128] = {0};
    tb_u8 *ip = data + 14;
    setup(TB_INET);
    table[0].index = 2;
    table[1] = (struct tb_entry){
        .index = 1, .flags = TB_ICMP_TYPE | TB_PROTOCOL, .family = TB_IPV6,
        .protocol = TB_ICMPV6, .icmp = 135, .verdict = TB_DROP,
    };
    table[2] = (struct tb_entry){
        .index = 2, .flags = TB_FRAGMENT, .fragment = TB_LATER_FRAGMENT, .verdict = TB_DROP,
    };
    put16(data + 12, TB_ETH_IP6);
    ip[0] = 0x60;
    ip[6] = 60;
    put16(ip + 4, 24);
    ip[40] = 44;
    ip[48] = TB_ICMPV6;
    ip[56] = 135;
    assert(tb_run(table, data, data + 78) == TB_DROP);
    assert(table[1].packets == 1); /* Atomic fragment. */
    put16(ip + 50, 8);
    ip[48] = 60;
    assert(tb_run(table, data, data + 78) == TB_DROP);
    assert(table[1].packets == 1 && table[2].packets == 1);
    ip[6] = TB_IPV6_NONE;
    put16(ip + 4, 0);
    assert(tb_run(table, data, data + 54) == TB_PASS);
    ip[6] = 60;
    assert(tb_run(table, data, data + 78) == TB_DROP);
    assert(table[TB_BAD_KEY].packets == 1);
}

int main(void)
{
    test_order_and_counters();
    test_vlans();
    test_lengths_and_families();
    test_ipv6_extensions();
    puts("packet tests passed");
    return 0;
}
