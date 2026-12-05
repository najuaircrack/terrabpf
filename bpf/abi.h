/* SPDX-License-Identifier: MIT */
#ifndef TERRABPF_ABI_H
#define TERRABPF_ABI_H

typedef unsigned char tb_u8;
typedef unsigned short tb_u16;
typedef unsigned int tb_u32;
typedef unsigned long long tb_u64;

#define TB_MAGIC 0x54420101U
#define TB_MAX_RULES 64
#define TB_POLICY_KEY (TB_MAX_RULES + 1)
#define TB_BAD_KEY (TB_MAX_RULES + 2)
#define TB_BYPASS_KEY (TB_MAX_RULES + 3)
#define TB_ENTRIES (TB_MAX_RULES + 4)
#define TB_LABEL_SIZE 32

#define TB_NETDEV 0
#define TB_IPV4 4
#define TB_IPV6 6
#define TB_INET 10

#define TB_DROP 1
#define TB_PASS 2

#define TB_SOURCE_IP   (1U << 0)
#define TB_DEST_IP     (1U << 1)
#define TB_SOURCE_MAC  (1U << 2)
#define TB_DEST_MAC    (1U << 3)
#define TB_SOURCE_PORT (1U << 4)
#define TB_DEST_PORT   (1U << 5)
#define TB_ETHERTYPE   (1U << 6)
#define TB_VLAN        (1U << 7)
#define TB_PROTOCOL    (1U << 8)
#define TB_ICMP_TYPE   (1U << 9)
#define TB_FRAGMENT    (1U << 10)

#define TB_UNFRAGMENTED 0
#define TB_FIRST_FRAGMENT 1
#define TB_LATER_FRAGMENT 2
#define TB_ATOMIC_FRAGMENT 3

struct tb_entry {
    tb_u64 packets, bytes;
    tb_u32 flags, index;
    tb_u8 source[16], dest[16];
    tb_u8 source_hw[6], dest_hw[6];
    tb_u16 source_low, source_high, dest_low, dest_high;
    tb_u16 ether, vlan;
    tb_u8 family, protocol, source_bits, dest_bits;
    tb_u8 icmp, fragment, verdict, mode;
    tb_u8 label[TB_LABEL_SIZE];
};

_Static_assert(sizeof(struct tb_entry) == 120, "policy entry layout changed");

#endif
