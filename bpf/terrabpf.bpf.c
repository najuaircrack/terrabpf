/* SPDX-License-Identifier: MIT */
#include "abi.h"

#define SEC(name) __attribute__((section(name), used))
#define TB_UINT(name, value) int (*name)[value]
#define TB_TYPE(name, value) value *name
#define TB_ARRAY(name, value) value *name[]
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_ARRAY_OF_MAPS 12

struct tb_policy_map {
    TB_UINT(type, BPF_MAP_TYPE_ARRAY);
    TB_UINT(max_entries, TB_ENTRIES);
    TB_TYPE(key, tb_u32);
    TB_TYPE(value, struct tb_entry);
};

struct {
    TB_UINT(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    TB_UINT(max_entries, 1);
    TB_TYPE(key, tb_u32);
    TB_TYPE(value, tb_u32);
    TB_ARRAY(values, struct tb_policy_map);
} tb_active SEC(".maps");

struct xdp_md {
    tb_u32 data, data_end, data_meta;
    tb_u32 ingress_ifindex, rx_queue_index, egress_ifindex;
};

static void *(*const map_lookup)(void *, const void *) = (void *)1;

#include "filter.h"

TB_INLINE struct tb_entry *tb_lookup(void *snapshot, tb_u32 key)
{
    return map_lookup(snapshot, &key);
}

TB_INLINE void tb_count(struct tb_entry *entry, tb_u64 bytes)
{
    __sync_fetch_and_add(&entry->packets, 1);
    __sync_fetch_and_add(&entry->bytes, bytes);
}

#include "evaluate.h"

SEC("xdp")
int tb_ingress(struct xdp_md *ctx)
{
    tb_u32 key = 0;
    const tb_u8 *data = (const tb_u8 *)(unsigned long)ctx->data;
    const tb_u8 *end = (const tb_u8 *)(unsigned long)ctx->data_end;
    void *snapshot = map_lookup(&tb_active, &key);
    if (!snapshot)
        return TB_DROP;
    return tb_run(snapshot, data, end);
}

char tb_license[] SEC("license") = "MIT";
