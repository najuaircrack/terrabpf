# Write nftables-style XDP rules

A policy has one table, one ingress chain, and optional typed named sets. List specific rules first. Terrabpf checks each well-formed frame against the rules in order, then uses the chain policy when nothing matches.

| Family | Policy scope |
|---|---|
| `netdev` | Ethernet traffic, including ARP |
| `inet` | IPv4 and IPv6 |
| `ip` | IPv4 |
| `ip6` | IPv6 |

Frames outside the table family pass. `accept` hands the frame to the Linux stack. `drop` discards it at XDP. A malformed verdict defaults to `drop` and can be set after the chain policy.

## Block selected sources

```nft
table inet edge {
    set blocked {
        type ipv4_addr;
        elements = { 198.51.100.0/24, 203.0.113.27 };
    }
    chain ingress {
        type filter hook ingress priority 0;
        policy accept;
        malformed drop;

        name blocked-v4 ip saddr @blocked drop;
        name blocked-v6 ip6 saddr 2001:db8:42::/48 udp dport { 1900, 5353 } drop;
    }
}
```

## Build an allowlist

An allowlist needs explicit management access, IPv6 neighbor discovery, and protocol-specific allowances for the intended network. In a `netdev` table with a drop policy, also allow ARP if needed. This example is for a lab with fixed addresses. Adapt it to your topology before applying it.

```nft
table netdev edge {
    chain ingress {
        type filter hook ingress priority 0;
        policy drop;
        malformed drop;

        name arp ether type arp accept;
        name nd icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept;
        name ssh ip saddr 192.0.2.0/24 tcp dport 22 accept;
        name tls tcp dport 443 accept;
    }
}
```

Review the effect on DHCP, IPv6 router advertisements, PMTU discovery, and management services. Test with a disposable interface and use a separate management path before changing a live policy to drop.

## Limits and references

- Match names are optional. Entries belonging to one logical rule share a packet and byte counter.
- Sets and ranges can use typed address or port operands. Inline and named sets expand during planning. Terrabpf allows 64 expanded entries per chain.
- Up to two VLAN tags and six recognized IPv6 extension headers are parsed. Non-initial fragments cannot match ports or ICMP type.
- Reuse the same offline check and plan before every deployment. [Quickstart](Quickstart.md)

[Exact grammar and packet semantics](https://github.com/najuaircrack/terrabpf/blob/main/docs/rules.md) · [Sample policy](https://github.com/najuaircrack/terrabpf/blob/main/examples/lab.terra)
