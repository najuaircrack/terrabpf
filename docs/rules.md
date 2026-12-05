# Rules reference

A file contains one table, zero or more typed sets, and exactly one ingress chain. Newlines are whitespace. A semicolon terminates each declaration and rule. A hash starts a comment that continues to the end of its line. Names use ASCII letters, numbers, underscores and hyphens. A name begins with a letter or underscore and has at most 31 characters.

```text
table FAMILY NAME {
    set NAME { type TYPE; elements = { VALUE, VALUE }; }
    chain NAME {
        type filter hook ingress priority 0;
        policy accept|drop;
        malformed accept|drop;
        [name NAME] [MATCH ...] [counter] accept|drop;
    }
}
```

`malformed` is optional and defaults to `drop`. The header keywords and priority are fixed. The chain and table names identify the policy in source and plans. A rule without matches applies to every well-formed frame in the table family. Omitted names become `rule-1`, `rule-2`, and so on in source order. Rule names must be unique.

## Families and order

| Family | Frames subject to rules and the default policy |
|---|---|
| `netdev` | All Ethernet frames with a parseable link header |
| `inet` | IPv4 and IPv6 |
| `ip` | IPv4 |
| `ip6` | IPv6 |

The first rule whose matches all succeed provides the verdict. `accept` maps to `XDP_PASS` and `drop` maps to `XDP_DROP`. A valid frame outside the table family passes before rule evaluation. A malformed Ethernet or VLAN header uses the malformed verdict because its family cannot be determined. An IP header is checked only after the family test.

## Match fields

| Match | Values |
|---|---|
| `ether saddr`, `ether daddr` | 48-bit MAC addresses |
| `ether type` | `ip`, `ip6`, `arp`, or a 16-bit EtherType. Uses the value after visible VLAN tags. |
| `vlan id` | Outer visible VLAN ID, 0 through 4095 |
| `ip saddr`, `ip daddr` | IPv4 address or prefix |
| `ip6 saddr`, `ip6 daddr` | IPv6 address or prefix |
| `ip protocol` | IPv4 protocol number or supported protocol name |
| `meta l4proto` | IP protocol number or supported protocol name after recognized IPv6 extension headers |
| `meta fragment` | `unfragmented`, `first`, `later`, or `atomic` |
| `tcp sport`, `tcp dport`, `udp sport`, `udp dport` | Port or inclusive range such as `8000-8100` |
| `icmp type`, `icmpv6 type` | Numeric message type or supported message name such as `echo-request`, `packet-too-big`, or `nd-neighbor-solicit` |

A match accepts a single value or an inline set in braces. Address and port fields also accept a typed named set reference such as `ip saddr @denied`. Named sets support `ipv4_addr`, `ipv6_addr`, and `inet_service`. TCP, UDP, and ICMP matches imply their protocol. Numerals use decimal or a `0x` hexadecimal prefix. Protocol aliases include `icmp`, `igmp`, `tcp`, `udp`, `gre`, `esp`, `ah`, `icmpv6`, `ipv6-icmp`, `ipv6-nonxt`, and `sctp`. Hostnames and resolved service names are outside the grammar.

The source is limited to 256 KiB. Each set and each chain can have up to 64 elements or rules. Inline and named sets expand into alternatives, with a combined limit of 64 entries after expansion. Each logical rule still shares one counter across its alternatives. The `counter` keyword is accepted for readability and every rule is counted.

## Packet handling

- Ethernet parsing follows up to two visible 802.1Q or QinQ tags. VLANs removed by hardware or the driver are outside the parser's frame input.
- IPv4 allows options and observes the declared header and total lengths. Ethernet trailing padding supplies no IP or transport bytes. IPv6 follows up to six recognized headers across hop-by-hop options, routing, destination options, fragment and AH. IPv6 jumbograms are unsupported. ESP and other unparsed protocols are opaque to transport predicates.
- `first` means offset zero with more fragments. `later` means a nonzero fragment offset. IPv6 `atomic` means the fragment header has offset zero and no more-fragments flag. A later fragment has no ports or ICMP type. In IPv6 it has a matchable L4 protocol only when the fragment's next header identifies an upper-layer protocol directly. Terrabpf does not reassemble fragments.
- Structural truncation or contradictory header lengths use the malformed verdict. The parser checks headers needed by the firewall and leaves checksum and deeper protocol validation to the network stack. Frames requiring XDP multi-buffer or hardware offload need a separate backend capability.
- Counters include rule verdicts, the chain policy, malformed frames, and out-of-family frames. Reloading the same fingerprint preserves counters. A changed generation starts a new counter set.

Terrabpf's grammar borrows from nftables and adds explicit rule names and a malformed verdict. It currently handles stateless XDP ingress. Use nftables or the relevant kernel hook for connection state, NAT, reject packets, and egress policy.
