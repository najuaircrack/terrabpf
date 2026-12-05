# Terrabpf architecture

The Go CLI parses the ruleset and validates field combinations before contacting the kernel. It expands sets into fixed-size entries and computes a deterministic generation fingerprint. The reference for the rule and packet contract is maintained with the source. [Rules reference](https://github.com/najuaircrack/terrabpf/blob/main/docs/rules.md)

## Publish a generation

1. Validate the source and compile bounded rule entries.
2. Populate a new inner BPF array and freeze userspace writes.
3. Verify the owned link and map. Compare any expected generation under the namespace lock.
4. Publish the snapshot by updating one slot in the active array-of-maps.

The XDP program looks up one snapshot per frame. It parses the frame, scans ordered matches, and updates the applicable counter before returning `XDP_PASS` or `XDP_DROP`. Readers of `stats` resolve the counters from one snapshot.

## Keep ownership clear

Bpftool loads the fixed eBPF ELF object on first attachment. The Go driver uses Linux BPF syscalls to create, publish, inspect, and detach the link. Terrabpf pins an initial pass-all link before activating the first policy. An interruption before the pin releases the unpinned link. An interruption after pinning and before publication leaves an identifiable pending link.

Pins are private and keyed by namespace and interface index. A reload keeps the same owned link and program. A foreign attachment is left under its owner's control.

[Engineering plan and failure model](https://github.com/najuaircrack/terrabpf/blob/main/docs/PLAN.md)
