# Terrabpf engineering plan

Terrabpf gives Linux operators an nftables-style rules file and applies its ingress decisions at XDP. Native XDP can filter before the kernel builds an skb. An XDP accept hands the frame to the stack, where nftables, routing, and existing security policy still apply.

| Area | Initial implementation | Expansion and gate |
|---|---|---|
| Rules | Ordered Ethernet, IPv4, and IPv6 filters. Family-scoped policy, explicit malformed verdict, named rules, typed sets, port ranges, and counters. | Specify and test each compatible nftables statement before adding an importer. Evaluate named chains, verdict maps, set intervals and concatenations, and transactional edits. |
| Fields | Ethernet addresses and EtherType, outer VLAN ID, IP prefixes, L4 protocol, TCP/UDP ports, ICMP types, and fragmentation state. | Cover TCP flags, ICMP code, DSCP, tunnels, and driver-provided VLAN metadata with byte-level and live fixtures. |
| Actions | Accept and drop with named rule, policy, malformed, and out-of-family counters. | Explore sampled audit, rate limiting, dynamic sets, and ban expiry with bounded memory, CPU budgets, and flood tests. Address redirect and AF_XDP in separate designs. |
| Topology | One ingress chain and one owned XDP link per interface in the caller's namespace. Explicit native or generic mode. | Evaluate interface selectors, libxdp dispatcher composition, hardware support, and fleet rollout with per-device results. Linux has no atomic multi-interface commit for these links. |
| Operations | Offline check and plan, load, status, counters, detach, and idempotent complete-policy reload. | Add candidate test-runs to deployment tooling, timed rollback, retained generations, boot reconciliation, upgrades, signed packages, and release provenance. |
| Performance | Bounded parsing and at most 64 expanded matches. | Measure rate, latency, CPU and drops across rule counts and traffic mixes. Evaluate prefix indexes and multidimensional sets against ordered evaluation. |
| Stateful and later hooks | Stateless ingress decisions. Standard kernel networking and nftables handle later decisions. | Treat TC and nftables integration as distinct backends. Specify conntrack, NAT, reject, forwarding, bridging, and egress at the appropriate hook. |

## Architecture and invariants

1. Parse into a typed policy, validate field dependencies and families, canonicalize sets, and compile to fixed-size entries. Emit a deterministic SHA-256 fingerprint. Reject unsupported input before accessing the kernel.
2. Bound every packet access. Honor declared IP lengths even when there is Ethernet padding. Non-initial fragments cannot match ports or ICMP types. Recognized truncated or invalid headers and unsupported parser depth use the malformed verdict.
3. Store a single active snapshot in an array of maps. Populate and freeze each candidate map, then publish it in one syscall. A packet obtains one snapshot reference for its entire evaluation. Kernel-side counters can still be updated after userspace writes are frozen.
4. Pin an exclusive XDP link. Bind private state to the network namespace and interface index, verify link, program and map ownership, and lock operations. Conflicting foreign attachments remain in place and the kernel rejects the new link.
5. Make retries safe. Identical normalized policy preserves counters. Failed reloads preserve the active rules. First attach pins an initially passing program before installing a candidate. An interrupted activation can be retried, and detach targets the exact link.
6. Use dependency-free Go for the CLI and C for the dataplane. Use bpftool/libbpf for initial ELF loading, then use Linux UAPI operations for pinning and publication. Target Linux amd64 and arm64, with the offline CLI also available on Windows.

## Kernel state and lifecycle

A host can run several Terrabpf instances in different network namespaces. The bpffs state key uses the namespace inode and the interface index, so an interface rename retains the same attachment. The namespace directory carries the control-plane lock. The link and program pins establish ownership, and the live program ID identifies the pinned active map. Counter reads use a map descriptor from one generation.

```mermaid
flowchart LR
    Source[Rules file] --> Validate[Parse and compile]
    Validate --> Candidate[Populate and freeze candidate]
    Candidate --> Commit[Replace active map slot]
    Frame[Ingress frame] --> XDP[XDP program]
    Commit --> XDP
    XDP --> Pass[XDP_PASS to network stack]
    XDP --> Drop[XDP_DROP]
```

| Event | Expected control-plane behavior |
|---|---|
| First load before publication | Prepare a candidate, load the verified program, seed a passing snapshot, attach in the selected mode, then pin the link. |
| Crash before link pin | The unpinned link is released. A later load cleans incomplete program and map pins. |
| Crash after pin but before publication | Kernel traffic still passes. Status reports a pending policy and a later load can publish into the existing link. |
| Reload | Check the optional expected generation under the lock. Stage and freeze before swapping the slot. Different source spellings that compile to the same fingerprint leave counters intact. |
| Failure after publication | Kernel state determines the result. Recheck the link and surface lost attachments or unverified status without undoing a committed map update. |
| Detach or device deletion | A deliberate detach addresses the owned link. Linux removes the attachment when its device disappears. The next operation on that identifier can reclaim stale pins. |
| Reboot | Reconcile from the operator's stored source. Boot ordering, retry policy, and management-path protection are deployment responsibilities until a reconciler ships. |

## Delivery gates

1. Verify deterministic compilation and bounds with Go tests and fuzzing. Ship a rules reference and runnable example.
2. Validate the C parser on the host and with Linux's loaded program. Include tag stacks, IPv4 options, IPv6 extensions, fragments, truncation, contradictory lengths, and rule ordering.
3. Verify Linux lifecycle in disposable namespaces. Exercise foreign ownership, native and generic attach, rejected and idempotent updates, concurrent operations, pin persistence, and exact detach. Send real traffic over veth alongside synthetic frames.
4. Require verifier and lifecycle checks before release. Test both supported CPU architectures and each kernel and driver the project claims to support. Publish reproducible builds and test installation on a clean host.
5. Benchmark, review parser and kernel ABI assumptions, fuzz packet inputs, and document measurable limits and recovery. Require equivalence fixtures before changing matching or publication behavior.

Kernel faults, driver faults, reboot, interface removal, namespace destruction, and privileged external changes can interrupt filtering. Use reachability and attachment monitoring, an independent management path, and boot-time policy reconciliation in deployment.

## Work after the first release gate

1. Improve operator feedback with normalized rule rendering, shadowed-rule diagnostics, packet traces and policy diffs. Define a versioned JSON contract and add snapshot and attachment health metrics.
2. Grow composition through named chains, validated jumps, interface profiles, sets with bounded intervals and concatenations, and selective compatibility with nft syntax. Use differential tests for every new expression and preserve first-match order under compiler indexing.
3. Add bounded operational state through previous-generation retention, rollback with a deadline, and reboot reconciliation. Add deployment artifacts for systemd and container hosts. Test an interrupted upgrade, stale pins, a missing device, rollback under traffic, and explicit failure on foreign attachments.
4. Evaluate dataplane costs before adding stateful counters or rate limits. Use per-CPU data for hot counters if profiling supports the change. Specify update order, memory, allocation behavior, observability, and eviction before enabling dynamic state.
5. Validate coexistence and performance on tested Ethernet drivers, VLAN offload configurations, virtual devices, and representative kernels. Publish ruleset size, instruction and memory budgets, packet-rate measurements, checked build tool versions, and signed artifacts. Add an SBOM and release attestations with pinned workflows.
6. Treat nftables, TC, and XDP dispatcher integrations as backend contracts. Document which hook sees each packet, how policy relates across hooks, and how operators recover if a multi-backend rollout fails partway.

## References

- [nftables manual](https://netfilter.org/projects/nftables/manpage.html)
- [Linux BPF map-in-map documentation](https://docs.kernel.org/bpf/map_of_maps.html)
- [Linux BPF test-run documentation](https://docs.kernel.org/bpf/bpf_prog_run.html)
- [Linux XDP link implementation](https://github.com/torvalds/linux/blob/master/net/core/dev.c)
- [Agent Scopeway, pinned upstream](https://github.com/najuaircrack/agent-scopeway/tree/acfd0990e9782494e2f8152b6d9adf198610f5e2)
