# Terrabpf documentation

Terrabpf is an open-source Linux XDP firewall. It applies nftables-style rules at Ethernet ingress using eBPF. The CLI can check a policy offline, load it on a Linux interface, show counters, and replace the policy atomically.

## Start here

- [Quickstart](Quickstart.md) walks through the example, a disposable XDP lab, and the first attachment.
- [Installation](Installation.md) covers prerequisites, source builds, release archives, and uninstalling.
- [Rules and policy examples](Rule-Language.md) shows how to block sources, match traffic, and build an allowlist.
- [CLI reference](CLI-Reference.md) lists commands, flags, and machine-readable fields.

## Operate and troubleshoot

- [Operations](Operations.md) covers guarded reloads, counters, restoring a policy, and network namespaces.
- [Troubleshooting](Troubleshooting.md) covers bpffs, verifier failures, driver conflicts, and reachability.
- [Compatibility](Compatibility.md) lists tested environments and the current dataplane limits.

## Develop and maintain

- [Architecture](Architecture.md) explains how policies reach XDP and how attachments survive CLI exit.
- [Development](Development.md) explains the source layout and local verification commands.
- [GitHub repository](https://github.com/najuaircrack/terrabpf)
