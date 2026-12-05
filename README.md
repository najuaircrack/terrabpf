<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/wordmark-dark.svg">
  <img src="assets/brand/wordmark-light.svg" width="248" alt="Terrabpf">
</picture>

# Terrabpf

**An open-source Linux XDP firewall with nftables-style ingress rules.**

Write a rules file, check it offline, then apply it to a Linux interface. Terrabpf uses eBPF to match Ethernet, VLAN, IPv4, IPv6, TCP, UDP, and ICMP traffic at the XDP hook. A complete policy reload swaps one kernel map reference. An XDP `accept` passes the frame to the Linux stack, where nftables and other hooks can still process it.

[Get started](wiki/Quickstart.md) · [Install](wiki/Installation.md) · [Rules](docs/rules.md) · [Documentation site](https://najuaircrack.github.io/terrabpf/) · [Contribute](CONTRIBUTING.md)

## 1. Check the example offline

From the project directory, with Go 1.24 or newer. This works on Linux and Windows and requires no root access.

```sh
go run ./cmd/terrabpf check examples/lab.terra
go run ./cmd/terrabpf plan examples/lab.terra
```

`check` reports whether the file is valid. `plan` shows the chain policy, rule names, expanded entry count, and generation fingerprint.

## 2. Try XDP in a disposable Linux lab

On Linux amd64 or arm64, install the packages in the [installation guide](wiki/Installation.md). From the project directory, build the CLI and eBPF object and run the built-in test lab.

```sh
make all
sudo bash tests/linux.sh
```

The lab uses disposable network and mount namespaces. It loads the actual eBPF program, exercises native and generic XDP, tests IPv4 and IPv6 traffic, and tears down the test interfaces. Expect `Linux XDP integration passed`.

## 3. Apply to your own interface

Install with `sudo make install`, then choose the interface with `ip -br link`. Set `dev` to your test interface. Start with an accept policy and keep an independent management path.

```sh
dev=eth0
if [ "$(findmnt -n -o FSTYPE -M /sys/fs/bpf)" != bpf ]; then
  sudo mount -t bpf bpf /sys/fs/bpf
fi

sudo terrabpf load --dev "$dev" --mode generic --expect none examples/lab.terra
sudo terrabpf status --dev "$dev"
sudo terrabpf stats --dev "$dev"
sudo terrabpf detach --dev "$dev"
```

Generic mode is useful for a first test. Use `--mode native` when the target driver supports it. Keep your rules in source control and use the active generation to guard replacements. See the [operations guide](wiki/Operations.md) for guarded reloads, restoring an earlier policy, and namespace use.

## What a rule looks like

```nft
table inet edge {
    chain ingress {
        type filter hook ingress priority 0;
        policy accept;

        name deny-lab-udp ip saddr 198.51.100.0/24 udp dport { 1900, 5353 } drop;
    }
}
```

The first matching rule decides. This example drops two UDP destination ports for a documentation prefix and passes other valid IPv4 and IPv6 traffic. A default `malformed drop` verdict applies to recognized malformed frames. [Full rules reference](docs/rules.md)

## Status and scope

- Supports stateless ingress filtering with counters, named sets, CIDR prefixes, port ranges, and explicit native or generic XDP.
- Pins one owned XDP link per interface. A rejected replacement preserves the active policy. The current limit is 64 expanded match entries.
- Linux 6.12 was verified in amd64 and arm64 guests. Physical NIC coverage and throughput measurements are pending. [Compatibility](wiki/Compatibility.md) · [Verification results](docs/verification.md)
- Use nftables or the relevant kernel hook for egress, connection tracking, NAT, and reject responses. [Engineering plan](docs/PLAN.md)

[Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [MIT License](LICENSE)
