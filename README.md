# Terrabpf

Terrabpf applies nftables-style ingress rules at Linux XDP. It matches Ethernet, IPv4, IPv6, and transport fields, then accepts or drops the frame at the interface. An accept passes the frame to the Linux networking stack.

```nft
table inet edge {
    set denied {
        type ipv4_addr;
        elements = { 198.51.100.0/24, 203.0.113.27 };
    }

    chain ingress {
        type filter hook ingress priority 0;
        policy accept;
        malformed drop;

        name denied-source ip saddr @denied counter drop;
        name lab-udp ip6 saddr 2001:db8:42::/48 udp dport { 1900, 5353 } drop;
    }
}
```

## Build and inspect

The CLI requires Go 1.24 or newer. Offline commands also work on Windows.

```sh
go run ./cmd/terrabpf check examples/lab.terra
go run ./cmd/terrabpf plan --json examples/lab.terra
```

For the Linux dataplane, use amd64 or arm64 with a kernel supporting XDP BPF links and BPF map freezing, Clang with its BPF target, and bpftool built with libbpf. Native mode also depends on the NIC driver. The current test matrix covers Linux 6.12 in amd64 and arm64 guests. [Verification results](docs/verification.md)

```sh
make all
make test
sudo bash tests/linux.sh
sudo make install
```

The Linux integration test uses disposable network namespaces and a private mount namespace. It requires root, iproute2, iputils, util-linux, jq, and Python 3.

## Apply a policy

With bpffs mounted at `/sys/fs/bpf`, run the CLI in the target interface's network namespace. Substitute the intended interface for `eth0`. When running from the build directory before installing, add `--object build/terrabpf.bpf.o` on the first load.

To enter a named network namespace while keeping the current bpffs mount, prefix the command with `sudo nsenter --net=/run/netns/NAME --` in place of `sudo`.

```sh
sudo terrabpf load --dev eth0 --mode native --expect none examples/lab.terra
sudo terrabpf status --dev eth0 --json
sudo terrabpf stats --dev eth0
```

Choose `--mode generic` explicitly if running the skb-based XDP hook. The CLI defaults to native on first attach and preserves the attached mode on later loads. An existing conflicting XDP attachment stays under its owner's control.

Check the replacement offline and supply the generation shown by `status` to guard a reload against concurrent changes.

```sh
terrabpf check revised.terra
sudo terrabpf load --dev eth0 --expect "$current_generation" revised.terra
```

To restore a prior policy, load its source file using the same guard. A changed policy starts fresh counters. Reloading the same compiled policy keeps its counters. To remove the Terrabpf attachment, run `sudo terrabpf detach --dev eth0`. In an allowlist deployment, account for ARP, IPv6 neighbor discovery, and your management path before enabling a drop policy.

## Operations

Terrabpf pins the interface's kernel link and publishes a complete ruleset through a single map update. Kernel state remains active after the CLI exits. If first attach is interrupted after the link is pinned but before activation, `status` reports `pending` and the program passes all frames until the next load. Interface removal and reboot require reapplying source policy. Counters reflect XDP-visible frame bytes and can advance while being read.

The [rules reference](docs/rules.md) specifies the supported grammar and ingress behavior. The [engineering plan](docs/PLAN.md) covers planned features, failure handling, and release gates. See [contributing](CONTRIBUTING.md) for checks and review expectations.

[MIT License](LICENSE)
