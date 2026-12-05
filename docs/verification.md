# Initial implementation verification

The acceptance run exercised the CLI and eBPF program in disposable QEMU Linux guests. The CLI was built inside each guest for its architecture. The source archive contained `Makefile`, `go.mod`, `bpf/`, `cmd/`, `internal/`, `tests/`, and `examples/`.

- Tested source archive SHA-256 `e904de3160e93a83e193abae08ed756f3ae187481b5ac3ae5b64bb50c02b026f`.
- Alpine Linux 3.22.8 with kernel `6.12.115-0-virt` on amd64 and arm64. Go 1.24.13, Clang 20.1.8, bpftool 7.6.0 and libbpf 1.6.

| Command | amd64 | arm64 | Coverage |
|---|---|---|---|
| `make all test` | Passed | Passed | CLI and eBPF build, Go vet and tests, Linux UAPI layouts, host packet parser and matcher. |
| `bash tests/linux.sh` as guest root | Passed | Passed | Kernel verifier and program test runs, native and generic XDP over veth, IPv4 and IPv6 traffic, VLAN and fragment fixtures, counters, persistent links, rejected and concurrent reloads, foreign attachment protection, and detach. |
| `make install DESTDIR="$stage"`, then run the installed CLI against `examples/lab.terra` | Passed | Passed | Installed CLI runs and the eBPF object is present under the configured prefix. |

The first integration run found that `ip netns exec` remounts sysfs and hides the test bpffs mount. The test now enters the network namespace with `nsenter --net`, preserving the private mount. The CLI reports which namespace must expose bpffs.

Physical NIC coverage, a broader kernel matrix, and performance measurements are pending. [Engineering plan](PLAN.md)
