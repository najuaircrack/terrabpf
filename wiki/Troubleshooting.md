# Troubleshoot Terrabpf

| Symptom | Check and recovery |
|---|---|
| `/sys/fs/bpf must be mounted as bpffs in the current mount namespace` | Run `findmnt -n -o FSTYPE -M /sys/fs/bpf`. Mount bpffs if it is absent. Use `nsenter --net` to retain the mount while entering a named network namespace. |
| `load XDP object with bpftool` | Check `sudo bpftool version`, the trusted object path, kernel privileges, and the reported libbpf or verifier error. For source builds, use Clang with the BPF target. |
| Native mode cannot attach | Test generic mode explicitly on an available interface. Check the driver and MTU before deploying native mode. |
| `device or resource busy` on attach | Inspect the existing program with `ip -details link show dev IFACE`. Resolve ownership with the team that installed it. |
| `generation conflict` | Inspect current status and compare the desired rules with the active generation. Retry only after reviewing the difference. |
| `status` shows pending | The pinned bootstrap program passes traffic. Verify the interface and finish the first load with `--expect none`. |
| Counters stay at zero | Verify interface, namespace, address family, rule order, and VLAN visibility. Check policy, malformed, and out-of-family counters as well. |
| Traffic becomes unreachable | Use an independent management path. Restore the last reachable policy with a guard, or detach Terrabpf if removal is the intended recovery. Check nftables and routing if traffic still fails. |

For a bug report, capture the exact command, `uname -r`, `uname -m`, `bpftool version`, interface type or driver, mode, and a minimized rules file. Replace addresses and names when needed. Send security reports through the private channel. [Security policy](https://github.com/najuaircrack/terrabpf/blob/main/SECURITY.md)
