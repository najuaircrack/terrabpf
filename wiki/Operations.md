# Operate and reload an XDP policy

## Inspect and guard every change

After installation, check the local file and read the active generation. Then supply that value when loading a replacement. Use the interface you actually intend to change.

```sh
dev=eth0
terrabpf check next.terra
current=$(sudo terrabpf status --dev "$dev" --json | jq -er .generation) || exit 1
sudo terrabpf load --dev "$dev" --expect "$current" next.terra
sudo terrabpf status --dev "$dev" --json
```

When the guard detects a concurrent update, fetch status again and review the new state before retrying. Validation, ownership, and staging failures preserve the current rules on a healthy attached link.

## Counters and rollback

`stats` reports the named rule counters and separate totals for the chain policy, malformed traffic, and traffic outside the table family. Byte counts reflect the frame visible to XDP. Kernel counters can change while you read them.

A reload of the same normalized policy preserves counters. A new generation starts new counters. To restore a previous policy, run `check` on the saved source, read the current generation, then load the saved source with that generation guard. Keep policy revisions external to Terrabpf.

## Namespaces and reboot

Enter the target network namespace while keeping the current bpffs mount.

```sh
sudo nsenter --net=/run/netns/NAME -- terrabpf status --dev IFACE --json
```

An interface rename retains its pins because state uses the interface index. Pinning keeps the attachment active after CLI exit. Device or namespace removal and reboot can remove the link. Deploy your saved source after the device and bpffs are ready. If status shows `pending`, the bootstrap program is passing frames and a guarded load with `--expect none` can complete activation.

## Detach and cleanup

```sh
sudo terrabpf detach --dev "$dev"
sudo terrabpf status --dev "$dev" --json
```

Detach targets only an owned link in the current namespace. Changing XDP mode requires detaching first. Review traffic impact before doing that on a live host. A reported failure after publication calls for reading `status` and checking reachability before retrying.

[CLI reference](CLI-Reference.md) · [Troubleshooting](Troubleshooting.md)
