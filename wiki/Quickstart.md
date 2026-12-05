# Quickstart

## Check a rules file

After cloning the repository, run these commands from its root with Go 1.24 or newer.

```sh
go run ./cmd/terrabpf check examples/lab.terra
go run ./cmd/terrabpf plan --json examples/lab.terra
```

The sample expands to six match entries. A successful plan prints the policy, rules, and generation fingerprint without requesting kernel access.

## Run the XDP lab

Install the Linux build and lab packages, then run the integration test. It uses a veth pair in disposable network namespaces and a separate bpffs mount. It requires root inside the Linux host or VM.

```sh
make all
sudo bash tests/linux.sh
```

Expect `Linux XDP integration passed`. If it stops earlier, check [troubleshooting](Troubleshooting.md) before using a live interface. [Installation](Installation.md)

## Attach to a test interface

List your interfaces with `ip -br link` and set `dev` to a disposable or otherwise safe interface. Keep a management path outside the filtered interface. The example uses documentation prefixes and an accept policy.

```sh
dev=eth0
if [ "$(findmnt -n -o FSTYPE -M /sys/fs/bpf)" != bpf ]; then
  sudo mount -t bpf bpf /sys/fs/bpf
fi

sudo ./build/terrabpf load --dev "$dev" --mode generic --expect none \
  --object ./build/terrabpf.bpf.o examples/lab.terra
sudo ./build/terrabpf stats --dev "$dev"
sudo ./build/terrabpf detach --dev "$dev"
```

The first command should report the interface, mode, and generation. Passing traffic contributes to counters even if it matches no named rule. Once detached, `status --dev "$dev" --json` reports `"attached": false`.

Continue with [rules and policy examples](Rule-Language.md) or [guarded reloads](Operations.md).
