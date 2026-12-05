# Terrabpf command reference

Run `terrabpf help` to see the command synopsis. Put flags before the rules file. Commands that read a rules file also accept `-` for standard input.

| Command | What it does |
|---|---|
| `terrabpf check <file>` | Validate rules offline. |
| `terrabpf plan [--json] <file>` | Show policy, generation, expanded rule count, and rules offline. |
| `terrabpf load --dev <iface> [--mode <mode>] [--object <file>] [--expect <generation\|none>] [--json] <file>` | Attach and publish a policy or reload an existing Terrabpf attachment. |
| `terrabpf status --dev <iface> [--json]` | Inspect ownership, attachment, mode, and active policy. |
| `terrabpf stats --dev <iface> [--json]` | Show status and counters from the active snapshot. |
| `terrabpf detach --dev <iface>` | Detach the owned link and clear its pins. |

The last four commands operate on the network namespace of the calling process and usually require root.

## Load options

- `--dev` specifies the interface by name in the current network namespace.
- `--mode native` requests driver XDP and is the first-attach default. `--mode generic` requests the skb-based XDP hook. An existing Terrabpf link retains its mode unless detached.
- `--object` names a trusted compiled object for first attach. The default is `/usr/local/lib/terrabpf/terrabpf.bpf.o`.
- `--expect <generation>` compares the hash against the active policy before publishing. `--expect none` requires an empty or pending policy. Without a guard, the last successful writer can replace the active policy.

## Automation

The JSON returned by `status` includes `device`, `ifindex`, and `attached`. An active policy reports fields such as `mode`, `link_id`, `program_id`, `generation`, and `table`. An attachment waiting for publication has `pending: true` instead of a generation. `stats` adds counters, with a decision kind and packet and byte totals. Guard optional JSON fields before consuming them in scripts. A valid unattached status exits successfully. CLI errors exit nonzero and write diagnostics to standard error.

[Operations](Operations.md)
