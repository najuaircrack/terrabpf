# Working in Terrabpf

Read the [engineering plan](docs/PLAN.md) and the affected contract before editing. Record the intended change, affected paths, acceptance criteria, and verification commands in the issue or pull request.

| Paths | Contract | Verification |
|---|---|---|
| `cmd/terrabpf/`, `internal/rules/`, `examples/` | CLI and rules grammar in `docs/rules.md` | `go vet ./...`, `go test ./...`, and `go run ./cmd/terrabpf plan --json examples/lab.terra` |
| `internal/abi/`, `bpf/`, `tests/packet_test.c` | ABI layout, bounded frame handling, rule order | `make all test` and the Linux XDP integration test |
| `internal/driver/`, `tests/linux.sh` | Kernel ownership, atomic publication, recovery | `make all` and `sudo bash tests/linux.sh` |
| `wiki/`, `docs/`, `assets/brand/`, `mkdocs.yml`, `tools/docs.py` | Repository docs, GitHub Wiki, and Pages share the same operator guides | `python3 tools/docs.py check`, export Wiki and Pages, and run `python3 -m mkdocs build --strict` |
| `.github/workflows/`, `Makefile`, `tools/package-release.sh` | Reproducible commands and an accurate support contract | Run the affected commands and lint the workflows, or record the unavailable prerequisite |

Treat Go layout and C layout as one interface. For any change to match semantics, include a regression fixture. For kernel changes, review the verified program separately from the host C tests. For lifecycle changes, verify the old policy stays attached across a rejected replacement.

Record the command, source revision, execution environment, and outcome. Tie verification to the current source by rerunning the affected commands after edits. An unrun gate stays pending. Unrelated files and user-provided artwork stay outside code changes.

This contributor workflow uses path routing, acceptance criteria, and source-bound evidence from [Agent Scopeway](https://github.com/najuaircrack/agent-scopeway/tree/acfd0990e9782494e2f8152b6d9adf198610f5e2). Go, Make, and CI run the checks.
