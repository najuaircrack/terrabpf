# Develop and test Terrabpf

| Path | Responsibility |
|---|---|
| `cmd/terrabpf/` | CLI and operator output. |
| `internal/rules/` | Parser, typed operands, validation, and compilation. |
| `internal/abi/`, `bpf/` | Shared policy layout and XDP packet evaluation. |
| `internal/driver/` | Linux BPF syscalls, pin ownership, and publication. |
| `tests/` | Host C packet fixtures and live Linux namespace tests. |
| `wiki/` | Shared documentation for the GitHub Wiki and documentation site. |

## Verify a change

```sh
gofmt -w cmd internal
go vet ./...
go test ./...
go run ./cmd/terrabpf plan --json examples/lab.terra
```

For BPF, ABI, or driver changes, run `make all test` and `sudo bash tests/linux.sh` on Linux. Match semantics changes need a regression fixture. Record the tested source, platform, kernel, commands, and result with your contribution. [Contributor instructions](https://github.com/najuaircrack/terrabpf/blob/main/CONTRIBUTING.md)

For documentation changes, run the wiki check and build the Pages output locally. Update Markdown in the main repository so review and CI cover both destinations. [Maintainer setup](https://github.com/najuaircrack/terrabpf/blob/main/docs/github-setup.md)
