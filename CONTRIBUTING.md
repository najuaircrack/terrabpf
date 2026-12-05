# Contributing to Terrabpf

Read the [quickstart](wiki/Quickstart.md) and the contract for the area you want to change. Search existing issues before opening another one. For a bug, include a minimal rules file, the exact command and output, and relevant kernel or interface details. Use the [security policy](SECURITY.md) for vulnerabilities.

## Make and verify a change

Open a pull request with the operator-visible behavior, affected paths, and acceptance criteria. Run the checks assigned to those paths. [Path and verification guide](AGENTS.md)

```sh
gofmt -w cmd internal
go vet ./...
go test ./...
go run ./cmd/terrabpf plan --json examples/lab.terra
```

Run `make all test` and `sudo bash tests/linux.sh` on Linux when changing BPF, ABI layouts, or interface lifecycle. Add fixtures for regressions in parsing, packet classification, or policy publication. Record the source revision, execution environment, commands, and outcomes in the pull request.

For documentation, edit the tracked `wiki/` sources and run `python3 tools/docs.py check`. See the [GitHub setup guide](docs/github-setup.md) for the strict documentation build and publishing steps.

Contributions follow the project's [code of conduct](CODE_OF_CONDUCT.md) and are distributed under its [MIT License](LICENSE).
