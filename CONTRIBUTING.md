# Contributing

Describe the operator-visible behavior, the affected rule or Linux contracts, and how reviewers can reproduce the result. Use the [path and check table](AGENTS.md) to choose verification.

Run `gofmt -w cmd internal`, `go vet ./...`, and `go test ./...` for Go changes. Run `make all test` and `sudo bash tests/linux.sh` on Linux for changes that affect BPF or interface lifecycle. Keep outputs and kernel details with the revision tested.

Changes to the grammar, packet fields, attachment behavior, or machine-readable output should include the corresponding documentation. Regressions in parsing, ABI layout, frame classification, and publication need fixtures. Use the [engineering plan](docs/PLAN.md) to track feature and release gates.
