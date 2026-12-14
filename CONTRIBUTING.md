# Contributing to agenttap

Contributions that improve MCP `2026-07-28` protocol correctness, bypass resistance, false-positive precision, and OCSF/Sigma telemetry coverage are welcome.

## Constraints
- **Zero external dependencies:** `go.mod` must remain Go standard library only so `CGO_ENABLED=0` static binaries stay small, reproducible, and auditable.
- **Regression tests:** Every fix or detector rule must include unit tests covering both true positives and benign controls.
- **Scoped PRs:** Keep pull requests focused on one bug or capability.

## Local Verification

```bash
go vet ./...
go test -race -cover ./...
go test -fuzz=FuzzValidateStreamableRequest -fuzztime=5s ./internal/mcp2026
go test -fuzz=FuzzAuditCIMDURL -fuzztime=5s ./internal/mcp2026
```
