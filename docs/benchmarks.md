# agenttap Benchmarks

All measurements recorded on a single host (`12th Gen Intel(R) Core(TM) i9-12900`, `linux/amd64`, `go test -bench=. -benchmem`) inspecting realistic MCP `2026-07-28` and `stdio` payloads in-process with zero external dependencies (`CGO_ENABLED=0`).

## Reproduce

```bash
go test -bench=. -benchmem -run=^$ ./internal/mcp2026 ./internal/guard ./internal/telemetry
```

## Measured Latency & Allocations (`v0.5.0` Baseline; See Note for `v0.8.0`)

| Operation | Latency (`ns/op`) | Throughput (ops/s) | Memory (`B/op`) | Allocations (`allocs/op`) |
|---|---:|---:|---:|---:|
| `BenchmarkTaintTrackerInspect` (cross-server toxic-flow FSM check) | 209.4 ns (0.21 µs) | ~4.78M | 0 B | 0 |
| `BenchmarkAuditCIMDURL` (URL parsing, IP/CIDR/alternate-base SSRF checks) | 346.4 ns (0.35 µs) | ~2.89M | 304 B | 5 |
| `BenchmarkStateHandleSealOpen` (HMAC-SHA256 seal + constant-time open bound to `iss`,`sub`) | 1,776 ns (1.78 µs) | ~563K | 1,448 B | 34 |
| `BenchmarkCheckReadOnlySQL` (lexer-backed SQL read-only verification) | 2,307 ns (2.31 µs) | ~433K | 1,088 B | 16 |
| `BenchmarkSigmaEvaluate` (19 embedded Sigma v2 MCP rules over flat OCSF fields) | 3,780 ns (3.78 µs) | ~265K | 1,144 B | 79 |
| `BenchmarkOCSFWriteAndSeal` (OCSF 1.3+ JSONL + SHA-256 `record_integrity` + HMAC chain) | 5,857 ns (5.86 µs) | ~171K | 5,400 B | 21 |
| `BenchmarkSchemaJCSFingerprint` (RFC 8785 JCS canonicalization + SHA-256) | 7,743 ns (7.74 µs) | ~129K | 3,959 B | 73 |
| `BenchmarkValidateStreamableRequest` (2026-07-28 headers + SEP-2243 + duplicate-key JSON check) | 8,636 ns (8.64 µs) | ~116K | 7,135 B | 145 |
| `BenchmarkScanAndRedactSecrets` (structured credential + contextual entropy DLP scan) | 17,048 ns (17.0 µs) | ~58.7K | 128 B | 1 |
| `BenchmarkSchemaPinInspectToolsList` (RFC 8785 JCS digest across 3 tools + annotations + Unicode) | 17,350 ns (17.4 µs) | ~57.6K | 12,985 B | 210 |
| `BenchmarkRootsInspectToolArgs` (filesystem canonicalization + symlink check + cross-agent deny) | 45,648 ns (45.6 µs) | ~21.9K | 3,026 B | 53 |

Total per-call overhead for full inline inspection (`Taint` + `Roots` + `CheckReadOnlySQL` + `DLP` + 19-rule `Sigma` + chained `OCSF`) stays under ~75 µs compared to typical LLM tool round-trips (100 ms – 5 s). `TestStdioProxyLarge10MBNoDeadlock` also verifies non-blocking bidirectional streaming over 10 MB tool-result frames under Go's race detector (`-race`).
