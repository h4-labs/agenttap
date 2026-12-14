# agenttap Benchmarks

All measurements recorded on a single host (`12th Gen Intel(R) Core(TM) i9-12900`, `linux/amd64`, Go `-bench=. -benchmem`) inspecting realistic MCP `2026-07-28` and `stdio` payloads in-process without external dependencies.

## Reproduce

```bash
go test -bench=. -benchmem -run=^$ ./internal/mcp2026 ./internal/guard ./internal/telemetry
```

## Measured Latency & Allocations

| Operation | Latency (`ns/op`) | Throughput (ops/s) | Memory (`B/op`) | Allocations (`allocs/op`) |
|---|---:|---:|---:|---:|
| `BenchmarkAuditCIMDURL` (URL parsing, IP/CIDR/alternate-base SSRF checks) | 528.8 ns (0.53 µs) | ~1.89M | 304 B | 5 |
| `BenchmarkSigmaEvaluate` (inline Sigma v2 rule set over flat OCSF fields) | 1,049 ns (1.05 µs) | ~953K | 0 B | 0 |
| `BenchmarkStateHandleSealOpen` (HMAC-SHA256 seal + constant-time open bound to `iss`,`sub`) | 3,223 ns (3.22 µs) | ~310K | 1,448 B | 34 |
| `BenchmarkValidateStreamableRequest` (2026-07-28 headers + SEP-2243 + duplicate-key JSON check) | 13,803 ns (13.8 µs) | ~72K | 7,135 B | 145 |
| `BenchmarkSchemaPinInspectToolsList` (canonical SHA-256 across 3 tools + annotations + Unicode check) | 20,819 ns (20.8 µs) | ~48K | 4,632 B | 102 |
| `BenchmarkScanAndRedactSecrets` (structured credential + contextual entropy DLP scan) | 58,095 ns (58.1 µs) | ~17.2K | 1,640 B | 32 |
| `BenchmarkRootsInspectToolArgs` (filesystem canonicalization + symlink check + cross-agent deny) | 127,012 ns (127.0 µs) | ~7.9K | 2,985 B | 53 |

Total per-call overhead for full inline inspection + Sigma evaluation + DLP redaction stays well under 0.2 ms compared to typical LLM tool round-trips (100 ms – 5 s).
