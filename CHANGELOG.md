# Changelog

All notable changes to `agenttap` are documented here.

## [Unreleased]

### Added
- `StdioProxy` `n=1,000` latency benchmark (`p50=50.9 µs`, `p95=63 µs`, `p99=139.7 µs`).

### Fixed
- Fixed Windows leading-`/` POSIX path escape bypassing `MCP-ROOT-002` inside `internal/guard/roots.go`.
- Updated MCP Registry cross-link in `README.md` to reference the exhaustive 103,983-server census in `h4-labs/mcp-diff`.

## [0.7.5] - 2026-12-22
- Previous tagged release.
