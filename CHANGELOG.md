# Changelog

All notable changes to `agenttap` are documented here.

## [0.10.1] - 2026-12-27

### Added
- `DLP-URI-CRED-001` and `DLP-URI-QUERY-001` URL credential/query redaction and scrubbed `target_uri` metadata emission.

## [0.10.0] - 2026-12-27

### Added
- Structured `mcp.target_uri` emission (userinfo/query/fragment stripped) on `MCP-ARG-SSRF-001` tool-call events across stdio and HTTP proxies so downstream correlation consumes the target directly.
- RGI subdivision flag sequence skipping in `ScanAndSanitizeInvisibleUnicode` (preserving the zero-alloc ASCII fast path).
- Aligned `hasDangerousScheme` across non-URL tool argument keys (`ftp://`, `ldap://`, `ldaps://`, `php://`, `jar://`, `netdoc://`, `expect://`) with `CheckSSRFURL`, and added `metadata.azure.internal` / `instance-data` to `AuditCIMDURL` / `CheckSSRFURL`.

### Fixed
- Strip IPv6 zone IDs (`WithZone("").Unmap()`) in `parseAnyIP` before SSRF classification.

## [0.9.0] - 2026-12-26

### Added
- `StdioProxy` `n=1,000` latency benchmark (`p50=50.9 µs`, `p95=63 µs`, `p99=139.7 µs`).

### Fixed
- Fixed Windows leading-`/` POSIX path escape bypassing `MCP-ROOT-002` inside `internal/guard/roots.go`.
- Updated MCP Registry cross-link in `README.md` to reference the exhaustive 103,983-server census in `h4-labs/mcp-diff`.

## [0.7.5] - 2026-12-22
- Previous tagged release.
