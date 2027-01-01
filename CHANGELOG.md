# Changelog

All notable changes to `agenttap` are documented here.

## [0.18.0] - 2027-01-01

### Added
- Live MCP `2026-07-28` `_meta` and SEP-2549 cache hygiene probes in `agenttap conformance` (`internal/conformance/conformance.go`):
  - `MCP-CONF-2026-META-001` (`CWE-436`, `HIGH`): rejects mismatched `Mcp-Protocol-Version` vs `params._meta["io.modelcontextprotocol/protocolVersion"]`.
  - `MCP-CONF-2026-META-002` (`CWE-20`, `HIGH`): enforces object-typed `params._meta["io.modelcontextprotocol/clientCapabilities"]` on `server/discover`.
  - `MCP-CONF-2026-CACHE-001` (`CWE-524`/`CWE-613`, `CRITICAL`/`HIGH`): validates `result.cacheScope` / `result.ttlMs` and flags `cacheScope: "public"` responses carrying secret material on `server/discover` and `tools/list` while keeping benign public discovery metadata passing.

## [0.17.0] - 2027-01-01

### Added
- MCP `2026-07-28` `params._meta` and SEP-2549 cache metadata wire auditing (`internal/mcp2026/meta2026.go`):
  - `MCP-2026-PROTO-001`: detects non-string/malformed `params._meta["io.modelcontextprotocol/protocolVersion"]`, HTTP `Mcp-Protocol-Version` vs `_meta` mismatches, and mid-session ISO-date protocol downgrades via bounded FIFO `SessionProtocolTracker`.
  - `MCP-2026-PROTO-002`: detects non-object `io.modelcontextprotocol/clientCapabilities` and missing `clientCapabilities` on `2026-07-28` `server/discover` requests.
  - `MCP-2026-CACHE-001`: detects `result.cacheScope: "public"` responses carrying DLP/secret material (shared-cache credential exposure).
  - `MCP-2026-CACHE-002`: detects unknown `cacheScope` values, malformed/negative `ttlMs`, and excessive `ttlMs > 86,400,000` (24h).
- Embedded Sigma v2 rule `mcp_2026_meta_downgrade_or_cache_leak.yml` (`24` -> `25` rules total).

### Fixed
- `StdioProxy.inspectServerFrame` now passes the session's tracked `protocolVersion` (instead of `""`) into `InspectServerInitiatedRequest`, closing the blind spot where standalone `sampling/createMessage` and `elicitation/create` bypassed `MCP-2026-SAMP-001` and `MCP-2026-ELIC-001` on `2026-07-28` stdio sessions.
- `ProbeStdioTools` (`internal/proxy/lock.go`) now includes `"io.modelcontextprotocol/clientCapabilities": {}` in `server/discover` `_meta` for strict `2026-07-28` server interoperability.
- Added `sarif|junit` to `agenttap help` output for `agenttap diff`.

## [0.16.0] - 2027-01-01

### Added
- `agenttap diff --format sarif|junit` exports (`OASIS SARIF 2.1.0` with SHA-256 `primaryLocationLineHash` and strict XML-escaped JUnit XML).

## [0.15.0] - 2026-12-31

### Added
- `agenttap diff` (`agenttap-diff/v1`) fleet snapshot comparison engine with zero-script Delta SVG rendering.

## [0.14.0] - 2026-12-31

### Added
- Extended `DLP-AI-001` and `DLP-SAAS-001` redaction for Cerebras (`csk-`), Together (`tgp_v1_`), W&B (`wandb_v1_`), Voyage (`pa-`), and Neon (`napi_`) tokens.

## [0.13.0] - 2026-12-31

### Added
- Added 3 embedded Sigma v2 detection rules (`21` -> `24` rules total):
  - `mcp_readonly_sql_xml_duckdb_bypass.yml` (PostgreSQL XML/advisory-lock/HTTP and `duckdb_secrets` read-only SQL bypasses).
  - `mcp_oauth_jwt_crit_bypass.yml` (RFC 7515 `crit` JWT header extension rejection, `MCP-OAUTH-005`).
  - `mcp_modern_saas_ai_token_leak.yml` (`DLP-SAAS-001` modern SaaS/AI token and `DLP-URI-QUERY-001` query/fragment credential leaks).

## [0.12.1] - 2026-12-31

### Fixed
- Synced embedded Sigma v2 rule `mcp_cross_agent_config_tampering.yml` with `RootsPolicy` (`v0.12.0`) to cover `.gemini/settings.json`, `.gemini/antigravity/mcp_config.json`, `.copilot/mcp-config.json`, `.config/zed/settings.json`, `.amazonq/mcp.json`, `.opencode/opencode.json`, `opencode.json`, `.roo/mcp.json`, `.kilocode/`, `.config/goose/config.yaml`, and `.aider.conf.yml`.

## [0.12.0] - 2026-12-31

### Added
- Extended `DLP-SAAS-001` with Cloudflare (`cfat_`/`cfut_`), Supabase (`sbp_`/`sb_secret_`), Vercel (`vcp_`), Notion (`ntn_`), Replicate (`r8_`), Pinecone (`pcsk_`), Tavily (`tvly-`), and Grafana (`glsa_`) tokens.
- Extended `DLP-URI-QUERY-001` redaction to `x-amz-security-token`, `x-amz-credential`, `session_token`, `bot_token`, `webhook_secret`, `private_key`, `oauth_token`, `code_verifier`, and `client_assertion`.
- Extended `CheckReadOnlySQL` (`MCP-ARG-SQL-001`) to reject `query_to_xml`, `query_to_xml_and_xmlschema`, `table_to_xml`, `database_to_xml`, `pg_advisory_*lock`, `http_get`/`post`/`put`/`delete`, and `duckdb_secrets`.
- Extended `RootsPolicy` (`MCP-ROOT-001`) to cover `.gemini/settings.json`, `.gemini/antigravity/mcp_config.json`, `.copilot/mcp-config.json`, `.config/zed/settings.json`, `.amazonq/mcp.json`, `.opencode/opencode.json(c)`, `opencode.json(c)`, `.roo/mcp.json`, `.kilocode/`, `.config/goose/config.yaml`, and `.aider.conf.yml`, plus embedded `ldap://`, `ldaps://`, `php://`, `jar://`, `netdoc://`, and `expect://` URIs.
- Rejected JWT headers declaring unsupported RFC 7515 `crit` parameters (`MCP-OAUTH-005`) and blocked `192.0.0.0/24` / `240.0.0.0/4` in `AuditCIMDURL` and `CheckSSRFURL`.

## [0.11.0] - 2026-12-29

### Added
- `DLP-SAAS-001` detection and redaction for DigitalOcean (`dop_v1_`), Linear (`lin_api_`), Databricks (`dapi`), and age (`AGE-SECRET-KEY-1`) secret keys.
- Extended `DLP-AI-001` coverage for `sk-svcacct-`, `sk-admin-`, Perplexity (`pplx-`), and xAI (`xai-`) API keys.

### Fixed
- Extended `DLP-URI-QUERY-001` delimiter matching to `[?&#]` so OAuth implicit-flow secrets carried in URL fragments (`#access_token=...`, `#id_token=...`) are detected and redacted while preserving benign fragment parameters.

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
