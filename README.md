# agenttap

Zero-dependency Go (`CGO_ENABLED=0`) runtime security proxy, offline CIMD auditor, and OCSF/Sigma telemetry sensor for the Model Context Protocol (MCP `2026-07-28` stateless and `stdio`).

OS-level telemetry (`Sysmon`, `auditd`) cannot inspect JSON-RPC 2.0 payloads flowing over MCP `stdio` pipes or Streamable HTTP/SSE transports, while MCP's stateless `2026-07-28` architecture delegates transport header integrity, OAuth issuer/audience binding, `Roots` confinement, and state-handle protection to each implementation. `agenttap` enforces those deterministic boundaries inline without external runtime dependencies or cloud API calls, and emits vendor-neutral **OCSF 1.3 JSONL** events evaluated against local **Sigma v2** rules.

## Quickstart (15 Seconds, Offline, Audit Mode)

```bash
go install github.com/h4-labs/agenttap/cmd/agenttap@latest
```

Audit a CIMD / OAuth metadata URL offline against SSRF (including decimal, hex, octal, IPv4-mapped IPv6, and RFC 3879 `fec0::/10` encodings):

```bash
agenttap audit-cimd https://mcp.example.org/.well-known/client.json https://2852039166/latest/meta-data/
```

Pin tool schemas and behavioral annotations to a deterministic SHA-256 lockfile and verify against drift in CI:

```bash
agenttap lock --out agenttap.lock.json -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
agenttap verify --lockfile agenttap.lock.json -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
```

Wrap any local `stdio` MCP server (including `@modelcontextprotocol/server-filesystem` or `velociraptor mcp`) with strict lockfile pinning, OCSF telemetry, and Sigma rules:

```bash
agenttap wrap --lockfile agenttap.lock.json --roots /path/to/workspace --sigma-rules rules/sigma/mcp --ocsf mcp_ocsf.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
```

Reverse-proxy a Streamable HTTP / SSE MCP server enforcing MCP `2026-07-28` invariants:

```bash
agenttap proxy --listen 127.0.0.1:8787 --target http://127.0.0.1:3000 --enforce \
  --sigma-rules rules/sigma/mcp --ocsf mcp_ocsf.jsonl
```

Passively audit official MCP Registry server manifests for transport, supply-chain, and metadata risks (see [docs/mcp-registry-audit-2026-12.md](docs/mcp-registry-audit-2026-12.md) for the December 2026 1,174-server snapshot):

```bash
agenttap audit-registry --limit 1500 --format markdown
```

Run deterministic MCP `2026-07-28` and `stdio` security conformance checks and export **SARIF 2.1.0** for CI / GitHub Code Scanning:

```bash
agenttap conformance --target http://127.0.0.1:8787/mcp --format sarif --out mcp.sarif.json
agenttap conformance --stdio --format markdown -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
```

### GitHub Actions / Code Scanning (SARIF 2.1.0)

```yaml
- uses: h4-labs/agenttap@v0.2.1
  with:
    stdio-command: "npx -y @modelcontextprotocol/server-filesystem ./workspace"
    format: sarif
    output-file: agenttap.sarif
    fail-on-error: "false"

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: agenttap.sarif
```

Documentation & measured proof:
- [docs/velociraptor-mcp.md](docs/velociraptor-mcp.md) — Securing `velociraptor mcp` with SHA-256 lockfiles and OCSF telemetry
- [docs/interop-go-sdk.md](docs/interop-go-sdk.md) — Live `lock`/`verify`/`conformance` verification against official `modelcontextprotocol/go-sdk`
- [docs/benchmarks.md](docs/benchmarks.md) — Sub-millisecond microbenchmark measurements (`go test -bench`)

## Capabilities

- **MCP Stateless `2026-07-28` Header & JSON Invariants (`internal/mcp2026`):** Enforces `Content-Type: application/json` on POST (blocks `text/plain` CSRF), rejects repeated singleton headers (`Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`), decodes SEP-2243 `=?base64?...?=` values, and flags duplicate JSON keys to prevent parser-differential bypasses.
- **Authenticated State Handles (`internal/mcp2026/statehandle.go`):** Constant-time HMAC-SHA256 sealing for stateless `state handles`, MRTR `requestState`, and `SEP-1686` task identifiers bound to `(iss, sub)`.
- **Bidirectional Primitive Guardrails (`internal/mcp2026/primitives.go`):** Flags standalone `sampling/createMessage` / `elicitation/create` on `2026-07-28`, server-injected tools in `sampling` (`SEP-1577`), and shell metacharacters or unapproved hosts in URL-mode elicitation (`SEP-1036`).
- **Offline CIMD & OAuth Validation (`internal/mcp2026/oauth_cimd.go`):** Validates HTTPS-only metadata URLs against loopback, private, CGNAT, IMDS, site-local `fec0::/10`, and alternate-base IP encodings, plus strict RFC 9207 (`iss` without normalization) and RFC 8707 (`aud`) checks.
- **Proxy-Layer `Roots` Confinement & Cross-Agent Protection (`internal/guard`):** Canonicalizes paths (resolving `..`, URL-encoding, and symlinks) against allowed roots and blocks references to credentials and local agent configs/hooks (`.vscode/settings.json`, `.mcp.json`, `.claude/hooks`, `.cursor/hooks.json`, `.clinerules`, `.codex/auth.json`, `.git/hooks`).
- **Schema & Annotation Pinning + DLP (`internal/guard`):** Canonical SHA-256 pinning across tool `name`, `title`, `description`, `inputSchema`, and `annotations` (`readOnlyHint`, `destructiveHint`, `openWorldHint`), plus structured credential and calibrated high-entropy redaction.
- **MCP `2026-07-28` & `stdio` Security Conformance + SARIF 2.1.0 (`internal/conformance`):** Probes Streamable HTTP endpoints for DNS rebinding (`Host`), untrusted `Origin`, `text/plain` CSRF, `Mcp-Method` parity, duplicate JSON keys, malformed SEP-2243 headers, deep nesting, and cross-origin redirects; audits `stdio` tools for hidden Unicode, schema structure, and behavioral annotations; exports schema-valid SARIF 2.1.0.
- **OCSF 1.3 JSONL & Offline Sigma v2 (`internal/telemetry`):** Emits Detection Finding (`class_uid: 2004`) JSONL events ready for SIEMs, Tenzir, or Velociraptor, evaluated inline against open YAML rules in `rules/sigma/mcp/`.

## Verification

```bash
go vet ./...
go test -race -cover ./...
go test -fuzz=FuzzValidateStreamableRequest -fuzztime=5s ./internal/mcp2026
go test -fuzz=FuzzAuditCIMDURL -fuzztime=5s ./internal/mcp2026
```

## Threat Model and Known Limitations

- `agenttap` enforces deterministic protocol, cryptographic, filesystem-argument, and secret-redaction boundaries at the MCP wire layer. It intentionally does not claim to solve semantic natural-language prompt injection via English keyword regexes.
- Proxy-layer `Roots` canonicalization inspects arguments before dispatch and neutralizes static traversal and existing symlinks, but does not replace OS kernel sandboxing (`seccomp`, AppArmor, containers, or user namespaces) against malicious server binaries performing TOCTOU races inside their own process.
- The built-in Sigma evaluator supports single-document Sigma rules (`contains`, `startswith`, `endswith`, `re`, `all`, `and`/`or`/`and not`) over flat MCP OCSF fields; complex multi-event SIEM correlations belong in downstream engines (Velociraptor, Hayabusa, Splunk, Sentinel).

## License

Apache License 2.0. See [LICENSE](LICENSE).
