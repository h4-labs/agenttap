# agenttap

Deterministic, zero-dependency Go (`CGO_ENABLED=0`) runtime wire proxy, local fleet & `SKILL.md` auditor, and OCSF/Sigma v2 telemetry sensor for the Model Context Protocol (`2026-07-28` stateless, `2025-x` bridge, and `stdio`).

OS telemetry (`Sysmon`, `auditd`) cannot inspect JSON-RPC payloads across `stdio` pipes or Streamable HTTP/SSE streams, while static YAML/Markdown checks alone miss runtime rug-pulls, cross-server toxic flows, and protocol header desyncs. `agenttap` enforces deterministic wire boundaries inline with zero cloud APIs or LLM dependencies (`~75 µs` measured total inspection overhead) and emits hash-chained **OCSF 1.3+** telemetry (`ai_operation`, `ai_capability`, `record_integrity`) evaluated against **19 embedded Sigma v2 rules**.

## 5-Second Quickstart (Zero-Arg, Offline)

```bash
go install github.com/h4-labs/agenttap/cmd/agenttap@latest
```

Run `agenttap` with no arguments (alias for `agenttap scan`) to auto-discover and audit MCP client configurations across **4 scopes** (`System`, `User`, `Project`, `Extension`: Claude Desktop/Code, Cursor, VS Code, OpenAI Codex `config.toml`, Windsurf, Gemini CLI/Antigravity, OpenClaw), plus local `SKILL.md` / `AGENTS.md` / `CLAUDE.md` files (OWASP AST10), plaintext secrets, shell metacharacters, floating `npx -y`/`uvx`/`:latest` references, hidden Unicode, and cross-server shadowing:

```bash
agenttap
agenttap scan --path . --format sarif --out agenttap.sarif
```

Safely wrap a local MCP JSON config with automatic `.agenttap.bak` backup (and optionally generate a hardened `@anthropic-ai/sandbox-runtime` profile `~/.srt-settings.json` for OS-level file/network containment):

```bash
agenttap protect --config .mcp.json --enforce --lockfile agenttap.lock.json --with-srt
agenttap unprotect --config .mcp.json
```

Pin canonical **RFC 8785 JCS SHA-256** tool definitions (`name`, `title`, `description`, `inputSchema`, behavioral annotations) and wrap or reverse-proxy with strict runtime enforcement:

```bash
agenttap lock --out agenttap.lock.json -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
agenttap verify --lockfile agenttap.lock.json -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace

agenttap wrap --enforce --strict-schema --lockfile agenttap.lock.json \
  --roots /path/to/workspace --ocsf mcp_ocsf.jsonl --hmac-key local-witness-secret -- \
  npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
```

Reverse-proxy a Streamable HTTP / SSE server with OAuth 2.1 validation, bidirectional `2025-x` ↔ `2026-07-28` bridging, `StateHandleProtector`, multi-line SSE inspection, and OOM byte/batch caps:

```bash
agenttap proxy --listen 127.0.0.1:8787 --target http://127.0.0.1:3000 --enforce \
  --bridge-protocol 2026-07-28 --expected-issuer https://auth.example.org \
  --expected-audience https://mcp.example.org --require-bearer \
  --state-handle-key 0123456789abcdef0123456789abcdef --ocsf mcp_ocsf.jsonl
```

Or drive all runtime controls declaratively via `--policy policy.json` (or `.yaml`).

## Conformance, OAuth 2.1, and Offline Forensic Replay

```bash
# HTTP 2026-07-28 + stdio conformance -> SARIF 2.1.0
agenttap conformance --target http://127.0.0.1:8787/mcp --format sarif --out mcp.sarif.json
agenttap conformance --stdio --format markdown -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace

# Live OAuth 2.1 / RFC 9728 / RFC 8414 / PKCE S256 / CIMD conformance probes
agenttap conformance --oauth --target https://mcp.example.org/mcp

# Offline CIMD / OAuth metadata URL SSRF audit
agenttap audit-cimd https://mcp.example.org/.well-known/client.json https://2852039166/latest/meta-data/

# Retro-hunt historical OCSF logs against 19 embedded Sigma v2 rules + verify SHA-256/HMAC chain integrity
agenttap replay --ocsf mcp_ocsf.jsonl --hmac-key local-witness-secret --verify-chain
agenttap verify-chain --ocsf mcp_ocsf.jsonl --hmac-key local-witness-secret

# Passive audit of official MCP Registry server manifests (see docs/mcp-registry-audit-2026-12.md)
agenttap audit-registry --limit 1500 --format markdown
```

## CI Integrations (`action.yml` & `.pre-commit-hooks.yaml`)

```yaml
- uses: h4-labs/agenttap@v0.5.0
  with:
    mode: scan
    scan-path: "."
    format: sarif
    output-file: agenttap-scan.sarif
    fail-on: high

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: agenttap-scan.sarif
```

See `.pre-commit-hooks.yaml` for sub-second pre-commit scanning on `.mcp.json`, `.codex/config.toml`, `.claude/`, `.cursor/`, and `SKILL.md` changes, and `Dockerfile` for a minimal `scratch` container image.

Documentation & measured proof:
- [docs/comparison.md](docs/comparison.md) — Architectural comparison matrix and explicit Honest Limits
- [docs/cve-benchmark.md](docs/cve-benchmark.md) — Reproducible 16-CVE corpus, 50-trace 0.0% FP suite, and sub-ms latency scorecard (`make bench-cve`)
- [docs/benchmarks.md](docs/benchmarks.md) — Measured sub-millisecond microbenchmarks (`go test -bench`) and 10 MB stdio anti-deadlock proof
- [docs/velociraptor-mcp.md](docs/velociraptor-mcp.md) — Securing `velociraptor mcp` with JCS lockfiles, SQL read-only guards, and OCSF replay
- [docs/interop-go-sdk.md](docs/interop-go-sdk.md) — Live `lock`/`verify`/`conformance` verification against official `modelcontextprotocol/go-sdk`
- [docs/mcp-registry-audit-2026-12.md](docs/mcp-registry-audit-2026-12.md) — December 2026 1,174-server empirical MCP Registry audit

## Implemented Controls

- **Zero-Arg Local Fleet & Skill Audit (`internal/scan`, `internal/protect`):** Discovers JSON & Codex TOML MCP configs across 4 scopes plus `SKILL.md`/`AGENTS.md`/`CLAUDE.md`/hooks, catches CVE-2026-21518 shell injection, mutable `npx -y`/`uvx`/`:latest` specs, plaintext secrets, non-loopback `http://`, hidden/GlassWorm Unicode, OWASP AST01/AST05 patterns, and cross-server shadowing/typosquatting; reversibly wraps configs and optionally writes `.srt-settings.json`.
- **Cross-Server Toxic-Flow Taint FSM (`internal/guard/taint.go`):** Tracks per-session taint when calling `openWorldHint: true` or untrusted-ingress tools and blocks subsequent destructive/mutation sinks across servers (`MCP-TAINT-001`).
- **Semantic Argument Guards (`internal/guard/argguard.go`):** Rejects dash-prefixed CLI flag injection on path/git keys (`MCP-ARG-FLAG-001`), validates tool arguments strictly against RFC 8785 JCS-pinned `inputSchema` (`MCP-ARG-SCHEMA-001`), enforces `readOnlyOnly`/`denyDestructive`/tool allow/deny lists + per-tool rate limits, and parses SQL arguments cleanly to reject mutating/stacked queries on `readOnlyHint: true` tools (`MCP-ARG-SQL-001`).
- **MCP `2026-07-28` Stateless & Dual-Protocol Bridge (`internal/mcp2026`, `internal/proxy`):** Enforces `Content-Type: application/json` (even when missing on POST), `Host`/`Origin` allowlists, SEP-2243 header parity returning `-32020 HeaderMismatch`, duplicate JSON key rejection, HMAC-SHA256 `StateHandleProtector` sealing bound to `(iss, sub)`, fail-closed OAuth 2.1 RFC 9207/8707 Bearer checks + offline HS256/RS256/ES256 JWT verification (`--jwt-hmac-secret`, `--jwt-pubkey-pem`), batched JSON-RPC `[...]` inspection, bounded multi-line SSE frame inspection, OOM byte/batch budgets, bidirectional `2025-11-25` ↔ `2026-07-28` translation, and non-blocking >10 MB stdio framing.
- **DLP, `Roots` Confinement & Cryptographic OCSF/Sigma (`internal/guard`, `internal/telemetry`, `rules/`):** JSON-escape-aware credential redaction (`DLP-*`), symlink/traversal confinement with cross-agent config deny lists (`MCP-ROOT-*`), and embedded 19-rule Sigma v2 engine (single-event + `event_count` correlation) over tamper-evident SHA-256/HMAC hash-chained OCSF 1.3+ events (`record_integrity` + W3C `traceparent` + `ai_capability`).

## Threat Model & Honest Limits

- `agenttap` operates deterministically at the MCP wire and workspace configuration layers. It intentionally does **not** solve raw syscall access performed directly inside an untrusted server process outside JSON-RPC (pair `agenttap wrap` with kernel containment via `agenttap protect --with-srt` for Anthropic `sandbox-runtime`, or OS containers) and does **not** claim probabilistic English NLP classification over subtle prose. See [docs/comparison.md](docs/comparison.md) for full details.

## Verification

```bash
go vet ./...
go test -race -cover ./...
make bench-cve
go test -fuzz=FuzzValidateStreamableRequest -fuzztime=5s ./internal/mcp2026
go test -fuzz=FuzzAuditCIMDURL -fuzztime=5s ./internal/mcp2026
go test -fuzz=FuzzReadOnlySQL -fuzztime=5s ./internal/guard
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
