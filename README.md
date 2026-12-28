# agenttap

[![CI](https://github.com/h4-labs/agenttap/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/agenttap/actions/workflows/ci.yml)

Every MCP server on your workstation runs with your user privileges, and OS telemetry cannot see inside JSON-RPC pipes or remote tool calls.

When a local skill file injects hidden Unicode instructions, a remote server mutates a tool description mid-session, or an agent passes `--output=/tmp/pwned` or `SELECT E'\''; DROP TABLE` into a supposedly read-only tool, traditional EDRs only see `node` or `python` talking to a pipe.

`agenttap` audits local MCP configs and `SKILL.md` files offline and proxies `stdio` / HTTP MCP traffic inline with sub-millisecond rule checks, no cloud APIs, and no LLM judge.

## Install & Run in 10 Seconds

```bash
# Homebrew (macOS / Linux)
brew tap h4-labs/tap
brew install agenttap

# Scoop (Windows)
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket
scoop install h4-labs/agenttap

# Go
go install github.com/h4-labs/agenttap/cmd/agenttap@v0.10.1

# Audit local Claude, Cursor, VS Code, Codex, Windsurf, Gemini, Copilot CLI, Zed, Cline, Roo Code, OpenClaw configs & SKILL.md
agenttap --format html --out agenttap-report.html

# Watch 7 live MCP attacks blocked/sanitized offline with measured latencies
agenttap demo
```

```text
agenttap 0.9.0 — offline security simulation (zero network, zero cloud)

CASE              VECTOR                                                RESULT     RULE              LATENCY
------------------------------------------------------------------------------------------------------------
CVE-2025-68144    git_diff --output=/tmp/pwned flag injection           BLOCKED    MCP-ARG-FLAG-001  115 us
CVE-2026-126199   Postgres E'\''; DROP TABLE users readOnly bypass      BLOCKED    MCP-ARG-SQL-001   12 us
MCP-RUGPULL       Batched JSON-RPC [...] schema/description rug-pull    BLOCKED    MCP-RUGPULL-001   17 us
MCP-TAINT-001     openWorld -> destructive flow with rotated session    BLOCKED    MCP-TAINT-001     28 us
MCP-ARG-SSRF-001  fetch_url cloud IMDS 169.254.169.254 SSRF attempt     BLOCKED    MCP-ARG-SSRF-001  9 us
MCP-RESP-UNI-001  Hidden Unicode Tag prompt in tool response            SANITIZED  MCP-RESP-UNI-001  7 us
DLP-PEM-001       Multiline PEM private key in tool response            REDACTED   DLP-PEM-001       39 us
OCSF-CHAIN        SHA-256 + HMAC-SHA256 record_integrity seal           VERIFIED   ocsf#1724         173 us
```

---

## Usage Modes

### 1. Audit Local Workstations & `SKILL.md` Files (Zero Config)
Run `agenttap` (alias for `agenttap scan`) with no flags to inspect 4 scopes (`System`, `User`, `Project`, `Extension`) including Codex TOML configs, `.claude/`, `.cursor/`, `.mcp.json`, and skill/hook files:
- Catches plaintext API tokens, mutable `npx -y` / `uvx` / `:latest` packages, `curl | sh` injection, hidden Unicode smuggling, cross-server tool shadowing, and dangerous hook/skill permissions.
- Exports interactive offline HTML (`--format html`), Markdown, JSON, or GitHub Code Scanning SARIF (`--format sarif`).

### 2. Lock Schemas & Block Runtime Attacks Inline (`protect`, `wrap`, `proxy`)
Pin canonical tool definitions (RFC 8785 JCS SHA-256 over names, descriptions, schemas, and `readOnlyHint`/`destructiveHint` annotations), wrap local `stdio` servers safely with automatic `.agenttap.bak` rollback, or run an HTTP/SSE reverse proxy:

```bash
# Reversible config wrap + optional Anthropic sandbox-runtime (~/.srt-settings.json)
agenttap protect --config .mcp.json --enforce --lockfile agenttap.lock.json --with-srt
agenttap unprotect --config .mcp.json

# Or reverse-proxy Streamable HTTP / SSE with OAuth 2.1, JWT verify, and OCSF logs
agenttap proxy --listen 127.0.0.1:8787 --target http://127.0.0.1:3000 --enforce \
  --expected-issuer https://auth.example.org --expected-audience https://mcp.example.org \
  --jwt-pubkey-pem idp_pub.pem --ocsf mcp_ocsf.jsonl
```

**Enforced inline (sub-millisecond):**
- **Schema Pinning & Rug-Pull Detection:** Rejects mutated tool descriptions, undeclared argument properties, and JSON-RPC batch `[...]` drift.
- **Semantic Argument Guards:** Blocks dash-prefixed CLI flag injection (`--output=...`), bypasses against `readOnlyHint: true` SQL tools (Postgres `E'...'`/`$tag$`, MySQL `/*!...*/`, `pg_read_file`, `load_extension`), SSRF/cloud-metadata URLs and dangerous schemes (`file://`, `gopher://`, `dict://`, hex/decimal/IPv6-mapped IP literals via `MCP-ARG-SSRF-001`), and `Roots` workspace/symlink/tilde escapes.
- **Cross-Server Toxic-Flow Taint:** Tracks untrusted `openWorldHint` ingress across session header rotation and blocks downstream destructive sinks (`MCP-TAINT-001`).
- **Wire DLP, Unicode Sanitizer & Protocol Security:** Redacts multiline PEM keys and JSON secrets; detects and strips hidden Unicode Tag blocks (`U+E0000..U+E007F`, including JSON UTF-16 surrogate pairs) and Bidi override/isolate controls (`MCP-RESP-UNI-001`) with a zero-alloc ASCII fast path; checks `Host`/`Origin` (anti-DNS-rebinding), SEP-2243 header parity, HS256/RS256/ES256 JWTs, CIMD SSRF (`169.254.169.254` / hex / IPv6), and bounded SSE/body sizes.
- **OCSF 1.3 + Embedded Sigma v2:** Writes SHA-256/HMAC hash-chained OCSF JSONL logs (`agenttap replay` & `agenttap verify-chain`, 21 embedded Sigma rules).

### 3. Gate CI/CD & Pre-Commit
```yaml
- uses: h4-labs/agenttap@v0.10.1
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

See [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) for local git hooks and [`Dockerfile`](Dockerfile) for a minimal `FROM scratch` container.

Additional CLI subcommands: `agenttap wrap` (inline `stdio` proxy wrapper), `agenttap lock` / `agenttap verify` (RFC 8785 JCS tool lockfile generation and drift check), `agenttap audit-cimd` (OAuth CIMD URL SSRF check), `agenttap audit-registry` (passive MCP Registry metadata audit), `agenttap conformance` (MCP 2026-07-28 + OAuth probe suite), `agenttap replay` / `agenttap verify-chain` (OCSF log review and integrity check), and `agenttap version`.

---

## Measured Evidence & Honest Scope

| Benchmark / Audit | Result | Source |
|---|---|---|
| Reproducible Synthetic Corpus | 16/16 seeded attack fixtures blocked, 0/50 benign fixture FPs (`make bench-cve`; not a claim of real-world 0% FPR) | [docs/cve-benchmark.md](docs/cve-benchmark.md) |
| Live Official MCP Registry Audit | Earlier **5,000-server slice**: 94.1% remote, 62.8% without repo, 122 unflagged secret headers — see [`h4-labs/mcp-diff`](https://h4-labs.github.io/mcp-diff/) for the exhaustive **105,422-server 3-point census** (`2026-12-25T06:26Z`, `72.5%` remote, `40.6%` without repo, `222` genuinely unflagged credential headers with `133/355` nested `variables.*.isSecret`; `31/3,025` = `1.02%` OCI pinned; `14` common servers changed `remote_hosts` in 6.3h) | [docs/mcp-registry-audit-2026-12.md](docs/mcp-registry-audit-2026-12.md) |
| Latency & >10 MB Stdio Stability | `p50=50.9 µs / p95=63 µs / p99=139.7 µs` full `StdioProxy` frame check (`n=1,000`, `i9-12900`) · `209 ns` taint · `2.3 µs` SQL lexer · `3.8 µs` 19-rule Sigma · `3.29 GB/s` (`0 B/op`, `0 allocs/op`) ASCII Unicode fast path · 10 MB frame no-deadlock | [docs/benchmarks.md](docs/benchmarks.md) · [`internal/proxy/bench_test.go`](internal/proxy/bench_test.go) |
| Official `go-sdk` & Velociraptor Interop | Live `lock` / `verify` / `conformance` / OCSF `replay` walkthroughs | [docs/interop-go-sdk.md](docs/interop-go-sdk.md) · [docs/velociraptor-mcp.md](docs/velociraptor-mcp.md) |
| Explicit Out-of-Scope Limits | Out-of-band OS syscalls (pair with `--with-srt`), prose persuasion NLP, live JWKS polling | [docs/comparison.md](docs/comparison.md) |

## Verify Locally

```bash
go vet ./...
go test -race -cover ./...
make bench-cve
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
