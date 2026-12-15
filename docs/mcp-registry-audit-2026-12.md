# MCP Registry Passive Metadata Audit (December 2026 — 5,000 Active Servers)

Reproducible passive metadata audit of the official Model Context Protocol Registry (`https://registry.modelcontextprotocol.io/v0/servers`) generated with `agenttap audit-registry`. No third-party MCP servers were contacted, probed, or executed; all observations are derived strictly from published registry manifests.

## Reproduction

```bash
agenttap audit-registry --limit 5000 --timeout 180s --format markdown
```

## Snapshot Summary (`2026-12-15T12:16:08Z`)

- **Raw manifest entries scanned:** 5,100
- **Unique active `isLatest` servers:** 5,000
- **Servers publishing remote endpoints:** 4,704 (94.1%)
- **Servers publishing local packages:** 513 (10.3%)

### Transport & Package Distribution

| Category | Type | Count |
|---|---|---:|
| Remote transport | `streamable-http` | 4,767 |
| Remote transport | `sse` (legacy) | 51 |
| Package registry | `npm` | 376 |
| Package registry | `mcpb` | 82 |
| Package registry | `pypi` | 64 |
| Package registry | `cargo` | 16 |
| Package registry | `oci` | 14 |

### Verified Static Hygiene Findings (Zero False Positives)

| Rule ID | Severity | Count | Share of Servers | Observation |
|---|---|---:|---:|---|
| `MCP-REG-REPO-MISSING-001` | INFO | 3,138 | 62.8% | Published manifest omits `repository.url` (no public source-code link) |
| `MCP-REG-HEADER-SECRET-001` | MEDIUM | 122 | 2.4% | Credential/`Authorization` header declared without `isSecret: true` |
| `MCP-REG-SSE-LEGACY-001` | LOW | 51 | 1.0% | Remote endpoint advertises deprecated `sse` instead of `streamable-http` |
| `MCP-REG-OCI-MUTABLE-TAG-001` | LOW | 14 | 0.3% | 14/14 (100%) of sampled OCI container packages pin by mutable tag rather than `@sha256:` digest |
| `MCP-REG-ENV-SECRET-001` | LOW | 5 | 0.1% | Credential-like environment variable not marked `isSecret: true` |
| `MCP-REG-QUERY-SECRET-001` | MEDIUM | 2 | 0.0% | Credential-like query parameter declared without `isSecret: true` |

## Defensive Takeaways for Security Engineering Teams

1. **Remote-first, closed-source default (94.1% remote, 62.8% no source URL):** Static source review does not cover nearly two-thirds of the official MCP ecosystem. Security controls must operate at the runtime wire boundary (Streamable HTTP/SSE and `stdio`).
2. **Schema & annotation pinning (`agenttap lock` / `verify`):** Remote servers can mutate tool descriptions, `inputSchema`, or behavioral annotations (`readOnlyHint`, `destructiveHint`) between sessions without any client-side package bump. Pinning canonical SHA-256 digests detects mid-session or cross-session rug pulls deterministically.
3. **Immutable OCI digests and secret metadata:** All 14 OCI packages in the sample reference mutable tags instead of `@sha256:` digests, and 122 manifests declare sensitive headers (plus 2 query parameters and 5 env vars) without `isSecret: true`, risking accidental credential display or logging in MCP client UIs.
4. **OCSF 1.3 + Sigma visibility:** Host EDRs (`Sysmon`, `auditd`) do not parse JSON-RPC 2.0 payloads inside MCP pipes or TLS streams. Logging MCP tool calls and server-initiated primitives (`sampling/createMessage`, `elicitation/create`) as tamper-evident OCSF 1.3 JSONL (`class_uid: 2004`) closes that blind spot without vendor lock-in.
