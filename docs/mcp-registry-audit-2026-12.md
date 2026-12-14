# MCP Registry Passive Metadata Audit (December 2026 — 1,174 Active Servers)

Reproducible passive metadata audit of the official Model Context Protocol Registry (`https://registry.modelcontextprotocol.io/v0/servers`) generated with `agenttap audit-registry`. No third-party MCP servers were contacted, probed, or executed; all observations are derived strictly from published registry manifests.

## Reproduction

```bash
agenttap audit-registry --limit 1500 --timeout 180s --format markdown --json-out registry_audit_full.json
```

## Snapshot Summary (`2026-12-14T22:19:10Z`)

- **Raw manifest entries scanned:** 4,000
- **Unique active `isLatest` servers:** 1,174
- **Servers publishing remote endpoints:** 1,084 (92.3%)
- **Servers publishing local packages:** 126 (10.7%)

### Transport & Package Distribution

| Category | Type | Count |
|---|---|---:|
| Remote transport | `streamable-http` | 1,097 |
| Remote transport | `sse` (legacy) | 8 |
| Package registry | `npm` | 100 |
| Package registry | `pypi` | 20 |
| Package registry | `mcpb` | 6 |
| Package registry | `oci` | 4 |

### Verified Static Hygiene Findings (Zero False Positives)

| Rule ID | Severity | Count | Share of Servers | Observation |
|---|---|---:|---:|---|
| `MCP-REG-REPO-MISSING-001` | INFO | 777 | 66.2% | Published manifest omits `repository.url` (no public source-code link) |
| `MCP-REG-SSE-LEGACY-001` | LOW | 8 | 0.7% | Remote endpoint advertises deprecated `sse` instead of `streamable-http` |
| `MCP-REG-HEADER-SECRET-001` | MEDIUM | 5 | 0.4% | `Authorization` header declared without `isSecret: true` |
| `MCP-REG-OCI-MUTABLE-TAG-001` | LOW | 4 | 0.3% | 4/4 (100%) of sampled OCI container packages pin by mutable `:tag` rather than `@sha256:` digest |
| `MCP-REG-ENV-SECRET-001` | LOW | 1 | 0.1% | Credential-like env var (`FL_API_KEY_HEADER`) not marked `isSecret: true` |

## Defensive Takeaways for Security Engineering Teams

1. **Remote-first, closed-source default (92.3% remote, 66.2% no source URL):** Static source review does not cover two-thirds of the official MCP ecosystem. Security controls must operate at the wire layer (Streamable HTTP/SSE and `stdio`).
2. **Schema & annotation pinning (`agenttap lock` / `verify`):** Remote servers can mutate tool descriptions, `inputSchema`, or behavioral annotations (`readOnlyHint`, `destructiveHint`) between sessions without any client-side package bump. Pinning canonical SHA-256 digests detects mid-session or cross-session rug pulls deterministically.
3. **Immutable OCI digests and secret metadata:** All 4 OCI packages in the sample reference mutable tags (`:0.1.0`, `:0.6.0`, `:0.10.0`) instead of `@sha256:` digests, and 5 remote manifests declare `Authorization` headers without `isSecret: true`, risking accidental credential display or logging in MCP client UIs.
4. **OCSF 1.3 + Sigma visibility:** Host EDRs (`Sysmon`, `auditd`) do not parse JSON-RPC 2.0 payloads inside MCP pipes or TLS streams. Logging MCP tool calls and server-initiated primitives (`sampling/createMessage`, `elicitation/create`) as OCSF 1.3 JSONL (`class_uid: 2004`) closes that blind spot without vendor lock-in.
