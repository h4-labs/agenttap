# MCP Registry Passive Metadata Audit (December 2026)

Reproducible passive metadata audit of the official Model Context Protocol Registry (`https://registry.modelcontextprotocol.io/v0/servers`) generated using `agenttap audit-registry`. No third-party MCP servers were contacted or executed; all observations are derived strictly from published registry manifests.

## Reproduction

```bash
agenttap audit-registry --limit 350 --format markdown --json-out registry_audit.json
```

## Snapshot Summary (`2026-12-14T22:06:58Z`)

- **Raw manifest entries scanned:** 900
- **Unique active `isLatest` servers:** 350
- **Servers publishing remote endpoints:** 318 (90.9%)
- **Servers publishing local packages:** 41 (11.7%)

### Transport & Package Distribution

| Category | Type | Count |
|---|---|---:|
| Remote transport | `streamable-http` | 322 |
| Remote transport | `sse` (legacy) | 5 |
| Package registry | `npm` | 36 |
| Package registry | `oci` | 2 |
| Package registry | `pypi` | 2 |
| Package registry | `mcpb` | 1 |

### Static Hygiene Findings

| Rule ID | Severity | Count | Share of Servers | Observation |
|---|---|---:|---:|---|
| `MCP-REG-REPO-MISSING-001` | INFO | 250 | 71.4% | Published manifest omits `repository.url` (no public source-code link) |
| `MCP-REG-SSE-LEGACY-001` | LOW | 5 | 1.4% | Remote endpoint still advertises legacy `sse` instead of `streamable-http` |
| `MCP-REG-UNPINNED-001` | MEDIUM | 2 | 0.6% | Local package omits exact version pin |
| `MCP-REG-HEADER-SECRET-001` | MEDIUM | 1 | 0.3% | Sensitive auth header not marked `isSecret: true` |

## Defensive Implications

1. **Remote-first, closed-source default:** 90.9% of sampled registry servers operate over remote HTTP/SSE endpoints, and 71.4% omit a `repository.url`. Security teams cannot rely solely on static source review of upstream MCP servers.
2. **Wire-level pinning and telemetry:** Because remote servers can change tool descriptions, `inputSchema`, or behavioral annotations (`readOnlyHint`, `destructiveHint`) between sessions without a client-side package update, pinning canonical SHA-256 digests (`agenttap lock` / `agenttap verify`) and logging MCP calls as OCSF 1.3 JSONL (`agenttap proxy --ocsf`) closes the visibility gap that host EDRs cannot see.
