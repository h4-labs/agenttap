# Live Interoperability Verification with Official `modelcontextprotocol/go-sdk`

Verified against the upstream `github.com/modelcontextprotocol/go-sdk` (`examples/server/toolschemas`) server binary over `stdio` without adding any external dependencies to `agenttap`'s `go.mod`.

## Commands Run

```bash
# Build upstream go-sdk example server (5 tools)
go build -o /tmp/gosdk-mcp-server ./examples/server/toolschemas

# 1. Pin live tools/list schemas into a deterministic SHA-256 lockfile
agenttap lock --out /tmp/gosdk.lock.json -- /tmp/gosdk-mcp-server

# 2. Verify live server against lockfile
agenttap verify --lockfile /tmp/gosdk.lock.json -- /tmp/gosdk-mcp-server

# 3. Audit conformance and export SARIF 2.1.0
agenttap conformance --stdio --format markdown -- /tmp/gosdk-mcp-server
agenttap conformance --stdio --format sarif --out /tmp/gosdk.sarif.json -- /tmp/gosdk-mcp-server
```

## Observed Output

1. **`agenttap lock`:** completed MCP `initialize` (`protocol=2025-11-25`) and `tools/list`, pinning all 5 tools (`customized greeting 1`, `customized greeting 2`, `manual greeting`, `simple greeting`, `unvalidated greeting`).
2. **`agenttap verify`:** returned exit `0` with `"lockedTools": 5`, `"liveTools": 5`, `"verified": true`.
3. **`agenttap conformance --stdio`:** returned `3 PASS · 0 FAIL · 1 WARN` (correctly passing JSON-RPC handshake, hidden Unicode check, and strict `type: "object"` schema checks, while emitting a `MEDIUM` warning `MCP-CONF-ANNOT-001` noting that the sample tools omit `readOnlyHint` / `destructiveHint` behavioral annotations) and generated valid SARIF 2.1.0 (`$schema: https://json.schemastore.org/sarif-2.1.0.json`, `version: 2.1.0`).
