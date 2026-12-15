# Securing `velociraptor mcp` with `agenttap`

Velociraptor exposes a native `stdio` MCP server (`velociraptor mcp`) so AI assistants can run scoped VQL queries during incident response. Because endpoint artifacts returned by VQL (event logs, filenames, registry values, browser history) can contain untrusted strings or induce follow-on tool calls, wrapping `velociraptor mcp` with `agenttap` provides deterministic wire-level guardrails and tamper-evident OCSF 1.3+ audit trails without modifying Velociraptor.

## 1. Pin `velociraptor mcp` Tool Schemas

Capture an RFC 8785 JCS SHA-256 lockfile of the tools exposed by your Velociraptor server:

```bash
agenttap lock --out velociraptor-mcp.lock.json -- \
  velociraptor --api_config api_client.yaml mcp
```

Verify the server before starting an IR session:

```bash
agenttap verify --lockfile velociraptor-mcp.lock.json -- \
  velociraptor --api_config api_client.yaml mcp
```

## 2. Wrap `velociraptor mcp` in Your MCP Client

Replace the direct `velociraptor` command in your MCP client config (or wrap automatically with `agenttap protect --config .mcp.json --enforce --lockfile velociraptor-mcp.lock.json --with-srt`):

```json
{
  "mcpServers": {
    "velociraptor": {
      "command": "agenttap",
      "args": [
        "wrap",
        "--enforce",
        "--strict-schema",
        "--lockfile", "/path/to/velociraptor-mcp.lock.json",
        "--roots", "/path/to/case-workspace",
        "--hmac-key", "replace-with-local-witness-secret",
        "--ocsf", "/var/log/agenttap/velociraptor_ocsf.jsonl",
        "--",
        "velociraptor",
        "--api_config", "/path/to/api_client.yaml",
        "mcp"
      ]
    }
  }
}
```

## 3. Verified Live Capture Example (`run_vql` Simulation)

Running `agenttap wrap --enforce --strict-schema --hmac-key ... --ocsf mcp_ocsf.jsonl` in front of a read-only `run_vql` tool fixture (`readOnlyHint: true`) passes `SELECT * FROM pslist()` cleanly and blocks `SELECT 1; DROP TABLE users` with JSON-RPC `-32003`, emitting a signed `record_integrity` + `ai_capability` OCSF event caught by both `MCP-ARG-SQL-001` and embedded Sigma rule `1a2b3c4d-0008-4b11-9001-aabbccddeeff`:

```text
$ agenttap replay --ocsf mcp_ocsf.jsonl --hmac-key demo-witness-key-16b --verify-chain
# agenttap OCSF Replay & Sigma Hunt

- **Events Scanned:** 7
- **Sigma Rules Loaded:** 19
- **Detections Fired:** 1
- **Record Integrity Chain:** valid=true (7/7 verified)

| Line | Time | Level | Rule | Tool | Session |
| --- | --- | --- | --- | --- | --- |
| 7 | 2026-12-15T04:39:32.4660453Z | CRITICAL | `MCP Mutating SQL Attempt on Read-Only Declared Tool` (1a2b3c4d-0008-4b11-9001-aabbccddeeff) | run_vql | stdio-local |
```

And standalone chain integrity verification for offline forensics:

```bash
agenttap verify-chain --ocsf /var/log/agenttap/velociraptor_ocsf.jsonl --hmac-key replace-with-local-witness-secret
```
