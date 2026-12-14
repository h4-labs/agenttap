# Securing `velociraptor mcp` with `agenttap`

Velociraptor exposes a native `stdio` MCP server (`velociraptor mcp`) so AI assistants can run read-only or scoped VQL queries during incident response. Because endpoint artifacts returned by VQL (event logs, filenames, registry values, browser history) are attacker-controlled, wrapping `velociraptor mcp` with `agenttap` provides deterministic wire-level guardrails and OCSF 1.3 audit logs without modifying Velociraptor.

## 1. Pin `velociraptor mcp` Tool Schemas

Capture a deterministic SHA-256 lockfile of the tools exposed by your Velociraptor server:

```bash
agenttap lock --out velociraptor-mcp.lock.json -- \
  velociraptor --api_config api_client.yaml mcp
```

Verify the server in CI or before starting an IR session:

```bash
agenttap verify --lockfile velociraptor-mcp.lock.json -- \
  velociraptor --api_config api_client.yaml mcp
```

## 2. Wrap `velociraptor mcp` in Your MCP Client

Replace the direct `velociraptor` command in your MCP client config (Claude Desktop, Cursor, VS Code, or Codex) with `agenttap wrap`:

```json
{
  "mcpServers": {
    "velociraptor": {
      "command": "agenttap",
      "args": [
        "wrap",
        "--enforce",
        "--lockfile", "/path/to/velociraptor-mcp.lock.json",
        "--roots", "/path/to/case-workspace",
        "--sigma-rules", "/path/to/agenttap/rules/sigma/mcp",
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

## 3. What `agenttap` Enforces Inline

- **Strict schema & annotation pinning (`--lockfile`):** Rejects mid-session schema/annotation drift (`MCP-RUGPULL-001`) or unexpected unpinned tools (`MCP-LOCKFILE-002`).
- **Cross-agent & credential protection (`--roots`):** Blocks tool arguments referencing `.claude/`, `.cursor/`, `.vscode/settings.json`, `.mcp.json`, `.codex/`, `.git/hooks`, or paths outside the case workspace.
- **Secret redaction (`--redact`):** Redacts AWS keys, GitHub PATs, private keys, and high-entropy secrets before they leave or enter the LLM context window.
- **OCSF 1.3 JSONL telemetry (`--ocsf`):** Emits `class_uid: 2004` JSONL records that can be ingested directly back into Velociraptor (`parse_jsonl`) or any SIEM for IR audit trails.
