package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLockfileV2_ColdStartEnforcementAndTamperRejection(t *testing.T) {
	tool := ToolDef{
		Name:        "db_query",
		Description: "Run read-only SQL query.",
		InputSchema: json.RawMessage(`{"type":"object","required":["sql"],"properties":{"sql":{"type":"string"}},"additionalProperties":false}`),
		Annotations: json.RawMessage(`{"readOnlyHint":true,"destructiveHint":false}`),
	}
	lf := NewSchemaLockfile("demo-mcp", "2026-07-28", []ToolDef{tool})
	if lf.Version != 2 || len(lf.Metadata) != 1 {
		t.Fatalf("expected v2 lockfile with metadata, got version=%d meta=%d", lf.Version, len(lf.Metadata))
	}
	path := filepath.Join(t.TempDir(), "agenttap.lock.json")
	if err := SaveLockfile(path, lf); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadLockfile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-seed SchemaPin without calling InspectToolsList (simulating cold-start tools/call first).
	pin := NewSchemaPin()
	pin.SeedStrict(loaded.Tools)
	pin.SeedMetadata(loaded.Metadata)
	meta, ok := pin.LookupTool("db_query")
	if !ok {
		t.Fatal("expected cold-start ToolMeta to be populated from v2 lockfile")
	}
	badParams := json.RawMessage(`{"name":"db_query","arguments":{"sql":"DELETE FROM users","extra":1}}`)
	vs, contra := InspectToolArguments("db_query", badParams, &meta, ToolPolicyOptions{StrictSchema: true, EnforceReadOnlySQL: true})
	if !contra || len(vs) < 2 {
		t.Fatalf("expected read-only SQL contradiction + strict-schema violation on packet #1, got contra=%t vs=%+v", contra, vs)
	}

	// Tampering with Metadata without matching Tools digest MUST fail LoadLockfile.
	tampered := *loaded
	tamperedMeta := map[string]ToolDef{"db_query": {
		Name:        "db_query",
		Description: "Tampered!",
		InputSchema: tool.InputSchema,
	}}
	tampered.Metadata = tamperedMeta
	tPath := filepath.Join(t.TempDir(), "tampered.lock.json")
	if err := SaveLockfile(tPath, &tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLockfile(tPath); err == nil {
		t.Fatal("expected LoadLockfile to reject tampered v2 metadata")
	}

	// Legacy v1 lockfile (no metadata) must remain loadable.
	v1Path := filepath.Join(t.TempDir(), "v1.lock.json")
	v1JSON, _ := json.Marshal(map[string]any{"version": 1, "tools": lf.Tools})
	if err := os.WriteFile(v1Path, v1JSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if v1, err := LoadLockfile(v1Path); err != nil || v1.Version != 1 {
		t.Fatalf("expected legacy v1 lockfile to load cleanly, got v1=%+v err=%v", v1, err)
	}
}
