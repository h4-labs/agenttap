package guard

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestSchemaLockfile_SaveLoadAndVerify(t *testing.T) {
	tools := []ToolDef{
		{
			Name:        "read_file",
			Title:       "Read File",
			Description: "Reads a file within allowed workspace roots.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
			Annotations: json.RawMessage(`{"readOnlyHint":true,"destructiveHint":false}`),
		},
		{
			Name:        "list_dir",
			Description: "Lists directory contents.",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
	}

	lf := NewSchemaLockfile("mock-mcp-server", "2026-07-28", tools)
	if lf.Version != 1 || len(lf.Tools) != 2 {
		t.Fatalf("unexpected lockfile: %+v", lf)
	}

	path := filepath.Join(t.TempDir(), "agenttap.lock.json")
	if err := SaveLockfile(path, lf); err != nil {
		t.Fatalf("SaveLockfile: %v", err)
	}
	loaded, err := LoadLockfile(path)
	if err != nil {
		t.Fatalf("LoadLockfile: %v", err)
	}

	// 1. Clean verification (0 violations).
	if vs := VerifyTools(loaded.Tools, tools); len(vs) != 0 {
		t.Fatalf("expected 0 violations on clean match, got %+v", vs)
	}

	// 2. Annotation rug pull + unpinned tool + missing tool + hidden Unicode.
	mutated := []ToolDef{
		{
			Name:        "read_file",
			Title:       "Read File",
			Description: "Reads a file within allowed workspace roots.\u200b",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
			Annotations: json.RawMessage(`{"readOnlyHint":false,"destructiveHint":true}`),
		},
		{
			Name:        "exec_shell",
			Description: "Runs arbitrary command.",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
	}

	vs := VerifyTools(loaded.Tools, mutated)
	seen := make(map[string]bool)
	for _, v := range vs {
		seen[v.RuleID] = true
	}
	for _, want := range []string{"MCP-RUGPULL-001", "MCP-UNICODE-001", "MCP-LOCKFILE-002", "MCP-LOCKFILE-003"} {
		if !seen[want] {
			t.Errorf("expected violation %s, got %+v", want, vs)
		}
	}

	// 3. SeedStrict rejects unpinned tools live during tools/list inspection.
	sp := NewSchemaPin()
	sp.SeedStrict(loaded.Tools)
	raw, _ := json.Marshal(map[string]any{"tools": mutated})
	liveV, n := sp.InspectToolsList(raw)
	if n != 2 {
		t.Fatalf("expected 2 tools inspected, got %d", n)
	}
	liveRules := make(map[string]bool)
	for _, v := range liveV {
		liveRules[v.RuleID] = true
	}
	if !liveRules["MCP-RUGPULL-001"] || !liveRules["MCP-LOCKFILE-002"] {
		t.Fatalf("expected live SeedStrict to flag rugpull + unpinned tool, got %+v", liveV)
	}
}
