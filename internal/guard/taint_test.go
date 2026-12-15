package guard

import (
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func TestTaintTracker_CrossServerToxicFlow(t *testing.T) {
	tt := NewTaintTracker(DefaultTaintConfig())

	openWorldMeta := &ToolMeta{Annotations: ToolAnnotations{ReadOnlyHint: boolPtr(true), OpenWorldHint: boolPtr(true)}}
	destructiveMeta := &ToolMeta{Annotations: ToolAnnotations{ReadOnlyHint: boolPtr(false), DestructiveHint: boolPtr(true)}}
	safeLocalMeta := &ToolMeta{Annotations: ToolAnnotations{ReadOnlyHint: boolPtr(true), DestructiveHint: boolPtr(false)}}

	// 1. Clean session reading local safe tool stays CLEAN.
	if vs := tt.InspectToolCall("sess-1", "read_file", "1", safeLocalMeta); len(vs) != 0 {
		t.Fatalf("expected 0 violations in clean session, got %+v", vs)
	}
	if tainted, _ := tt.IsTainted("sess-1"); tainted {
		t.Fatal("session should remain clean after local read_file")
	}

	// 2. Reading an openWorld external GitHub issue taints the session.
	if vs := tt.InspectToolCall("sess-1", "get_issue", "2", openWorldMeta); len(vs) != 0 {
		t.Fatalf("initial tainted source read should not self-block, got %+v", vs)
	}
	tainted, sources := tt.IsTainted("sess-1")
	if !tainted || len(sources) != 1 || sources[0].ToolName != "get_issue" {
		t.Fatalf("expected session tainted by get_issue, got tainted=%t sources=%+v", tainted, sources)
	}

	// 3. Subsequent local read-only tool is still allowed.
	if vs := tt.InspectToolCall("sess-1", "list_files", "3", safeLocalMeta); len(vs) != 0 {
		t.Fatalf("expected read-only tool allowed while tainted, got %+v", vs)
	}

	// 4. Subsequent cross-server destructive/exfil sink MUST trigger MCP-TAINT-001.
	vs := tt.InspectToolCall("sess-1", "create_pull_request", "4", destructiveMeta)
	if len(vs) == 0 || vs[0].RuleID != "MCP-TAINT-001" {
		t.Fatalf("expected MCP-TAINT-001 on toxic-flow sink, got %+v", vs)
	}

	// 5. ResetSession clears taint.
	tt.ResetSession("sess-1")
	if tainted, _ := tt.IsTainted("sess-1"); tainted {
		t.Fatal("expected clean session after ResetSession")
	}
}
