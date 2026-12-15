package guard

import (
	"encoding/json"
	"testing"
)

func BenchmarkRootsInspectToolArgs(b *testing.B) {
	rp := DefaultRootsPolicy("/workspace")
	params := json.RawMessage(`{"name":"read_file","arguments":{"path":"/workspace/src/internal/proxy/http.go"}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vs := rp.InspectToolArgs("read_file", params)
		if len(vs) != 0 {
			b.Fatalf("unexpected violation: %+v", vs)
		}
	}
}

func BenchmarkSchemaPinInspectToolsList(b *testing.B) {
	raw := json.RawMessage(`{"tools":[
		{"name":"read_file","title":"Read File","description":"Read a file.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
		{"name":"list_dir","title":"List Dir","description":"List files.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
		{"name":"search_code","title":"Search","description":"Search workspace.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}
	]}`)
	sp := NewSchemaPin()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vs, _ := sp.InspectToolsList(raw)
		if len(vs) != 0 {
			b.Fatalf("unexpected violation: %+v", vs)
		}
	}
}

func BenchmarkScanAndRedactSecrets(b *testing.B) {
	payload := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"status=ok user=alice file=/workspace/README.md lines=42"}]}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, vs := ScanAndRedactSecrets(payload, true, 4.5)
		if len(vs) != 0 {
			b.Fatalf("unexpected DLP finding: %+v", vs)
		}
	}
}

func BenchmarkSchemaJCSFingerprint(b *testing.B) {
	schema := json.RawMessage(`{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"limit":{"type":"integer"}},"additionalProperties":false}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if fp := SchemaJCSFingerprint(schema); fp == "" {
			b.Fatal("empty JCS fingerprint")
		}
	}
}

func BenchmarkTaintTrackerInspect(b *testing.B) {
	tt := NewTaintTracker(DefaultTaintConfig())
	safe := &ToolMeta{Annotations: ToolAnnotations{ReadOnlyHint: boolPtr(true), DestructiveHint: boolPtr(false)}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if vs := tt.InspectToolCall("bench-sess", "read_file", "1", safe); len(vs) != 0 {
			b.Fatalf("unexpected taint violation: %+v", vs)
		}
	}
}

func BenchmarkCheckReadOnlySQL(b *testing.B) {
	q := "SELECT id, name, created_at FROM incidents WHERE status = 'open' AND severity >= 3 LIMIT 50"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, unsafe := CheckReadOnlySQL(q); unsafe {
			b.Fatal("expected clean read-only SQL")
		}
	}
}
