package telemetry

import (
	"io"
	"path/filepath"
	"testing"
)

func BenchmarkSigmaEvaluate(b *testing.B) {
	eng, err := LoadSigmaDir(filepath.Join("..", "..", "rules", "sigma", "mcp"))
	if err != nil {
		b.Fatalf("LoadSigmaDir: %v", err)
	}
	ev := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "stdio",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "read_file",
		ArgumentsRaw: `{"path":"/workspace/src/main.go"}`,
	}, nil, nil)
	fields := ev.FlatFields()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		matches := eng.Evaluate(fields)
		if len(matches) != 0 {
			b.Fatalf("unexpected Sigma match: %+v", matches)
		}
	}
}

func BenchmarkOCSFWriteAndSeal(b *testing.B) {
	w := NewOCSFWriter(io.Discard)
	w.SetHMACKey([]byte("bench-hmac-witness-key-12345"))
	ev := NewOCSFEvent(OCSFMCPContext{
		EventType: "mcp.tool_call",
		Transport: "stdio",
		Direction: "client->server",
		Method:    "tools/call",
		ToolName:  "read_file",
		SessionID: "bench",
	}, nil, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := w.Write(ev); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
}
