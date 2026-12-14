package telemetry

import (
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
