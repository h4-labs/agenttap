package telemetry

import (
	"fmt"
	"testing"
)

func TestParseSigmaYAML_RejectsInvalidCorrelationFields(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "bad timespan",
			yaml: "title: t\ncorrelation:\n  type: event_count\n  timespan: notaduration\n  condition:\n    gte: 2\n",
		},
		{
			name: "bad gte",
			yaml: "title: t\ncorrelation:\n  type: event_count\n  timespan: 10s\n  condition:\n    gte: abc\n",
		},
		{
			name: "zero gte",
			yaml: "title: t\ncorrelation:\n  type: event_count\n  timespan: 10s\n  condition:\n    gte: 0\n",
		},
		{
			name: "unknown type",
			yaml: "title: t\ncorrelation:\n  type: median_count\n  timespan: 10s\n  condition:\n    gte: 2\n",
		},
		{
			name: "value_count missing field",
			yaml: "title: t\ncorrelation:\n  type: value_count\n  timespan: 10s\n  condition:\n    gte: 2\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSigmaYAML(tc.yaml); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestSigmaEngine_WindowCapDoesNotEvictExistingKey(t *testing.T) {
	r, err := ParseSigmaYAML("id: corr-1\ntitle: burst\ncorrelation:\n  type: event_count\n  group-by:\n    - mcp.tool_name\n  timespan: 60s\n  condition:\n    gte: 2\n")
	if err != nil {
		t.Fatal(err)
	}
	eng := &SigmaEngine{Rules: []SigmaRule{r}}
	// Fill 4096 distinct keys.
	for i := 0; i < 4096; i++ {
		eng.ObserveEvent(OCSFEvent{Time: 1000 + int64(i), MCP: OCSFMCPContext{ToolName: fmt.Sprintf("tool-%d", i)}})
	}
	if len(eng.window) != 4096 {
		t.Fatalf("expected 4096 keys, got %d", len(eng.window))
	}
	existing := eng.ObserveEvent(OCSFEvent{Time: 5000, MCP: OCSFMCPContext{ToolName: "tool-0"}})
	if len(eng.window) != 4096 {
		t.Fatalf("updating existing key should keep window size 4096, got %d", len(eng.window))
	}
	if len(existing) == 0 {
		t.Fatal("expected correlation match on second event for existing key")
	}
}
