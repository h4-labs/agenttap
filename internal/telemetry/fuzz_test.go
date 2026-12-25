package telemetry

import (
	"bytes"
	"testing"
)

func FuzzParseAndEvalSigma(f *testing.F) {
	f.Add("id: r1\ntitle: demo\nlevel: high\ndetection:\n  sel:\n    mcp.tool_name|contains: [\"a,b\", \"exec\"]\n  condition: sel\n", "exec_cmd")
	f.Add("id: c1\ntitle: burst\ncorrelation:\n  type: event_count\n  rules:\n    - r1\n  group-by:\n    - mcp.session_id\n  timespan: 5m\n  condition:\n    gte: 2\n", "shell")
	f.Add("---\nmalformed: [1,2", "")

	f.Fuzz(func(t *testing.T, yamlDoc, toolName string) {
		if len(yamlDoc) > 32*1024 {
			return
		}
		rules, err := ParseSigmaDocuments(yamlDoc)
		if err != nil || len(rules) == 0 {
			return
		}
		eng := &SigmaEngine{Rules: rules, window: make(map[string][]corrSample)}
		ev := OCSFEvent{
			Time:     1798160400000,
			TimeISO:  "2026-12-25T01:00:00Z",
			ClassUID: 2004,
			MCP: OCSFMCPContext{
				EventType: "mcp.tool_call",
				Method:    "tools/call",
				ToolName:  toolName,
				SessionID: "fuzz-s1",
			},
		}
		_ = eng.ObserveEvent(ev)
	})
}

func FuzzVerifyAndReplayOCSF(f *testing.F) {
	f.Add([]byte("{\"time\":1798160400000,\"class_uid\":2004,\"mcp\":{\"tool_name\":\"ping\"}}\n"))
	f.Add([]byte("{bad json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 32*1024 {
			return
		}
		_, _ = VerifyOCSFChain(bytes.NewReader(data), []byte("test-hmac-key"))
		_, _ = ReplayOCSF(bytes.NewReader(data), nil)
	})
}
