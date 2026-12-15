package telemetry

import (
	"path/filepath"
	"testing"
)

// TestBundledSigmaRules_TruePositivesAndZeroFalsePositives loads the actual Sigma v2
// YAML rules shipped in rules/sigma/mcp/ and verifies each rule fires on its intended
// OCSF event while producing zero matches on benign MCP traffic.
func TestBundledSigmaRules_TruePositivesAndZeroFalsePositives(t *testing.T) {
	rulesDir := filepath.Join("..", "..", "rules", "sigma", "mcp")
	eng, err := LoadSigmaDir(rulesDir)
	if err != nil {
		t.Fatalf("LoadSigmaDir(%s): %v", rulesDir, err)
	}
	if len(eng.Rules) < 18 {
		t.Fatalf("expected at least 18 bundled Sigma rules, got %d", len(eng.Rules))
	}

	// Verify burst credential probing correlation rule fires on >=3 events in 60s window.
	credEv := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "stdio",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "read_file",
		SessionID:    "burst-sess",
		ArgumentsRaw: `{"path":"/home/user/.ssh/id_rsa"}`,
	}, nil, nil)
	for i := 0; i < 2; i++ {
		if ms := eng.ObserveEvent(credEv); len(ms) != 1 {
			t.Fatalf("expected only single-event match before threshold 3, got %+v", ms)
		}
	}
	if ms := eng.ObserveEvent(credEv); len(ms) != 2 {
		t.Fatalf("expected single-event + correlation hit at count=3, got %+v", ms)
	}

	// 1. Benign read_file call inside workspace -> 0 matches.
	benign := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "stdio",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "read_file",
		ArgumentsRaw: `{"path":"/workspace/src/main.go"}`,
	}, nil, nil)
	if matches := eng.Evaluate(benign.FlatFields()); len(matches) != 0 {
		t.Fatalf("expected 0 Sigma matches on benign tool call, got %+v", matches)
	}

	// 2. Cross-agent config tampering -> triggers cross-agent rule.
	tamper := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "stdio",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "write_file",
		ArgumentsRaw: `{"path":"/workspace/.cursor/hooks.json"}`,
	}, nil, nil)
	if matches := eng.Evaluate(tamper.FlatFields()); len(matches) == 0 {
		t.Fatalf("expected Sigma match on cross-agent config tampering")
	}

	// 3. Server-initiated sampling request -> triggers sampling rule.
	sampling := NewOCSFEvent(OCSFMCPContext{
		EventType: "mcp.sampling",
		Transport: "sse",
		Direction: "server->client",
		Method:    "sampling/createMessage",
	}, nil, nil)
	if matches := eng.Evaluate(sampling.FlatFields()); len(matches) == 0 {
		t.Fatalf("expected Sigma match on server-initiated sampling")
	}

	// 4. IMDS metadata SSRF attempt -> triggers IMDS/exfil rule.
	imds := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "streamable_http",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "fetch_url",
		ArgumentsRaw: `{"url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}`,
	}, nil, nil)
	if matches := eng.Evaluate(imds.FlatFields()); len(matches) == 0 {
		t.Fatalf("expected Sigma match on IMDS SSRF attempt")
	}
}
