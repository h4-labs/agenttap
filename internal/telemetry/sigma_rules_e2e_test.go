package telemetry

import (
	"path/filepath"
	"testing"

	"github.com/h4-labs/agenttap/internal/mcp2026"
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
	if len(eng.Rules) < 25 {
		t.Fatalf("expected at least 25 bundled Sigma rules, got %d", len(eng.Rules))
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

	// 5. Read-only SQL XML/DuckDB bypass -> triggers sql bypass rule.
	sqlBypass := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "stdio",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "query_db",
		ArgumentsRaw: `{"sql":"SELECT duckdb_secrets()"}`,
	}, nil, nil)
	if matches := eng.Evaluate(sqlBypass.FlatFields()); len(matches) == 0 {
		t.Fatalf("expected Sigma match on duckdb_secrets SQL bypass")
	}

	// 6. JWT crit extension bypass -> triggers MCP-OAUTH-005 rule.
	jwtCrit := NewOCSFEvent(OCSFMCPContext{
		EventType: "mcp.auth",
		Transport: "streamable_http",
		Direction: "client->server",
		Method:    "tools/call",
	}, []mcp2026.Violation{{RuleID: "MCP-OAUTH-005", Severity: "HIGH"}}, nil)
	if matches := eng.Evaluate(jwtCrit.FlatFields()); len(matches) == 0 {
		t.Fatalf("expected Sigma match on MCP-OAUTH-005 JWT crit rejection")
	}

	// 7. Modern SaaS / URI query token leak -> triggers DLP-SAAS-001/DLP-URI-QUERY-001 rule.
	saasLeak := NewOCSFEvent(OCSFMCPContext{
		EventType: "mcp.tool_call",
		Transport: "streamable_http",
		Direction: "server->client",
		Method:    "tools/call",
	}, []mcp2026.Violation{{RuleID: "DLP-SAAS-001", Severity: "HIGH"}}, nil)
	if matches := eng.Evaluate(saasLeak.FlatFields()); len(matches) == 0 {
		t.Fatalf("expected Sigma match on DLP-SAAS-001 token exposure")
	}

	// 8. MCP 2026-07-28 downgrade / cacheScope: public secret exposure -> triggers new rule.
	for _, rid := range []string{"MCP-2026-PROTO-001", "MCP-2026-PROTO-002", "MCP-2026-CACHE-001", "MCP-2026-CACHE-002"} {
		ev := NewOCSFEvent(OCSFMCPContext{
			EventType: "mcp.tool_response",
			Transport: "streamable_http",
			Direction: "server->client",
			Method:    "tools/call",
		}, []mcp2026.Violation{{RuleID: rid, Severity: "CRITICAL"}}, nil)
		if matches := eng.Evaluate(ev.FlatFields()); len(matches) == 0 {
			t.Fatalf("expected Sigma match on %s", rid)
		}
	}
}
