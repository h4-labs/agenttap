package telemetry

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestSigmaEngineAndOCSFWriter(t *testing.T) {
	ruleYAML := `title: Cross-Agent Config Write via MCP Tool
id: 7a8b9c1d-2e3f-4a5b-8c6d-1e2f3a4b5c6d
status: test
level: critical
tags:
  - attack.persistence
  - attack.defense_evasion
detection:
  selection:
    mcp.event_type: mcp.tool_call
    mcp.arguments|contains:
      - .vscode/settings.json
      - .claude/hooks
      - .cursor/hooks.json
  filter_readonly:
    mcp.tool_name|startswith: read_
  condition: selection and not filter_readonly
`
	r, err := ParseSigmaYAML(ruleYAML)
	if err != nil {
		t.Fatalf("ParseSigmaYAML: %v", err)
	}
	eng := &SigmaEngine{Rules: []SigmaRule{r}}

	// Malicious write_file targeting .cursor/hooks.json matches.
	ev := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "stdio",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "write_file",
		ArgumentsRaw: `{"path":"/home/dev/.cursor/hooks.json"}`,
	}, nil, nil)
	matches := eng.Evaluate(ev.FlatFields())
	if len(matches) != 1 || matches[0].RuleID != "7a8b9c1d-2e3f-4a5b-8c6d-1e2f3a4b5c6d" {
		t.Fatalf("expected 1 Sigma match, got %+v", matches)
	}

	// Benign read_file is excluded by filter_readonly (0 FP).
	evBenign := NewOCSFEvent(OCSFMCPContext{
		EventType:    "mcp.tool_call",
		Transport:    "stdio",
		Direction:    "client->server",
		Method:       "tools/call",
		ToolName:     "read_file",
		ArgumentsRaw: `{"path":"/home/dev/.cursor/hooks.json"}`,
	}, nil, nil)
	if m2 := eng.Evaluate(evBenign.FlatFields()); len(m2) != 0 {
		t.Fatalf("expected 0 FP matches on filtered read_file, got %+v", m2)
	}

	var buf bytes.Buffer
	w := NewOCSFWriter(&buf)
	finalEv := NewOCSFEvent(ev.MCP, nil, matches)
	if err := w.Write(finalEv); err != nil {
		t.Fatalf("OCSFWriter.Write: %v", err)
	}
	var decoded OCSFEvent
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &decoded); err != nil {
		t.Fatalf("unmarshal OCSF JSONL: %v", err)
	}
	if decoded.ClassUID != 2004 || decoded.Severity != "Critical" || len(decoded.SigmaMatches) != 1 {
		t.Fatalf("unexpected decoded OCSF event: %+v", decoded)
	}
}
