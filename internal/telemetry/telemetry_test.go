package telemetry

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSigmaEngineAndOCSFWriterAndChain(t *testing.T) {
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
		EventType:         "mcp.tool_call",
		Transport:         "stdio",
		Direction:         "client->server",
		Method:            "tools/call",
		ToolName:          "write_file",
		SessionID:         "sess-42",
		TraceParent:       "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		SchemaFingerprint: "abc123",
		ArgumentsRaw:      `{"path":"/home/dev/.cursor/hooks.json"}`,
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
	hmacKey := []byte("0123456789abcdef0123456789abcdef")
	w.SetHMACKey(hmacKey)

	ev1, err := w.WriteAndSeal(NewOCSFEvent(ev.MCP, nil, matches))
	if err != nil {
		t.Fatalf("WriteAndSeal 1: %v", err)
	}
	ev2, err := w.WriteAndSeal(evBenign)
	if err != nil {
		t.Fatalf("WriteAndSeal 2: %v", err)
	}
	if ev1.RecordIntegrity == nil || ev1.RecordIntegrity.Seq != 1 || ev2.RecordIntegrity.Seq != 2 || ev2.RecordIntegrity.PrevEventHash != ev1.RecordIntegrity.EventHash {
		t.Fatalf("unexpected record_integrity chain linkage: ev1=%+v ev2=%+v", ev1.RecordIntegrity, ev2.RecordIntegrity)
	}

	// Verify intact chain passes.
	rep, err := VerifyOCSFChain(bytes.NewReader(buf.Bytes()), hmacKey)
	if err != nil || !rep.Valid || rep.VerifiedEvents != 2 {
		t.Fatalf("expected valid 2-event OCSF chain, got rep=%+v err=%v", rep, err)
	}

	// ReplayOCSF returns matching events.
	replayRep, err := ReplayOCSF(bytes.NewReader(buf.Bytes()), eng)
	if err != nil || replayRep.TotalEvents != 2 || replayRep.TotalHits != 1 {
		t.Fatalf("unexpected ReplayOCSF output: rep=%+v err=%v", replayRep, err)
	}

	// Tampering with payload breaks hash-chain verification.
	tampered := strings.Replace(buf.String(), ".cursor/hooks.json", ".cursor/safe.json", 1)
	badRep, err := VerifyOCSFChain(strings.NewReader(tampered), hmacKey)
	if err != nil || badRep.Valid || len(badRep.Failures) == 0 {
		t.Fatalf("expected tampered OCSF chain to fail verification, got %+v err=%v", badRep, err)
	}

	var decoded OCSFEvent
	firstLine := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))[0]
	if err := json.Unmarshal(firstLine, &decoded); err != nil {
		t.Fatalf("unmarshal OCSF JSONL: %v", err)
	}
	if decoded.ClassUID != 2004 || decoded.Severity != "Critical" || len(decoded.SigmaMatches) != 1 || decoded.AICapability == nil || decoded.MessageTraceUID == "" {
		t.Fatalf("unexpected decoded OCSF event: %+v", decoded)
	}

	// Verify bounded JSONL line reader refuses oversized lines without unbounded allocation.
	huge := strings.Repeat("a", maxOCSFLineBytes+128)
	if _, err := VerifyOCSFChain(strings.NewReader(huge), nil); err == nil {
		t.Fatal("expected VerifyOCSFChain to reject oversized line")
	}
	if _, err := ReplayOCSF(strings.NewReader(huge), eng); err == nil {
		t.Fatal("expected ReplayOCSF to reject oversized line")
	}
}
