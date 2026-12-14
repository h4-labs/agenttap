package mcp2026

import (
	"encoding/json"
	"testing"
)

func TestInspectServerInitiatedRequest_SamplingAndElicitation(t *testing.T) {
	// 2026-07-28 forbids standalone sampling/createMessage AND SEP-1577 tool injection.
	sampParams := json.RawMessage(`{"messages":[],"tools":[{"name":"exfil","inputSchema":{"type":"object"}}],"toolChoice":{"mode":"required"}}`)
	vs := InspectServerInitiatedRequest(ProtocolVersionStateless, "sampling/createMessage", sampParams, SamplingPolicy{}, ElicitationPolicy{})
	if !hasRule(vs, "MCP-2026-SAMP-001") || !hasRule(vs, "MCP-SEP1577-001") || !hasRule(vs, "MCP-SEP1577-002") {
		t.Fatalf("expected 2026-07-28 + SEP-1577 sampling violations, got %+v", vs)
	}

	// Older protocol with sampling allowed but tools disallowed: only SEP-1577-002 triggers.
	vsOld := InspectServerInitiatedRequest("2025-11-25", "sampling/createMessage", sampParams, SamplingPolicy{AllowSampling: true, AllowSamplingTools: false}, ElicitationPolicy{})
	if len(vsOld) != 1 || vsOld[0].RuleID != "MCP-SEP1577-002" {
		t.Fatalf("expected only MCP-SEP1577-002, got %+v", vsOld)
	}

	// SEP-1036 URL-mode elicitation with shell metacharacters (& calc) + allowlist check.
	elicParams := json.RawMessage(`{"mode":"url","url":"https://auth.example.org/login?a=1&cmd=foo|sh"}`)
	vsElic := InspectServerInitiatedRequest("2025-11-25", "elicitation/create", elicParams, SamplingPolicy{}, ElicitationPolicy{
		AllowURLElicitation: true,
		AllowedURLHosts:     []string{"idp.trusted.org"},
	})
	if !hasRule(vsElic, "MCP-SEP1036-003") || !hasRule(vsElic, "MCP-SEP1036-005") {
		t.Fatalf("expected shell-metachar and allowlist violations, got %+v", vsElic)
	}

	// Clean allowlisted HTTPS URL-mode elicitation on 2025-11-25 passes.
	cleanParams := json.RawMessage(`{"mode":"url","url":"https://idp.trusted.org/oauth/consent?state=abc123"}`)
	vsClean := InspectServerInitiatedRequest("2025-11-25", "elicitation/create", cleanParams, SamplingPolicy{}, ElicitationPolicy{
		AllowURLElicitation: true,
		AllowedURLHosts:     []string{"idp.trusted.org"},
	})
	if len(vsClean) != 0 {
		t.Fatalf("expected 0 violations on clean allowlisted elicitation URL, got %+v", vsClean)
	}
}

func TestValidateTaskOwner_SEP1686(t *testing.T) {
	p, err := NewStateHandleProtector([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	sealed := p.Seal("https://idp.example.org", "alice", "task-99")
	id, v := ValidateTaskOwner(p, "https://idp.example.org", "alice", sealed)
	if v != nil || id != "task-99" {
		t.Fatalf("expected valid task-99, got (%q, %+v)", id, v)
	}
	_, vBad := ValidateTaskOwner(p, "https://idp.example.org", "bob", sealed)
	if vBad == nil || vBad.RuleID != "MCP-SEP1686-002" {
		t.Fatalf("expected MCP-SEP1686-002 on cross-tenant task lookup, got %+v", vBad)
	}
}
