package scan

import (
	"strings"
	"testing"
)

func TestReport_FormatHTML_EscapesUntrustedInputs(t *testing.T) {
	rep := &Report{
		GeneratedAt:    "2026-12-15T09:00:00Z",
		Workspace:      "/tmp/demo",
		ConfigsScanned: 2,
		SkillsScanned:  1,
		CriticalCount:  1,
		Servers: []DiscoveredServer{
			{Scope: "Project", Client: "Claude Code", Name: "docs", Transport: "stdio", Command: "npx @org/docs@1.0.0", File: ".mcp.json"},
		},
		Findings: []Finding{
			{
				RuleID:      "SCAN-SEC-001",
				CWE:         "CWE-798",
				Severity:    "CRITICAL",
				Scope:       "Project",
				Client:      "Claude Code",
				Server:      "evil<script>alert(1)</script>",
				File:        ".mcp.json",
				Title:       "Plaintext Credential",
				Detail:      `Contains <script>alert("xss")</script> in env`,
				Remediation: "Move token into OS keychain.",
			},
		},
	}

	out, err := rep.FormatHTML("0.7.0")
	if err != nil {
		t.Fatalf("FormatHTML failed: %v", err)
	}
	if !strings.Contains(out, "<!DOCTYPE html>") || !strings.Contains(out, "agenttap Local MCP") {
		t.Fatalf("expected valid HTML dashboard header")
	}
	if strings.Contains(out, `<script>alert`) {
		t.Fatalf("expected html/template escaping on untrusted finding text, got unescaped script tag")
	}
	if !strings.Contains(out, "&lt;script&gt;alert") {
		t.Fatalf("expected escaped script tag inside HTML output")
	}
	if !strings.Contains(out, "SCAN-SEC-001") || !strings.Contains(out, "CWE-798") {
		t.Fatalf("expected finding rule and CWE in rendered HTML")
	}
}
