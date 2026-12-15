package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunDemo_AllCasesPassOffline(t *testing.T) {
	var buf bytes.Buffer
	rc := runDemo(&buf)
	if rc != 0 {
		t.Fatalf("runDemo failed (rc=%d):\n%s", rc, buf.String())
	}
	out := buf.String()
	for _, want := range []string{"CVE-2025-68144", "CVE-2026-126199", "MCP-RUGPULL", "MCP-TAINT-001", "DLP-PEM-001", "OCSF-CHAIN", "BLOCKED", "REDACTED", "VERIFIED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in demo output:\n%s", want, out)
		}
	}
}
