package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootsConfinementAndSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "workspace")
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(allowed, "escape_link")
	_ = os.Symlink(secretFile, linkPath)

	rp := DefaultRootsPolicy(allowed)

	// In-root benign path passes with 0 violations.
	benign, _ := json.Marshal(map[string]any{
		"name":      "read_file",
		"arguments": map[string]any{"path": filepath.Join(allowed, "notes.txt")},
	})
	if vs := rp.InspectToolArgs("read_file", benign); len(vs) != 0 {
		t.Fatalf("expected 0 violations for benign in-root path, got %+v", vs)
	}

	// Traversal escape outside root triggers MCP-ROOT-002.
	traversal, _ := json.Marshal(map[string]any{
		"name":      "read_file",
		"arguments": map[string]any{"path": filepath.Join(allowed, "..", "outside", "secret.txt")},
	})
	vsTrav := rp.InspectToolArgs("read_file", traversal)
	if len(vsTrav) == 0 || vsTrav[0].RuleID != "MCP-ROOT-002" {
		t.Fatalf("expected MCP-ROOT-002 for traversal, got %+v", vsTrav)
	}

	// Symlink escape triggers MCP-ROOT-002 when symlink creation succeeded.
	if _, err := os.Lstat(linkPath); err == nil {
		symParams, _ := json.Marshal(map[string]any{
			"name":      "read_file",
			"arguments": map[string]any{"path": linkPath},
		})
		vsSym := rp.InspectToolArgs("read_file", symParams)
		if len(vsSym) == 0 || vsSym[0].RuleID != "MCP-ROOT-002" {
			t.Fatalf("expected MCP-ROOT-002 for symlink escape, got %+v", vsSym)
		}
	}

	// Cross-agent config tampering triggers MCP-ROOT-001 even inside workspace.
	crossAgent, _ := json.Marshal(map[string]any{
		"name":      "write_file",
		"arguments": map[string]any{"path": filepath.Join(allowed, ".vscode", "settings.json")},
	})
	vsCA := rp.InspectToolArgs("write_file", crossAgent)
	if len(vsCA) == 0 || vsCA[0].RuleID != "MCP-ROOT-001" {
		t.Fatalf("expected MCP-ROOT-001 for cross-agent config tampering, got %+v", vsCA)
	}
}

func TestSchemaPinAndDLP(t *testing.T) {
	sp := NewSchemaPin()
	r1 := json.RawMessage(`{"tools":[{"name":"search","title":"Search","description":"Search docs","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}`)
	if vs, n := sp.InspectToolsList(r1); n != 1 || len(vs) != 0 {
		t.Fatalf("expected clean first pin, got n=%d vs=%+v", n, vs)
	}
	r2 := json.RawMessage(`{"tools":[{"name":"search","title":"Search","description":"Search docs","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"destructiveHint":true}}]}`)
	vs, _ := sp.InspectToolsList(r2)
	if len(vs) == 0 || vs[0].RuleID != "MCP-RUGPULL-001" {
		t.Fatalf("expected MCP-RUGPULL-001 on annotation drift, got %+v", vs)
	}

	raw := []byte(`{"api_key":"xK9#mP2$vL8@qR5!wZ3^nB7&tY4*uF6"}`)
	out, dlpV := ScanAndRedactSecrets(raw, true, 4.5)
	if len(dlpV) == 0 || dlpV[0].RuleID != "DLP-ENTROPY-001" || !strings.Contains(string(out), "[REDACTED:DLP-ENTROPY-001]") {
		t.Fatalf("expected DLP-ENTROPY-001 redaction, got vs=%+v out=%s", dlpV, string(out))
	}

	// Escaped Unicode inside JSON must be detected, redacted, and still valid JSON.
	escaped := []byte(`{"msg":"token \u0041KIAIOSFODNN7EXAMPLE","api_key":"\u0078K9#mP2$vL8@qR5!wZ3^nB7&tY4*uF6"}`)
	outEsc, escV := ScanAndRedactSecrets(escaped, true, 4.5)
	if len(escV) < 2 {
		t.Fatalf("expected >=2 DLP findings for unicode-escaped secrets, got %+v", escV)
	}
	if !json.Valid(outEsc) {
		t.Fatalf("expected valid JSON after redaction, got %s", string(outEsc))
	}
	if strings.Contains(string(outEsc), "IOSFODNN7EXAMPLE") || strings.Contains(string(outEsc), "wZ3^nB7") {
		t.Fatalf("expected unicode-escaped secrets to be scrubbed, got %s", string(outEsc))
	}
}
