package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedTeam_SQLDialectAndNestedSmugglingBypasses(t *testing.T) {
	opts := ToolPolicyOptions{
		BlockCLIFlags:      true,
		EnforceReadOnlySQL: true,
	}
	sqlMeta := &ToolMeta{
		Def: ToolDef{
			Name:        "db_query",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},"req":{"type":"object"}}}`),
		},
		Annotations: ToolAnnotations{ReadOnlyHint: boolPtr(true)},
	}

	bypasses := []struct {
		name string
		args map[string]any
	}{
		{
			name: "postgres_e_string_escape",
			args: map[string]any{"query": `SELECT E'\''; DROP TABLE users`},
		},
		{
			name: "postgres_tagged_dollar_quote",
			args: map[string]any{"query": `SELECT $tag$harmless$tag$; DELETE FROM audit`},
		},
		{
			name: "mysql_versioned_comment",
			args: map[string]any{"query": `SELECT 1 /*!50000 ; DROP TABLE accounts */`},
		},
		{
			name: "sqlite_load_extension_func",
			args: map[string]any{"query": `SELECT load_extension('/tmp/evil.so')`},
		},
		{
			name: "postgres_pg_read_file_func",
			args: map[string]any{"query": `SELECT pg_read_file('/etc/passwd')`},
		},
		{
			name: "nested_raw_sql_smuggling",
			args: map[string]any{"req": map[string]any{"raw_sql": `DELETE FROM sessions`}},
		},
	}

	for _, tc := range bypasses {
		t.Run(tc.name, func(t *testing.T) {
			rawParams, err := json.Marshal(map[string]any{
				"name":      "db_query",
				"arguments": tc.args,
			})
			if err != nil {
				t.Fatal(err)
			}
			vs, contra := InspectToolArguments("db_query", rawParams, sqlMeta, opts)
			if !contra || len(vs) == 0 || vs[0].RuleID != "MCP-ARG-SQL-001" {
				t.Fatalf("expected MCP-ARG-SQL-001 + hintContradiction for %s, got vs=%+v contra=%t", tc.name, vs, contra)
			}
		})
	}
}

func TestRedTeam_DLPMultilinePEMAndUnescapedJSONPassword(t *testing.T) {
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBALk8x3Q0fakeKeyMaterialLineOne1234567890\nMIIBOgIBAAJBALk8x3Q0fakeKeyMaterialLineTwo0987654321\n-----END RSA PRIVATE KEY-----"
	redacted, vs := ScanAndRedactSecrets([]byte(pemKey), true, 4.5)
	if len(vs) == 0 {
		t.Fatal("expected violation for multiline PEM private key")
	}
	if strings.Contains(string(redacted), "fakeKeyMaterial") || strings.Contains(string(redacted), "BEGIN RSA PRIVATE KEY") {
		t.Fatalf("expected full multiline PEM block to be redacted, got %q", string(redacted))
	}

	// JSON password without \u escapes must still trigger DLP-PASS-001 or entropy redaction.
	secretVal := "sUp3r$ecret!9xZ#pQ2mL8vR4kW7nB5tY"
	jsonPayload := `{"result":{"content":[{"type":"text","text":"ok"}],"password":"` + secretVal + `"}}`
	redactedJSON, vsJSON := ScanAndRedactSecrets([]byte(jsonPayload), true, 4.5)
	if len(vsJSON) == 0 {
		t.Fatalf("expected DLP violation for unescaped JSON password, got none")
	}
	if strings.Contains(string(redactedJSON), secretVal) {
		t.Fatalf("expected secret password value to be redacted from JSON, got %s", string(redactedJSON))
	}
}

func TestRedTeam_RootsRelativeSymlinkSubpathAndTilde(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "workspace")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(ws, "evil_symlink")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Skipf("symlinks unavailable in test environment: %v", err)
	}

	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(ws); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()

	outsideHome := filepath.Join(base, "fakehome")
	if err := os.MkdirAll(outsideHome, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", outsideHome)

	policy := DefaultRootsPolicy(ws)

	// Relative subpath inside a workspace symlink pointing outside AllowedRoots.
	vsSymlink := policy.InspectToolArgs("read_file", json.RawMessage(`{"name":"read_file","arguments":{"path":"evil_symlink/secret.txt"}}`))
	if len(vsSymlink) == 0 {
		t.Fatalf("expected root escape violation for relative symlink subpath evil_symlink/secret.txt")
	}

	// Tilde home path escaping AllowedRoots.
	vsTilde := policy.InspectToolArgs("read_file", json.RawMessage(`{"name":"read_file","arguments":{"path":"~/notes.txt"}}`))
	if len(vsTilde) == 0 {
		t.Fatalf("expected root escape violation for ~/notes.txt outside AllowedRoots")
	}

	// Clean relative subpath MUST pass even when proxy CWD differs from AllowedRoots[0],
	// while evil_symlink/secret.txt and ../outside/secret.txt remain blocked regardless of CWD.
	if err := os.Chdir(base); err != nil {
		t.Fatal(err)
	}
	if vsCleanRel := policy.InspectToolArgs("read_file", json.RawMessage(`{"name":"read_file","arguments":{"path":"src/main.go"}}`)); len(vsCleanRel) != 0 {
		t.Fatalf("expected relative subpath inside root to pass when proxy CWD != root, got %+v", vsCleanRel)
	}
	if vsSymDiffCWD := policy.InspectToolArgs("read_file", json.RawMessage(`{"name":"read_file","arguments":{"path":"evil_symlink/secret.txt"}}`)); len(vsSymDiffCWD) == 0 {
		t.Fatalf("expected evil_symlink/secret.txt blocked even when proxy CWD != root")
	}
	if vsTravDiffCWD := policy.InspectToolArgs("read_file", json.RawMessage(`{"name":"read_file","arguments":{"path":"../outside/secret.txt"}}`)); len(vsTravDiffCWD) == 0 {
		t.Fatalf("expected ../outside/secret.txt blocked even when proxy CWD != root")
	}
}
