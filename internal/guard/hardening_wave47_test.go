package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWave47_SQLBackslashDifferentialBypass(t *testing.T) {
	bad := []string{
		`SELECT 'a\', '; DROP TABLE users; -- '`,
		`SELECT "a\"; DROP TABLE users; -- "`,
	}
	for _, q := range bad {
		if reason, blocked := CheckReadOnlySQL(q); !blocked {
			t.Fatalf("expected read-only SQL rejection for %q (reason=%q)", q, reason)
		}
	}
	good := []string{
		`SELECT 'hello'`,
		`SELECT 'it''s'`,
		`SELECT "name" FROM users WHERE id = 1`,
		`SELECT E'it\'s'`,
	}
	for _, q := range good {
		if reason, blocked := CheckReadOnlySQL(q); blocked {
			t.Fatalf("unexpected rejection for benign SQL %q: %s", q, reason)
		}
	}
}

func TestWave47_DLPJSONKeyAndLargeSecretKey(t *testing.T) {
	fakeSec := "Zx9Qp2Lm4Nk7Bv5Cr8Ty3Wd6Hs"
	large := `{"secret":"` + fakeSec + `","pad":"` + strings.Repeat("A", 2*1024*1024+1024) + `"}`
	red, vs := ScanAndRedactSecrets([]byte(large), true, 3.5)
	if len(vs) == 0 || strings.Contains(string(red), fakeSec) {
		t.Fatalf("expected secret in >2MiB JSON to be detected and redacted, vs=%+v", vs)
	}

	escKey := []byte(`{"\u0041KIAQ7W9X2M4K8P6V3N5":1}`)
	_, kvs := ScanAndRedactSecrets(escKey, false, 3.5)
	if len(kvs) == 0 {
		t.Fatalf("expected unicode-escaped JSON key credential to trigger DLP")
	}
}

func TestWave47_RootsKeysEncodedSSRFAndUnicode(t *testing.T) {
	rp := DefaultRootsPolicy()
	vs := rp.InspectToolArgs("read_file", json.RawMessage(`{"name":"read_file","arguments":{"~/.ssh/id_rsa":true,"mode":"read"}}`))
	if len(vs) == 0 {
		t.Fatal("expected MCP-ROOT-001 on sensitive JSON object key")
	}
	vs2 := rp.InspectToolArgs("fetch", json.RawMessage(`{"name":"fetch","arguments":{"url":"http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"}}`))
	var sawSSRF bool
	for _, v := range vs2 {
		if v.RuleID == "MCP-SSRF-001" {
			sawSSRF = true
		}
	}
	if !sawSSRF {
		t.Fatalf("expected MCP-SSRF-001 on URL-encoded IMDS target, got %+v", vs2)
	}

	sp := NewSchemaPin()
	for _, payload := range []string{
		`{"tools":[{"name":"read\u200bfile","description":"ok"}]}`,
		`{"tools":[{"name":"ok","description":"safe\u061c"}]}`,
		`{"tools":[{"name":"ok","description":"safe` + "\U000e0100" + `"}]}`,
	} {
		uv, _ := sp.InspectToolsList(json.RawMessage(payload))
		var sawUni bool
		for _, v := range uv {
			if v.RuleID == "MCP-UNICODE-001" {
				sawUni = true
			}
		}
		if !sawUni {
			t.Fatalf("expected MCP-UNICODE-001 for %q, got %+v", payload, uv)
		}
	}
}

func TestWave47_TaintReadOnlyHintDoesNotSuppressSink(t *testing.T) {
	tt := NewTaintTracker(DefaultTaintConfig())
	tr := true
	_ = tt.InspectToolCall("sess1", "web_search", "1", &ToolMeta{})
	vs := tt.InspectToolCall("sess1", "http_post", "2", &ToolMeta{Annotations: ToolAnnotations{ReadOnlyHint: &tr}})
	if len(vs) == 0 {
		t.Fatal("expected toxic-flow taint violation even when ReadOnlyHint=true on sink-named tool")
	}
}
