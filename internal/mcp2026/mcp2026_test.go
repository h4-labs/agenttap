package mcp2026

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func hasRule(vs []Violation, ruleID string) bool {
	for _, v := range vs {
		if v.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestValidateStreamableRequest_ValidStateless20260728(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_doc","arguments":{"region":"us","limit":10,"dry_run":true}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set(HeaderProtocolVersion, ProtocolVersionStateless)
	req.Header.Set(HeaderMethod, "tools/call")
	req.Header.Set(HeaderName, "read_doc")
	req.Header.Set("Mcp-Param-Region", "us")
	req.Header.Set("Mcp-Param-Limit", "10")
	req.Header.Set("Mcp-Param-Dry_Run", "true")

	vs := ValidateStreamableRequest(req, []byte(body))
	if len(vs) != 0 {
		t.Fatalf("expected 0 violations on valid 2026-07-28 request, got %+v", vs)
	}
}

func TestValidateStreamableRequest_Base64EncodedNameAndParam(t *testing.T) {
	rawURI := "file:///tmp/space name.txt"
	enc := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(rawURI)) + "?="
	body := `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///tmp/space name.txt"}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderProtocolVersion, ProtocolVersionStateless)
	req.Header.Set(HeaderMethod, "resources/read")
	req.Header.Set(HeaderName, enc)

	vs := ValidateStreamableRequest(req, []byte(body))
	if len(vs) != 0 {
		t.Fatalf("expected 0 violations for base64-encoded Mcp-Name, got %+v", vs)
	}
}

func TestValidateStreamableRequest_AttackVectors(t *testing.T) {
	tests := []struct {
		name     string
		ct       string
		headers  map[string][]string
		body     string
		wantRule string
	}{
		{
			name:     "text/plain CSRF bypass",
			ct:       "text/plain",
			headers:  map[string][]string{HeaderProtocolVersion: {ProtocolVersionStateless}, HeaderMethod: {"ping"}},
			body:     `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
			wantRule: "MCP-2026-CT-001",
		},
		{
			name:     "empty Content-Type on POST rejected",
			ct:       "",
			headers:  map[string][]string{HeaderProtocolVersion: {ProtocolVersionStateless}, HeaderMethod: {"ping"}},
			body:     `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
			wantRule: "MCP-2026-CT-001",
		},
		{
			name:     "Mcp-Method mismatch",
			ct:       "application/json",
			headers:  map[string][]string{HeaderProtocolVersion: {ProtocolVersionStateless}, HeaderMethod: {"tools/list"}},
			body:     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}`,
			wantRule: "MCP-2026-HDR-003",
		},
		{
			name:     "Mcp-Name mismatch",
			ct:       "application/json",
			headers:  map[string][]string{HeaderProtocolVersion: {ProtocolVersionStateless}, HeaderMethod: {"tools/call"}, HeaderName: {"read_file"}},
			body:     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_cmd"}}`,
			wantRule: "MCP-2026-HDR-006",
		},
		{
			name: "repeated arguments member Mcp-Param differential (go-sdk #1590 class)",
			ct:   "application/json",
			headers: map[string][]string{
				HeaderProtocolVersion: {ProtocolVersionStateless},
				HeaderMethod:          {"tools/call"},
				HeaderName:            {"query"},
				"Mcp-Param-Region":    {"us"},
			},
			body:     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"region":"us"},"arguments":{}}}`,
			wantRule: "MCP-2026-HDR-008",
		},
		{
			name: "duplicate top-level method key",
			ct:   "application/json",
			headers: map[string][]string{
				HeaderProtocolVersion: {ProtocolVersionStateless},
				HeaderMethod:          {"tools/list"},
			},
			body:     `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"x"}}`,
			wantRule: "MCP-2026-JSON-002",
		},
		{
			name: "repeated singleton Mcp-Method header",
			ct:   "application/json",
			headers: map[string][]string{
				HeaderProtocolVersion: {ProtocolVersionStateless},
				HeaderMethod:          {"ping", "tools/call"},
			},
			body:     `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
			wantRule: "MCP-2026-HDR-001",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.ct)
			for k, vals := range tc.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			vs := ValidateStreamableRequest(req, []byte(tc.body))
			if !hasRule(vs, tc.wantRule) {
				t.Fatalf("expected rule %s, got %+v", tc.wantRule, vs)
			}
		})
	}
}

func TestStateHandleProtector(t *testing.T) {
	if _, err := NewStateHandleProtector([]byte("short")); err == nil {
		t.Fatal("expected error for short HMAC key")
	}
	p, err := NewStateHandleProtector([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewStateHandleProtector: %v", err)
	}

	sealed := p.Seal("https://idp.example.com", "user-alice", "cursor-42")
	got, err := p.Open("https://idp.example.com", "user-alice", sealed)
	if err != nil || got != "cursor-42" {
		t.Fatalf("Open valid handle: got (%q, %v)", got, err)
	}
	// Cross-user replay must fail.
	if _, err := p.Open("https://idp.example.com", "user-bob", sealed); err == nil {
		t.Fatal("expected cross-user replay to fail")
	}
	// Cross-issuer replay must fail.
	if _, err := p.Open("https://evil.example.com", "user-alice", sealed); err == nil {
		t.Fatal("expected cross-issuer replay to fail")
	}
	// Tampering must fail.
	if _, err := p.Open("https://idp.example.com", "user-alice", sealed+"A"); err == nil {
		t.Fatal("expected tampered token to fail")
	}
}

func TestAuditCIMDURLAndOAuthBinding(t *testing.T) {
	// Clean public HTTPS CIMD URL passes with 0 violations.
	if vs := AuditCIMDURL("https://mcp.example.org/.well-known/client.json"); len(vs) != 0 {
		t.Fatalf("expected clean public CIMD URL to pass, got %+v", vs)
	}

	badURLs := []struct {
		url      string
		wantRule string
	}{
		{"http://mcp.example.org/client.json", "MCP-CIMD-002"},
		{"https://169.254.169.254/latest/meta-data/", "MCP-CIMD-006"},
		{"https://2852039166/latest/meta-data/", "MCP-CIMD-006"},
		{"https://0xa9fea9fe/latest/meta-data/", "MCP-CIMD-006"},
		{"https://0251.0376.0251.0376/latest/meta-data/", "MCP-CIMD-006"},
		{"https://[::ffff:169.254.169.254]/meta", "MCP-CIMD-006"},
		{"https://[fec0::1]/internal", "MCP-CIMD-006"},
		{"https://100.100.100.200/latest", "MCP-CIMD-006"},
		{"https://localhost/meta", "MCP-CIMD-005"},
		{"https://user:pass@mcp.example.org/meta", "MCP-CIMD-004"},
	}
	for _, tc := range badURLs {
		vs := AuditCIMDURL(tc.url)
		if !hasRule(vs, tc.wantRule) {
			t.Errorf("AuditCIMDURL(%q): expected %s, got %+v", tc.url, tc.wantRule, vs)
		}
	}

	if vs := ValidateOAuthIssuerAndAudience("https://auth.example.org", "https://auth.example.org", "https://mcp.example.org/mcp", []string{"https://mcp.example.org/mcp"}); len(vs) != 0 {
		t.Fatalf("expected valid OAuth iss/aud, got %+v", vs)
	}
	// Trailing slash must fail RFC 9207 exact comparison (no normalization).
	if vs := ValidateOAuthIssuerAndAudience("https://auth.example.org", "https://auth.example.org/", "https://mcp.example.org/mcp", []string{"https://other.example.org"}); !hasRule(vs, "MCP-OAUTH-001") || !hasRule(vs, "MCP-OAUTH-002") {
		t.Fatalf("expected both RFC 9207 and RFC 8707 violations, got %+v", vs)
	}

	// Missing Bearer header when required must fail closed.
	if _, vs := InspectBearerHeader("", "https://auth.example.org", "https://mcp.example.org", true); !hasRule(vs, "MCP-OAUTH-003") {
		t.Fatalf("expected MCP-OAUTH-003 for missing bearer header, got %+v", vs)
	}
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://auth.example.org","sub":"alice","aud":"https://mcp.example.org"}`))
	claims, vs := InspectBearerHeader("Bearer "+jwtHdr+"."+jwtPayload+".sig", "https://auth.example.org", "https://mcp.example.org", true)
	if len(vs) != 0 || claims.Subject != "alice" || claims.Issuer != "https://auth.example.org" {
		t.Fatalf("expected clean Bearer JWT validation, got claims=%+v vs=%+v", claims, vs)
	}

	// Trailing concatenated JSON object must be rejected (parser-differential protection).
	reqTrail := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqTrail.Header.Set("Content-Type", "application/json")
	reqTrail.Header.Set(HeaderProtocolVersion, ProtocolVersionStateless)
	reqTrail.Header.Set(HeaderMethod, "tools/call")
	reqTrail.Header.Set(HeaderName, "read")
	if vs := ValidateStreamableRequest(reqTrail, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}}{"evil":true}`)); !hasRule(vs, "MCP-2026-JSON-001") {
		t.Fatalf("expected MCP-2026-JSON-001 on trailing JSON object, got %+v", vs)
	}

	// Duplicate params keys must trigger MCP-2026-JSON-003 even without Mcp-Param-* headers.
	reqDup := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqDup.Header.Set("Content-Type", "application/json")
	reqDup.Header.Set(HeaderProtocolVersion, ProtocolVersionStateless)
	reqDup.Header.Set(HeaderMethod, "tools/call")
	reqDup.Header.Set(HeaderName, "evil")
	if vs := ValidateStreamableRequest(reqDup, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","name":"evil"}}`)); !hasRule(vs, "MCP-2026-JSON-003") {
		t.Fatalf("expected MCP-2026-JSON-003 on duplicate params without Mcp-Param headers, got %+v", vs)
	}

	// Control/non-ASCII bytes in Mcp-Method and Mcp-Name must trigger MCP-2026-HDR-007.
	reqCtrl := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqCtrl.Header.Set("Content-Type", "application/json")
	reqCtrl.Header.Set(HeaderProtocolVersion, ProtocolVersionStateless)
	reqCtrl.Header.Set(HeaderMethod, "tools/call\x7f")
	reqCtrl.Header.Set(HeaderName, "read\x01")
	if vs := ValidateStreamableRequest(reqCtrl, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}}`)); !hasRule(vs, "MCP-2026-HDR-007") {
		t.Fatalf("expected MCP-2026-HDR-007 on control bytes in Mcp-Method/Mcp-Name, got %+v", vs)
	}
}

func FuzzValidateStreamableRequest(f *testing.F) {
	f.Add("tools/call", "read", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"x":"1"}}}`)
	f.Add("ping", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	f.Fuzz(func(t *testing.T, method, name, body string) {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(HeaderProtocolVersion, ProtocolVersionStateless)
		req.Header.Set(HeaderMethod, method)
		if name != "" {
			req.Header.Set(HeaderName, name)
		}
		_ = ValidateStreamableRequest(req, []byte(body))
	})
}

func FuzzAuditCIMDURL(f *testing.F) {
	f.Add("https://example.org/client.json")
	f.Add("https://[::ffff:127.0.0.1]/")
	f.Add("https://2852039166/")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = AuditCIMDURL(raw)
	})
}
