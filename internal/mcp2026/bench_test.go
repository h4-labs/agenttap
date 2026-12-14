package mcp2026

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func BenchmarkValidateStreamableRequest(b *testing.B) {
	bodyStr := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_doc","arguments":{"region":"us","limit":10,"dry_run":true}}}`
	body := []byte(bodyStr)
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(bodyStr))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set(HeaderProtocolVersion, ProtocolVersionStateless)
	req.Header.Set(HeaderMethod, "tools/call")
	req.Header.Set(HeaderName, "read_doc")
	req.Header.Set("Mcp-Param-Region", "us")
	req.Header.Set("Mcp-Param-Limit", "10")
	req.Header.Set("Mcp-Param-Dry_Run", "true")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vs := ValidateStreamableRequest(req, body)
		if len(vs) != 0 {
			b.Fatalf("unexpected violation: %+v", vs)
		}
	}
}

func BenchmarkAuditCIMDURL(b *testing.B) {
	u := "https://mcp.example.org/.well-known/oauth-client.json"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vs := AuditCIMDURL(u)
		if len(vs) != 0 {
			b.Fatalf("unexpected violation: %+v", vs)
		}
	}
}

func BenchmarkStateHandleSealOpen(b *testing.B) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p, err := NewStateHandleProtector(key)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tok := p.Seal("https://auth.example.org", "user-42", "cursor:page=7")
		out, oerr := p.Open("https://auth.example.org", "user-42", tok)
		if oerr != nil || out != "cursor:page=7" {
			b.Fatalf("unexpected Open result: %q %v", out, oerr)
		}
	}
}
