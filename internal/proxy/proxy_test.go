package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

func TestHTTPProxy_StatelessInvariantsHostOriginAndRedirect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://attacker.example/steal", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer backend.Close()

	cfg := DefaultConfig()
	cfg.Enforce = true
	hp, err := NewHTTPProxy(backend.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Untrusted Host rejected with 403.
	reqBadHost := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqBadHost.Host = "evil.rebind.example:8787"
	rec := httptest.NewRecorder()
	hp.Handler().ServeHTTP(rec, reqBadHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Host, got %d", rec.Code)
	}

	// 2. Mcp-Method mismatch under 2026-07-28 blocked with 403.
	reqBadMethod := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}`))
	reqBadMethod.Host = "127.0.0.1:8787"
	reqBadMethod.Header.Set("Content-Type", "application/json")
	reqBadMethod.Header.Set(mcp2026.HeaderProtocolVersion, mcp2026.ProtocolVersionStateless)
	reqBadMethod.Header.Set(mcp2026.HeaderMethod, "ping")
	rec2 := httptest.NewRecorder()
	hp.Handler().ServeHTTP(rec2, reqBadMethod)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Mcp-Method mismatch, got %d", rec2.Code)
	}

	// 3. Cross-origin 307 redirect blocked with 502 JSON-RPC error.
	reqRedir := httptest.NewRequest(http.MethodPost, "/redirect", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqRedir.Host = "127.0.0.1:8787"
	reqRedir.Header.Set("Content-Type", "application/json")
	reqRedir.Header.Set(mcp2026.HeaderProtocolVersion, mcp2026.ProtocolVersionStateless)
	reqRedir.Header.Set(mcp2026.HeaderMethod, "ping")
	rec3 := httptest.NewRecorder()
	hp.Handler().ServeHTTP(rec3, reqRedir)
	if rec3.Code != http.StatusBadGateway || !strings.Contains(rec3.Body.String(), "cross-origin redirect blocked") {
		t.Fatalf("expected 502 blocked redirect, got %d %s", rec3.Code, rec3.Body.String())
	}

	// 4. Valid 2026-07-28 stateless call passes cleanly with 200 OK.
	reqOK := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqOK.Host = "127.0.0.1:8787"
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set(mcp2026.HeaderProtocolVersion, mcp2026.ProtocolVersionStateless)
	reqOK.Header.Set(mcp2026.HeaderMethod, "ping")
	rec4 := httptest.NewRecorder()
	hp.Handler().ServeHTTP(rec4, reqOK)
	if rec4.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for valid 2026-07-28 request, got %d %s", rec4.Code, rec4.Body.String())
	}
}
