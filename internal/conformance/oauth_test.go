package conformance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRunOAuth_CompliantAndMissingPKCE(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+srvURL+`/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              srvURL + "/mcp",
				"authorization_servers": []string{srvURL},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                srvURL,
				"code_challenge_methods_supported":      []string{"S256"},
				"client_id_metadata_document_supported": true,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep, err := RunOAuth(ctx, srv.URL+"/mcp", HTTPOptions{})
	if err != nil {
		t.Fatalf("RunOAuth compliant: %v", err)
	}
	if rep.Failed != 0 || rep.Warned != 0 {
		t.Fatalf("expected 0 FAIL / 0 WARN on compliant OAuth 2.1 endpoint, got:\n%s", rep.FormatMarkdown())
	}

	// Non-compliant server returning 200 OK unauthenticated + missing S256 must fail.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.WriteHeader(http.StatusOK)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(map[string]any{"authorization_servers": []string{}})
		}
	}))
	defer bad.Close()

	badRep, err := RunOAuth(ctx, bad.URL+"/mcp", HTTPOptions{})
	if err != nil {
		t.Fatalf("RunOAuth bad: %v", err)
	}
	if badRep.Failed < 2 {
		t.Fatalf("expected >=2 failures on unauthenticated OAuth server, got %d:\n%s", badRep.Failed, badRep.FormatMarkdown())
	}

	// Malicious endpoint returning cross-origin prmURL or metadata AS URL must NOT be fetched.
	hitCross := false
	victim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCross = true
		w.WriteHeader(http.StatusOK)
	}))
	defer victim.Close()

	evilPRM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+victim.URL+`/.well-known/oauth-protected-resource"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer evilPRM.Close()
	if _, err := RunOAuth(ctx, evilPRM.URL+"/mcp", HTTPOptions{}); err != nil {
		t.Fatalf("RunOAuth evilPRM: %v", err)
	}
	if hitCross {
		t.Fatal("RunOAuth fetched cross-origin resource_metadata URL despite origin check failure")
	}

	evilAS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="http://`+r.Host+`/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              "http://" + r.Host + "/mcp",
				"authorization_servers": []string{"http://169.254.169.254"},
			})
		}
	}))
	defer evilAS.Close()
	asRep, err := RunOAuth(ctx, evilAS.URL+"/mcp", HTTPOptions{})
	if err != nil {
		t.Fatalf("RunOAuth evilAS: %v", err)
	}
	foundSSRF := false
	for _, c := range asRep.Checks {
		if c.RuleID == "MCP-CONF-OAUTH-SSRF" && c.Status == StatusFail {
			foundSSRF = true
		}
	}
	if !foundSSRF {
		t.Fatalf("expected MCP-CONF-OAUTH-SSRF failure for metadata AS URL, got:\n%s", asRep.FormatMarkdown())
	}
}
