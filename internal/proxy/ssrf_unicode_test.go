package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/h4-labs/agenttap/internal/jsonrpc"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

func TestStdioProxyBlocksSSRFAndHandlesInvisibleUnicode(t *testing.T) {
	t.Run("blocks SSRF tool argument when enforcing", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Enforce = true
		sp := NewStdioProxy(cfg)

		frame := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"http://169.254.169.254/latest/meta-data"}}}`)
		_, blocked, ids := sp.inspectClientFrame(frame, jsonrpc.FramingNDJSON)
		if !blocked {
			t.Fatal("expected SSRF frame to be blocked by StdioProxy")
		}
		if len(ids) != 1 || string(ids[0]) != "1" {
			t.Fatalf("unexpected blocked IDs: %v", ids)
		}
	})

	t.Run("sanitizes hidden Unicode tag response in audit mode", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Enforce = false
		cfg.RedactSecrets = true
		sp := NewStdioProxy(cfg)

		frame := []byte(`{"jsonrpc":"2.0","id":2,"result":{"text":"hi\uDB40\uDC69"}}`)
		out, blocked, _ := sp.inspectServerFrame(frame, jsonrpc.FramingNDJSON)
		if blocked {
			t.Fatal("did not expect audit mode to block frame")
		}
		if string(out) != `{"jsonrpc":"2.0","id":2,"result":{"text":"hi"}}` || !json.Valid(out) {
			t.Fatalf("expected sanitized JSON output, got %s", out)
		}
	})

	t.Run("blocks hidden Unicode tag response when enforcing", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Enforce = true
		cfg.RedactSecrets = true
		sp := NewStdioProxy(cfg)

		frame := []byte(`{"jsonrpc":"2.0","id":3,"result":{"text":"hi\uDB40\uDC69"}}`)
		_, blocked, _ := sp.inspectServerFrame(frame, jsonrpc.FramingNDJSON)
		if !blocked {
			t.Fatal("expected enforce mode to block hidden Unicode tag frame")
		}
	})
}

func TestHTTPProxyBlocksSSRFAndUnicodeInjection(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"text":"ok\uDB40\uDC69"}}`))
	}))
	defer backend.Close()

	cfg := DefaultConfig()
	cfg.Enforce = true
	hp, err := NewHTTPProxy(backend.URL, cfg)
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}

	// SSRF argument blocked with 403.
	reqSSRF := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"http://169.254.169.254/latest/meta-data"}}}`))
	reqSSRF.Host = "127.0.0.1:8787"
	recSSRF := httptest.NewRecorder()
	hp.Handler().ServeHTTP(recSSRF, reqSSRF)
	if recSSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SSRF tool call, got %d (%s)", recSSRF.Code, recSSRF.Body.String())
	}

	// Server response with Unicode Tag blocked when enforcing.
	reqUni := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	reqUni.Host = "127.0.0.1:8787"
	recUni := httptest.NewRecorder()
	hp.Handler().ServeHTTP(recUni, reqUni)
	if recUni.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for hidden Unicode tag response, got %d (%s)", recUni.Code, recUni.Body.String())
	}

	// Server response with Unicode Tag sanitized in audit mode.
	cfgAudit := DefaultConfig()
	cfgAudit.Enforce = false
	cfgAudit.RedactSecrets = true
	hpAudit, err := NewHTTPProxy(backend.URL, cfgAudit)
	if err != nil {
		t.Fatalf("NewHTTPProxy audit: %v", err)
	}
	reqAudit := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	reqAudit.Host = "127.0.0.1:8787"
	recAudit := httptest.NewRecorder()
	hpAudit.Handler().ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 in audit mode, got %d", recAudit.Code)
	}
	if strings.Contains(recAudit.Body.String(), `\uDB40`) {
		t.Fatalf("expected hidden Unicode tag stripped in audit mode, got %s", recAudit.Body.String())
	}
}

func TestStdioProxyEmitsStructuredTargetURIOnSSRF(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Enforce = true
	cfg.RedactSecrets = true
	cfg.OCSF = telemetry.NewOCSFWriter(&buf)
	sp := NewStdioProxy(cfg)

	frame := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"http://u:pass@169.254.169.254/latest/meta-data?tok=1"}}}`)
	_, blocked, _ := sp.inspectClientFrame(frame, jsonrpc.FramingNDJSON)
	if !blocked {
		t.Fatal("expected SSRF frame blocked")
	}
	var ev telemetry.OCSFEvent
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &ev); err != nil {
		t.Fatalf("invalid OCSF JSONL: %v", err)
	}
	if ev.MCP.TargetURI != "http://169.254.169.254/latest/meta-data" {
		t.Fatalf("expected scrubbed target_uri in OCSF event, got %q", ev.MCP.TargetURI)
	}
	if strings.Contains(ev.MCP.ArgumentsRaw, "u:pass@") {
		t.Fatalf("expected URL userinfo redacted in arguments_raw, got %s", ev.MCP.ArgumentsRaw)
	}
}
