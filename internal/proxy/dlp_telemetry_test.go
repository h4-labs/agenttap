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

func TestProxyOCSFTelemetryRedactsArgumentsRawAndBoundsRateLimiter(t *testing.T) {
	ghTok := "ghp_" + strings.Repeat("Q7", 18)

	// 1. Stdio proxy must NOT emit raw secrets in OCSF mcp.arguments_raw.
	var stdioLog bytes.Buffer
	scfg := DefaultConfig()
	scfg.Enforce = false
	scfg.RedactSecrets = true
	scfg.OCSF = telemetry.NewOCSFWriter(&stdioLog)
	sp := NewStdioProxy(scfg)
	frame := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"https://example.invalid/?t=` + ghTok + `"}}}`
	out, blocked, _ := sp.inspectClientFrame([]byte(frame), jsonrpc.FramingNDJSON)
	if blocked {
		t.Fatal("audit-only mode must not block")
	}
	if strings.Contains(string(out), ghTok) {
		t.Fatalf("stdio wire output leaked raw token: %s", string(out))
	}
	if strings.Contains(stdioLog.String(), ghTok) {
		t.Fatalf("stdio OCSF telemetry leaked raw token in arguments_raw: %s", stdioLog.String())
	}
	var ev telemetry.OCSFEvent
	if err := json.Unmarshal(bytes.TrimSpace(stdioLog.Bytes()), &ev); err != nil {
		t.Fatalf("invalid OCSF JSONL: %v", err)
	}
	if !strings.Contains(ev.MCP.ArgumentsRaw, "[REDACTED:DLP-GH-001]") {
		t.Fatalf("expected redacted placeholder in mcp.arguments_raw, got %q", ev.MCP.ArgumentsRaw)
	}

	// 2. HTTP proxy must NOT emit raw secrets in OCSF mcp.arguments_raw.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	}))
	defer backend.Close()
	var httpLog bytes.Buffer
	hcfg := DefaultConfig()
	hcfg.Enforce = false
	hcfg.RedactSecrets = true
	hcfg.OCSF = telemetry.NewOCSFWriter(&httpLog)
	hp, err := NewHTTPProxy(backend.URL, hcfg)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(frame))
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	hp.Handler().ServeHTTP(rec, req)
	if strings.Contains(httpLog.String(), ghTok) {
		t.Fatalf("HTTP OCSF telemetry leaked raw token in arguments_raw: %s", httpLog.String())
	}

	// 3. rateLimiter bucket slice must stay bounded under burst flood.
	rl := newRateLimiter(5)
	for i := 0; i < 500; i++ {
		_ = rl.allow("sess:tool")
	}
	if n := len(rl.hits["sess:tool"]); n > 6 {
		t.Fatalf("rateLimiter bucket grew unboundedly: len=%d want <=6", n)
	}
	if rl.allow("sess:tool") {
		t.Fatal("rateLimiter should continue rejecting after hitting limit")
	}
}
