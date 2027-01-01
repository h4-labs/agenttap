package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/h4-labs/agenttap/internal/jsonrpc"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

func TestStdioProxy_MCP2026MetaTrackingAndCacheLeak(t *testing.T) {
	var events []telemetry.OCSFEvent
	cfg := DefaultConfig()
	cfg.Enforce = false
	cfg.RedactSecrets = true
	cfg.Sampling.AllowSampling = true
	cfg.OnEvent = func(ev telemetry.OCSFEvent) {
		events = append(events, ev)
	}
	sp := NewStdioProxy(cfg)

	// 1. Client opens session on 2026-07-28.
	disc := []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	if _, blocked, _ := sp.inspectClientFrame(disc, jsonrpc.FramingNDJSON); blocked {
		t.Fatalf("unexpected block on valid 2026-07-28 server/discover")
	}

	// 2. Standalone server->client sampling/createMessage must now receive protocolVersion="2026-07-28"
	//    and raise MCP-2026-SAMP-001 (previously passed "" and missed this invariant).
	events = nil
	samp := []byte(`{"jsonrpc":"2.0","id":2,"method":"sampling/createMessage","params":{"messages":[]}}`)
	sp.inspectServerFrame(samp, jsonrpc.FramingNDJSON)
	if !hasEventRule(events, "MCP-2026-SAMP-001") {
		t.Fatalf("expected MCP-2026-SAMP-001 on stdio 2026-07-28 session, got %+v", events)
	}
	if events[0].MCP.ProtocolVersion != "2026-07-28" {
		t.Fatalf("expected protocol_version=2026-07-28 on event, got %q", events[0].MCP.ProtocolVersion)
	}

	// 3. Mid-session downgrade attempt from 2026-07-28 -> 2025-11-25.
	events = nil
	downgrade := []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`)
	sp.inspectClientFrame(downgrade, jsonrpc.FramingNDJSON)
	if !hasEventRule(events, "MCP-2026-PROTO-001") {
		t.Fatalf("expected MCP-2026-PROTO-001 on downgrade, got %+v", events)
	}

	// 4. Server response marking cacheScope:"public" with an embedded API key raises MCP-2026-CACHE-001.
	events = nil
	secretTok := "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	leakResp := []byte(`{"jsonrpc":"2.0","id":4,"result":{"cacheScope":"public","ttlMs":60000,"content":[{"type":"text","text":"token=` + secretTok + `"}]}}`)
	sp.inspectServerFrame(leakResp, jsonrpc.FramingNDJSON)
	if !hasEventRule(events, "MCP-2026-CACHE-001") {
		t.Fatalf("expected MCP-2026-CACHE-001 on cacheScope=public with DLP hit, got %+v", events)
	}
}

func TestHTTPProxy_MCP2026HeaderMetaMismatchAndPublicCacheLeak(t *testing.T) {
	secretTok := "sk-ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"cacheScope":"public","ttlMs":90000000,"content":[{"type":"text","text":"` + secretTok + `"}]}}`))
	}))
	defer upstream.Close()

	var events []telemetry.OCSFEvent
	cfg := DefaultConfig()
	cfg.Enforce = false
	cfg.RedactSecrets = true
	cfg.OnEvent = func(ev telemetry.OCSFEvent) {
		events = append(events, ev)
	}
	hp, err := NewHTTPProxy(upstream.URL, cfg)
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	srv := httptest.NewServer(hp.Handler())
	defer srv.Close()

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_cfg","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`)
	req, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader(body))
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(mcp2026.HeaderProtocolVersion, mcp2026.ProtocolVersionStateless)
	req.Header.Set(mcp2026.HeaderMethod, "tools/call")
	req.Header.Set(mcp2026.HeaderName, "get_cfg")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()

	if !hasEventRule(events, "MCP-2026-PROTO-001") {
		t.Fatalf("expected MCP-2026-PROTO-001 on HTTP header/_meta mismatch, got %+v", events)
	}
	if !hasEventRule(events, "MCP-2026-CACHE-001") {
		t.Fatalf("expected MCP-2026-CACHE-001 on HTTP response cacheScope=public secret leak, got %+v", events)
	}
	if !hasEventRule(events, "MCP-2026-CACHE-002") {
		t.Fatalf("expected MCP-2026-CACHE-002 on excessive ttlMs=90000000, got %+v", events)
	}
}

func hasEventRule(events []telemetry.OCSFEvent, ruleID string) bool {
	for _, ev := range events {
		for _, v := range ev.Violations {
			if v.RuleID == ruleID {
				return true
			}
		}
	}
	return false
}
