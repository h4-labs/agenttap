package mcp2026

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestTranslateRequestAndResponse_Bidirectional(t *testing.T) {
	// 1. Legacy 2025 initialize -> 2026-07-28 server/discover
	legacyInit := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"codex","version":"0.171.0"},"capabilities":{},"_meta":{"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}}}`)
	tr := TranslateRequest(legacyInit, "2025-11-25", BridgeStateless)
	if tr.TranslatedFrom != "initialize" || tr.TranslatedTo != "server/discover" {
		t.Fatalf("expected initialize -> server/discover, got %+v", tr)
	}
	if tr.InjectMethod != "server/discover" || tr.InjectProtoHeader != ProtocolVersionStateless {
		t.Fatalf("unexpected injected headers: %+v", tr)
	}

	var parsed map[string]any
	if err := json.Unmarshal(tr.Body, &parsed); err != nil || parsed["method"] != "server/discover" {
		t.Fatalf("expected rewritten server/discover body, got %s", string(tr.Body))
	}

	hdr := http.Header{}
	if tp := ExtractTraceParent(hdr, json.RawMessage(`{"_meta":{"traceparent":"00-abc-def-01"}}`)); tp != "00-abc-def-01" {
		t.Fatalf("expected traceparent extraction, got %q", tp)
	}

	// 2. 2026-07-28 server/discover -> legacy 2025 initialize + SEP-2549 response enrichment
	discoverReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"claude","version":"2.1"}}}}`)
	tr2 := TranslateRequest(discoverReq, ProtocolVersionStateless, BridgeLegacy2025)
	if tr2.TranslatedTo != "initialize" {
		t.Fatalf("expected server/discover -> initialize, got %+v", tr2)
	}
	legacyResp := []byte(`{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"legacy","version":"1.0"}}}`)
	upgraded := TranslateResponse(legacyResp, tr2.TranslatedFrom, BridgeLegacy2025)
	var upDoc struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(upgraded, &upDoc); err != nil {
		t.Fatal(err)
	}
	if upDoc.Result["resultType"] != "discover" || upDoc.Result["cacheScope"] != "client" {
		t.Fatalf("expected SEP-2549 fields in upgraded response, got %+v", upDoc.Result)
	}
}
