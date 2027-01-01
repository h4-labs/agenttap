package mcp2026

import (
	"encoding/json"
	"testing"
)

func TestInspectRequestMeta_DowngradeAndMismatch(t *testing.T) {
	tr := NewSessionProtocolTracker()

	// Valid 2026-07-28 server/discover with object clientCapabilities.
	okParams := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`)
	resolved, vs := InspectRequestMeta(tr, "s1", "2026-07-28", "server/discover", okParams)
	if resolved != "2026-07-28" || len(vs) != 0 {
		t.Fatalf("expected clean 2026-07-28 discover, got resolved=%q vs=%+v", resolved, vs)
	}

	// Mid-session downgrade from 2026-07-28 -> 2025-11-25.
	oldParams := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`)
	resolved, vs = InspectRequestMeta(tr, "s1", "", "tools/call", oldParams)
	if resolved != "2026-07-28" || !hasRule(vs, "MCP-2026-PROTO-001") {
		t.Fatalf("expected downgrade violation retaining 2026-07-28, got resolved=%q vs=%+v", resolved, vs)
	}

	// Header vs _meta mismatch.
	_, vs = InspectRequestMeta(tr, "s2", "2026-07-28", "tools/call", oldParams)
	if !hasRule(vs, "MCP-2026-PROTO-001") {
		t.Fatalf("expected header/_meta mismatch MCP-2026-PROTO-001, got %+v", vs)
	}

	// Upgrade 2025-11-25 -> 2026-07-28 is allowed.
	trUp := NewSessionProtocolTracker()
	if _, vs := InspectRequestMeta(trUp, "s3", "2025-11-25", "initialize", json.RawMessage(`{"protocolVersion":"2025-11-25"}`)); len(vs) != 0 {
		t.Fatalf("unexpected violation on initial 2025-11-25: %+v", vs)
	}
	if r, vs := InspectRequestMeta(trUp, "s3", "2026-07-28", "server/discover", okParams); r != "2026-07-28" || len(vs) != 0 {
		t.Fatalf("expected clean upgrade to 2026-07-28, got r=%q vs=%+v", r, vs)
	}

	// Invalid clientCapabilities type and missing clientCapabilities on 2026-07-28 server/discover.
	badCaps := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"none"}}`)
	if _, vs := InspectRequestMeta(tr, "s4", "2026-07-28", "server/discover", badCaps); !hasRule(vs, "MCP-2026-PROTO-002") {
		t.Fatalf("expected MCP-2026-PROTO-002 for non-object clientCapabilities, got %+v", vs)
	}
	missCaps := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if _, vs := InspectRequestMeta(tr, "s5", "2026-07-28", "server/discover", missCaps); !hasRule(vs, "MCP-2026-PROTO-002") {
		t.Fatalf("expected MCP-2026-PROTO-002 for missing clientCapabilities on server/discover, got %+v", vs)
	}
}

func TestInspectServerCacheMetadata(t *testing.T) {
	// Benign public listing (e.g. Hemoglobin server/discover) must pass cleanly.
	if vs := InspectServerCacheMetadata(json.RawMessage(`{"cacheScope":"public","ttlMs":3600000}`), false); len(vs) != 0 {
		t.Fatalf("expected benign public cache listing to pass, got %+v", vs)
	}
	// Benign private/client scopes pass even with DLP hit (DLP itself is still reported elsewhere).
	if vs := InspectServerCacheMetadata(json.RawMessage(`{"cacheScope":"private","ttlMs":0}`), true); len(vs) != 0 {
		t.Fatalf("expected private cacheScope not to raise CACHE-001, got %+v", vs)
	}
	if vs := InspectServerCacheMetadata(json.RawMessage(`{"cacheScope":"client","ttlMs":300000}`), false); len(vs) != 0 {
		t.Fatalf("expected client cacheScope to pass, got %+v", vs)
	}
	// Shared-cache secret exposure.
	if vs := InspectServerCacheMetadata(json.RawMessage(`{"cacheScope":"public","ttlMs":60000}`), true); !hasRule(vs, "MCP-2026-CACHE-001") {
		t.Fatalf("expected MCP-2026-CACHE-001, got %+v", vs)
	}
	// Unknown scope, negative ttlMs, excessive ttlMs, malformed ttlMs.
	for _, tc := range []string{
		`{"cacheScope":"global","ttlMs":1000}`,
		`{"cacheScope":"public","ttlMs":-5}`,
		`{"cacheScope":"public","ttlMs":90000000}`,
		`{"cacheScope":"public","ttlMs":"3600"}`,
	} {
		if vs := InspectServerCacheMetadata(json.RawMessage(tc), false); !hasRule(vs, "MCP-2026-CACHE-002") {
			t.Fatalf("expected MCP-2026-CACHE-002 for %s, got %+v", tc, vs)
		}
	}
}
