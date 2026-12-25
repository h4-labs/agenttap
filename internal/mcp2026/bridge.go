package mcp2026

import (
	"encoding/json"
	"net/http"
	"strings"
)

const (
	BridgeOff        = "off"
	BridgeAuto       = "auto"
	BridgeStateless  = "2026-07-28"
	BridgeLegacy2025 = "2025-11-25"
)

// ExtractTraceParent extracts the W3C Trace Context traceparent identifier from HTTP headers
// or JSON-RPC params._meta (SEP-414) for OCSF message_trace_uid correlation.
func ExtractTraceParent(hdr http.Header, params json.RawMessage) string {
	if hdr != nil {
		if tp := strings.TrimSpace(hdr.Get("Traceparent")); tp != "" {
			return tp
		}
	}
	if len(params) == 0 {
		return ""
	}
	var obj struct {
		Meta map[string]any `json:"_meta"`
	}
	if json.Unmarshal(params, &obj) == nil && obj.Meta != nil {
		if tp, ok := obj.Meta["traceparent"].(string); ok {
			return strings.TrimSpace(tp)
		}
	}
	return ""
}

// BridgeRequestOutcome holds a potentially rewritten JSON-RPC request and HTTP headers.
type BridgeRequestOutcome struct {
	Body              []byte
	TranslatedTo      string
	TranslatedFrom    string
	ClientWasLegacy   bool
	InjectMethod      string
	InjectName        string
	InjectProtoHeader string
}

// TranslateRequest adapts between MCP 2025-x (initialize) and MCP 2026-07-28 (server/discover + SEP-2243 headers).
// targetMode may be BridgeStateless, BridgeLegacy2025, BridgeAuto, or BridgeOff.
func TranslateRequest(raw []byte, reqProtoHeader, targetMode string) BridgeRequestOutcome {
	out := BridgeRequestOutcome{Body: raw}
	if targetMode == "" || targetMode == BridgeOff {
		return out
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out
	}
	var method string
	if mRaw, ok := doc["method"]; ok {
		_ = json.Unmarshal(mRaw, &method)
	}
	if method == "" {
		return out
	}

	effectiveTarget := targetMode
	if targetMode == BridgeAuto {
		// Under auto mode, upgrade legacy 2025-x initialize calls toward 2026-07-28 when requested via header?
		// Keep auto non-destructive on method names unless protocol version clearly diverges, while always
		// populating SEP-2243 header mirrors for downstream 2026-07-28 conformance.
		if reqProtoHeader == "" || strings.HasPrefix(reqProtoHeader, "2024-") || strings.HasPrefix(reqProtoHeader, "2025-") {
			out.ClientWasLegacy = true
		}
		out.InjectProtoHeader = ProtocolVersionStateless
		out.InjectMethod = method
		out.InjectName = extractBridgeTargetName(method, doc["params"])
		return out
	}

	if effectiveTarget == BridgeStateless {
		out.InjectProtoHeader = ProtocolVersionStateless
		if method == "initialize" {
			out.ClientWasLegacy = true
			out.TranslatedFrom = "initialize"
			out.TranslatedTo = "server/discover"
			var params map[string]any
			if pRaw, ok := doc["params"]; ok {
				_ = json.Unmarshal(pRaw, &params)
			}
			if params == nil {
				params = make(map[string]any)
			}
			meta, _ := params["_meta"].(map[string]any)
			if meta == nil {
				meta = make(map[string]any)
			}
			meta["io.modelcontextprotocol/protocolVersion"] = ProtocolVersionStateless
			if ci, ok := params["clientInfo"]; ok {
				meta["io.modelcontextprotocol/clientInfo"] = ci
			}
			if caps, ok := params["capabilities"]; ok {
				meta["io.modelcontextprotocol/clientCapabilities"] = caps
			}
			doc["method"], _ = json.Marshal("server/discover")
			doc["params"], _ = json.Marshal(map[string]any{"_meta": meta})
			if rewritten, err := json.Marshal(doc); err == nil {
				out.Body = rewritten
			}
			method = "server/discover"
		}
		out.InjectMethod = method
		out.InjectName = extractBridgeTargetName(method, doc["params"])
		return out
	}

	if effectiveTarget == BridgeLegacy2025 {
		out.InjectProtoHeader = BridgeLegacy2025
		if method == "server/discover" {
			out.TranslatedFrom = "server/discover"
			out.TranslatedTo = "initialize"
			var params struct {
				Meta map[string]any `json:"_meta"`
			}
			if pRaw, ok := doc["params"]; ok {
				_ = json.Unmarshal(pRaw, &params)
			}
			initParams := map[string]any{
				"protocolVersion": BridgeLegacy2025,
				"clientInfo":      map[string]any{"name": "agenttap-bridge", "version": "0.8.0"},
				"capabilities":    map[string]any{},
			}
			if params.Meta != nil {
				if ci, ok := params.Meta["io.modelcontextprotocol/clientInfo"]; ok {
					initParams["clientInfo"] = ci
				}
				if caps, ok := params.Meta["io.modelcontextprotocol/clientCapabilities"]; ok {
					initParams["capabilities"] = caps
				}
			}
			doc["method"], _ = json.Marshal("initialize")
			doc["params"], _ = json.Marshal(initParams)
			if rewritten, err := json.Marshal(doc); err == nil {
				out.Body = rewritten
			}
			method = "initialize"
		}
		out.InjectMethod = method
		out.InjectName = extractBridgeTargetName(method, doc["params"])
	}
	return out
}

// TranslateResponse converts a server/discover response back to initialize (or vice versa)
// and guarantees SEP-2549 ttlMs/cacheScope fields when returning 2026-07-28 responses.
func TranslateResponse(raw []byte, translatedFrom, targetMode string) []byte {
	if len(raw) == 0 || (translatedFrom == "" && targetMode != BridgeLegacy2025 && targetMode != BridgeStateless) {
		return raw
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw
	}
	res, ok := doc["result"].(map[string]any)
	if !ok {
		return raw
	}
	changed := false
	switch translatedFrom {
	case "initialize":
		// Server responded to server/discover; ensure legacy initialize fields are present.
		if _, hasPV := res["protocolVersion"]; !hasPV {
			res["protocolVersion"] = BridgeLegacy2025
			changed = true
		}
		if _, hasCaps := res["capabilities"]; !hasCaps {
			res["capabilities"] = map[string]any{"tools": map[string]any{}}
			changed = true
		}
	case "server/discover":
		// Legacy server responded to initialize; enrich for 2026-07-28 client (SEP-2549).
		if _, hasRT := res["resultType"]; !hasRT {
			res["resultType"] = "discover"
			changed = true
		}
		if _, hasTTL := res["ttlMs"]; !hasTTL {
			res["ttlMs"] = 300000
			changed = true
		}
		if _, hasScope := res["cacheScope"]; !hasScope {
			res["cacheScope"] = "client"
			changed = true
		}
	}
	if !changed {
		return raw
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return b
}

func extractBridgeTargetName(method string, paramsRaw json.RawMessage) string {
	switch method {
	case "tools/call", "prompts/get":
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(paramsRaw, &p) == nil {
			return p.Name
		}
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(paramsRaw, &p) == nil {
			return p.URI
		}
	}
	return ""
}
