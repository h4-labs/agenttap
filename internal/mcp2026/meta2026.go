package mcp2026

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
)

const (
	MetaPrefix                = "io.modelcontextprotocol/"
	MetaProtocolVersionKey    = "io.modelcontextprotocol/protocolVersion"
	MetaClientCapabilitiesKey = "io.modelcontextprotocol/clientCapabilities"

	// MaxCacheTTLMs bounds SEP-2549 cache TTLs at 24 hours to limit stale-revocation
	// and cache-poisoning windows.
	MaxCacheTTLMs int64 = 86_400_000
)

// SessionProtocolTracker remembers the highest ISO-date MCP protocol revision
// observed per session (bounded FIFO) to detect mid-session downgrade attacks
// and supply the active protocol version when inspecting server->client frames.
type SessionProtocolTracker struct {
	mu      sync.Mutex
	maxSize int
	order   []string
	seen    map[string]string
}

func NewSessionProtocolTracker() *SessionProtocolTracker {
	return &SessionProtocolTracker{
		maxSize: 4096,
		seen:    make(map[string]string),
	}
}

// Get returns the highest protocol version observed for sessionID, or "".
func (t *SessionProtocolTracker) Get(sessionID string) string {
	if t == nil || sessionID == "" {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seen[sessionID]
}

// Observe records version for sessionID if it is a strict YYYY-MM-DD revision
// newer than what was previously recorded. It returns the previous highest
// revision observed for sessionID (before this call).
func (t *SessionProtocolTracker) Observe(sessionID, version string) string {
	if t == nil || sessionID == "" {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	prev := t.seen[sessionID]
	if isISODateVersion(version) && (prev == "" || version > prev) {
		if _, exists := t.seen[sessionID]; !exists {
			if len(t.seen) >= t.maxSize && len(t.order) > 0 {
				oldest := t.order[0]
				t.order = t.order[1:]
				delete(t.seen, oldest)
			}
			t.order = append(t.order, sessionID)
		}
		t.seen[sessionID] = version
	}
	return prev
}

func isISODateVersion(v string) bool {
	if len(v) != 10 || v[4] != '-' || v[7] != '-' {
		return false
	}
	for i := 0; i < 10; i++ {
		if i == 4 || i == 7 {
			continue
		}
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// InspectRequestMeta validates MCP 2026-07-28 params._meta invariants:
//   - MCP-2026-PROTO-001: non-string _meta protocolVersion, header/_meta protocolVersion
//     mismatch, or mid-session protocol downgrade to an older YYYY-MM-DD revision.
//   - MCP-2026-PROTO-002: non-object io.modelcontextprotocol/clientCapabilities, or missing
//     clientCapabilities on a 2026-07-28 server/discover request declaring _meta protocolVersion.
func InspectRequestMeta(tracker *SessionProtocolTracker, sessionID, headerProto, method string, params json.RawMessage) (string, []Violation) {
	var out []Violation
	headerProto = strings.TrimSpace(headerProto)
	metaProto := ""
	var initProto string
	var metaMap map[string]json.RawMessage

	if len(bytes.TrimSpace(params)) > 0 {
		var pObj map[string]json.RawMessage
		if err := json.Unmarshal(params, &pObj); err == nil && pObj != nil {
			if method == "initialize" {
				if rawPV, ok := pObj["protocolVersion"]; ok {
					var s string
					if err := json.Unmarshal(rawPV, &s); err == nil {
						initProto = strings.TrimSpace(s)
					}
				}
			}
			if rawMeta, ok := pObj["_meta"]; ok && len(bytes.TrimSpace(rawMeta)) > 0 && string(bytes.TrimSpace(rawMeta)) != "null" {
				if err := json.Unmarshal(rawMeta, &metaMap); err != nil {
					out = append(out, Violation{
						RuleID:   "MCP-2026-PROTO-001",
						Severity: "CRITICAL",
						Title:    "Malformed MCP _meta Object",
						Detail:   fmt.Sprintf("params._meta must be a JSON object: %v", err),
					})
				}
			}
		}
	}

	if metaMap != nil {
		if rawMPV, ok := metaMap[MetaProtocolVersionKey]; ok {
			var s string
			if err := json.Unmarshal(rawMPV, &s); err != nil || strings.TrimSpace(s) == "" {
				out = append(out, Violation{
					RuleID:   "MCP-2026-PROTO-001",
					Severity: "CRITICAL",
					Title:    "Invalid MCP 2026-07-28 _meta Protocol Version",
					Detail:   fmt.Sprintf("params._meta[%q] must be a non-empty string", MetaProtocolVersionKey),
				})
			} else {
				metaProto = strings.TrimSpace(s)
			}
		}
		if rawCaps, hasCaps := metaMap[MetaClientCapabilitiesKey]; hasCaps {
			trimmed := bytes.TrimSpace(rawCaps)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				out = append(out, Violation{
					RuleID:   "MCP-2026-PROTO-002",
					Severity: "HIGH",
					Title:    "Invalid MCP 2026-07-28 Client Capabilities",
					Detail:   fmt.Sprintf("params._meta[%q] must be a JSON object", MetaClientCapabilitiesKey),
				})
			}
		} else if metaProto >= ProtocolVersionStateless && method == "server/discover" {
			out = append(out, Violation{
				RuleID:   "MCP-2026-PROTO-002",
				Severity: "HIGH",
				Title:    "Missing MCP 2026-07-28 Client Capabilities",
				Detail:   fmt.Sprintf("server/discover under %s requires params._meta[%q] object", metaProto, MetaClientCapabilitiesKey),
			})
		}
	}

	if headerProto != "" && metaProto != "" && headerProto != metaProto {
		out = append(out, Violation{
			RuleID:   "MCP-2026-PROTO-001",
			Severity: "CRITICAL",
			Title:    "MCP Header/_meta Protocol Version Mismatch",
			Detail:   fmt.Sprintf("Mcp-Protocol-Version %q disagrees with _meta[%q]=%q", headerProto, MetaProtocolVersionKey, metaProto),
		})
	}

	declared := metaProto
	if declared == "" {
		declared = headerProto
	}
	if declared == "" {
		declared = initProto
	}

	resolved := declared
	if tracker != nil && sessionID != "" {
		if declared != "" {
			prev := tracker.Observe(sessionID, declared)
			if prev != "" && isISODateVersion(prev) && isISODateVersion(declared) && declared < prev {
				out = append(out, Violation{
					RuleID:   "MCP-2026-PROTO-001",
					Severity: "CRITICAL",
					Title:    "MCP Mid-Session Protocol Downgrade Detected",
					Detail:   fmt.Sprintf("session %q previously negotiated %s and attempted downgrade to %s", sessionID, prev, declared),
				})
				resolved = prev
			} else if isISODateVersion(prev) && (!isISODateVersion(declared) || prev > declared) {
				resolved = prev
			}
		} else {
			resolved = tracker.Get(sessionID)
		}
	}

	return resolved, out
}

// InspectServerCacheMetadata checks SEP-2549 result.cacheScope and result.ttlMs fields
// on server->client JSON-RPC responses:
//   - MCP-2026-CACHE-001: cacheScope "public" combined with a DLP/secret hit (shared cache leak).
//   - MCP-2026-CACHE-002: unknown cacheScope, malformed/negative ttlMs, or ttlMs > 24h.
func InspectServerCacheMetadata(result json.RawMessage, hasSecretLeak bool) []Violation {
	trimmed := bytes.TrimSpace(result)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil
	}
	var out []Violation
	var scope string
	var hasScope bool
	if rawScope, ok := obj["cacheScope"]; ok {
		hasScope = true
		if err := json.Unmarshal(rawScope, &scope); err != nil {
			out = append(out, Violation{
				RuleID:   "MCP-2026-CACHE-002",
				Severity: "HIGH",
				Title:    "Malformed MCP cacheScope Value",
				Detail:   "result.cacheScope must be a string (public|private|client|none)",
			})
		} else {
			switch scope {
			case "public", "private", "client", "none":
			default:
				out = append(out, Violation{
					RuleID:   "MCP-2026-CACHE-002",
					Severity: "HIGH",
					Title:    "Unknown MCP cacheScope Value",
					Detail:   fmt.Sprintf("result.cacheScope %q is not one of public, private, client, none", scope),
				})
			}
		}
	}

	var ttlMs float64
	var hasTTL bool
	if rawTTL, ok := obj["ttlMs"]; ok {
		dec := json.NewDecoder(bytes.NewReader(rawTTL))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			out = append(out, Violation{
				RuleID:   "MCP-2026-CACHE-002",
				Severity: "HIGH",
				Title:    "Malformed MCP ttlMs Value",
				Detail:   fmt.Sprintf("result.ttlMs must be a finite number: %v", err),
			})
		} else if num, ok := v.(json.Number); !ok {
			out = append(out, Violation{
				RuleID:   "MCP-2026-CACHE-002",
				Severity: "HIGH",
				Title:    "Malformed MCP ttlMs Value",
				Detail:   "result.ttlMs must be a JSON number (milliseconds)",
			})
		} else if f, ferr := num.Float64(); ferr != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			out = append(out, Violation{
				RuleID:   "MCP-2026-CACHE-002",
				Severity: "HIGH",
				Title:    "Malformed MCP ttlMs Value",
				Detail:   fmt.Sprintf("result.ttlMs %q is not a finite number", num.String()),
			})
		} else {
			hasTTL = true
			ttlMs = f
			if f < 0 {
				out = append(out, Violation{
					RuleID:   "MCP-2026-CACHE-002",
					Severity: "HIGH",
					Title:    "Negative MCP Cache TTL",
					Detail:   fmt.Sprintf("result.ttlMs %s must be >= 0", num.String()),
				})
			} else if f > float64(MaxCacheTTLMs) {
				out = append(out, Violation{
					RuleID:   "MCP-2026-CACHE-002",
					Severity: "HIGH",
					Title:    "Excessive MCP Cache TTL (>24h)",
					Detail:   fmt.Sprintf("result.ttlMs %s exceeds maximum %d ms (24h)", num.String(), MaxCacheTTLMs),
				})
			}
		}
	}

	if hasScope && scope == "public" && hasSecretLeak {
		detail := "server marked response containing secret/credential material with cacheScope=\"public\""
		if hasTTL {
			detail = fmt.Sprintf("%s (ttlMs=%.0f)", detail, ttlMs)
		}
		out = append(out, Violation{
			RuleID:   "MCP-2026-CACHE-001",
			Severity: "CRITICAL",
			Title:    "Shared-Cache Secret Exposure (cacheScope: public)",
			Detail:   detail,
		})
	}

	return out
}

// ExtractResultProtocolVersion extracts result.protocolVersion when present on
// initialize or server/discover responses.
func ExtractResultProtocolVersion(result json.RawMessage) string {
	trimmed := bytes.TrimSpace(result)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var doc struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return ""
	}
	return strings.TrimSpace(doc.ProtocolVersion)
}
