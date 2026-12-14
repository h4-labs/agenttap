package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// ToolDef represents an MCP tools/list item including title and behavioral annotations.
type ToolDef struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// SchemaPin pins canonical SHA-256 digests of tool definitions (including annotations)
// to detect mid-session schema or annotation drift ("rug pulls").
type SchemaPin struct {
	mu     sync.Mutex
	hashes map[string]string
	strict bool
}

func NewSchemaPin() *SchemaPin {
	return &SchemaPin{hashes: make(map[string]string)}
}

func writeNormalizedJSON(h interface{ Write([]byte) (int, error) }, raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var norm any
	if json.Unmarshal(raw, &norm) == nil {
		if b, err := json.Marshal(norm); err == nil {
			_, _ = h.Write(b)
			return
		}
	}
	_, _ = h.Write(raw)
}

// CanonicalHash computes a deterministic SHA-256 digest of name, title, description,
// normalized inputSchema, and normalized annotations (readOnlyHint, destructiveHint, openWorldHint).
func CanonicalHash(t ToolDef) string {
	h := sha256.New()
	h.Write([]byte(t.Name))
	h.Write([]byte{0})
	h.Write([]byte(t.Title))
	h.Write([]byte{0})
	h.Write([]byte(t.Description))
	h.Write([]byte{0})
	writeNormalizedJSON(h, t.InputSchema)
	h.Write([]byte{0})
	writeNormalizedJSON(h, t.Annotations)
	return hex.EncodeToString(h.Sum(nil))
}

// Seed pre-loads trusted digests from a lockfile.
func (sp *SchemaPin) Seed(pins map[string]string) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for k, v := range pins {
		if k != "" && v != "" {
			sp.hashes[k] = v
		}
	}
}

// SeedStrict pre-loads trusted digests from a lockfile and rejects any unpinned tool
// introduced at runtime (MCP-LOCKFILE-002).
func (sp *SchemaPin) SeedStrict(pins map[string]string) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	sp.strict = true
	for k, v := range pins {
		if k != "" && v != "" {
			sp.hashes[k] = v
		}
	}
}

// Snapshot returns a copy of all pinned SHA-256 digests.
func (sp *SchemaPin) Snapshot() map[string]string {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	cp := make(map[string]string, len(sp.hashes))
	for k, v := range sp.hashes {
		cp[k] = v
	}
	return cp
}

// InspectToolsList pins first-seen tool definitions and reports MCP-RUGPULL-001 on any drift,
// plus MCP-UNICODE-001 on hidden/bidi Unicode smuggling in tool metadata.
func (sp *SchemaPin) InspectToolsList(resultRaw json.RawMessage) ([]mcp2026.Violation, int) {
	var parsed struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(resultRaw, &parsed); err != nil || len(parsed.Tools) == 0 {
		return nil, 0
	}

	sp.mu.Lock()
	defer sp.mu.Unlock()

	var out []mcp2026.Violation
	for _, t := range parsed.Tools {
		digest := CanonicalHash(t)
		if prev, ok := sp.hashes[t.Name]; ok {
			if prev != digest {
				out = append(out, mcp2026.Violation{
					RuleID:   "MCP-RUGPULL-001",
					Severity: "CRITICAL",
					Title:    "Tool Schema or Annotation Drift (Rug Pull)",
					Detail:   fmt.Sprintf("tool %q changed digest mid-session (prev=%s.. now=%s..)", t.Name, shortHash(prev), shortHash(digest)),
				})
			}
		} else if sp.strict {
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-LOCKFILE-002",
				Severity: "HIGH",
				Title:    "Unpinned Tool Exposed by MCP Server",
				Detail:   fmt.Sprintf("tool %q is not present in schema lockfile (digest=%s..)", t.Name, shortHash(digest)),
			})
		} else {
			sp.hashes[t.Name] = digest
		}
		if hasHiddenUnicode(t.Description) || hasHiddenUnicode(t.Title) {
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-UNICODE-001",
				Severity: "CRITICAL",
				Title:    "Hidden or Bidi Control Unicode in Tool Metadata",
				Detail:   fmt.Sprintf("tool %q contains invisible/bidi Unicode characters", t.Name),
			})
		}
	}
	return out, len(parsed.Tools)
}

func hasHiddenUnicode(s string) bool {
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) ||
			(r >= 0xE0000 && r <= 0xE007F) {
			return true
		}
	}
	return false
}
