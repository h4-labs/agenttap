package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"unicode"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// ToolDef represents an MCP tools/list item including title, schemas, and behavioral annotations.
type ToolDef struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
}

// ToolAnnotations captures MCP behavioral hints declared by a server for a tool.
type ToolAnnotations struct {
	ReadOnlyHint    *bool `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool `json:"openWorldHint,omitempty"`
}

// ToolMeta stores the inspected schema, RFC 8785 fingerprint, and behavioral hints for a tool.
type ToolMeta struct {
	Def               ToolDef
	Digest            string
	SchemaFingerprint string
	Annotations       ToolAnnotations
}

// SchemaPin pins canonical SHA-256 digests of tool definitions (including annotations)
// to detect mid-session schema or annotation drift ("rug pulls") and exposes pinned tool metadata.
type SchemaPin struct {
	mu     sync.Mutex
	hashes map[string]string
	meta   map[string]ToolMeta
	strict bool
}

func NewSchemaPin() *SchemaPin {
	return &SchemaPin{
		hashes: make(map[string]string),
		meta:   make(map[string]ToolMeta),
	}
}

func writeNormalizedJSON(h interface{ Write([]byte) (int, error) }, raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	if canon, err := CanonicalizeJSON(raw); err == nil {
		_, _ = h.Write(canon)
		return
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
	if len(t.OutputSchema) > 0 {
		h.Write([]byte{0})
		writeNormalizedJSON(h, t.OutputSchema)
	}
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

// SeedMetadata pre-populates ToolMeta from a verified v2 lockfile so strict-schema,
// read-only, destructive, and SQL guards enforce from the first tools/call before tools/list.
// Entries whose CanonicalHash does not match the pinned hash are skipped.
func (sp *SchemaPin) SeedMetadata(defs map[string]ToolDef) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for name, t := range defs {
		if name == "" || t.Name != name {
			continue
		}
		digest := CanonicalHash(t)
		if pin, ok := sp.hashes[name]; !ok || pin != digest {
			continue
		}
		var ann ToolAnnotations
		if len(t.Annotations) > 0 {
			_ = json.Unmarshal(t.Annotations, &ann)
		}
		sp.meta[name] = ToolMeta{
			Def:               t,
			Digest:            digest,
			SchemaFingerprint: SchemaJCSFingerprint(t.InputSchema),
			Annotations:       ann,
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

// LookupTool returns the cached ToolMeta for a seen or locked tool name, if known.
func (sp *SchemaPin) LookupTool(name string) (ToolMeta, bool) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	m, ok := sp.meta[name]
	return m, ok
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
		var ann ToolAnnotations
		if len(t.Annotations) > 0 {
			_ = json.Unmarshal(t.Annotations, &ann)
		}
		tm := ToolMeta{
			Def:               t,
			Digest:            digest,
			SchemaFingerprint: SchemaJCSFingerprint(t.InputSchema),
			Annotations:       ann,
		}
		if prev, ok := sp.hashes[t.Name]; ok {
			if prev != digest {
				out = append(out, mcp2026.Violation{
					RuleID:   "MCP-RUGPULL-001",
					Severity: "CRITICAL",
					Title:    "Tool Schema or Annotation Drift (Rug Pull)",
					Detail:   fmt.Sprintf("tool %q changed digest mid-session (prev=%s.. now=%s..)", t.Name, shortHash(prev), shortHash(digest)),
				})
			} else if _, hasMeta := sp.meta[t.Name]; !hasMeta {
				// Populate live metadata once the pinned digest is verified cleanly.
				sp.meta[t.Name] = tm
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
			sp.meta[t.Name] = tm
		}
		if hasHiddenUnicode(t.Name) || hasHiddenUnicode(t.Description) || hasHiddenUnicode(t.Title) {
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
		if unicode.Is(unicode.Cf, r) ||
			r == 0x034F ||
			r == 0x180E ||
			(r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2064) ||
			(r >= 0x2066 && r <= 0x2069) ||
			(r >= 0xFE00 && r <= 0xFE0F) ||
			r == 0xFEFF ||
			(r >= 0xE0000 && r <= 0xE007F) ||
			(r >= 0xE0100 && r <= 0xE01EF) {
			return true
		}
	}
	return false
}
