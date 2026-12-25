package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// SchemaLockfile stores deterministic SHA-256 digests of MCP tool definitions
// (name, title, description, inputSchema, annotations) for CI verification and runtime enforcement.
// Version 2 also embeds optional Metadata so strict schema/annotation guards work on packet #1
// even before a client issues tools/list (eliminating cold-start fail-open).
type SchemaLockfile struct {
	Version         int                `json:"version"`
	ProtocolVersion string             `json:"protocolVersion,omitempty"`
	Server          string             `json:"server,omitempty"`
	GeneratedAt     string             `json:"generatedAt,omitempty"`
	Tools           map[string]string  `json:"tools"`
	Metadata        map[string]ToolDef `json:"metadata,omitempty"`
}

// NewSchemaLockfile builds a v2 lockfile from discovered MCP tool definitions,
// retaining full metadata alongside SHA-256 digests for cold-start enforcement.
func NewSchemaLockfile(server, protocolVersion string, tools []ToolDef) *SchemaLockfile {
	pins := make(map[string]string, len(tools))
	meta := make(map[string]ToolDef, len(tools))
	for _, t := range tools {
		if t.Name != "" {
			pins[t.Name] = CanonicalHash(t)
			meta[t.Name] = t
		}
	}
	return &SchemaLockfile{
		Version:         2,
		ProtocolVersion: protocolVersion,
		Server:          server,
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		Tools:           pins,
		Metadata:        meta,
	}
}

// LoadLockfile reads and validates a v1 or v2 JSON schema lockfile from disk.
func LoadLockfile(path string) (*SchemaLockfile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lf SchemaLockfile
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %q: %w", path, err)
	}
	if lf.Version != 1 && lf.Version != 2 {
		return nil, fmt.Errorf("unsupported lockfile version %d (expected 1 or 2)", lf.Version)
	}
	if lf.Tools == nil {
		lf.Tools = make(map[string]string)
	}
	// Reject any v2 metadata entry whose key disagrees with Name or whose digest mismatches its pin.
	for name, td := range lf.Metadata {
		if td.Name != name {
			return nil, fmt.Errorf("lockfile metadata key %q does not match tool name %q", name, td.Name)
		}
		if pin, ok := lf.Tools[name]; !ok || CanonicalHash(td) != pin {
			return nil, fmt.Errorf("lockfile metadata digest mismatch for tool %q", name)
		}
	}
	return &lf, nil
}

// SaveLockfile writes the lockfile atomically as formatted JSON.
func SaveLockfile(path string, lf *SchemaLockfile) error {
	b, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".agenttap-lock-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// VerifyTools compares live tool definitions against a trusted lockfile pin map.
// It reports schema drift (MCP-RUGPULL-001), unpinned new tools (MCP-LOCKFILE-002),
// removed tools (MCP-LOCKFILE-003), and hidden/bidi Unicode smuggling (MCP-UNICODE-001).
func VerifyTools(expected map[string]string, actual []ToolDef) []mcp2026.Violation {
	var out []mcp2026.Violation
	seen := make(map[string]bool, len(actual))

	for _, t := range actual {
		seen[t.Name] = true
		digest := CanonicalHash(t)
		if prev, ok := expected[t.Name]; ok {
			if prev != digest {
				out = append(out, mcp2026.Violation{
					RuleID:   "MCP-RUGPULL-001",
					Severity: "CRITICAL",
					Title:    "Tool Schema or Annotation Drift (Rug Pull)",
					Detail:   fmt.Sprintf("tool %q digest mismatch (locked=%s.. live=%s..)", t.Name, shortHash(prev), shortHash(digest)),
				})
			}
		} else {
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-LOCKFILE-002",
				Severity: "HIGH",
				Title:    "Unpinned Tool Exposed by MCP Server",
				Detail:   fmt.Sprintf("tool %q is not present in schema lockfile (digest=%s..)", t.Name, shortHash(digest)),
			})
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

	var missing []string
	for name := range expected {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	for _, name := range missing {
		out = append(out, mcp2026.Violation{
			RuleID:   "MCP-LOCKFILE-003",
			Severity: "MEDIUM",
			Title:    "Pinned Tool Missing from Server",
			Detail:   fmt.Sprintf("locked tool %q was not returned by tools/list", name),
		})
	}
	return out
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
