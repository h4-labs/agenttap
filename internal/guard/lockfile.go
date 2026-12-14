package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// SchemaLockfile stores deterministic SHA-256 digests of MCP tool definitions
// (name, title, description, inputSchema, annotations) for CI verification and runtime enforcement.
type SchemaLockfile struct {
	Version         int               `json:"version"`
	ProtocolVersion string            `json:"protocolVersion,omitempty"`
	Server          string            `json:"server,omitempty"`
	GeneratedAt     string            `json:"generatedAt,omitempty"`
	Tools           map[string]string `json:"tools"`
}

// NewSchemaLockfile builds a lockfile from discovered MCP tool definitions.
func NewSchemaLockfile(server, protocolVersion string, tools []ToolDef) *SchemaLockfile {
	pins := make(map[string]string, len(tools))
	for _, t := range tools {
		if t.Name != "" {
			pins[t.Name] = CanonicalHash(t)
		}
	}
	return &SchemaLockfile{
		Version:         1,
		ProtocolVersion: protocolVersion,
		Server:          server,
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		Tools:           pins,
	}
}

// LoadLockfile reads and validates a JSON schema lockfile from disk.
func LoadLockfile(path string) (*SchemaLockfile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lf SchemaLockfile
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %q: %w", path, err)
	}
	if lf.Version != 1 {
		return nil, fmt.Errorf("unsupported lockfile version %d (expected 1)", lf.Version)
	}
	if lf.Tools == nil {
		lf.Tools = make(map[string]string)
	}
	return &lf, nil
}

// SaveLockfile writes the lockfile as formatted JSON.
func SaveLockfile(path string, lf *SchemaLockfile) error {
	b, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0644)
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
