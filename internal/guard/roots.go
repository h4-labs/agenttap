package guard

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

var (
	// Cross-agent configuration, persistence hook, and host credential paths denied by default.
	reSensitivePath = regexp.MustCompile(`(?i)((^|[\s"'=/\\])(\.ssh[/\\](id_(rsa|ed25519|ecdsa|dsa)|authorized_keys|config)|\.aws[/\\]credentials|\.kube[/\\]config|\.git-credentials|\.npmrc|\.pypirc|\.netrc|\.env(\.[a-z0-9_-]+)?|\.vscode[/\\](settings|mcp)\.json|\.mcp\.json|\.claude\.json|\.claude[/\\](settings[^/\\]*\.json|hooks[/\\]|\.credentials\.json)|\.cursor[/\\](mcp\.json|hooks\.json|hooks[/\\])|ProgramData[/\\]Cursor[/\\]hooks\.json|\.clinerules|\.codex[/\\]auth\.json|\.codeium[/\\]windsurf[/\\]mcp_config\.json|claude_desktop_config\.json|\.git[/\\](config|hooks[/\\]))|/etc/(shadow|passwd|sudoers)|/proc/self/environ|C:[/\\]Windows[/\\]System32[/\\]config[/\\]SAM)`)
	reShellPipe     = regexp.MustCompile(`(?i)(\b(curl|wget)\b[^|;\n]{1,200}\|\s*(ba|z|da)?sh\b|/dev/tcp/[0-9a-zA-Z.:-]+/\d+|\b(nc|ncat|netcat)\s+-[a-zA-Z]*e\b|\bpython3?\s+-c\s+["'][^"']*socket|\bmkfifo\s+/tmp/)`)
)

// RootsPolicy enforces proxy-layer filesystem confinement against declared MCP Roots,
// symlink/traversal escapes, cross-agent config tampering, and cloud metadata SSRF.
type RootsPolicy struct {
	AllowedRoots     []string
	DenyCrossAgent   bool
	DenySensitive    bool
	DenyIMDS         bool
	DenyShellPipes   bool
	ResolveSymlinks  bool
}

// DefaultRootsPolicy returns a strict default-deny policy for credentials, cross-agent configs,
// and SSRF metadata targets.
func DefaultRootsPolicy(allowedRoots ...string) RootsPolicy {
	return RootsPolicy{
		AllowedRoots:    allowedRoots,
		DenyCrossAgent:  true,
		DenySensitive:   true,
		DenyIMDS:        true,
		DenyShellPipes:  true,
		ResolveSymlinks: true,
	}
}

// InspectToolArgs evaluates decoded MCP tools/call arguments against Roots confinement,
// cross-agent configuration tampering, normalized SSRF/IMDS targets, and shell pipe patterns.
func (rp RootsPolicy) InspectToolArgs(toolName string, paramsRaw json.RawMessage) []mcp2026.Violation {
	if len(paramsRaw) == 0 {
		return nil
	}
	var payload struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(paramsRaw, &payload); err != nil {
		return nil
	}
	if toolName == "" {
		toolName = payload.Name
	}
	if len(payload.Arguments) == 0 {
		return nil
	}

	strs := ExtractJSONStrings(payload.Arguments)
	if len(strs) == 0 {
		strs = []string{string(payload.Arguments)}
	}

	var out []mcp2026.Violation
	seenRule := make(map[string]bool)
	addOnce := func(v mcp2026.Violation) {
		key := v.RuleID + "|" + v.Detail
		if !seenRule[key] {
			seenRule[key] = true
			out = append(out, v)
		}
	}

	for _, raw := range strs {
		norm := CanonicalizePathString(raw)

		if rp.DenySensitive || rp.DenyCrossAgent {
			for _, candidate := range []string{raw, norm} {
				if m := reSensitivePath.FindString(candidate); m != "" {
					addOnce(mcp2026.Violation{
						RuleID:   "MCP-ROOT-001",
						Severity: "CRITICAL",
						Title:    "Sensitive Credential or Cross-Agent Config Path Access",
						Detail:   fmt.Sprintf("tool %q argument references protected path %q", toolName, strings.TrimSpace(m)),
					})
					break
				}
			}
		}

		if len(rp.AllowedRoots) > 0 && looksLikeFilesystemPath(norm) {
			if escaped, resolved := rp.escapesAllowedRoots(norm); escaped {
				addOnce(mcp2026.Violation{
					RuleID:   "MCP-ROOT-002",
					Severity: "CRITICAL",
					Title:    "Path Escapes Declared MCP Roots Confinement",
					Detail:   fmt.Sprintf("tool %q argument %q resolves to %q outside allowed roots", toolName, raw, resolved),
				})
			}
		}

		if rp.DenyIMDS && looksLikeURL(raw) {
			for _, v := range mcp2026.AuditCIMDURL(raw) {
				if v.RuleID == "MCP-CIMD-005" || v.RuleID == "MCP-CIMD-006" {
					addOnce(mcp2026.Violation{
						RuleID:   "MCP-SSRF-001",
						Severity: "CRITICAL",
						Title:    "Non-Public or Cloud Metadata SSRF Target in Tool Arguments",
						Detail:   fmt.Sprintf("tool %q: %s", toolName, v.Detail),
					})
				}
			}
		}

		if rp.DenyShellPipes {
			if m := reShellPipe.FindString(raw); m != "" {
				addOnce(mcp2026.Violation{
					RuleID:   "MCP-ARG-003",
					Severity: "HIGH",
					Title:    "Shell Pipe or Reverse-Shell Pattern in Tool Arguments",
					Detail:   fmt.Sprintf("tool %q argument contains %q", toolName, strings.TrimSpace(m)),
				})
			}
		}
	}

	return out
}

// CanonicalizePathString URL-unescapes, normalizes backslashes, and collapses .. segments.
func CanonicalizePathString(s string) string {
	decoded := s
	if u, err := url.PathUnescape(s); err == nil && u != "" {
		decoded = u
	}
	slashed := strings.ReplaceAll(decoded, `\`, `/`)
	if strings.HasPrefix(strings.ToLower(slashed), "file://") {
		if u, err := url.Parse(slashed); err == nil && u.Path != "" {
			slashed = u.Path
		}
	}
	if strings.Contains(slashed, "/") {
		return path.Clean(slashed)
	}
	return decoded
}

func looksLikeFilesystemPath(s string) bool {
	if s == "" || looksLikeURL(s) {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") {
		return true
	}
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && s[2] == '/' {
		return true
	}
	return false
}

func looksLikeURL(s string) bool {
	ls := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://")
}

func (rp RootsPolicy) escapesAllowedRoots(candidate string) (bool, string) {
	absCand := candidate
	if a, err := filepath.Abs(filepath.FromSlash(candidate)); err == nil {
		absCand = a
	}
	if rp.ResolveSymlinks {
		if resolved, err := evalExistingSymlinks(absCand); err == nil {
			absCand = resolved
		}
	}
	absCand = filepath.Clean(absCand)

	for _, root := range rp.AllowedRoots {
		absRoot := root
		if a, err := filepath.Abs(filepath.FromSlash(root)); err == nil {
			absRoot = a
		}
		if rp.ResolveSymlinks {
			if resolved, err := evalExistingSymlinks(absRoot); err == nil {
				absRoot = resolved
			}
		}
		absRoot = filepath.Clean(absRoot)
		rel, err := filepath.Rel(absRoot, absCand)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false, absCand
		}
	}
	return true, absCand
}

// evalExistingSymlinks resolves symlinks even when the leaf path does not yet exist
// by walking up to the deepest existing ancestor directory.
func evalExistingSymlinks(p string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved, nil
	}
	var suffix []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p, os.ErrNotExist
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, suffix...)
			return filepath.Join(parts...), nil
		}
	}
}

// ExtractJSONStrings walks an arbitrary JSON value and returns all decoded string leaves,
// ensuring \uXXXX escapes cannot bypass inspection.
func ExtractJSONStrings(raw json.RawMessage) []string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(n any) {
		switch x := n.(type) {
		case string:
			out = append(out, x)
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			for _, val := range x {
				walk(val)
			}
		}
	}
	walk(v)
	return out
}
