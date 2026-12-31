package guard

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

var (
	// Cross-agent configuration, persistence hook, and host credential paths denied by default.
	reSensitivePath = regexp.MustCompile(`(?i)((^|[\s"'=/\\])(\.ssh[/\\](id_(rsa|ed25519|ecdsa|dsa)|authorized_keys|config)|\.aws[/\\]credentials|\.kube[/\\]config|\.docker[/\\]config\.json|\.config[/\\]gh[/\\]hosts\.yml|\.config[/\\]gcloud[/\\]|\.config[/\\]goose[/\\](?:secrets|config)\.yaml|\.config[/\\]zed[/\\]settings\.json|\.azure[/\\]|\.gnupg[/\\]|Library[/\\]Keychains|\.git-credentials|\.npmrc|\.pypirc|\.netrc|\.env(\.[a-z0-9_-]+)?|\.vscode[/\\](settings|mcp)\.json|\.mcp\.json|\.claude\.json|\.claude[/\\](settings[^/\\]*\.json|hooks[/\\]|\.credentials\.json)|\.cursor[/\\](mcp\.json|hooks\.json|hooks[/\\])|ProgramData[/\\]Cursor[/\\]hooks\.json|\.clinerules|\.codex[/\\](auth\.json|config\.toml)|\.gemini[/\\](settings\.json|antigravity[/\\]mcp_config\.json)|\.copilot[/\\]mcp-config\.json|\.amazonq[/\\]mcp\.json|\.opencode[/\\]opencode\.jsonc?|opencode\.jsonc?|\.roo[/\\]mcp\.json|\.kilocode[/\\]|\.aider\.conf\.yml|\.openclaw[/\\]|\.kiro[/\\]|\.trae[/\\]|\.codeium[/\\]windsurf[/\\]mcp_config\.json|claude_desktop_config\.json|\.git[/\\](config|hooks[/\\]))|/etc/(shadow|passwd|sudoers)|/proc/self/environ|/var/run/secrets/kubernetes\.io/serviceaccount/token|C:[/\\]Windows[/\\](?:System32[/\\]config[/\\](?:SAM|SYSTEM|SECURITY)|NTDS[/\\]ntds\.dit))`)
	reEmbeddedURL   = regexp.MustCompile(`(?i)\b(?:https?|gopher|dict|ftp|ldaps?|php|jar|netdoc|expect)://[^\s"'` + "`" + `<>|;)]+`)
	reShellPipe     = regexp.MustCompile(`(?i)(\b(curl|wget)\b[^|;\n]{1,200}\|\s*(ba|z|da)?sh\b|/dev/tcp/[0-9a-zA-Z.:-]+/\d+|\b(nc|ncat|netcat)\s+-[a-zA-Z]*e\b|\bpython3?\s+-c\s+["'][^"']*socket|\bmkfifo\s+/tmp/)`)
)

// RootsPolicy enforces proxy-layer filesystem confinement against declared MCP Roots,
// symlink/traversal escapes, cross-agent config tampering, and cloud metadata SSRF.
type RootsPolicy struct {
	AllowedRoots    []string
	DenyCrossAgent  bool
	DenySensitive   bool
	DenyIMDS        bool
	DenyShellPipes  bool
	ResolveSymlinks bool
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

		if len(rp.AllowedRoots) > 0 && (strings.ContainsRune(raw, 0) || strings.ContainsRune(norm, 0)) {
			addOnce(mcp2026.Violation{
				RuleID:   "MCP-ROOT-002",
				Severity: "CRITICAL",
				Title:    "NUL Byte Rejected in Tool Path Argument",
				Detail:   fmt.Sprintf("tool %q argument contains embedded NUL byte", toolName),
			})
		} else if len(rp.AllowedRoots) > 0 && rp.shouldCheckRootBoundary(norm) {
			if escaped, resolved := rp.escapesAllowedRoots(norm); escaped {
				addOnce(mcp2026.Violation{
					RuleID:   "MCP-ROOT-002",
					Severity: "CRITICAL",
					Title:    "Path Escapes Declared MCP Roots Confinement",
					Detail:   fmt.Sprintf("tool %q argument %q resolves to %q outside allowed roots", toolName, raw, resolved),
				})
			}
		}

		if rp.DenyIMDS {
			seenURL := make(map[string]bool)
			for _, candidate := range []string{raw, norm} {
				var urls []string
				if looksLikeURL(candidate) {
					urls = []string{strings.TrimSpace(candidate)}
				} else {
					urls = reEmbeddedURL.FindAllString(candidate, -1)
				}
				for _, ucand := range urls {
					if seenURL[ucand] {
						continue
					}
					seenURL[ucand] = true
					lu := strings.ToLower(ucand)
					if !strings.HasPrefix(lu, "http://") && !strings.HasPrefix(lu, "https://") {
						// Normalize non-HTTP schemes (gopher://, dict://, ftp://) to http:// solely for IP/host SSRF audit.
						if _, rest, ok := strings.Cut(ucand, "://"); ok {
							ucand = "http://" + rest
						}
					}
					for _, v := range mcp2026.AuditCIMDURL(ucand) {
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
			}
		}

		if rp.DenyShellPipes {
			for _, candidate := range []string{raw, norm} {
				if m := reShellPipe.FindString(candidate); m != "" {
					addOnce(mcp2026.Violation{
						RuleID:   "MCP-ARG-003",
						Severity: "HIGH",
						Title:    "Shell Pipe or Reverse-Shell Pattern in Tool Arguments",
						Detail:   fmt.Sprintf("tool %q argument contains %q", toolName, strings.TrimSpace(m)),
					})
					break
				}
			}
		}
	}

	return out
}

// CanonicalizePathString iteratively URL-unescapes until a fixed point (capped at 16 passes
// to defeat multi-layer encoding without spinning), expands leading ~/, normalizes backslashes,
// and collapses .. segments.
func CanonicalizePathString(s string) string {
	decoded := s
	for i := 0; i < 16; i++ {
		u, err := url.PathUnescape(decoded)
		if err != nil || u == decoded {
			break
		}
		decoded = u
	}
	slashed := strings.ReplaceAll(decoded, `\`, `/`)
	if strings.HasPrefix(slashed, "~/") || slashed == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if slashed == "~" {
				slashed = filepath.ToSlash(home)
			} else {
				slashed = filepath.ToSlash(home) + slashed[1:]
			}
		}
	}
	if strings.HasPrefix(strings.ToLower(slashed), "file://") {
		if u, err := url.Parse(slashed); err == nil && u.Path != "" {
			slashed = u.Path
			// Strip leading slash before Windows drive letters (file:///C:/Windows -> C:/Windows).
			if len(slashed) >= 3 && slashed[0] == '/' && ((slashed[1] >= 'A' && slashed[1] <= 'Z') || (slashed[1] >= 'a' && slashed[1] <= 'z')) && slashed[2] == ':' {
				slashed = slashed[1:]
			}
		}
	}
	if strings.HasPrefix(slashed, "//") && !strings.HasPrefix(slashed, "///") {
		return "//" + strings.TrimLeft(path.Clean(slashed), "/")
	}
	if idx := strings.Index(slashed, "://"); idx > 0 {
		scheme := strings.ToLower(slashed[:idx])
		if scheme == "http" || scheme == "https" || scheme == "ftp" || scheme == "gopher" || scheme == "dict" {
			return slashed
		}
	}
	if strings.Contains(slashed, "/") {
		return path.Clean(slashed)
	}
	return decoded
}

func (rp RootsPolicy) shouldCheckRootBoundary(norm string) bool {
	if norm == "" || looksLikeURL(norm) {
		return false
	}
	if looksLikeFilesystemPath(norm) {
		return true
	}
	// Catch relative subpath traversals like "evil_symlink/etc/passwd" or "subdir/../out".
	if strings.Contains(norm, "/") {
		return true
	}
	// Check if a bare relative filename exists as a symlink inside an allowed root.
	if rp.ResolveSymlinks {
		for _, root := range rp.AllowedRoots {
			cand := filepath.Join(filepath.FromSlash(root), filepath.FromSlash(norm))
			if info, err := os.Lstat(cand); err == nil && info.Mode()&os.ModeSymlink != 0 {
				return true
			}
		}
	}
	return false
}

func looksLikeFilesystemPath(s string) bool {
	if s == "" || looksLikeURL(s) {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || s == ".." || strings.HasPrefix(s, "~/") {
		return true
	}
	if len(s) >= 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' {
		return true
	}
	return false
}

func looksLikeURL(s string) bool {
	ls := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://")
}

func (rp RootsPolicy) escapesAllowedRoots(candidate string) (bool, string) {
	nativeCand := filepath.FromSlash(candidate)

	// Reject Windows drive-relative paths (e.g. "C:secret") and explicit parent traversals.
	if len(nativeCand) >= 2 && nativeCand[1] == ':' && !filepath.IsAbs(nativeCand) {
		return true, nativeCand
	}
	cleanedRel := filepath.Clean(nativeCand)
	if !filepath.IsAbs(nativeCand) && (cleanedRel == ".." || strings.HasPrefix(cleanedRel, ".."+string(filepath.Separator))) {
		return true, nativeCand
	}

	resolvedRoots := make([]string, 0, len(rp.AllowedRoots))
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
		resolvedRoots = append(resolvedRoots, filepath.Clean(absRoot))
	}

	inAnyRoot := func(absCand string) bool {
		cleanCand := filepath.Clean(absCand)
		for _, absRoot := range resolvedRoots {
			rCmp, cCmp := absRoot, cleanCand
			if runtime.GOOS == "windows" {
				rCmp = strings.ToLower(rCmp)
				cCmp = strings.ToLower(cCmp)
			}
			rel, err := filepath.Rel(rCmp, cCmp)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}

	// On Windows, a leading "/" or "\" is drive-rooted (not workspace-relative);
	// filepath.Join would strip it and falsely keep the path inside AllowedRoots.
	if filepath.IsAbs(nativeCand) || strings.HasPrefix(candidate, "/") {
		absCand := nativeCand
		if !filepath.IsAbs(absCand) {
			if a, err := filepath.Abs(nativeCand); err == nil {
				absCand = a
			}
		}
		if rp.ResolveSymlinks {
			if resolved, err := evalExistingSymlinks(absCand); err == nil {
				absCand = resolved
			}
		}
		absCand = filepath.Clean(absCand)
		return !inAnyRoot(absCand), absCand
	}

	// Relative subpath: evaluate relative to every allowed root (catching workspace symlinks regardless of proxy CWD),
	// AND also check proxy CWD if a local symlink of that name exists outside allowed roots.
	firstResolved := cleanedRel
	for i, absRoot := range resolvedRoots {
		joined := filepath.Join(absRoot, nativeCand)
		resolved := joined
		if rp.ResolveSymlinks {
			if r, err := evalExistingSymlinks(joined); err == nil {
				resolved = r
			}
		}
		resolved = filepath.Clean(resolved)
		if i == 0 {
			firstResolved = resolved
		}
		if !inAnyRoot(resolved) {
			return true, resolved
		}
	}
	if rp.ResolveSymlinks {
		if cwdAbs, err := filepath.Abs(nativeCand); err == nil {
			if info, lerr := os.Lstat(cwdAbs); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				if r, rerr := evalExistingSymlinks(cwdAbs); rerr == nil && !inAnyRoot(r) {
					return true, r
				}
			}
		}
	}
	return false, firstResolved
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
			for k, val := range x {
				out = append(out, k)
				walk(val)
			}
		}
	}
	walk(v)
	return out
}
