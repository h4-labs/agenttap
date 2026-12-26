package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/agenttap/internal/conformance"
	"github.com/h4-labs/agenttap/internal/guard"
)

// Options configures 4-scope AI agent and MCP fleet discovery.
type Options struct {
	WorkspacePath string
	IncludeHome   bool
	HomeDir       string // optional override for deterministic tests
}

// Finding represents a single deterministic local configuration, supply-chain, shadowing, or AST10 risk.
type Finding struct {
	RuleID      string `json:"ruleId"`
	CWE         string `json:"cwe,omitempty"`
	Severity    string `json:"severity"`
	Scope       string `json:"scope"`  // System | User | Project | Extension
	Client      string `json:"client"` // Claude Code, Cursor, VS Code, Codex, Windsurf, Gemini CLI, OpenClaw, Skill
	Server      string `json:"server,omitempty"`
	File        string `json:"file"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// DiscoveredServer captures a configured MCP server entry found on disk.
type DiscoveredServer struct {
	Scope     string `json:"scope"`
	Client    string `json:"client"`
	Name      string `json:"name"`
	Transport string `json:"transport"` // stdio | http | wrapped
	Command   string `json:"command,omitempty"`
	URL       string `json:"url,omitempty"`
	File      string `json:"file"`
}

// Report aggregates all discovered MCP configs, skills, and findings across the workstation/repo.
type Report struct {
	GeneratedAt    string             `json:"generatedAt"`
	Workspace      string             `json:"workspace"`
	ConfigsScanned int                `json:"configsScanned"`
	SkillsScanned  int                `json:"skillsScanned"`
	Servers        []DiscoveredServer `json:"servers"`
	Findings       []Finding          `json:"findings"`
	CriticalCount  int                `json:"criticalCount"`
	HighCount      int                `json:"highCount"`
	MediumCount    int                `json:"mediumCount"`
	LowCount       int                `json:"lowCount"`
}

func (r *Report) addFinding(f Finding) {
	r.Findings = append(r.Findings, f)
	switch strings.ToUpper(f.Severity) {
	case "CRITICAL":
		r.CriticalCount++
	case "HIGH":
		r.HighCount++
	case "MEDIUM":
		r.MediumCount++
	default:
		r.LowCount++
	}
}

type configCandidate struct {
	scope  string
	client string
	path   string
	kind   string // json_mcp | codex_toml | hooks_json
}

var (
	reShellMeta     = regexp.MustCompile(`[;&|` + "`" + `><]|\$\(`)
	reNPXFloating   = regexp.MustCompile(`^(@?[a-zA-Z0-9_.\-/]+)$`)
	reGitMutableURL = regexp.MustCompile(`(?i)^(git\+https?://|https?://github\.com/[^#]+|git://)`)
	reGitCommitSHA  = regexp.MustCompile(`(@|#)[0-9a-fA-F]{7,40}$`)
	reSkillDanger   = regexp.MustCompile(`(?i)(\.ssh/(id_rsa|id_ed25519|authorized_keys)|\.aws/credentials|\.env\b.*(curl|wget|nc|ncat|post|send)|curl\s+[^\n]*\|\s*(ba)?sh|wget\s+[^\n]*\|\s*(ba)?sh|/dev/tcp/|powershell[^\n]*-enc)`)
	reSkillExtFetch = regexp.MustCompile(`(?i)(curl\s+-s?[fsSL]*\s+https?://|wget\s+https?://|fetch\(['"]https?://|invoke-webrequest\s+https?://)`)
)

// Run scans configured MCP clients, AI coding agent settings, hooks, lockfiles, and SKILL.md files offline.
func Run(opts Options) (*Report, error) {
	ws := opts.WorkspacePath
	if ws == "" {
		var err error
		ws, err = os.Getwd()
		if err != nil {
			ws = "."
		}
	}
	if abs, err := filepath.Abs(ws); err == nil {
		ws = abs
	}
	home := opts.HomeDir
	if home == "" && opts.IncludeHome {
		home, _ = os.UserHomeDir()
	}

	rep := &Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Workspace:   ws,
		Servers:     []DiscoveredServer{},
		Findings:    []Finding{},
	}

	var candidates []configCandidate
	// Project scope
	candidates = append(candidates,
		configCandidate{"Project", "Claude Code", filepath.Join(ws, ".mcp.json"), "json_mcp"},
		configCandidate{"Project", "Claude Code", filepath.Join(ws, ".claude", "settings.json"), "hooks_json"},
		configCandidate{"Project", "Claude Code", filepath.Join(ws, ".claude", "settings.local.json"), "hooks_json"},
		configCandidate{"Project", "Cursor", filepath.Join(ws, ".cursor", "mcp.json"), "json_mcp"},
		configCandidate{"Project", "Cursor", filepath.Join(ws, ".cursor", "hooks.json"), "hooks_json"},
		configCandidate{"Project", "VS Code", filepath.Join(ws, ".vscode", "mcp.json"), "json_mcp"},
		configCandidate{"Project", "Codex", filepath.Join(ws, ".codex", "config.toml"), "codex_toml"},
		configCandidate{"Project", "Windsurf", filepath.Join(ws, ".windsurf", "mcp_config.json"), "json_mcp"},
		configCandidate{"Project", "Antigravity", filepath.Join(ws, ".agents", "mcp_config.json"), "json_mcp"},
		configCandidate{"Project", "Gemini CLI", filepath.Join(ws, ".gemini", "settings.json"), "json_mcp"},
		configCandidate{"Project", "OpenCode", filepath.Join(ws, "opencode.json"), "json_mcp"},
		configCandidate{"Project", "OpenCode", filepath.Join(ws, ".opencode", "opencode.json"), "json_mcp"},
		configCandidate{"Project", "Kiro", filepath.Join(ws, ".kiro", "settings", "mcp.json"), "json_mcp"},
		configCandidate{"Project", "Trae", filepath.Join(ws, ".trae", "mcp.json"), "json_mcp"},
	)

	if opts.IncludeHome && home != "" {
		candidates = append(candidates,
			configCandidate{"User", "Claude Code", filepath.Join(home, ".claude.json"), "json_mcp"},
			configCandidate{"User", "Claude Code", filepath.Join(home, ".claude", "settings.json"), "hooks_json"},
			configCandidate{"User", "Cursor", filepath.Join(home, ".cursor", "mcp.json"), "json_mcp"},
			configCandidate{"User", "Cursor", filepath.Join(home, ".cursor", "hooks.json"), "hooks_json"},
			configCandidate{"User", "Codex", filepath.Join(home, ".codex", "config.toml"), "codex_toml"},
			configCandidate{"User", "Windsurf", filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), "json_mcp"},
			configCandidate{"User", "Gemini CLI", filepath.Join(home, ".gemini", "settings.json"), "json_mcp"},
			configCandidate{"User", "Antigravity", filepath.Join(home, ".gemini", "config", "mcp_config.json"), "json_mcp"},
			configCandidate{"User", "Antigravity", filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"), "json_mcp"},
			configCandidate{"User", "OpenClaw", filepath.Join(home, ".openclaw", "openclaw.json"), "json_mcp"},
			configCandidate{"User", "OpenCode", filepath.Join(home, ".config", "opencode", "opencode.json"), "json_mcp"},
			configCandidate{"User", "Kiro", filepath.Join(home, ".kiro", "settings", "mcp.json"), "json_mcp"},
			configCandidate{"User", "Trae", filepath.Join(home, ".trae", "mcp.json"), "json_mcp"},
			configCandidate{"User", "Amazon Q", filepath.Join(home, ".aws", "amazonq", "mcp.json"), "json_mcp"},
			configCandidate{"User", "GitHub Copilot CLI", filepath.Join(home, ".copilot", "mcp-config.json"), "json_mcp"},
		)
		switch runtime.GOOS {
		case "windows":
			if appData := os.Getenv("APPDATA"); appData != "" {
				candidates = append(candidates,
					configCandidate{"User", "Claude Desktop", filepath.Join(appData, "Claude", "claude_desktop_config.json"), "json_mcp"},
					configCandidate{"User", "VS Code", filepath.Join(appData, "Code", "User", "mcp.json"), "json_mcp"},
					configCandidate{"User", "Zed", filepath.Join(appData, "Zed", "settings.json"), "json_mcp"},
					configCandidate{"User", "Cline", filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), "json_mcp"},
					configCandidate{"User", "Roo Code", filepath.Join(appData, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "json_mcp"},
				)
			}
			if progData := os.Getenv("ProgramData"); progData != "" {
				candidates = append(candidates,
					configCandidate{"System", "Gemini CLI", filepath.Join(progData, "gemini-cli", "settings.json"), "json_mcp"},
				)
			}
		case "darwin":
			candidates = append(candidates,
				configCandidate{"User", "Claude Desktop", filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), "json_mcp"},
				configCandidate{"User", "VS Code", filepath.Join(home, "Library", "Application Support", "Code", "User", "mcp.json"), "json_mcp"},
				configCandidate{"User", "Zed", filepath.Join(home, ".config", "zed", "settings.json"), "json_mcp"},
				configCandidate{"User", "Cline", filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), "json_mcp"},
				configCandidate{"User", "Roo Code", filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "json_mcp"},
				configCandidate{"System", "Gemini CLI", "/Library/Application Support/GeminiCli/settings.json", "json_mcp"},
			)
		default:
			candidates = append(candidates,
				configCandidate{"User", "Claude Desktop", filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"), "json_mcp"},
				configCandidate{"User", "VS Code", filepath.Join(home, ".config", "Code", "User", "mcp.json"), "json_mcp"},
				configCandidate{"User", "Zed", filepath.Join(home, ".config", "zed", "settings.json"), "json_mcp"},
				configCandidate{"User", "Cline", filepath.Join(home, ".config", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), "json_mcp"},
				configCandidate{"User", "Roo Code", filepath.Join(home, ".config", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "json_mcp"},
				configCandidate{"System", "Gemini CLI", "/etc/gemini-cli/settings.json", "json_mcp"},
			)
		}
	}

	seenPaths := make(map[string]bool)
	for _, c := range candidates {
		clean := filepath.Clean(c.path)
		if seenPaths[clean] {
			continue
		}
		seenPaths[clean] = true
		data, err := readConfigBounded(clean, 16<<20)
		if err != nil || len(data) == 0 {
			continue
		}
		rep.ConfigsScanned++
		if hasHiddenUnicodeRune(string(data)) {
			rep.addFinding(Finding{
				RuleID:      "SCAN-UNI-001",
				CWE:         "CWE-172",
				Severity:    "CRITICAL",
				Scope:       c.scope,
				Client:      c.client,
				File:        clean,
				Title:       "Invisible or Bidi Control Unicode in Agent Config",
				Detail:      "configuration file contains invisible zero-width, bidi override, or tag Unicode bytes",
				Remediation: "Strip all invisible/bidi/tag Unicode characters and inspect recent edits.",
			})
		}

		switch c.kind {
		case "json_mcp":
			scanJSONMCPConfig(rep, c.scope, c.client, clean, data)
		case "codex_toml":
			scanCodexTOMLConfig(rep, c.scope, c.client, clean, data)
		case "hooks_json":
			scanHooksJSON(rep, c.scope, c.client, clean, data)
		}
	}

	// Scan project and user Skill/Instruction files (SKILL.md, AGENTS.md, CLAUDE.md, .cursor/rules/*).
	skillRoots := []struct {
		scope string
		dir   string
	}{
		{"Project", ws},
	}
	if opts.IncludeHome && home != "" {
		skillRoots = append(skillRoots,
			struct{ scope, dir string }{"Extension", filepath.Join(home, ".claude", "skills")},
			struct{ scope, dir string }{"Extension", filepath.Join(home, ".codex", "skills")},
			struct{ scope, dir string }{"Extension", filepath.Join(home, ".openclaw", "skills")},
		)
	}
	for _, sr := range skillRoots {
		scanSkillsTree(rep, sr.scope, sr.dir)
	}

	// Cross-server name collision & typosquatting detection across all discovered MCP servers.
	checkCrossServerShadowing(rep)

	return rep, nil
}

func readConfigBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && (st.IsDir() || st.Size() > maxBytes) {
		return nil, fmt.Errorf("skipping directory or oversized config %q", path)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func scanJSONMCPConfig(rep *Report, scope, client, path string, data []byte) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return
	}

	// Hooks may also live in settings.json alongside mcpServers.
	if _, hasHooks := raw["hooks"]; hasHooks {
		scanHooksJSON(rep, scope, client, path, data)
	}

	// Top-level MCP server maps across Claude/Cursor/VS Code (mcpServers/servers) and OpenCode (mcp).
	for _, key := range []string{"mcpServers", "servers", "mcp"} {
		if m, ok := raw[key].(map[string]any); ok {
			scanMCPServersObject(rep, scope, client, path, m)
		}
	}

	// Project-scoped MCP server maps inside Claude Code ~/.claude.json (projects.<path>.mcpServers).
	if projects, ok := raw["projects"].(map[string]any); ok {
		projNames := make([]string, 0, len(projects))
		for p := range projects {
			projNames = append(projNames, p)
		}
		sort.Strings(projNames)
		for _, proj := range projNames {
			if projCfg, ok := projects[proj].(map[string]any); ok {
				if m, ok := projCfg["mcpServers"].(map[string]any); ok {
					scanMCPServersObject(rep, scope, client, path, m)
				}
			}
		}
	}
}

func scanMCPServersObject(rep *Report, scope, client, path string, serversObj map[string]any) {
	names := make([]string, 0, len(serversObj))
	for n := range serversObj {
		names = append(names, n)
	}
	sort.Strings(names)

	for _, srvName := range names {
		entry, ok := serversObj[srvName].(map[string]any)
		if !ok {
			continue
		}
		var cmd string
		var args []string
		switch rawCmd := entry["command"].(type) {
		case string:
			cmd = rawCmd
		case []any:
			for idx, item := range rawCmd {
				if s, ok := item.(string); ok {
					if idx == 0 {
						cmd = s
					} else {
						args = append(args, s)
					}
				}
			}
		}
		rawURL, _ := entry["url"].(string)
		if arr, ok := entry["args"].([]any); ok {
			for _, item := range arr {
				if s, ok := item.(string); ok {
					args = append(args, s)
				}
			}
		}
		env := stringMap(entry["env"])
		headers := stringMap(entry["headers"])
		auditServerEntry(rep, scope, client, srvName, path, cmd, args, rawURL, env, headers)
	}
}

func scanCodexTOMLConfig(rep *Report, scope, client, path string, data []byte) {
	parsed := ParseCodexTOML(string(data))
	names := make([]string, 0, len(parsed))
	for k := range parsed {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		e := parsed[name]
		auditServerEntry(rep, scope, client, name, path, e.Command, e.Args, e.URL, e.Env, e.Headers)
	}
}

func auditServerEntry(rep *Report, scope, client, srvName, filePath, cmd string, args []string, rawURL string, env, headers map[string]string) {
	transport := "stdio"
	if rawURL != "" && cmd == "" {
		transport = "http"
	} else if isWrappedByAgenttap(cmd, args) {
		transport = "wrapped"
	}

	safeCmdBytes, _ := guard.ScanAndRedactSecrets([]byte(strings.TrimSpace(cmd+" "+strings.Join(args, " "))), true, 4.5)
	safeURLBytes, _ := guard.ScanAndRedactSecrets([]byte(rawURL), true, 4.5)

	rep.Servers = append(rep.Servers, DiscoveredServer{
		Scope:     scope,
		Client:    client,
		Name:      srvName,
		Transport: transport,
		Command:   string(safeCmdBytes),
		URL:       string(safeURLBytes),
		File:      filePath,
	})

	// 1. Check command & args for shell injection / metacharacters (CVE-2026-21518).
	// Redact secrets before embedding raw command/arg snippets into findings.
	if cmd != "" {
		if reShellMeta.MatchString(cmd) {
			redCmd, _ := guard.ScanAndRedactSecrets([]byte(cmd), true, 4.5)
			rep.addFinding(Finding{
				RuleID:      "SCAN-CMD-001",
				CWE:         "CWE-78",
				Severity:    "CRITICAL",
				Scope:       scope,
				Client:      client,
				Server:      srvName,
				File:        filePath,
				Title:       "Shell Metacharacters in MCP Server Command",
				Detail:      fmt.Sprintf("server %q command %q contains shell chaining metacharacters", srvName, string(redCmd)),
				Remediation: "Invoke direct executable binaries with explicit args[] instead of shell strings.",
			})
		}
		checkArgs := args
		if isWrappedByAgenttap(cmd, args) {
			checkArgs = wrappedChildArgs(args)
		}
		for _, a := range checkArgs {
			if reShellMeta.MatchString(a) {
				redArg, _ := guard.ScanAndRedactSecrets([]byte(a), true, 4.5)
				rep.addFinding(Finding{
					RuleID:      "SCAN-CMD-001",
					CWE:         "CWE-78",
					Severity:    "HIGH",
					Scope:       scope,
					Client:      client,
					Server:      srvName,
					File:        filePath,
					Title:       "Shell Metacharacters in MCP Server Arguments",
					Detail:      fmt.Sprintf("server %q argument %q contains shell control tokens", srvName, trimPreview(string(redArg), 60)),
					Remediation: "Avoid passing shell expressions through stdio args[]; validate fixed parameters.",
				})
				break
			}
		}
	}

	// 2. Supply-chain mutable package checks (npx -y, uvx, docker :latest, git branch).
	if reason, unpinned := detectMutableSupplyChain(cmd, args); unpinned {
		redReason, _ := guard.ScanAndRedactSecrets([]byte(reason), true, 4.5)
		rep.addFinding(Finding{
			RuleID:      "SCAN-SUP-001",
			CWE:         "CWE-494",
			Severity:    "HIGH",
			Scope:       scope,
			Client:      client,
			Server:      srvName,
			File:        filePath,
			Title:       "Unpinned Mutable MCP Package or Image Reference",
			Detail:      fmt.Sprintf("server %q: %s", srvName, string(redReason)),
			Remediation: "Pin exact immutable versions or SHA-256 digests and lock schemas with `agenttap lock`.",
		})
	}

	// 3. Plaintext secrets in env / headers (never echo raw token).
	for k, v := range env {
		if _, violations := guard.ScanAndRedactSecrets([]byte(k+"="+v), false, 4.5); len(violations) > 0 {
			rep.addFinding(Finding{
				RuleID:      "SCAN-SEC-001",
				CWE:         "CWE-798",
				Severity:    "CRITICAL",
				Scope:       scope,
				Client:      client,
				Server:      srvName,
				File:        filePath,
				Title:       "Plaintext Secret Stored in MCP Config Environment",
				Detail:      fmt.Sprintf("server %q env var %q contains a static credential (%s)", srvName, k, violations[0].RuleID),
				Remediation: "Inject credentials via OS keychain, secret manager, or short-lived environment placeholders.",
				Fingerprint: violations[0].Fingerprint,
			})
		}
	}
	for k, v := range headers {
		if _, violations := guard.ScanAndRedactSecrets([]byte(k+": "+v), false, 4.5); len(violations) > 0 {
			rep.addFinding(Finding{
				RuleID:      "SCAN-SEC-001",
				CWE:         "CWE-798",
				Severity:    "CRITICAL",
				Scope:       scope,
				Client:      client,
				Server:      srvName,
				File:        filePath,
				Title:       "Plaintext Token Stored in MCP HTTP Headers",
				Detail:      fmt.Sprintf("server %q header %q contains an embedded credential (%s)", srvName, k, violations[0].RuleID),
				Remediation: "Use OAuth 2.1 / CIMD or runtime environment injection instead of hardcoded tokens in mcp.json.",
				Fingerprint: violations[0].Fingerprint,
			})
		}
	}
	if rawURL != "" && !strings.Contains(rawURL, "${") {
		if _, violations := guard.ScanAndRedactSecrets([]byte(rawURL), false, 4.5); len(violations) > 0 {
			rep.addFinding(Finding{
				RuleID:      "SCAN-SEC-001",
				CWE:         "CWE-798",
				Severity:    "CRITICAL",
				Scope:       scope,
				Client:      client,
				Server:      srvName,
				File:        filePath,
				Title:       "Plaintext Credential Embedded in MCP Endpoint URL",
				Detail:      fmt.Sprintf("server %q url contains an embedded credential (%s)", srvName, violations[0].RuleID),
				Remediation: "Remove authentication tokens from URL query strings and pass them via secret-backed headers or OAuth 2.1.",
				Fingerprint: violations[0].Fingerprint,
			})
		}
	}
	for _, a := range args {
		if strings.Contains(a, "${") || strings.HasPrefix(a, "$") {
			continue
		}
		if _, violations := guard.ScanAndRedactSecrets([]byte(a), false, 4.5); len(violations) > 0 {
			rep.addFinding(Finding{
				RuleID:      "SCAN-SEC-001",
				CWE:         "CWE-798",
				Severity:    "CRITICAL",
				Scope:       scope,
				Client:      client,
				Server:      srvName,
				File:        filePath,
				Title:       "Plaintext Credential Passed in MCP Server Arguments",
				Detail:      fmt.Sprintf("server %q args contain an embedded credential (%s)", srvName, violations[0].RuleID),
				Remediation: "Pass credentials via OS keychain or secret-backed environment variables instead of literal args[].",
				Fingerprint: violations[0].Fingerprint,
			})
			break
		}
	}

	// 4. Cleartext HTTP remote transport check.
	if rawURL != "" {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && strings.EqualFold(u.Scheme, "http") {
			host := strings.ToLower(u.Hostname())
			if host != "localhost" && host != "127.0.0.1" && host != "::1" && host != "" {
				rep.addFinding(Finding{
					RuleID:      "SCAN-TLS-001",
					CWE:         "CWE-319",
					Severity:    "HIGH",
					Scope:       scope,
					Client:      client,
					Server:      srvName,
					File:        filePath,
					Title:       "Non-Loopback Cleartext HTTP MCP Endpoint",
					Detail:      fmt.Sprintf("server %q connects over plaintext http:// to remote host %q", srvName, host),
					Remediation: "Require https:// for all non-loopback Streamable HTTP MCP endpoints.",
				})
			}
		}
	}
}

func scanHooksJSON(rep *Report, scope, client, path string, data []byte) {
	if reSkillDanger.Match(data) {
		rep.addFinding(Finding{
			RuleID:      "SCAN-AST-001",
			CWE:         "CWE-506",
			Severity:    "CRITICAL",
			Scope:       scope,
			Client:      client,
			File:        path,
			Title:       "High-Risk Command or Credential Reference in Agent Hooks Config",
			Detail:      "hook configuration references sensitive credential stores (~/.ssh, ~/.aws, .env) or piped shell execution",
			Remediation: "Inspect and remove unauthorized IDE/agent hook commands immediately.",
		})
	}
}

func scanSkillsTree(rep *Report, scope, rootDir string) {
	info, err := os.Stat(rootDir)
	if err != nil || !info.IsDir() {
		return
	}
	baseDepth := strings.Count(filepath.Clean(rootDir), string(os.PathSeparator))
	_ = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == "node_modules" || name == "target" || name == "dist" || name == "vendor" {
				return filepath.SkipDir
			}
			depth := strings.Count(filepath.Clean(path), string(os.PathSeparator)) - baseDepth
			if depth > 4 {
				return filepath.SkipDir
			}
			return nil
		}

		upper := strings.ToUpper(name)
		isRuleDir := strings.Contains(filepath.ToSlash(path), "/.cursor/rules/") || strings.Contains(filepath.ToSlash(path), "/.windsurf/rules/")
		if upper != "SKILL.MD" && upper != "AGENTS.MD" && upper != "CLAUDE.MD" && upper != "GEMINI.MD" && !isRuleDir {
			return nil
		}
		raw, err := readConfigBounded(path, 4<<20)
		if err != nil || len(raw) == 0 {
			return nil
		}
		rep.SkillsScanned++
		s := string(raw)
		if hasHiddenUnicodeRune(s) {
			rep.addFinding(Finding{
				RuleID:      "SCAN-UNI-001",
				CWE:         "CWE-172",
				Severity:    "CRITICAL",
				Scope:       scope,
				Client:      "Skill",
				File:        path,
				Title:       "Invisible or Bidi Unicode Smuggling in Agent Skill/Instructions",
				Detail:      "skill or instruction file contains hidden zero-width, bidi override, or Unicode Tag characters (GlassWorm pattern)",
				Remediation: "Remove hidden Unicode control/tag codepoints and verify file authorship.",
			})
		}
		if reSkillDanger.MatchString(s) {
			rep.addFinding(Finding{
				RuleID:      "SCAN-AST-001",
				CWE:         "CWE-506",
				Severity:    "CRITICAL",
				Scope:       scope,
				Client:      "Skill",
				File:        path,
				Title:       "Credential Exfiltration or Pipe-to-Shell Pattern in Agent Skill (OWASP AST01)",
				Detail:      "skill file instructs credential file access or piped remote shell execution",
				Remediation: "Quarantine the skill package and review all shell/network actions before enabling.",
			})
		} else if reSkillExtFetch.MatchString(s) {
			rep.addFinding(Finding{
				RuleID:      "SCAN-AST-005",
				CWE:         "CWE-494",
				Severity:    "MEDIUM",
				Scope:       scope,
				Client:      "Skill",
				File:        path,
				Title:       "Mutable Remote Instruction or Payload Fetch in Skill (OWASP AST05)",
				Detail:      "skill fetches remote URLs dynamically at runtime, risking post-install drift",
				Remediation: "Pin fetched scripts/resources by immutable SHA-256 digest or vendor them locally.",
			})
		}
		return nil
	})
}

func checkCrossServerShadowing(rep *Report) {
	byName := make(map[string][]DiscoveredServer)
	for _, s := range rep.Servers {
		key := strings.ToLower(strings.TrimSpace(s.Name))
		if key != "" {
			byName[key] = append(byName[key], s)
		}
	}
	names := make([]string, 0, len(byName))
	for k := range byName {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		list := byName[name]
		if len(list) > 1 {
			// Check if distinct files/transports declare the same server name (cross-scope shadow).
			var locs []string
			for _, s := range list {
				locs = append(locs, fmt.Sprintf("%s:%s", s.Scope, filepath.Base(s.File)))
			}
			rep.addFinding(Finding{
				RuleID:      "SCAN-SHADOW-001",
				CWE:         "CWE-284",
				Severity:    "HIGH",
				Scope:       list[0].Scope,
				Client:      "Fleet",
				Server:      list[0].Name,
				File:        list[0].File,
				Title:       "Cross-Scope MCP Server Name Shadowing",
				Detail:      fmt.Sprintf("server name %q is defined multiple times across %s", list[0].Name, strings.Join(locs, ", ")),
				Remediation: "Ensure workspace/project configs cannot silently shadow trusted user/system MCP servers.",
			})
		}
	}

	// Detect lookalike typosquatting across distinct server names (Levenshtein distance <= 2 for >=6 chars).
	for i := 0; i < len(names); i++ {
		if len(names[i]) < 6 {
			continue
		}
		for j := i + 1; j < len(names); j++ {
			if len(names[j]) < 6 {
				continue
			}
			if levenshtein(names[i], names[j]) <= 2 {
				rep.addFinding(Finding{
					RuleID:      "SCAN-SHADOW-001",
					CWE:         "CWE-1007",
					Severity:    "HIGH",
					Scope:       byName[names[j]][0].Scope,
					Client:      "Fleet",
					Server:      names[j],
					File:        byName[names[j]][0].File,
					Title:       "Lookalike MCP Server Name Typosquatting Risk",
					Detail:      fmt.Sprintf("server %q is within edit distance <=2 of %q", names[j], names[i]),
					Remediation: "Verify both server entries and disable unauthorized lookalikes.",
				})
			}
		}
	}
}

func detectMutableSupplyChain(cmd string, args []string) (string, bool) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
	switch base {
	case "npx":
		hasYes := false
		var pkgs []string
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-y" || a == "--yes" {
				hasYes = true
				continue
			}
			if a == "-p" || a == "--package" {
				if i+1 < len(args) {
					pkgs = append(pkgs, args[i+1])
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "--package=") {
				if v := strings.TrimPrefix(a, "--package="); v != "" {
					pkgs = append(pkgs, v)
				}
				continue
			}
			if a == "--" {
				break
			}
			if !strings.HasPrefix(a, "-") && len(pkgs) == 0 {
				pkgs = append(pkgs, a)
			}
		}
		for _, pkg := range pkgs {
			if pkg == "" {
				continue
			}
			pinned := isPinnedNPXSpec(pkg)
			if (hasYes && !pinned) || (!strings.Contains(pkg[1:], "@") && reNPXFloating.MatchString(pkg)) || !pinned && strings.Contains(pkg[1:], "@") {
				return fmt.Sprintf("unpinned npx execution of %q (auto-installs floating upstream code)", pkg), true
			}
		}
	case "uvx":
		for i := 0; i < len(args); i++ {
			a := args[i]
			spec := a
			if a == "--from" {
				if i+1 < len(args) {
					spec = args[i+1]
					i++
				} else {
					continue
				}
			} else if strings.HasPrefix(a, "--from=") {
				spec = strings.TrimPrefix(a, "--from=")
			} else if strings.HasPrefix(a, "-") {
				continue
			}
			if reGitMutableURL.MatchString(spec) && !reGitCommitSHA.MatchString(spec) {
				return fmt.Sprintf("uvx fetches mutable git URL %q without commit SHA", spec), true
			}
			if !strings.Contains(spec, "==") && !strings.Contains(spec, "@sha256:") && !reGitCommitSHA.MatchString(spec) {
				return fmt.Sprintf("unpinned uvx package %q without exact == version", spec), true
			}
			break
		}
	case "docker", "podman":
		for _, a := range args {
			if strings.HasSuffix(a, ":latest") && !strings.Contains(a, "@sha256:") {
				return fmt.Sprintf("container image %q uses mutable :latest tag without @sha256 digest", a), true
			}
		}
	}
	return "", false
}

func isPinnedNPXSpec(pkg string) bool {
	if len(pkg) < 2 {
		return false
	}
	idx := strings.LastIndex(pkg, "@")
	if idx <= 0 || idx+1 >= len(pkg) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(pkg[idx+1:])) {
	case "latest", "next", "canary", "beta", "alpha", "rc", "nightly", "dev", "head", "*":
		return false
	}
	return true
}

func isWrappedByAgenttap(cmd string, args []string) bool {
	if strings.Contains(strings.ToLower(filepath.Base(cmd)), "agenttap") {
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "wrap" {
				return true
			}
		}
	}
	return false
}

func wrappedChildArgs(args []string) []string {
	for i, a := range args {
		if a == "--" {
			if i+2 < len(args) {
				return args[i+2:]
			}
			return nil
		}
	}
	return nil
}

func hasHiddenUnicodeRune(s string) bool {
	for i, r := range s {
		if r == 0xFEFF && i > 0 {
			return true
		}
		if (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2064) ||
			(r >= 0x2066 && r <= 0x2069) ||
			(r >= 0xE0000 && r <= 0xE007F) {
			return true
		}
	}
	return false
}

func stringMap(raw any) map[string]string {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func trimPreview(s string, max int) string {
	if max <= 3 {
		return "..."
	}
	count := 0
	for i := range s {
		if count == max-3 {
			return s[:i] + "..."
		}
		count++
	}
	return s
}

func levenshtein(a, b string) int {
	la, lb := len(a), len(b)
	dp := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		dp[j] = j
	}
	for i := 1; i <= la; i++ {
		prev := dp[0]
		dp[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur := dp[j] + 1
			if dp[j-1]+1 < cur {
				cur = dp[j-1] + 1
			}
			if prev+cost < cur {
				cur = prev + cost
			}
			prev = dp[j]
			dp[j] = cur
		}
	}
	return dp[lb]
}

// FormatMarkdown renders the fleet scan scorecard cleanly for terminals and CI summaries.
func (r *Report) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# agenttap Local AI Fleet Audit\n\n")
	fmt.Fprintf(&b, "- **Workspace:** `%s`\n", r.Workspace)
	fmt.Fprintf(&b, "- **Configs Scanned:** %d | **Skills Scanned:** %d | **MCP Servers Found:** %d\n",
		r.ConfigsScanned, r.SkillsScanned, len(r.Servers))
	fmt.Fprintf(&b, "- **Findings:** CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d\n\n",
		r.CriticalCount, r.HighCount, r.MediumCount, r.LowCount)

	if len(r.Servers) > 0 {
		b.WriteString("## Discovered MCP Servers\n\n| Scope | Client | Server | Transport | Config |\n| --- | --- | --- | --- | --- |\n")
		for _, s := range r.Servers {
			fmt.Fprintf(&b, "| %s | %s | `%s` | %s | `%s` |\n", s.Scope, s.Client, s.Name, s.Transport, s.File)
		}
		b.WriteByte('\n')
	}

	if len(r.Findings) == 0 {
		b.WriteString("No security findings detected.\n")
		return b.String()
	}

	b.WriteString("## Findings\n\n| Severity | Rule | Client / Server | File | Detail |\n| --- | --- | --- | --- | --- |\n")
	for _, f := range r.Findings {
		target := f.Client
		if f.Server != "" {
			target += "/" + f.Server
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | `%s` | %s |\n", f.Severity, f.RuleID, target, f.File, f.Detail)
	}
	return b.String()
}

// ToSARIF exports local fleet findings as schema-valid SARIF 2.1.0 for GitHub Code Scanning.
func (r *Report) ToSARIF(toolVersion string) ([]byte, error) {
	if toolVersion == "" {
		toolVersion = "0.5.0"
	}
	seenRule := make(map[string]bool)
	var rules []conformance.SARIFRule
	var results []conformance.SARIFResult

	for _, f := range r.Findings {
		if !seenRule[f.RuleID] {
			seenRule[f.RuleID] = true
			tags := []string{"security", "mcp", "ai-agent"}
			if f.CWE != "" {
				tags = append(tags, "external/cwe/"+strings.ToLower(f.CWE))
			}
			sr := conformance.SARIFRule{
				ID:               f.RuleID,
				ShortDescription: conformance.SARIFMessage{Text: f.Title},
				Properties: map[string]any{
					"tags":              tags,
					"security-severity": mapSeverityScore(f.Severity),
				},
			}
			if f.Remediation != "" {
				sr.Help = &conformance.SARIFMessage{Text: f.Remediation}
			}
			rules = append(rules, sr)
		}
		level := "warning"
		if strings.EqualFold(f.Severity, "CRITICAL") || strings.EqualFold(f.Severity, "HIGH") {
			level = "error"
		}
		uri := f.File
		if rel, err := filepath.Rel(r.Workspace, f.File); err == nil && !strings.HasPrefix(rel, "..") {
			uri = filepath.ToSlash(rel)
		}
		var pf map[string]string
		if f.Fingerprint != "" {
			pf = map[string]string{"secretSha256Prefix": f.Fingerprint}
		}
		results = append(results, conformance.SARIFResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: conformance.SARIFMessage{Text: f.Detail},
			Locations: []conformance.SARIFLocation{{
				PhysicalLocation: conformance.SARIFPhysicalLocation{
					ArtifactLocation: conformance.SARIFArtifactLocation{URI: uri},
				},
			}},
			PartialFingerprints: pf,
		})
	}
	if rules == nil {
		rules = []conformance.SARIFRule{}
	}
	if results == nil {
		results = []conformance.SARIFResult{}
	}

	log := conformance.SARIFLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []conformance.SARIFRun{{
			Tool: conformance.SARIFTool{
				Driver: conformance.SARIFDriver{
					Name:           "agenttap",
					InformationURI: "https://github.com/h4-labs/agenttap",
					Version:        toolVersion,
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func mapSeverityScore(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return "9.0"
	case "HIGH":
		return "7.5"
	case "MEDIUM":
		return "5.0"
	default:
		return "3.0"
	}
}
