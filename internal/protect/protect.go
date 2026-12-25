package protect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".agenttap-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// ProtectOptions configures reversible wrapping of MCP JSON configuration files and srt profile generation.
type ProtectOptions struct {
	ConfigPath   string
	BinaryPath   string // defaults to "agenttap"
	Enforce      bool
	LockfilePath string
	Roots        []string
	OCSFPath     string
	Force        bool
}

// ProtectResult summarizes changes made to an MCP config file.
type ProtectResult struct {
	ConfigPath     string   `json:"configPath"`
	BackupPath     string   `json:"backupPath"`
	WrappedServers []string `json:"wrappedServers"`
	SkippedServers []string `json:"skippedServers,omitempty"`
}

// Apply wraps stdio MCP server entries inside ConfigPath with `agenttap wrap` while saving
// an atomic byte-for-byte backup at `<ConfigPath>.agenttap.bak`.
func Apply(opts ProtectOptions) (*ProtectResult, error) {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		return nil, fmt.Errorf("config path is required")
	}
	raw, err := os.ReadFile(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse JSON config %q: %w", opts.ConfigPath, err)
	}

	key := "mcpServers"
	serversObj, ok := root[key].(map[string]any)
	if !ok {
		key = "servers"
		serversObj, ok = root[key].(map[string]any)
	}
	if !ok || serversObj == nil {
		return nil, fmt.Errorf("no mcpServers or servers object found in %q", opts.ConfigPath)
	}

	for _, r := range opts.Roots {
		if strings.Contains(r, ",") {
			return nil, fmt.Errorf("root path %q contains comma, unsupported by --roots flag encoding", r)
		}
	}
	bakPath := opts.ConfigPath + ".agenttap.bak"
	if _, err := os.Stat(bakPath); err == nil && !opts.Force {
		return nil, fmt.Errorf("backup %q already exists (use --force to overwrite or run unprotect first)", bakPath)
	}

	bin := strings.TrimSpace(opts.BinaryPath)
	if bin == "" {
		bin = "agenttap"
	}

	res := &ProtectResult{
		ConfigPath: opts.ConfigPath,
		BackupPath: bakPath,
	}

	for name, val := range serversObj {
		entry, ok := val.(map[string]any)
		if !ok {
			res.SkippedServers = append(res.SkippedServers, name)
			continue
		}
		cmd, _ := entry["command"].(string)
		if cmd == "" {
			res.SkippedServers = append(res.SkippedServers, name)
			continue
		}
		var origArgs []string
		if arr, ok := entry["args"].([]any); ok {
			allStrings := true
			for _, item := range arr {
				s, ok := item.(string)
				if !ok {
					allStrings = false
					break
				}
				origArgs = append(origArgs, s)
			}
			if !allStrings {
				res.SkippedServers = append(res.SkippedServers, name)
				continue
			}
		}
		if strings.Contains(strings.ToLower(filepath.Base(cmd)), "agenttap") && len(origArgs) > 0 && origArgs[0] == "wrap" {
			res.SkippedServers = append(res.SkippedServers, name)
			continue
		}

		wrapArgs := []string{"wrap"}
		if opts.Enforce {
			wrapArgs = append(wrapArgs, "--enforce")
		}
		if opts.LockfilePath != "" {
			wrapArgs = append(wrapArgs, "--lockfile", opts.LockfilePath)
		}
		if len(opts.Roots) > 0 {
			wrapArgs = append(wrapArgs, "--roots", strings.Join(opts.Roots, ","))
		}
		if opts.OCSFPath != "" {
			wrapArgs = append(wrapArgs, "--ocsf", opts.OCSFPath)
		}
		wrapArgs = append(wrapArgs, "--", cmd)
		wrapArgs = append(wrapArgs, origArgs...)

		entry["command"] = bin
		entry["args"] = wrapArgs
		serversObj[name] = entry
		res.WrappedServers = append(res.WrappedServers, name)
	}

	if len(res.WrappedServers) == 0 {
		res.BackupPath = ""
		sort.Strings(res.SkippedServers)
		return res, nil
	}
	if err := writeFileAtomic(bakPath, raw, 0600); err != nil {
		return nil, fmt.Errorf("write backup %q: %w", bakPath, err)
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	sort.Strings(res.WrappedServers)
	sort.Strings(res.SkippedServers)
	if err := writeFileAtomic(opts.ConfigPath, out, 0600); err != nil {
		return nil, err
	}
	return res, nil
}

// Restore reverts ConfigPath to its exact original state using `<ConfigPath>.agenttap.bak`,
// or unwraps agenttap entries cleanly if no backup file is present.
func Restore(configPath string) (string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", fmt.Errorf("config path is required")
	}
	bakPath := configPath + ".agenttap.bak"
	if orig, err := os.ReadFile(bakPath); err == nil {
		if err := writeFileAtomic(configPath, orig, 0600); err != nil {
			return "", err
		}
		_ = os.Remove(bakPath)
		return "restored exact backup " + bakPath, nil
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		return "", err
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return "", err
	}
	unwrapped := 0
	for _, key := range []string{"mcpServers", "servers"} {
		serversObj, ok := root[key].(map[string]any)
		if !ok {
			continue
		}
		for name, val := range serversObj {
			entry, ok := val.(map[string]any)
			if !ok {
				continue
			}
			cmd, _ := entry["command"].(string)
			arr, ok := entry["args"].([]any)
			firstArg, _ := arr[0].(string)
			if !ok || !strings.Contains(strings.ToLower(filepath.Base(cmd)), "agenttap") || len(arr) < 3 || firstArg != "wrap" {
				continue
			}
			dashIdx := -1
			for i, item := range arr {
				if s, ok := item.(string); ok && s == "--" {
					dashIdx = i
					break
				}
			}
			if dashIdx >= 0 && dashIdx+1 < len(arr) {
				origCmd, ok := arr[dashIdx+1].(string)
				if !ok || origCmd == "" {
					continue
				}
				var origArgs []string
				allStrings := true
				for _, item := range arr[dashIdx+2:] {
					s, ok := item.(string)
					if !ok {
						allStrings = false
						break
					}
					origArgs = append(origArgs, s)
				}
				if !allStrings {
					continue
				}
				entry["command"] = origCmd
				if len(origArgs) > 0 {
					entry["args"] = origArgs
				} else {
					delete(entry, "args")
				}
				serversObj[name] = entry
				unwrapped++
			}
		}
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')
	if err := writeFileAtomic(configPath, out, 0600); err != nil {
		return "", err
	}
	return fmt.Sprintf("unwrapped %d server(s)", unwrapped), nil
}

// WriteSRTSettings writes a hardened @anthropic-ai/sandbox-runtime (~/.srt-settings.json) profile
// pairing Layer-4 OS filesystem/network containment with agenttap Layer-7 inspection.
func WriteSRTSettings(outPath string, allowedDomains []string) error {
	if len(allowedDomains) == 0 {
		allowedDomains = []string{"api.github.com", "registry.npmjs.org", "pypi.org"}
	}
	denyRead := []string{
		"~/.ssh",
		"~/.aws",
		"~/.gnupg",
		"~/.kube",
		"~/.docker/config.json",
		"~/.npmrc",
	}
	doc := map[string]any{
		"network": map[string]any{
			"allowedDomains": allowedDomains,
			"deniedDomains":  []string{"169.254.169.254", "metadata.google.internal"},
		},
		"filesystem": map[string]any{
			"denyRead":   denyRead,
			"allowWrite": []string{"."},
			"denyWrite":  []string{".git/hooks", ".claude/settings.json", ".cursor/hooks.json", ".vscode/settings.json"},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if dir := filepath.Dir(outPath); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return writeFileAtomic(outPath, b, 0o600)
}
