package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRootsQuadrupleEncodingAndSensitivePaths(t *testing.T) {
	rp := DefaultRootsPolicy("/srv/ws")
	// 4x URL-encoded "../.." -> %2525252e%2525252e/%2525252e%2525252e
	quad := "/srv/ws/%2525252e%2525252e/%2525252e%2525252e/etc/shadow"
	norm := CanonicalizePathString(quad)
	if norm != "/etc/shadow" {
		t.Fatalf("expected /etc/shadow after fixed-point unescape, got %q", norm)
	}
	params, _ := json.Marshal(map[string]any{
		"name":      "read_file",
		"arguments": map[string]any{"path": quad},
	})
	vs := rp.InspectToolArgs("read_file", params)
	hasRoot := false
	hasSens := false
	for _, v := range vs {
		if v.RuleID == "MCP-ROOT-001" {
			hasSens = true
		}
		if v.RuleID == "MCP-ROOT-002" {
			hasRoot = true
		}
	}
	if !hasSens || !hasRoot {
		t.Fatalf("expected MCP-ROOT-001 and MCP-ROOT-002 for 4x-encoded traversal, got %+v", vs)
	}

	for _, p := range []string{
		"/home/dev/.docker/config.json",
		"/home/dev/.config/gh/hosts.yml",
		"/home/dev/.config/gcloud/credentials.db",
		"/Users/dev/Library/Keychains/login.keychain-db",
		`C:\Windows\System32\config\SYSTEM`,
		`C:\Windows\NTDS\ntds.dit`,
	} {
		raw, _ := json.Marshal(map[string]any{"name": "read", "arguments": map[string]any{"path": p}})
		got := rp.InspectToolArgs("read", raw)
		if len(got) == 0 || !strings.HasPrefix(got[0].RuleID, "MCP-ROOT-") {
			t.Errorf("expected sensitive path %q blocked, got %+v", p, got)
		}
	}

	nulRaw, _ := json.Marshal(map[string]any{"name": "read", "arguments": map[string]any{"path": "/srv/ws/ok\x00.txt"}})
	nulGot := rp.InspectToolArgs("read", nulRaw)
	if len(nulGot) == 0 || nulGot[0].RuleID != "MCP-ROOT-002" {
		t.Fatalf("expected MCP-ROOT-002 for embedded NUL byte, got %+v", nulGot)
	}
}

func FuzzCanonicalizePathString(f *testing.F) {
	f.Add("/srv/ws/%2525252e%2525252e/etc/passwd")
	f.Add(`C:\Windows\System32\config\SAM`)
	f.Add("file:///tmp/../etc/shadow")
	f.Add("~/../.ssh/id_rsa")
	f.Fuzz(func(t *testing.T, s string) {
		_ = CanonicalizePathString(s)
	})
}
