package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanJSONMCPConfigV071(t *testing.T) {
	t.Run("opencode mcp array command and arg secret", func(t *testing.T) {
		data := []byte(`{
  "mcp": {
    "unpinned-array": {
      "type": "local",
      "command": ["npx", "-y", "@example/opencode-tool"]
    },
    "arg-secret": {
      "type": "local",
      "command": ["node", "server.js", "--api-key=sk-proj-ARGCANARY1234567890ABCDEFGH"]
    },
    "pinned-clean": {
      "type": "local",
      "command": ["npx", "@example/opencode-tool@1.2.3", "--token=${API_TOKEN}"]
    }
  }
}`)
		rep := &Report{}
		scanJSONMCPConfig(rep, "user", "opencode", "opencode.json", data)
		if len(rep.Servers) != 3 {
			t.Fatalf("discovered servers: got %d, want 3", len(rep.Servers))
		}
		raw, _ := json.Marshal(rep)
		if strings.Contains(string(raw), "sk-proj-ARGCANARY1234567890ABCDEFGH") {
			t.Fatal("raw arg secret leaked into scan report")
		}
		got := map[string]int{}
		for _, f := range rep.Findings {
			if f.Server == "pinned-clean" {
				t.Fatalf("unexpected finding on pinned-clean: %+v", f)
			}
			got[f.RuleID]++
		}
		if got["SCAN-SUP-001"] != 1 || got["SCAN-SEC-001"] != 1 {
			t.Fatalf("unexpected findings counts: %+v (all=%+v)", got, rep.Findings)
		}
	})

	t.Run("claude code projects mcpServers and url secret", func(t *testing.T) {
		data := []byte(`{
  "mcpServers": {
    "clean-remote": {
      "type": "http",
      "url": "https://mcp.example.test/v1",
      "headers": {
        "Authorization": "Bearer ${MCP_TOKEN}"
      }
    }
  },
  "projects": {
    "/srv/app": {
      "mcpServers": {
        "url-secret": {
          "type": "http",
          "url": "https://mcp.example.test/sse?token=ghp_URLCANARY1234567890ABCDEFGHIJKLMNOPQ"
        }
      }
    }
  }
}`)
		rep := &Report{}
		scanJSONMCPConfig(rep, "user", "claude", ".claude.json", data)
		if len(rep.Servers) != 2 {
			t.Fatalf("discovered servers: got %d, want 2", len(rep.Servers))
		}
		raw, _ := json.Marshal(rep)
		if strings.Contains(string(raw), "ghp_URLCANARY1234567890ABCDEFGHIJKLMNOPQ") {
			t.Fatal("raw url secret leaked into scan report")
		}
		if len(rep.Findings) != 1 || rep.Findings[0].RuleID != "SCAN-SEC-001" || rep.Findings[0].Server != "url-secret" {
			t.Fatalf("unexpected findings: %+v", rep.Findings)
		}
		ghSum := sha256.Sum256([]byte("ghp_URLCANARY1234567890ABCDEFGHIJKLMNOPQ"))
		wantFP := hex.EncodeToString(ghSum[:6])
		if rep.Findings[0].Fingerprint != wantFP {
			t.Fatalf("SCAN-SEC-001 fingerprint mismatch: got %q want %q", rep.Findings[0].Fingerprint, wantFP)
		}
		sarifBytes, err := rep.ToSARIF("0.7.5")
		if err != nil {
			t.Fatalf("ToSARIF: %v", err)
		}
		if strings.Contains(string(sarifBytes), "ghp_URLCANARY1234567890ABCDEFGHIJKLMNOPQ") {
			t.Fatal("raw url secret leaked into SARIF")
		}
		var parsed struct {
			Runs []struct {
				Results []struct {
					PartialFingerprints map[string]string `json:"partialFingerprints"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
			t.Fatalf("unmarshal sarif: %v", err)
		}
		if gotFP := parsed.Runs[0].Results[0].PartialFingerprints["secretSha256Prefix"]; gotFP != wantFP {
			t.Fatalf("SARIF secretSha256Prefix mismatch: got %q want %q", gotFP, wantFP)
		}
	})

	t.Run("Run discovers opencode kiro trae and amazonq configs", func(t *testing.T) {
		ws := t.TempDir()
		home := t.TempDir()
		files := map[string]string{
			filepath.Join(ws, "opencode.json"):                          `{"mcp":{"oc-ws":{"type":"local","command":["npx","-y","@acme/oc"]}}}`,
			filepath.Join(home, ".config", "opencode", "opencode.json"): `{"mcp":{"oc-home":{"type":"local","command":["npx","@acme/oc@1.0.0"]}}}`,
			filepath.Join(home, ".kiro", "settings", "mcp.json"):        `{"mcpServers":{"kiro-s":{"command":"npx","args":["@acme/kiro@1.0.0"]}}}`,
			filepath.Join(home, ".trae", "mcp.json"):                    `{"mcpServers":{"trae-s":{"command":"npx","args":["@acme/trae@1.0.0"]}}}`,
			filepath.Join(home, ".aws", "amazonq", "mcp.json"):          `{"mcpServers":{"aq-s":{"command":"npx","args":["@acme/aq@1.0.0"]}}}`,
		}
		for p, content := range files {
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		rep, err := Run(Options{WorkspacePath: ws, IncludeHome: true, HomeDir: home})
		if err != nil {
			t.Fatalf("scan.Run: %v", err)
		}
		if rep.ConfigsScanned != 5 || len(rep.Servers) != 5 {
			t.Fatalf("expected 5 configs & 5 servers, got configs=%d servers=%d (%+v)", rep.ConfigsScanned, len(rep.Servers), rep.Servers)
		}
		seen := map[string]bool{}
		for _, s := range rep.Servers {
			seen[s.Name] = true
		}
		for _, name := range []string{"oc-ws", "oc-home", "kiro-s", "trae-s", "aq-s"} {
			if !seen[name] {
				t.Errorf("missing discovered server %q (got %+v)", name, seen)
			}
		}
		if _, err := readConfigBounded(filepath.Join(ws, "opencode.json"), 10); err == nil {
			t.Fatal("expected readConfigBounded to reject oversized file")
		}
	})
}
