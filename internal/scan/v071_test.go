package scan

import (
	"encoding/json"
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
	})
}
