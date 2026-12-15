package protect

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectAndRestore_ByteExactRoundTripAndSRT(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	orig := []byte(`{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
    },
    "remote": {
      "url": "https://mcp.example.org/mcp"
    }
  }
}
`)
	if err := os.WriteFile(cfgPath, orig, 0600); err != nil {
		t.Fatal(err)
	}

	res, err := Apply(ProtectOptions{
		ConfigPath:   cfgPath,
		Enforce:      true,
		LockfilePath: "agenttap.lock.json",
	})
	if err != nil {
		t.Fatalf("protect.Apply: %v", err)
	}
	if len(res.WrappedServers) != 1 || res.WrappedServers[0] != "filesystem" {
		t.Fatalf("unexpected wrapped servers: %+v", res)
	}

	wrappedBytes, _ := os.ReadFile(cfgPath)
	var wrappedDoc struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(wrappedBytes, &wrappedDoc); err != nil {
		t.Fatal(err)
	}
	fsEntry := wrappedDoc.MCPServers["filesystem"]
	if fsEntry.Command != "agenttap" || len(fsEntry.Args) < 5 || fsEntry.Args[0] != "wrap" {
		t.Fatalf("expected wrapped command, got %+v", fsEntry)
	}

	// Restore exact original bytes.
	if _, err := Restore(cfgPath); err != nil {
		t.Fatalf("protect.Restore: %v", err)
	}
	restored, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(restored, orig) {
		t.Fatalf("expected exact byte restoration, got:\n%s", string(restored))
	}

	// Verify srt profile export.
	srtPath := filepath.Join(dir, ".srt-settings.json")
	if err := WriteSRTSettings(srtPath, nil); err != nil {
		t.Fatalf("WriteSRTSettings: %v", err)
	}
	srtBytes, _ := os.ReadFile(srtPath)
	if !bytes.Contains(srtBytes, []byte("169.254.169.254")) || !bytes.Contains(srtBytes, []byte("~/.ssh")) {
		t.Fatalf("unexpected srt settings: %s", string(srtBytes))
	}
}
