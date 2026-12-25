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

func TestProtectAndRestore_EdgeCases(t *testing.T) {
	dir := t.TempDir()
	// Unprotect without backup unwraps cleanly in-place, and skips non-string args.
	cfgPath := filepath.Join(dir, "vscode-mcp.json")
	orig := []byte(`{"servers":{"ok":{"command":"node","args":["srv.js","--port","3000"]},"badargs":{"command":"node","args":["ok",123]}}}`)
	if err := os.WriteFile(cfgPath, orig, 0600); err != nil {
		t.Fatal(err)
	}
	res, err := Apply(ProtectOptions{ConfigPath: cfgPath, Roots: []string{"/ws"}, OCSFPath: "/tmp/o.jsonl"})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(res.WrappedServers) != 1 || res.WrappedServers[0] != "ok" || len(res.SkippedServers) != 1 || res.SkippedServers[0] != "badargs" {
		t.Fatalf("unexpected protect result: %+v", res)
	}
	// Second Apply without Force must fail.
	if _, err := Apply(ProtectOptions{ConfigPath: cfgPath}); err == nil {
		t.Fatal("expected error when backup already exists without Force")
	}
	// Re-running Apply with Force skips already-wrapped entry.
	res2, err := Apply(ProtectOptions{ConfigPath: cfgPath, Force: true})
	if err != nil || len(res2.WrappedServers) != 0 {
		t.Fatalf("expected idempotent skip on already-wrapped entry, got %+v err=%v", res2, err)
	}
	// Remove backup and verify Restore unwraps in-place cleanly.
	_ = os.Remove(cfgPath + ".agenttap.bak")
	msg, err := Restore(cfgPath)
	if err != nil || !bytes.Contains([]byte(msg), []byte("unwrapped 1 server")) {
		t.Fatalf("unexpected Restore result: msg=%q err=%v", msg, err)
	}
	after, _ := os.ReadFile(cfgPath)
	var doc struct {
		Servers map[string]struct {
			Command string `json:"command"`
			Args    []any  `json:"args"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(after, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Servers["ok"].Command != "node" || len(doc.Servers["ok"].Args) != 3 {
		t.Fatalf("unexpected unwrapped entry: %+v", doc.Servers["ok"])
	}
	if _, err := Apply(ProtectOptions{}); err == nil {
		t.Fatal("expected error on empty config path")
	}
	if _, err := Restore(""); err == nil {
		t.Fatal("expected error on empty restore path")
	}
	// Restore without backup must preserve entries whose wrapped tail contains non-string args.
	mixedPath := filepath.Join(dir, "mixed.json")
	mixed := []byte(`{"mcpServers":{"weird":{"command":"agenttap","args":["wrap","--","node","srv.js",123]}}}`)
	if err := os.WriteFile(mixedPath, mixed, 0600); err != nil {
		t.Fatal(err)
	}
	msg2, err := Restore(mixedPath)
	if err != nil || !bytes.Contains([]byte(msg2), []byte("unwrapped 0 server")) {
		t.Fatalf("expected Restore to skip malformed wrapped args without dropping elements, got msg=%q err=%v", msg2, err)
	}
}
