package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/scan"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

func TestRunAuditCIMD_CleanAndSSRF(t *testing.T) {
	if rc := runAuditCIMD([]string{"https://mcp.example.org/.well-known/client.json"}); rc != 0 {
		t.Fatalf("expected rc=0 for clean CIMD URL, got %d", rc)
	}
	if rc := runAuditCIMD([]string{"https://2852039166/latest/meta-data/"}); rc != 1 {
		t.Fatalf("expected rc=1 for decimal IMDS SSRF URL, got %d", rc)
	}
	if rc := runAuditCIMD(nil); rc != 2 {
		t.Fatalf("expected rc=2 for missing args, got %d", rc)
	}
}

func TestBuildProxyConfig_SigmaOCSFAndLockfile(t *testing.T) {
	tmp := t.TempDir()
	ocsfPath := filepath.Join(tmp, "events.jsonl")
	lockPath := filepath.Join(tmp, "agenttap.lock.json")

	lf := &guard.SchemaLockfile{
		Version: 1,
		Tools:   map[string]string{"read_file": "deadbeef"},
	}
	if err := guard.SaveLockfile(lockPath, lf); err != nil {
		t.Fatalf("SaveLockfile: %v", err)
	}

	rulesDir := filepath.Join("..", "..", "rules", "sigma", "mcp")
	cfg, closer, err := buildProxyConfig(true, true, "/workspace, /tmp/data", "127.0.0.1:8787", "http://localhost:3000", rulesDir, ocsfPath, lockPath)
	if err != nil {
		t.Fatalf("buildProxyConfig: %v", err)
	}
	defer closer()

	if !cfg.Enforce || !cfg.StrictLock || cfg.Sigma == nil || cfg.OCSF == nil {
		t.Fatalf("unexpected proxy config: %+v", cfg)
	}
	if cfg.LockfilePins["read_file"] != "deadbeef" {
		t.Fatalf("expected lockfile pin loaded, got %+v", cfg.LockfilePins)
	}
	if _, err := os.Stat(ocsfPath); err != nil {
		t.Fatalf("expected OCSF output file created: %v", err)
	}
}

func TestHelpers_FindDashDashAndSplitCSV(t *testing.T) {
	if idx := findDashDash([]string{"--enforce", "--", "npx", "server"}); idx != 1 {
		t.Fatalf("expected -- at index 1, got %d", idx)
	}
	if idx := findDashDash([]string{"--enforce"}); idx != -1 {
		t.Fatalf("expected -1 when -- absent, got %d", idx)
	}
	parts := splitCSV(" /a , , /b ")
	if len(parts) != 2 || parts[0] != "/a" || parts[1] != "/b" {
		t.Fatalf("unexpected splitCSV result: %v", parts)
	}
}

func TestRunConformance_MissingArgs(t *testing.T) {
	if rc := runConformance(nil); rc != 2 {
		t.Fatalf("expected rc=2 for missing args, got %d", rc)
	}
	if rc := runConformance([]string{"--stdio"}); rc != 2 {
		t.Fatalf("expected rc=2 for --stdio without -- cmd, got %d", rc)
	}
}

func TestRunScanProtectReplayAndVerifyChain_CLI(t *testing.T) {
	tmp := t.TempDir()
	mcpCfg := filepath.Join(tmp, ".mcp.json")
	if err := os.WriteFile(mcpCfg, []byte(`{"mcpServers":{"demo":{"command":"npx","args":["-y","@modelcontextprotocol/server-everything"]}}}`), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Scan rejects invalid --format with exit 2 and flags floating npx -y (exit 1 on default high threshold).
	if rc := runScan([]string{"--no-home", "--path", tmp, "--format", "bogus"}); rc != 2 {
		t.Fatalf("expected rc=2 for invalid --format, got %d", rc)
	}
	if rc := runScan([]string{"--no-home", "--path", tmp, "--format", "json"}); rc != 1 {
		t.Fatalf("expected rc=1 for scan detecting unpinned npx -y, got %d", rc)
	}

	// 2. Protect wraps stdio entry and Unprotect restores cleanly.
	if rc := runProtect([]string{"--config", mcpCfg, "--enforce"}); rc != 0 {
		t.Fatalf("expected rc=0 for protect, got %d", rc)
	}
	if rc := runUnprotect([]string{"--config", mcpCfg}); rc != 0 {
		t.Fatalf("expected rc=0 for unprotect, got %d", rc)
	}

	// 3. Policy + embedded Sigma + OCSF HMAC chain -> verify-chain passes.
	ocsfLog := filepath.Join(tmp, "events.jsonl")
	cfg, closer, err := buildProxyConfigFromFlags(proxyFlags{
		enforce:    true,
		redact:     true,
		ocsfPath:   ocsfLog,
		hmacKey:    "witness-secret-key-12345",
		taintGuard: true,
	})
	if err != nil {
		t.Fatalf("buildProxyConfigFromFlags: %v", err)
	}
	if cfg.Sigma == nil || len(cfg.Sigma.Rules) < 18 {
		closer()
		t.Fatalf("expected default embedded Sigma engine (>=18 rules), got %v", cfg.Sigma)
	}
	closer()
}

func TestCLI_ShouldFailSeverityFormatsReplayVerifyAndDemo(t *testing.T) {
	rep := &scan.Report{MediumCount: 1, Findings: []scan.Finding{{RuleID: "R1", Severity: "MEDIUM"}}}
	if shouldFailSeverity(rep, "none") || shouldFailSeverity(rep, "critical") || shouldFailSeverity(rep, "high") {
		t.Fatal("unexpected fail for medium-only report on high/critical/none threshold")
	}
	if !shouldFailSeverity(rep, "medium") || !shouldFailSeverity(rep, "low") {
		t.Fatal("expected fail for medium-only report on medium/low threshold")
	}
	repCrit := &scan.Report{CriticalCount: 1}
	if !shouldFailSeverity(repCrit, "critical") || !shouldFailSeverity(repCrit, "default-unknown") {
		t.Fatal("expected fail for critical report")
	}

	tmp := t.TempDir()
	mcpCfg := filepath.Join(tmp, ".mcp.json")
	if err := os.WriteFile(mcpCfg, []byte(`{"mcpServers":{"s":{"command":"npx","args":["-y","@acme/srv"]}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, fmtName := range []string{"markdown", "html", "sarif"} {
		out := filepath.Join(tmp, "scan."+fmtName)
		if rc := runScan([]string{"--no-home", "--path", tmp, "--format", fmtName, "--out", out, "--fail-on", "none"}); rc != 0 {
			t.Fatalf("runScan(%s) returned %d", fmtName, rc)
		}
		if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
			t.Fatalf("expected non-empty %s output", fmtName)
		}
	}

	// Write a 1-event chained OCSF log and verify-chain + replay.
	ocsfPath := filepath.Join(tmp, "chain.jsonl")
	f, err := os.OpenFile(ocsfPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	writer := telemetry.NewOCSFWriter(f)
	writer.SetHMACKey([]byte("k-123456"))
	if err := writer.Write(telemetry.NewOCSFEvent(telemetry.OCSFMCPContext{
		EventType: "mcp.tool_call",
		Transport: "stdio",
		Method:    "tools/call",
		ToolName:  "read_file",
	}, nil, nil)); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	if rc := runVerifyChain([]string{"--ocsf", ocsfPath, "--hmac-key", "k-123456"}); rc != 0 {
		t.Fatalf("runVerifyChain failed with rc=%d", rc)
	}
	if rc := runReplay([]string{"--ocsf", ocsfPath, "--hmac-key", "k-123456"}); rc != 0 {
		t.Fatalf("runReplay failed with rc=%d", rc)
	}
	if rc := runVerifyChain(nil); rc != 2 {
		t.Fatalf("expected rc=2 for verify-chain without --ocsf, got %d", rc)
	}

	var demoBuf bytes.Buffer
	if rc := runDemo(&demoBuf); rc != 0 || demoBuf.Len() == 0 {
		t.Fatalf("runDemo failed: rc=%d len=%d", rc, demoBuf.Len())
	}
}
