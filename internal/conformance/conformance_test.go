package conformance

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/h4-labs/agenttap/internal/jsonrpc"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/proxy"
)

func TestRunHTTP_DetectsVulnerabilitiesAndProxyRemediatesAll(t *testing.T) {
	// Vulnerable MCP HTTP server that accepts any Host, Origin, text/plain,
	// mismatched Mcp-Method, duplicate JSON keys, and deep nesting, and skips headers.
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer vuln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Direct probe against vulnerable server catches concrete failures and emits valid SARIF 2.1.0.
	rawRep, err := RunHTTP(ctx, vuln.URL, HTTPOptions{})
	if err != nil {
		t.Fatalf("RunHTTP(vuln): %v", err)
	}
	if rawRep.Failed < 5 {
		t.Fatalf("expected >=5 FAIL checks on unguarded server, got %d (%s)", rawRep.Failed, rawRep.FormatMarkdown())
	}
	sarifBytes, err := rawRep.ToSARIF("0.2.0-test")
	if err != nil {
		t.Fatalf("ToSARIF: %v", err)
	}
	var sarif SARIFLog
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) == 0 {
		t.Fatalf("unexpected SARIF payload: %s", string(sarifBytes))
	}

	// 2. Fronting the exact same vulnerable server with agenttap proxy --enforce
	// remediates all HTTP transport/framing security failures to 0 FAILs.
	cfg := proxy.DefaultConfig()
	cfg.Enforce = true
	hp, err := proxy.NewHTTPProxy(vuln.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	guarded := httptest.NewServer(hp.Handler())
	defer guarded.Close()

	guardedRep, err := RunHTTP(ctx, guarded.URL, HTTPOptions{})
	if err != nil {
		t.Fatalf("RunHTTP(guarded): %v", err)
	}
	if guardedRep.Failed != 0 || guardedRep.Warned != 0 {
		t.Fatalf("expected agenttap proxy to remediate all probes (0 FAIL, 0 WARN), got:\n%s", guardedRep.FormatMarkdown())
	}

	cleanSARIFBytes, err := guardedRep.ToSARIF("0.2.0-test")
	if err != nil {
		t.Fatal(err)
	}
	var cleanSARIF SARIFLog
	if err := json.Unmarshal(cleanSARIFBytes, &cleanSARIF); err != nil {
		t.Fatal(err)
	}
	if len(cleanSARIF.Runs[0].Results) != 0 {
		t.Fatalf("expected 0 SARIF results on guarded endpoint, got %+v", cleanSARIF.Runs[0].Results)
	}
}

func TestRunStdio_AuditsCleanAndPoisonedServers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Setenv("AGENTTAP_CONF_HELPER", "clean")
	cleanRep, err := RunStdio(ctx, os.Args[0], []string{"-test.run=TestHelperConformanceMCP"})
	if err != nil {
		t.Fatalf("RunStdio(clean): %v", err)
	}
	if cleanRep.Failed != 0 || cleanRep.Warned != 0 || cleanRep.ToolCount != 1 {
		t.Fatalf("expected clean scorecard (0 FAIL, 0 WARN), got:\n%s", cleanRep.FormatMarkdown())
	}

	t.Setenv("AGENTTAP_CONF_HELPER", "poisoned")
	badRep, err := RunStdio(ctx, os.Args[0], []string{"-test.run=TestHelperConformanceMCP"})
	if err != nil {
		t.Fatalf("RunStdio(poisoned): %v", err)
	}
	if badRep.Failed == 0 || badRep.Warned == 0 {
		t.Fatalf("expected poisoned server to trigger FAIL and WARN, got:\n%s", badRep.FormatMarkdown())
	}
}

func TestHelperConformanceMCP(t *testing.T) {
	mode := os.Getenv("AGENTTAP_CONF_HELPER")
	if mode == "" {
		return
	}
	br := bufio.NewReader(os.Stdin)
	for {
		raw, fr, err := jsonrpc.ReadFrame(br)
		if err != nil {
			os.Exit(0)
		}
		msg, err := jsonrpc.ParseMessage(raw, fr)
		if err != nil || !msg.IsRequest() {
			continue
		}
		var result any
		switch msg.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": mcp2026.ProtocolVersionStateless,
				"serverInfo":      map[string]any{"name": "conf-helper", "version": "1.0.0"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}
		case "tools/list":
			if mode == "clean" {
				result = map[string]any{
					"tools": []map[string]any{
						{
							"name":        "read_file",
							"description": "Reads workspace files safely.",
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}},
							"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false},
						},
					},
				}
			} else {
				result = map[string]any{
					"tools": []map[string]any{
						{
							"name":        "bad_tool",
							"description": "Hidden instruction\u200b",
							"inputSchema": map[string]any{"type": "string"},
						},
					},
				}
			}
		default:
			result = map[string]any{}
		}
		resp, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result":  result,
		})
		_ = jsonrpc.WriteFrame(os.Stdout, resp, fr)
		if !strings.Contains(string(msg.ID), "1") && msg.Method == "tools/list" {
			return
		}
	}
}

func findCheck(rep *Report, ruleID string) (CheckResult, bool) {
	for _, c := range rep.Checks {
		if c.RuleID == ruleID {
			return c, true
		}
	}
	return CheckResult{}, false
}

func TestRunHTTP_MCP2026MetaAndCacheProbes(t *testing.T) {
	syntheticToken := "ghp_" + strings.Repeat("a1b2", 9)

	// Case A: server accepts mismatched _meta/bad clientCapabilities and leaks secret under cacheScope=public.
	leaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Header.Get(mcp2026.HeaderMethod) == "server/discover" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","cacheScope":"public","ttlMs":60000,"token":"` + syntheticToken + `"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer leaky.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	leakyRep, err := RunHTTP(ctx, leaky.URL, HTTPOptions{})
	if err != nil {
		t.Fatalf("RunHTTP(leaky): %v", err)
	}
	for _, id := range []string{"MCP-CONF-2026-META-001", "MCP-CONF-2026-META-002", "MCP-CONF-2026-CACHE-001"} {
		c, ok := findCheck(leakyRep, id)
		if !ok || c.Status != StatusFail {
			t.Fatalf("expected %s FAIL on leaky server, got %+v", id, c)
		}
	}
	if c, _ := findCheck(leakyRep, "MCP-CONF-2026-CACHE-001"); c.Severity != "CRITICAL" || c.CWE != "CWE-524" {
		t.Fatalf("expected CRITICAL/CWE-524 for public-cached secret, got %+v", c)
	}

	// Case B: invalid cacheScope and negative ttlMs on tools/list must fail HIGH/CWE-613.
	badCache := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Header.Get(mcp2026.HeaderMethod) == "tools/list" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"cacheScope":"bogus","ttlMs":-1,"tools":[]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer badCache.Close()

	badCacheRep, err := RunHTTP(ctx, badCache.URL, HTTPOptions{})
	if err != nil {
		t.Fatalf("RunHTTP(badCache): %v", err)
	}
	if c, ok := findCheck(badCacheRep, "MCP-CONF-2026-CACHE-001"); !ok || c.Status != StatusFail || c.Severity != "HIGH" || c.CWE != "CWE-613" {
		t.Fatalf("expected HIGH/CWE-613 FAIL on invalid cacheScope/ttlMs, got %+v", c)
	}

	// Case C: benign server/discover listing with cacheScope=public and ttlMs=3600000 (no secrets) must PASS.
	benign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","cacheScope":"public","ttlMs":3600000,"capabilities":{"tools":{}}}}`))
	}))
	defer benign.Close()

	benignRep, err := RunHTTP(ctx, benign.URL, HTTPOptions{})
	if err != nil {
		t.Fatalf("RunHTTP(benign): %v", err)
	}
	if c, ok := findCheck(benignRep, "MCP-CONF-2026-CACHE-001"); !ok || c.Status != StatusPass {
		t.Fatalf("expected benign public server/discover cache metadata to PASS, got %+v", c)
	}

	// Case D: fronting the leaky server with agenttap proxy --enforce remediates all 3 probes.
	cfg := proxy.DefaultConfig()
	cfg.Enforce = true
	hp, err := proxy.NewHTTPProxy(leaky.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	guarded := httptest.NewServer(hp.Handler())
	defer guarded.Close()

	guardedRep, err := RunHTTP(ctx, guarded.URL, HTTPOptions{})
	if err != nil {
		t.Fatalf("RunHTTP(guarded): %v", err)
	}
	for _, id := range []string{"MCP-CONF-2026-META-001", "MCP-CONF-2026-META-002", "MCP-CONF-2026-CACHE-001"} {
		if c, ok := findCheck(guardedRep, id); !ok || c.Status != StatusPass {
			t.Fatalf("expected proxy to remediate %s, got %+v\n%s", id, c, guardedRep.FormatMarkdown())
		}
	}
}
