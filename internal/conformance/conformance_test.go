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
