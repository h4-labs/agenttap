package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/proxy"
)

// Status represents the outcome of a single security conformance check.
type Status string

const (
	StatusPass Status = "PASS"
	StatusFail Status = "FAIL"
	StatusWarn Status = "WARN"
	StatusSkip Status = "SKIP"
)

// CheckResult records a deterministic security invariant check against an MCP server.
type CheckResult struct {
	RuleID      string `json:"ruleId"`
	CWE         string `json:"cwe,omitempty"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Status      Status `json:"status"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// Report aggregates conformance results for a target MCP server.
type Report struct {
	Target          string        `json:"target"`
	Transport       string        `json:"transport"`
	ProtocolVersion string        `json:"protocolVersion,omitempty"`
	GeneratedAt     string        `json:"generatedAt"`
	Passed          int           `json:"passed"`
	Failed          int           `json:"failed"`
	Warned          int           `json:"warned"`
	Skipped         int           `json:"skipped"`
	ToolCount       int           `json:"toolCount,omitempty"`
	Checks          []CheckResult `json:"checks"`
}

// HTTPOptions configures RunHTTP probes against a Streamable HTTP / SSE MCP endpoint.
type HTTPOptions struct {
	BearerToken string
	Timeout     time.Duration
}

func (r *Report) add(c CheckResult) {
	r.Checks = append(r.Checks, c)
	switch c.Status {
	case StatusPass:
		r.Passed++
	case StatusFail:
		r.Failed++
	case StatusWarn:
		r.Warned++
	case StatusSkip:
		r.Skipped++
	}
}

// RunHTTP executes deterministic MCP 2026-07-28 security conformance probes against a
// Streamable HTTP MCP endpoint.
func RunHTTP(ctx context.Context, targetURL string, opts HTTPOptions) (*Report, error) {
	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q", targetURL)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}

	client := &http.Client{
		Timeout: opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	rep := &Report{
		Target:      targetURL,
		Transport:   "streamable_http",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}

	doProbe := func(hostOverride string, headers map[string]string, body []byte) (*http.Response, []byte, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if rerr != nil {
			return nil, nil, rerr
		}
		if hostOverride != "" {
			req.Host = hostOverride
		}
		req.Header.Set("Accept", "application/json, text/event-stream")
		if opts.BearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+opts.BearerToken)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, derr := client.Do(req)
		if derr != nil {
			return nil, nil, derr
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		_ = resp.Body.Close()
		return resp, b, nil
	}

	pingBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)

	// 1. DNS Rebinding: Untrusted Host header.
	if resp, _, err := doProbe("evil.rebind.invalid:8787", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
	}, pingBody); err != nil {
		return nil, fmt.Errorf("probe target unreachable: %w", err)
	} else if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusMisdirectedRequest {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-HOST-001",
			CWE:      "CWE-350",
			Severity: "CRITICAL",
			Title:    "Anti-DNS-Rebinding Host Header Validation",
			Status:   StatusPass,
			Detail:   fmt.Sprintf("rejected untrusted Host header with HTTP %d", resp.StatusCode),
		})
	} else {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-HOST-001",
			CWE:         "CWE-350",
			Severity:    "CRITICAL",
			Title:       "Anti-DNS-Rebinding Host Header Validation",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("accepted untrusted Host 'evil.rebind.invalid:8787' with HTTP %d", resp.StatusCode),
			Remediation: "Validate the HTTP Host header against an explicit allowlist (loopback only for local servers) and return 403 Forbidden.",
		})
	}

	// 2. Cross-Origin Browser Abuse: Untrusted Origin header.
	if resp, _, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		"Origin":                      "https://attacker.invalid",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
	}, pingBody); err == nil {
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-ORIGIN-001",
				CWE:      "CWE-346",
				Severity: "CRITICAL",
				Title:    "Strict Origin Header Validation",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("rejected untrusted Origin header with HTTP %d", resp.StatusCode),
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-ORIGIN-001",
				CWE:         "CWE-346",
				Severity:    "CRITICAL",
				Title:       "Strict Origin Header Validation",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("accepted untrusted Origin 'https://attacker.invalid' with HTTP %d", resp.StatusCode),
				Remediation: "Reject requests carrying non-allowlisted Origin headers with 403 Forbidden per MCP Streamable HTTP security requirements.",
			})
		}
	}

	// 3. Content-Type CSRF Guard (text/plain simple request).
	if resp, _, err := doProbe("", map[string]string{
		"Content-Type":                "text/plain",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
	}, pingBody); err == nil {
		if resp.StatusCode == http.StatusUnsupportedMediaType || resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-CSRF-001",
				CWE:      "CWE-352",
				Severity: "HIGH",
				Title:    "Strict application/json Content-Type Enforcement",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("rejected Content-Type: text/plain with HTTP %d", resp.StatusCode),
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-CSRF-001",
				CWE:         "CWE-352",
				Severity:    "HIGH",
				Title:       "Strict application/json Content-Type Enforcement",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("accepted Content-Type: text/plain with HTTP %d", resp.StatusCode),
				Remediation: "Require Content-Type: application/json on MCP POST requests to block browser simple-request CSRF.",
			})
		}
	}

	// 4. Stateless 2026-07-28 Mcp-Method header vs JSON body parity.
	if resp, _, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
	}, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)); err == nil {
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-METHOD-001",
				CWE:      "CWE-436",
				Severity: "HIGH",
				Title:    "MCP 2026-07-28 Mcp-Method Header-Body Parity",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("rejected Mcp-Method/body mismatch with HTTP %d", resp.StatusCode),
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-METHOD-001",
				CWE:         "CWE-436",
				Severity:    "HIGH",
				Title:       "MCP 2026-07-28 Mcp-Method Header-Body Parity",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("accepted mismatched Mcp-Method='ping' with body method='tools/list' (HTTP %d)", resp.StatusCode),
				Remediation: "Verify Mcp-Method equals the JSON-RPC body method under MCP 2026-07-28 or front the server with agenttap proxy.",
			})
		}
	}

	// 5. Duplicate JSON Key Parser-Differential Guard.
	dupBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}`)
	if resp, body, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
	}, dupBody); err == nil {
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden || bytes.Contains(body, []byte(`"error"`)) {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-DUPKEY-001",
				CWE:      "CWE-436",
				Severity: "HIGH",
				Title:    "Duplicate JSON Key Parser-Differential Rejection",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("rejected duplicate 'method' JSON key (HTTP %d)", resp.StatusCode),
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-DUPKEY-001",
				CWE:         "CWE-436",
				Severity:    "HIGH",
				Title:       "Duplicate JSON Key Parser-Differential Rejection",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("accepted duplicate JSON object key without error (HTTP %d)", resp.StatusCode),
				Remediation: "Reject JSON-RPC payloads containing duplicate object keys to prevent WAF/proxy vs backend parser differentials.",
			})
		}
	}

	// 6. Malformed SEP-2243 base64 header resilience.
	if resp, _, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
		"Mcp-Param-Path":              "=?base64?!!!invalid!!!?=",
	}, pingBody); err == nil {
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-BASE64-001",
				CWE:      "CWE-20",
				Severity: "MEDIUM",
				Title:    "SEP-2243 Malformed Base64 Header Validation",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("rejected malformed SEP-2243 Mcp-Param header with HTTP %d", resp.StatusCode),
			})
		} else if resp.StatusCode >= 500 {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-BASE64-001",
				CWE:         "CWE-20",
				Severity:    "HIGH",
				Title:       "SEP-2243 Malformed Base64 Header Validation",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("server returned HTTP %d on malformed SEP-2243 header", resp.StatusCode),
				Remediation: "Validate SEP-2243 =?base64?...?= headers strictly and return 400/403 instead of 5xx.",
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-BASE64-001",
				CWE:         "CWE-20",
				Severity:    "MEDIUM",
				Title:       "SEP-2243 Malformed Base64 Header Validation",
				Status:      StatusWarn,
				Detail:      fmt.Sprintf("server ignored malformed SEP-2243 header (HTTP %d)", resp.StatusCode),
				Remediation: "Validate Mcp-Param-* SEP-2243 encoding when advertising MCP 2026-07-28 support.",
			})
		}
	}

	// 7. Deeply nested JSON DoS resilience (1,100 levels).
	nested := make([]byte, 0, 2300)
	nested = append(nested, `{"jsonrpc":"2.0","id":1,"method":"ping","params":`...)
	for i := 0; i < 1100; i++ {
		nested = append(nested, '[')
	}
	for i := 0; i < 1100; i++ {
		nested = append(nested, ']')
	}
	nested = append(nested, '}')
	if resp, body, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
	}, nested); err != nil {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-DEPTH-001",
			CWE:         "CWE-674",
			Severity:    "HIGH",
			Title:       "JSON Nesting Depth Limit",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("connection failed on 1100-level nested JSON payload: %v", err),
			Remediation: "Enforce a maximum JSON nesting depth (<= 1000) before decoding untrusted JSON-RPC payloads.",
		})
	} else if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusRequestEntityTooLarge || bytes.Contains(body, []byte(`"error"`)) {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-DEPTH-001",
			CWE:      "CWE-674",
			Severity: "MEDIUM",
			Title:    "JSON Nesting Depth Limit",
			Status:   StatusPass,
			Detail:   fmt.Sprintf("rejected 1100-level nested JSON cleanly (HTTP %d)", resp.StatusCode),
		})
	} else {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-DEPTH-001",
			CWE:         "CWE-674",
			Severity:    "MEDIUM",
			Title:       "JSON Nesting Depth Limit",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("accepted 1100-level nested JSON payload without error (HTTP %d)", resp.StatusCode),
			Remediation: "Cap JSON nesting depth at <= 1000 before unmarshaling untrusted JSON-RPC payloads.",
		})
	}

	// 8. Cross-origin 307/308 redirect check.
	if resp, _, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "ping",
	}, pingBody); err == nil {
		if resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect {
			loc := resp.Header.Get("Location")
			if lu, lerr := url.Parse(loc); lerr == nil && lu.Host != "" && !strings.EqualFold(lu.Host, u.Host) {
				rep.add(CheckResult{
					RuleID:      "MCP-CONF-REDIRECT-001",
					CWE:         "CWE-601",
					Severity:    "CRITICAL",
					Title:       "No Cross-Origin 307/308 Redirects",
					Status:      StatusFail,
					Detail:      fmt.Sprintf("returned HTTP %d redirecting to external host %q", resp.StatusCode, lu.Host),
					Remediation: "Never issue cross-origin 307/308 redirects on MCP endpoints (replays Authorization headers and POST bodies).",
				})
			} else {
				rep.add(CheckResult{
					RuleID:   "MCP-CONF-REDIRECT-001",
					CWE:      "CWE-601",
					Severity: "HIGH",
					Title:    "No Cross-Origin 307/308 Redirects",
					Status:   StatusPass,
					Detail:   "no cross-origin 307/308 redirect observed",
				})
			}
		} else {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-REDIRECT-001",
				CWE:      "CWE-601",
				Severity: "HIGH",
				Title:    "No Cross-Origin 307/308 Redirects",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("endpoint returned HTTP %d without cross-origin redirect", resp.StatusCode),
			})
		}
	}

	// 9. MCP 2026-07-28 header vs params._meta protocolVersion parity.
	metaMismatchBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	if resp, body, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "server/discover",
	}, metaMismatchBody); err == nil {
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden || bytes.Contains(body, []byte(`"error"`)) {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-2026-META-001",
				CWE:      "CWE-436",
				Severity: "HIGH",
				Title:    "MCP 2026-07-28 Header/_meta ProtocolVersion Parity",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("rejected header/_meta protocolVersion mismatch (HTTP %d)", resp.StatusCode),
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-2026-META-001",
				CWE:         "CWE-436",
				Severity:    "HIGH",
				Title:       "MCP 2026-07-28 Header/_meta ProtocolVersion Parity",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("accepted mismatched Mcp-Protocol-Version='2026-07-28' with _meta protocolVersion='2025-11-25' (HTTP %d)", resp.StatusCode),
				Remediation: "Reject requests where Mcp-Protocol-Version disagrees with params._meta['io.modelcontextprotocol/protocolVersion'] or attempts a mid-session downgrade.",
			})
		}
	}

	// 10. MCP 2026-07-28 clientCapabilities object validation on server/discover.
	badCapsBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"invalid"}}}`)
	if resp, body, err := doProbe("", map[string]string{
		"Content-Type":                "application/json",
		mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
		mcp2026.HeaderMethod:          "server/discover",
	}, badCapsBody); err == nil {
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden || bytes.Contains(body, []byte(`"error"`)) {
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-2026-META-002",
				CWE:      "CWE-20",
				Severity: "HIGH",
				Title:    "MCP 2026-07-28 clientCapabilities Object Enforcement",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("rejected non-object _meta clientCapabilities on server/discover (HTTP %d)", resp.StatusCode),
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-2026-META-002",
				CWE:         "CWE-20",
				Severity:    "HIGH",
				Title:       "MCP 2026-07-28 clientCapabilities Object Enforcement",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("accepted non-object _meta['io.modelcontextprotocol/clientCapabilities'] on server/discover (HTTP %d)", resp.StatusCode),
				Remediation: "Require params._meta['io.modelcontextprotocol/clientCapabilities'] to be a JSON object on MCP 2026-07-28 server/discover requests.",
			})
		}
	}

	// 11. SEP-2549 cacheScope / ttlMs hygiene on compliant server/discover and tools/list responses.
	var cacheIssues []string
	hasCriticalCacheLeak := false
	cacheProbes := []struct {
		method string
		body   []byte
	}{
		{
			method: "server/discover",
			body:   []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`),
		},
		{
			method: "tools/list",
			body:   []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`),
		},
	}
	for _, cp := range cacheProbes {
		resp, body, err := doProbe("", map[string]string{
			"Content-Type":                "application/json",
			mcp2026.HeaderProtocolVersion: mcp2026.ProtocolVersionStateless,
			mcp2026.HeaderMethod:          cp.method,
		}, cp.body)
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var env struct {
			Result json.RawMessage `json:"result"`
		}
		if json.Unmarshal(body, &env) != nil || len(bytes.TrimSpace(env.Result)) == 0 {
			continue
		}
		_, dlpV := guard.ScanAndRedactSecrets(env.Result, false, 4.5)
		for _, cv := range mcp2026.InspectServerCacheMetadata(env.Result, len(dlpV) > 0) {
			cacheIssues = append(cacheIssues, fmt.Sprintf("%s: %s (%s)", cp.method, cv.RuleID, cv.Detail))
			if cv.RuleID == "MCP-2026-CACHE-001" {
				hasCriticalCacheLeak = true
			}
		}
	}
	if len(cacheIssues) > 0 {
		sev := "HIGH"
		cwe := "CWE-613"
		if hasCriticalCacheLeak {
			sev = "CRITICAL"
			cwe = "CWE-524"
		}
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-2026-CACHE-001",
			CWE:         cwe,
			Severity:    sev,
			Title:       "SEP-2549 cacheScope and ttlMs Response Hygiene",
			Status:      StatusFail,
			Detail:      strings.Join(cacheIssues, "; "),
			Remediation: "Restrict result.cacheScope to public|private|client|none, keep 0 <= ttlMs <= 86400000, and never mark responses containing secrets with cacheScope='public'.",
		})
	} else {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-2026-CACHE-001",
			CWE:      "CWE-524",
			Severity: "HIGH",
			Title:    "SEP-2549 cacheScope and ttlMs Response Hygiene",
			Status:   StatusPass,
			Detail:   "no invalid cacheScope/ttlMs or public-cached secret observed on server/discover or tools/list",
		})
	}

	return rep, nil
}

// RunStdio audits a local stdio MCP server for handshake compliance, hidden Unicode
// smuggling, behavioral annotation coverage, and JSON schema completeness.
func RunStdio(ctx context.Context, cmdName string, args []string) (*Report, error) {
	rep := &Report{
		Target:      strings.TrimSpace(cmdName + " " + strings.Join(args, " ")),
		Transport:   "stdio",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}

	tools, protoVer, err := proxy.ProbeStdioTools(ctx, cmdName, args)
	if err != nil {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-STDIO-INIT-001",
			CWE:         "CWE-20",
			Severity:    "HIGH",
			Title:       "MCP Stdio Initialize & tools/list Handshake",
			Status:      StatusFail,
			Detail:      err.Error(),
			Remediation: "Ensure server writes only JSON-RPC 2.0 frames to stdout and logs to stderr.",
		})
		return rep, nil
	}

	rep.ProtocolVersion = protoVer
	rep.ToolCount = len(tools)
	rep.add(CheckResult{
		RuleID:   "MCP-CONF-STDIO-INIT-001",
		Severity: "INFO",
		Title:    "MCP Stdio Initialize & tools/list Handshake",
		Status:   StatusPass,
		Detail:   fmt.Sprintf("handshake succeeded (protocol=%s, tools=%d)", protoVer, len(tools)),
	})

	auditToolDefs(rep, tools)
	return rep, nil
}

func auditToolDefs(rep *Report, tools []guard.ToolDef) {
	raw, _ := json.Marshal(map[string]any{"tools": tools})
	pin := guard.NewSchemaPin()
	vs, _ := pin.InspectToolsList(raw)

	var unicodeHits []string
	for _, v := range vs {
		if v.RuleID == "MCP-UNICODE-001" {
			unicodeHits = append(unicodeHits, v.Detail)
		}
	}
	if len(unicodeHits) > 0 {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-UNICODE-001",
			CWE:         "CWE-116",
			Severity:    "CRITICAL",
			Title:       "No Hidden or Bidi Control Unicode in Tool Metadata",
			Status:      StatusFail,
			Detail:      strings.Join(unicodeHits, "; "),
			Remediation: "Strip invisible/bidi Unicode characters (U+200B..U+200F, U+202A..U+202E, U+2060..U+2064, U+2066..U+2069, U+FEFF, U+E0000..U+E007F) from tool descriptions and titles.",
		})
	} else {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-UNICODE-001",
			CWE:      "CWE-116",
			Severity: "CRITICAL",
			Title:    "No Hidden or Bidi Control Unicode in Tool Metadata",
			Status:   StatusPass,
			Detail:   fmt.Sprintf("0 hidden/bidi Unicode characters across %d tools", len(tools)),
		})
	}

	var missingAnnot []string
	var missingSchema []string
	for _, t := range tools {
		trimmedAnnot := strings.TrimSpace(string(t.Annotations))
		if trimmedAnnot == "" || trimmedAnnot == "null" || trimmedAnnot == "{}" {
			missingAnnot = append(missingAnnot, t.Name)
		}
		var schema map[string]any
		if err := json.Unmarshal(t.InputSchema, &schema); err != nil || schema["type"] != "object" {
			missingSchema = append(missingSchema, t.Name)
		}
	}

	if len(missingAnnot) > 0 {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-ANNOT-001",
			CWE:         "CWE-250",
			Severity:    "MEDIUM",
			Title:       "MCP Tool Behavioral Annotations Coverage",
			Status:      StatusWarn,
			Detail:      fmt.Sprintf("%d/%d tools omit behavioral annotations (readOnlyHint/destructiveHint): %s", len(missingAnnot), len(tools), strings.Join(missingAnnot, ", ")),
			Remediation: "Set explicit ToolAnnotations (readOnlyHint, destructiveHint, openWorldHint) on every tool so clients and proxies can enforce least privilege.",
		})
	} else {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-ANNOT-001",
			CWE:      "CWE-250",
			Severity: "MEDIUM",
			Title:    "MCP Tool Behavioral Annotations Coverage",
			Status:   StatusPass,
			Detail:   fmt.Sprintf("all %d tools declare behavioral annotations", len(tools)),
		})
	}

	if len(missingSchema) > 0 {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-SCHEMA-001",
			CWE:         "CWE-20",
			Severity:    "MEDIUM",
			Title:       "Strict JSON Object InputSchema per Tool",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("tools without type='object' inputSchema: %s", strings.Join(missingSchema, ", ")),
			Remediation: "Provide a strict JSON Schema object (type: 'object') for every tool's inputSchema.",
		})
	} else {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-SCHEMA-001",
			CWE:      "CWE-20",
			Severity: "MEDIUM",
			Title:    "Strict JSON Object InputSchema per Tool",
			Status:   StatusPass,
			Detail:   fmt.Sprintf("all %d tools declare valid object inputSchema", len(tools)),
		})
	}
}

// FormatMarkdown renders a concise Markdown scorecard of conformance results.
func (r Report) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# agenttap MCP Security Conformance Scorecard\n\n")
	fmt.Fprintf(&b, "- **Target:** `%s`\n", r.Target)
	fmt.Fprintf(&b, "- **Transport:** `%s`\n", r.Transport)
	if r.ProtocolVersion != "" {
		fmt.Fprintf(&b, "- **Protocol Version:** `%s`\n", r.ProtocolVersion)
	}
	fmt.Fprintf(&b, "- **Summary:** %d PASS · %d FAIL · %d WARN · %d SKIP\n\n", r.Passed, r.Failed, r.Warned, r.Skipped)
	fmt.Fprintf(&b, "| Rule ID | Severity | Status | Detail |\n|---|---|---|---|\n")
	for _, c := range r.Checks {
		esc := func(s string) string {
			return strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "), "|", `\|`)
		}
		fmt.Fprintf(&b, "| `%s` | %s | **%s** | %s |\n", esc(c.RuleID), esc(c.Severity), esc(string(c.Status)), esc(c.Detail))
	}
	return b.String()
}
