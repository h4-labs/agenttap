package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/jsonrpc"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

// Config controls enforcement and telemetry behavior for both stdio and HTTP proxies.
type Config struct {
	Enforce           bool
	RedactSecrets     bool
	EntropyThreshold  float64
	AllowedHosts      []string
	AllowedOrigins    []string
	Roots             guard.RootsPolicy
	Sampling          mcp2026.SamplingPolicy
	Elicitation       mcp2026.ElicitationPolicy
	Sigma             *telemetry.SigmaEngine
	OCSF              *telemetry.OCSFWriter
	LockfilePins      map[string]string
	StrictLock        bool
	OnEvent           func(telemetry.OCSFEvent)
}

func DefaultConfig() Config {
	return Config{
		Enforce:          false,
		RedactSecrets:    true,
		EntropyThreshold: 4.5,
		Roots:            guard.DefaultRootsPolicy(),
	}
}

// HTTPProxy is a transparent reverse proxy for Streamable HTTP and SSE MCP servers.
// It enforces strict Host and Origin checks (anti-DNS-rebinding), MCP 2026-07-28 header
// invariants, blocks cross-origin 307/308 redirects, inspects SSE frames incrementally,
// and emits OCSF JSONL telemetry evaluated against Sigma v2 rules.
type HTTPProxy struct {
	Target *url.URL
	Cfg    Config
	Pin    *guard.SchemaPin
}

func NewHTTPProxy(targetURL string, cfg Config) (*HTTPProxy, error) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q", targetURL)
	}
	pin := guard.NewSchemaPin()
	if len(cfg.LockfilePins) > 0 {
		if cfg.StrictLock {
			pin.SeedStrict(cfg.LockfilePins)
		} else {
			pin.Seed(cfg.LockfilePins)
		}
	}
	return &HTTPProxy{
		Target: u,
		Cfg:    cfg,
		Pin:    pin,
	}, nil
}

func (hp *HTTPProxy) Handler() http.Handler {
	rp := httputil.NewSingleHostReverseProxy(hp.Target)
	rp.FlushInterval = -1

	rp.ModifyResponse = func(resp *http.Response) error {
		// Block cross-origin 307/308 redirects that can replay Authorization headers or POST bodies.
		if resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect {
			if loc := resp.Header.Get("Location"); loc != "" {
				if lu, err := url.Parse(loc); err == nil && lu.Host != "" && !strings.EqualFold(lu.Host, hp.Target.Host) {
					v := mcp2026.Violation{
						RuleID:   "MCP-HTTP-REDIRECT-001",
						Severity: "CRITICAL",
						Title:    "Cross-Origin 307/308 Redirect Blocked",
						Detail:   fmt.Sprintf("blocked %d redirect to external host %q", resp.StatusCode, lu.Host),
					}
					hp.emit(telemetry.OCSFMCPContext{
						EventType: "mcp.http_response",
						Transport: "streamable_http",
						Direction: "server->client",
						Method:    resp.Request.Method + " " + resp.Request.URL.Path,
						Blocked:   true,
					}, []mcp2026.Violation{v})
					return replaceWithJSONRPCError(resp, http.StatusBadGateway, "agenttap: cross-origin redirect blocked")
				}
			}
		}

		if resp.Body == nil {
			return nil
		}
		protoVer := resp.Request.Header.Get(mcp2026.HeaderProtocolVersion)
		if ct := strings.ToLower(resp.Header.Get("Content-Type")); strings.Contains(ct, "text/event-stream") {
			resp.Body = newSSEInspectReader(resp.Body, hp, protoVer)
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
			return nil
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, jsonrpc.MaxMessageBytes))
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		out, blocked, blockMsg := hp.inspectServerPayload(body, "streamable_http", protoVer)
		if blocked {
			return replaceWithJSONRPCError(resp, http.StatusForbidden, blockMsg)
		}
		resp.Body = io.NopCloser(bytes.NewReader(out))
		resp.ContentLength = int64(len(out))
		resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
		return nil
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validateHost(r.Host, hp.Cfg.AllowedHosts) {
			v := mcp2026.Violation{
				RuleID:   "MCP-HOST-001",
				Severity: "CRITICAL",
				Title:    "Untrusted Host Header Rejected (Anti-DNS-Rebinding)",
				Detail:   fmt.Sprintf("rejected Host %q", r.Host),
			}
			hp.emit(telemetry.OCSFMCPContext{
				EventType: "mcp.http_request",
				Transport: "streamable_http",
				Direction: "client->server",
				Method:    r.Method + " " + r.URL.Path,
				Blocked:   true,
			}, []mcp2026.Violation{v})
			http.Error(w, "agenttap: untrusted Host header rejected", http.StatusForbidden)
			return
		}

		if origin := r.Header.Get("Origin"); !validateOrigin(origin, hp.Cfg.AllowedOrigins) {
			v := mcp2026.Violation{
				RuleID:   "MCP-ORIGIN-001",
				Severity: "CRITICAL",
				Title:    "Untrusted Origin Header Rejected (Anti-DNS-Rebinding)",
				Detail:   fmt.Sprintf("rejected Origin %q", origin),
			}
			hp.emit(telemetry.OCSFMCPContext{
				EventType: "mcp.http_request",
				Transport: "streamable_http",
				Direction: "client->server",
				Method:    r.Method + " " + r.URL.Path,
				Blocked:   true,
			}, []mcp2026.Violation{v})
			http.Error(w, "agenttap: untrusted Origin header rejected", http.StatusForbidden)
			return
		}

		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(r.Body, jsonrpc.MaxMessageBytes))
			_ = r.Body.Close()
		}

		var violations []mcp2026.Violation
		violations = append(violations, mcp2026.ValidateStreamableRequest(r, body)...)

		ctx := telemetry.OCSFMCPContext{
			EventType:       "mcp.http_request",
			Transport:       "streamable_http",
			Direction:       "client->server",
			ProtocolVersion: r.Header.Get(mcp2026.HeaderProtocolVersion),
			Method:          r.Method + " " + r.URL.Path,
			Bytes:           len(body),
		}

		if len(bytes.TrimSpace(body)) > 0 {
			if msg, err := jsonrpc.ParseMessage(body, jsonrpc.FramingNDJSON); err != nil {
				violations = append(violations, mcp2026.Violation{
					RuleID:   "MCP-JSON-001",
					Severity: "HIGH",
					Title:    "Malformed or Overly Nested JSON-RPC Payload",
					Detail:   err.Error(),
				})
			} else {
				if msg.Method != "" {
					ctx.Method = msg.Method
				}
				ctx.RequestID = msg.IDString()
				if msg.Method == "tools/call" {
					ctx.EventType = "mcp.tool_call"
					ctx.ToolName = extractToolName(msg.Params)
					ctx.ArgumentsRaw = string(msg.Params)
					violations = append(violations, hp.Cfg.Roots.InspectToolArgs(ctx.ToolName, msg.Params)...)
				}
			}
		}

		redacted, dlpV := guard.ScanAndRedactSecrets(body, hp.Cfg.RedactSecrets, hp.Cfg.EntropyThreshold)
		violations = append(violations, dlpV...)
		if len(dlpV) > 0 && hp.Cfg.RedactSecrets {
			ctx.Redacted = true
			body = redacted
		}

		ev := hp.emit(ctx, violations)
		if hp.Cfg.Enforce && (len(violations) > 0 || len(ev.SigmaMatches) > 0) {
			http.Error(w, "agenttap: request blocked by MCP security policy", http.StatusForbidden)
			return
		}

		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		rp.ServeHTTP(w, r)
	})
}

func (hp *HTTPProxy) inspectServerPayload(body []byte, transport, protoVer string) ([]byte, bool, string) {
	ctx := telemetry.OCSFMCPContext{
		EventType:       "mcp.tool_response",
		Transport:       transport,
		Direction:       "server->client",
		ProtocolVersion: protoVer,
		Bytes:           len(body),
	}
	var violations []mcp2026.Violation

	if msg, err := jsonrpc.ParseMessage(body, jsonrpc.FramingNDJSON); err == nil {
		ctx.RequestID = msg.IDString()
		if msg.IsRequest() {
			ctx.Method = msg.Method
			switch msg.Method {
			case "sampling/createMessage":
				ctx.EventType = "mcp.sampling"
			case "elicitation/create":
				ctx.EventType = "mcp.elicitation"
			}
			violations = append(violations, mcp2026.InspectServerInitiatedRequest(
				protoVer, msg.Method, msg.Params, hp.Cfg.Sampling, hp.Cfg.Elicitation,
			)...)
		}
		if msg.IsResponse() && len(msg.Result) > 0 && bytes.Contains(msg.Result, []byte(`"tools"`)) {
			pinV, _ := hp.Pin.InspectToolsList(msg.Result)
			violations = append(violations, pinV...)
		}
	}

	redacted, dlpV := guard.ScanAndRedactSecrets(body, hp.Cfg.RedactSecrets, hp.Cfg.EntropyThreshold)
	violations = append(violations, dlpV...)
	if len(dlpV) > 0 && hp.Cfg.RedactSecrets {
		ctx.Redacted = true
		body = redacted
	}

	if hp.Cfg.Enforce && len(violations) > 0 {
		ctx.Blocked = true
	}
	ev := hp.emit(ctx, violations)
	if hp.Cfg.Enforce && (len(violations) > 0 || len(ev.SigmaMatches) > 0) {
		return nil, true, "agenttap: server payload blocked by MCP security policy"
	}
	return body, false, ""
}

func (hp *HTTPProxy) emit(ctx telemetry.OCSFMCPContext, violations []mcp2026.Violation) telemetry.OCSFEvent {
	draft := telemetry.NewOCSFEvent(ctx, violations, nil)
	matches := hp.Cfg.Sigma.Evaluate(draft.FlatFields())
	ev := telemetry.NewOCSFEvent(ctx, violations, matches)
	_ = hp.Cfg.OCSF.Write(ev)
	if hp.Cfg.OnEvent != nil {
		hp.Cfg.OnEvent(ev)
	}
	return ev
}

func validateHost(hostHeader string, allowed []string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return false
	}
	hostname := h
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		hostname = parsed
	} else {
		hostname = strings.Trim(h, "[]")
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if len(allowed) > 0 {
		for _, a := range allowed {
			a = strings.ToLower(strings.TrimSpace(a))
			if a == "*" || a == hostname || a == strings.ToLower(h) {
				return true
			}
		}
		return false
	}
	return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
}

func validateOrigin(origin string, allowed []string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return true
	}
	if len(allowed) > 0 {
		for _, a := range allowed {
			if a == "*" || strings.EqualFold(strings.TrimSpace(a), origin) {
				return true
			}
		}
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func extractToolName(params json.RawMessage) string {
	var p struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(params, &p) == nil {
		return p.Name
	}
	return ""
}

func replaceWithJSONRPCError(resp *http.Response, status int, msg string) error {
	errJSON, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    -32003,
			"message": msg,
		},
	})
	resp.StatusCode = status
	resp.Status = fmt.Sprintf("%d %s", status, http.StatusText(status))
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Del("Location")
	resp.Body = io.NopCloser(bytes.NewReader(errJSON))
	resp.ContentLength = int64(len(errJSON))
	resp.Header.Set("Content-Length", strconv.Itoa(len(errJSON)))
	return nil
}

type sseInspectReader struct {
	src      io.ReadCloser
	br       *bufio.Reader
	hp       *HTTPProxy
	protoVer string
	pending  bytes.Buffer
	eof      bool
}

func newSSEInspectReader(src io.ReadCloser, hp *HTTPProxy, protoVer string) *sseInspectReader {
	return &sseInspectReader{
		src:      src,
		br:       bufio.NewReaderSize(src, 64*1024),
		hp:       hp,
		protoVer: protoVer,
	}
}

func (sr *sseInspectReader) Read(p []byte) (int, error) {
	if sr.pending.Len() > 0 {
		return sr.pending.Read(p)
	}
	if sr.eof {
		return 0, io.EOF
	}
	line, err := sr.br.ReadBytes('\n')
	if err != nil && err != io.EOF {
		return 0, err
	}
	if err == io.EOF {
		sr.eof = true
		if len(line) == 0 {
			return 0, io.EOF
		}
	}
	trimmed := bytes.TrimRight(line, "\r\n")
	if bytes.HasPrefix(trimmed, []byte("data:")) {
		payload := bytes.TrimSpace(trimmed[5:])
		if len(payload) > 0 && payload[0] == '{' {
			out, blocked, blockMsg := sr.hp.inspectServerPayload(payload, "sse", sr.protoVer)
			if blocked {
				errObj, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"error":   map[string]any{"code": -32003, "message": blockMsg},
				})
				sr.pending.WriteString("data: ")
				sr.pending.Write(errObj)
				sr.pending.WriteByte('\n')
			} else {
				sr.pending.WriteString("data: ")
				sr.pending.Write(out)
				sr.pending.WriteByte('\n')
			}
			return sr.pending.Read(p)
		}
	}
	sr.pending.Write(line)
	return sr.pending.Read(p)
}

func (sr *sseInspectReader) Close() error { return sr.src.Close() }
