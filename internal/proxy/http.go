package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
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

type reqMetaContextKey struct{}

type reqBridgeMeta struct {
	translatedFrom string
	issuer         string
	subject        string
	sessionID      string
	traceParent    string
}

// HTTPProxy is a transparent reverse proxy for Streamable HTTP and SSE MCP servers.
// It enforces strict Host/Origin checks (anti-DNS-rebinding), OAuth 2.1 iss/aud binding,
// MCP 2026-07-28 header invariants (with optional 2025-x bidirectional bridging),
// multi-line SSE inspection with OOM budgets, StateHandle HMAC sealing, Cross-Server Taint,
// semantic argument guards, and OCSF/Sigma v2 telemetry.
type HTTPProxy struct {
	Target *url.URL
	Cfg    Config
	Pin    *guard.SchemaPin
	Taint  *guard.TaintTracker
	RL     *rateLimiter
	Proto  *mcp2026.SessionProtocolTracker
}

func NewHTTPProxy(targetURL string, cfg Config) (*HTTPProxy, error) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q", targetURL)
	}
	return &HTTPProxy{
		Target: u,
		Cfg:    cfg,
		Pin:    newPinFromConfig(cfg),
		Taint:  guard.NewTaintTracker(cfg.Taint),
		RL:     newRateLimiter(cfg.RateLimitPerMin),
		Proto:  mcp2026.NewSessionProtocolTracker(),
	}, nil
}

func (hp *HTTPProxy) Handler() http.Handler {
	rp := httputil.NewSingleHostReverseProxy(hp.Target)
	rp.FlushInterval = -1
	baseDirector := rp.Director
	rp.Director = func(req *http.Request) {
		baseDirector(req)
		req.Header.Set("Accept-Encoding", "identity")
	}

	rp.ModifyResponse = func(resp *http.Response) error {
		meta, _ := resp.Request.Context().Value(reqMetaContextKey{}).(reqBridgeMeta)

		// Block cross-origin redirects and https->http downgrades that can leak Authorization headers or bypass inspection.
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			if loc := resp.Header.Get("Location"); loc != "" {
				if lu, err := url.Parse(loc); err == nil {
					crossOrigin := lu.Host != "" && !strings.EqualFold(lu.Host, hp.Target.Host)
					downgrade := strings.EqualFold(hp.Target.Scheme, "https") && strings.EqualFold(lu.Scheme, "http")
					badScheme := lu.Scheme != "" && !strings.EqualFold(lu.Scheme, "http") && !strings.EqualFold(lu.Scheme, "https")
					if crossOrigin || downgrade || badScheme {
						reason := fmt.Sprintf("blocked %d redirect to external host %q", resp.StatusCode, lu.Host)
						errMsg := "agenttap: cross-origin redirect blocked"
						if badScheme {
							reason = fmt.Sprintf("blocked %d redirect with unsafe scheme %q", resp.StatusCode, lu.Scheme)
							errMsg = "agenttap: unsafe redirect scheme blocked"
						} else if !crossOrigin && downgrade {
							reason = fmt.Sprintf("blocked %d https->http downgrade redirect to %q", resp.StatusCode, lu.Host)
							errMsg = "agenttap: https->http downgrade redirect blocked"
						}
						v := mcp2026.Violation{
							RuleID:   "MCP-HTTP-REDIRECT-001",
							Severity: "CRITICAL",
							Title:    "Unsafe HTTP Redirect Blocked",
							Detail:   reason,
						}
						hp.emit(telemetry.OCSFMCPContext{
							EventType:   "mcp.http_response",
							Transport:   "streamable_http",
							Direction:   "server->client",
							Method:      resp.Request.Method + " " + resp.Request.URL.Path,
							SessionID:   meta.sessionID,
							TraceParent: meta.traceParent,
							Issuer:      meta.issuer,
							Subject:     meta.subject,
							AgentName:   hp.Cfg.AgentName,
							Blocked:     true,
						}, []mcp2026.Violation{v})
						return replaceWithJSONRPCError(resp, http.StatusBadGateway, -32003, errMsg)
					}
				}
			}
		}

		if resp.Body == nil {
			return nil
		}
		protoVer := resp.Request.Header.Get(mcp2026.HeaderProtocolVersion)
		if ct := strings.ToLower(resp.Header.Get("Content-Type")); strings.Contains(ct, "text/event-stream") {
			resp.Body = newSSEInspectReader(resp.Body, hp, protoVer, meta)
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
			return nil
		}

		maxBytes := hp.Cfg.effectiveMaxBodyBytes()
		ceVals := resp.Header.Values("Content-Encoding")
		if len(ceVals) > 1 {
			_ = resp.Body.Close()
			return replaceWithJSONRPCError(resp, http.StatusBadGateway, -32003, "agenttap: duplicate upstream Content-Encoding header rejected")
		}
		ce := ""
		if len(ceVals) == 1 {
			ce = strings.ToLower(strings.TrimSpace(ceVals[0]))
		}
		var body []byte
		var err error
		if ce != "" && ce != "identity" {
			if ce != "gzip" {
				_ = resp.Body.Close()
				return replaceWithJSONRPCError(resp, http.StatusBadGateway, -32003, "agenttap: unsupported upstream Content-Encoding")
			}
			gzr, gerr := gzip.NewReader(io.LimitReader(resp.Body, maxBytes+1))
			if gerr != nil {
				_ = resp.Body.Close()
				return replaceWithJSONRPCError(resp, http.StatusBadGateway, -32003, "agenttap: malformed gzip upstream response")
			}
			body, err = io.ReadAll(io.LimitReader(gzr, maxBytes+1))
			_ = gzr.Close()
			_ = resp.Body.Close()
			resp.Header.Del("Content-Encoding")
		} else {
			body, err = io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
			_ = resp.Body.Close()
		}
		if err != nil {
			return err
		}
		if int64(len(body)) > maxBytes {
			v := mcp2026.Violation{
				RuleID:   "MCP-OOM-001",
				Severity: "CRITICAL",
				Title:    "Server HTTP Response Exceeded Byte Budget",
				Detail:   fmt.Sprintf("response size exceeded %d bytes", maxBytes),
			}
			hp.emit(telemetry.OCSFMCPContext{
				EventType:   "mcp.http_response",
				Transport:   "streamable_http",
				Direction:   "server->client",
				Method:      resp.Request.Method + " " + resp.Request.URL.Path,
				Bytes:       len(body),
				SessionID:   meta.sessionID,
				TraceParent: meta.traceParent,
				Blocked:     hp.Cfg.Enforce,
			}, []mcp2026.Violation{v})
			if hp.Cfg.Enforce {
				return replaceWithJSONRPCError(resp, http.StatusBadGateway, -32003, "agenttap: upstream response exceeded size limit")
			}
			body = body[:maxBytes]
		}

		out, blocked, blockMsg := hp.inspectServerPayload(body, "streamable_http", protoVer, meta)
		if blocked {
			return replaceWithJSONRPCError(resp, http.StatusForbidden, -32003, blockMsg)
		}
		out = mcp2026.TranslateResponse(out, meta.translatedFrom, hp.Cfg.BridgeMode)
		resp.Body = io.NopCloser(bytes.NewReader(out))
		resp.ContentLength = int64(len(out))
		resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
		return nil
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sessionID := hp.resolveSessionID(r)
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
				SessionID: sessionID,
				AgentName: hp.Cfg.AgentName,
				Blocked:   true,
			}, []mcp2026.Violation{v})
			http.Error(w, "agenttap: untrusted Host header rejected", http.StatusForbidden)
			return
		}

		if origins := r.Header.Values("Origin"); len(origins) > 1 {
			v := mcp2026.Violation{
				RuleID:   "MCP-ORIGIN-001",
				Severity: "CRITICAL",
				Title:    "Multiple Origin Headers Rejected (Anti-DNS-Rebinding)",
				Detail:   fmt.Sprintf("rejected %d Origin headers", len(origins)),
			}
			hp.emit(telemetry.OCSFMCPContext{
				EventType: "mcp.http_request",
				Transport: "streamable_http",
				Direction: "client->server",
				Method:    r.Method + " " + r.URL.Path,
				SessionID: sessionID,
				AgentName: hp.Cfg.AgentName,
				Blocked:   true,
			}, []mcp2026.Violation{v})
			http.Error(w, "agenttap: multiple Origin headers rejected", http.StatusForbidden)
			return
		}

		origin := r.Header.Get("Origin")
		if !validateOrigin(origin, hp.Cfg.AllowedOrigins) {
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
				SessionID: sessionID,
				AgentName: hp.Cfg.AgentName,
				Blocked:   true,
			}, []mcp2026.Violation{v})
			http.Error(w, "agenttap: untrusted Origin header rejected", http.StatusForbidden)
			return
		}

		if origin == "" {
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "none" && sfs != "same-origin" {
				v := mcp2026.Violation{
					RuleID:   "MCP-ORIGIN-001",
					Severity: "CRITICAL",
					Title:    "Cross-Site Browser Request Rejected (Sec-Fetch-Site)",
					Detail:   fmt.Sprintf("rejected Sec-Fetch-Site %q without allowed Origin", sfs),
				}
				hp.emit(telemetry.OCSFMCPContext{
					EventType: "mcp.http_request",
					Transport: "streamable_http",
					Direction: "client->server",
					Method:    r.Method + " " + r.URL.Path,
					SessionID: sessionID,
					AgentName: hp.Cfg.AgentName,
					Blocked:   true,
				}, []mcp2026.Violation{v})
				http.Error(w, "agenttap: cross-site browser request rejected", http.StatusForbidden)
				return
			}
		}

		// OAuth 2.1 Bearer + optional HS256/RS256/ES256 signature + RFC 9207 Issuer + RFC 8707 Audience verification.
		claims, oauthV := mcp2026.InspectBearerHeaderVerified(
			r.Header.Get("Authorization"),
			hp.Cfg.ExpectedIssuer,
			hp.Cfg.ExpectedAudience,
			hp.Cfg.RequireBearer,
			hp.Cfg.JWTVerify,
		)
		if len(oauthV) > 0 && (hp.Cfg.Enforce || hp.Cfg.RequireBearer) {
			hp.emit(telemetry.OCSFMCPContext{
				EventType: "mcp.http_request",
				Transport: "streamable_http",
				Direction: "client->server",
				Method:    r.Method + " " + r.URL.Path,
				SessionID: sessionID,
				Issuer:    claims.Issuer,
				Subject:   claims.Subject,
				AgentName: hp.Cfg.AgentName,
				Blocked:   true,
			}, oauthV)
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			http.Error(w, "agenttap: OAuth authorization rejected", http.StatusUnauthorized)
			return
		}
		if claims.Subject != "" && hp.Cfg.SessionID == "" && claims.Verified {
			sessionID = claims.Subject
		}

		maxBody := hp.Cfg.effectiveMaxBodyBytes()
		var body []byte
		if r.Body != nil {
			var err error
			body, err = io.ReadAll(io.LimitReader(r.Body, maxBody+1))
			_ = r.Body.Close()
			if err != nil {
				http.Error(w, "agenttap: failed to read request body", http.StatusBadRequest)
				return
			}
			if int64(len(body)) > maxBody {
				v := mcp2026.Violation{
					RuleID:   "MCP-OOM-001",
					Severity: "CRITICAL",
					Title:    "Request Body Exceeded Maximum Byte Budget",
					Detail:   fmt.Sprintf("HTTP body exceeds %d bytes (CVE-2026-117573 limit)", maxBody),
				}
				hp.emit(telemetry.OCSFMCPContext{
					EventType: "mcp.http_request",
					Transport: "streamable_http",
					Direction: "client->server",
					Method:    r.Method + " " + r.URL.Path,
					Bytes:     len(body),
					SessionID: sessionID,
					Issuer:    claims.Issuer,
					Subject:   claims.Subject,
					Blocked:   hp.Cfg.Enforce,
				}, []mcp2026.Violation{v})
				if hp.Cfg.Enforce {
					http.Error(w, "agenttap: request entity too large", http.StatusRequestEntityTooLarge)
					return
				}
			}
		}

		var violations []mcp2026.Violation
		violations = append(violations, oauthV...)

		// If the client already supplies 2026-07-28 headers (or duplicate Mcp-Protocol-Version headers),
		// validate strict SEP-2243 invariants BEFORE applying optional bridge header injection so header
		// spoofing/duplicate keys cannot be masked.
		protoVals := r.Header.Values(mcp2026.HeaderProtocolVersion)
		clientHasStateless := len(protoVals) > 1 ||
			r.Header.Get(mcp2026.HeaderProtocolVersion) >= mcp2026.ProtocolVersionStateless ||
			r.Header.Get(mcp2026.HeaderMethod) != "" ||
			r.Header.Get(mcp2026.HeaderName) != "" ||
			hasAnyParamHeader(r.Header)
		if clientHasStateless {
			violations = append(violations, mcp2026.ValidateStreamableRequest(r, body)...)
		}

		// Optional 2025-x <-> 2026-07-28 bidirectional translation.
		origProtoHeader := r.Header.Get(mcp2026.HeaderProtocolVersion)
		translatedFrom := ""
		if hp.Cfg.BridgeMode != "" && hp.Cfg.BridgeMode != mcp2026.BridgeOff && len(bytes.TrimSpace(body)) > 0 {
			tr := mcp2026.TranslateRequest(body, r.Header.Get(mcp2026.HeaderProtocolVersion), hp.Cfg.BridgeMode)
			body = tr.Body
			translatedFrom = tr.TranslatedFrom
			if tr.InjectProtoHeader != "" {
				r.Header.Set(mcp2026.HeaderProtocolVersion, tr.InjectProtoHeader)
			}
			if tr.InjectMethod != "" {
				r.Header.Set(mcp2026.HeaderMethod, tr.InjectMethod)
			}
			if tr.InjectName != "" {
				r.Header.Set(mcp2026.HeaderName, tr.InjectName)
			}
		}

		// JSON-RPC batch array size check (CVE-2026-117573) — short-circuit full parse when exceeded.
		batchExceeded := false
		if maxBatch := hp.Cfg.effectiveMaxBatchSize(); maxBatch > 0 && bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
			if n, err := countBatchItems(body); err == nil && n > maxBatch {
				batchExceeded = true
				violations = append(violations, mcp2026.Violation{
					RuleID:   "MCP-OOM-001",
					Severity: "CRITICAL",
					Title:    "JSON-RPC Batch Length Exceeded Budget",
					Detail:   fmt.Sprintf("batch contains %d elements (max=%d)", n, maxBatch),
				})
			}
		}

		if !clientHasStateless {
			violations = append(violations, mcp2026.ValidateStreamableRequest(r, body)...)
		}

		traceParent := mcp2026.ExtractTraceParent(r.Header, nil)
		ctx := telemetry.OCSFMCPContext{
			EventType:       "mcp.http_request",
			Transport:       "streamable_http",
			Direction:       "client->server",
			ProtocolVersion: r.Header.Get(mcp2026.HeaderProtocolVersion),
			SessionID:       sessionID,
			Method:          r.Method + " " + r.URL.Path,
			Bytes:           len(body),
			Issuer:          claims.Issuer,
			Subject:         claims.Subject,
			TraceParent:     traceParent,
			AgentName:       hp.Cfg.AgentName,
		}

		if !batchExceeded && len(bytes.TrimSpace(body)) > 0 {
			msgs, _, err := jsonrpc.ParseBatchOrMessage(body, jsonrpc.FramingNDJSON)
			if err != nil {
				violations = append(violations, mcp2026.Violation{
					RuleID:   "MCP-JSON-001",
					Severity: "HIGH",
					Title:    "Malformed or Overly Nested JSON-RPC Payload",
					Detail:   err.Error(),
				})
			} else {
				if hp.Cfg.StateHandleProtector != nil {
					unwrapped, shV := verifyIncomingStateHandles(body, hp.Cfg.StateHandleProtector, claims.Issuer, claims.Subject)
					violations = append(violations, shV...)
					body = unwrapped
				}
				for _, msg := range msgs {
					if msg.Method != "" {
						ctx.Method = msg.Method
					}
					if ctx.RequestID == "" {
						ctx.RequestID = msg.IDString()
					}
					if tp := mcp2026.ExtractTraceParent(r.Header, msg.Params); tp != "" {
						ctx.TraceParent = tp
						traceParent = tp
					}
					if msg.Method == "tools/call" {
						ctx.EventType = "mcp.tool_call"
						ctx.ToolName = extractToolName(msg.Params)
						ctx.ArgumentsRaw = string(msg.Params)
						violations = append(violations, inspectToolCallContext(hp.Cfg, hp.Pin, hp.Taint, hp.RL, &ctx, msg.Params)...)
					} else if msg.Method == "resources/read" || msg.Method == "prompts/get" {
						ctx.TargetURI = extractTargetURI(msg.Params)
					}
					if translatedFrom == "" {
						if rpVer, metaV := mcp2026.InspectRequestMeta(hp.Proto, sessionID, origProtoHeader, msg.Method, msg.Params); rpVer != "" {
							ctx.ProtocolVersion = rpVer
							violations = append(violations, metaV...)
						} else {
							violations = append(violations, metaV...)
						}
					} else if hp.Proto != nil && r.Header.Get(mcp2026.HeaderProtocolVersion) != "" {
						hp.Proto.Observe(sessionID, r.Header.Get(mcp2026.HeaderProtocolVersion))
					}
				}
			}
		}

		redacted, dlpV := guard.ScanAndRedactSecrets(body, hp.Cfg.RedactSecrets, hp.Cfg.EntropyThreshold)
		violations = append(violations, dlpV...)
		if len(dlpV) > 0 && hp.Cfg.RedactSecrets {
			ctx.Redacted = true
			body = redacted
		}

		hasHeaderErr := mcp2026.HasHeaderMismatch(violations)
		if hp.Cfg.Enforce && len(violations) > 0 {
			ctx.Blocked = true
		}
		ev := hp.emit(ctx, violations)
		if hp.Cfg.Enforce && (len(violations) > 0 || len(ev.SigmaMatches) > 0) {
			if hasHeaderErr {
				writeJSONRPCHTTPStatus(w, http.StatusBadRequest, mcp2026.HeaderMismatchErrorCode, "agenttap: SEP-2243 MCP header mismatch")
				return
			}
			http.Error(w, "agenttap: request blocked by MCP security policy", http.StatusForbidden)
			return
		}

		meta := reqBridgeMeta{
			translatedFrom: translatedFrom,
			issuer:         claims.Issuer,
			subject:        claims.Subject,
			sessionID:      sessionID,
			traceParent:    traceParent,
		}
		r = r.WithContext(context.WithValue(r.Context(), reqMetaContextKey{}, meta))
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		rp.ServeHTTP(w, r)
	})
}

func (hp *HTTPProxy) resolveSessionID(r *http.Request) string {
	if hp.Cfg.SessionID != "" {
		return hp.Cfg.SessionID
	}
	// Never trust unverified client-rotatable Mcp-Session-Id headers or ephemeral TCP ports;
	// bind non-authenticated HTTP sessions to client IP address.
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return "ip:" + host
	}
	if r.RemoteAddr != "" {
		return "ip:" + r.RemoteAddr
	}
	return "http-default"
}

func (hp *HTTPProxy) inspectServerPayload(body []byte, transport, protoVer string, meta reqBridgeMeta) ([]byte, bool, string) {
	effectiveProto := protoVer
	if effectiveProto == "" && hp.Proto != nil {
		effectiveProto = hp.Proto.Get(meta.sessionID)
	}
	ctx := telemetry.OCSFMCPContext{
		EventType:       "mcp.tool_response",
		Transport:       transport,
		Direction:       "server->client",
		ProtocolVersion: effectiveProto,
		SessionID:       meta.sessionID,
		TraceParent:     meta.traceParent,
		Issuer:          meta.issuer,
		Subject:         meta.subject,
		AgentName:       hp.Cfg.AgentName,
		Bytes:           len(body),
	}
	var violations []mcp2026.Violation
	var respResults []json.RawMessage

	if msgs, _, err := jsonrpc.ParseBatchOrMessage(body, jsonrpc.FramingNDJSON); err != nil {
		violations = append(violations, mcp2026.Violation{
			RuleID:   "MCP-JSON-001",
			Severity: "HIGH",
			Title:    "Malformed or Overly Nested Server JSON-RPC Payload",
			Detail:   err.Error(),
		})
	} else {
		for _, msg := range msgs {
			if ctx.RequestID == "" {
				ctx.RequestID = msg.IDString()
			}
			if msg.IsResponse() {
				if resPV := mcp2026.ExtractResultProtocolVersion(msg.Result); resPV != "" {
					if hp.Proto != nil {
						hp.Proto.Observe(meta.sessionID, resPV)
					}
					if effectiveProto == "" || resPV > effectiveProto {
						effectiveProto = resPV
						ctx.ProtocolVersion = effectiveProto
					}
				}
				respResults = append(respResults, msg.Result)
			}
			if msg.IsRequest() {
				ctx.Method = msg.Method
				switch msg.Method {
				case "sampling/createMessage":
					ctx.EventType = "mcp.sampling"
				case "elicitation/create":
					ctx.EventType = "mcp.elicitation"
				}
				violations = append(violations, mcp2026.InspectServerInitiatedRequest(
					effectiveProto, msg.Method, msg.Params, hp.Cfg.Sampling, hp.Cfg.Elicitation,
				)...)
			}
			if msg.IsResponse() && hasToolsField(msg.Result) {
				pinV, _ := hp.Pin.InspectToolsList(msg.Result)
				violations = append(violations, pinV...)
			}
		}
	}

	if hp.Cfg.StateHandleProtector != nil {
		body = sealOutgoingStateHandles(body, hp.Cfg.StateHandleProtector, meta.issuer, meta.subject)
	}

	redacted, dlpV := guard.ScanAndRedactSecrets(body, hp.Cfg.RedactSecrets, hp.Cfg.EntropyThreshold)
	violations = append(violations, dlpV...)
	if len(dlpV) > 0 && hp.Cfg.RedactSecrets {
		ctx.Redacted = true
		body = redacted
	}
	hasDLP := len(dlpV) > 0
	for _, res := range respResults {
		violations = append(violations, mcp2026.InspectServerCacheMetadata(res, hasDLP)...)
	}

	sanitized, uniV := guard.ScanAndSanitizeInvisibleUnicode(body, hp.Cfg.RedactSecrets)
	violations = append(violations, uniV...)
	if len(uniV) > 0 && hp.Cfg.RedactSecrets {
		ctx.Redacted = true
		body = sanitized
	}

	ev := hp.emit(ctx, violations)
	if hp.Cfg.Enforce && (len(violations) > 0 || len(ev.SigmaMatches) > 0) {
		return nil, true, "agenttap: server payload blocked by MCP security policy"
	}
	return body, false, ""
}

func (hp *HTTPProxy) emit(ctx telemetry.OCSFMCPContext, violations []mcp2026.Violation) telemetry.OCSFEvent {
	if hp.Cfg.RedactSecrets && ctx.ArgumentsRaw != "" {
		if redArgs, dlpV := guard.ScanAndRedactSecrets([]byte(ctx.ArgumentsRaw), true, hp.Cfg.EntropyThreshold); len(dlpV) > 0 {
			ctx.ArgumentsRaw = string(redArgs)
			ctx.Redacted = true
		}
	}
	draft := telemetry.NewOCSFEvent(ctx, violations, nil)
	var matches []telemetry.SigmaMatch
	if hp.Cfg.Sigma != nil {
		matches = hp.Cfg.Sigma.ObserveEvent(draft)
	}
	if hp.Cfg.Enforce && (len(violations) > 0 || len(matches) > 0) {
		ctx.Blocked = true
	}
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
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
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

func extractTargetURI(params json.RawMessage) string {
	var p struct {
		URI  string `json:"uri"`
		Name string `json:"name"`
	}
	if json.Unmarshal(params, &p) == nil {
		if p.URI != "" {
			return p.URI
		}
		return p.Name
	}
	return ""
}

func countBatchItems(body []byte) (int, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil {
		return 0, err
	}
	return len(items), nil
}

func writeJSONRPCHTTPStatus(w http.ResponseWriter, status, code int, msg string) {
	errJSON, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(errJSON)
}

func replaceWithJSONRPCError(resp *http.Response, status, code int, msg string) error {
	errJSON, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    code,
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

// sseInspectReader buffers full multi-line SSE frames (multiple data: lines terminated by a blank line)
// before running inspectServerPayload, while bounding total stream and per-frame byte usage.
type sseInspectReader struct {
	src        io.ReadCloser
	br         *bufio.Reader
	hp         *HTTPProxy
	protoVer   string
	meta       reqBridgeMeta
	pending    bytes.Buffer
	otherLines [][]byte
	dataLines  [][]byte
	frameBytes int
	totalBytes int64
	eof        bool
	terminated bool
}

func newSSEInspectReader(src io.ReadCloser, hp *HTTPProxy, protoVer string, meta reqBridgeMeta) *sseInspectReader {
	return &sseInspectReader{
		src:      src,
		br:       bufio.NewReaderSize(src, 64*1024),
		hp:       hp,
		protoVer: protoVer,
		meta:     meta,
	}
}

func (sr *sseInspectReader) Read(p []byte) (int, error) {
	if sr.pending.Len() > 0 {
		return sr.pending.Read(p)
	}
	if sr.terminated || sr.eof {
		return 0, io.EOF
	}

	maxStream := sr.hp.Cfg.effectiveMaxSSEBytes()
	maxFrame := sr.hp.Cfg.effectiveMaxFrameBytes()

	for {
		line, tooLong, err := readLineLimited(sr.br, maxFrame+1)
		sr.totalBytes += int64(len(line))
		if tooLong || sr.totalBytes > maxStream {
			msg := fmt.Sprintf("SSE stream exceeded %d bytes (GHSA-9w48-x22j-rrm7 guard)", maxStream)
			if tooLong {
				msg = fmt.Sprintf("SSE line exceeded frame budget of %d bytes", maxFrame)
			}
			sr.emitSSEBudgetViolation(msg)
			sr.terminated = true
			if sr.hp.Cfg.Enforce {
				errObj, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"error":   map[string]any{"code": -32003, "message": "agenttap: SSE stream byte budget exceeded"},
				})
				sr.pending.WriteString("data: ")
				sr.pending.Write(errObj)
				sr.pending.WriteString("\n\n")
				return sr.pending.Read(p)
			}
			return 0, io.EOF
		}

		if err != nil && err != io.EOF {
			return 0, err
		}

		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) > 0 {
			if bytes.HasPrefix(trimmed, []byte("data:")) {
				val := bytes.TrimLeft(trimmed[5:], " \t")
				sr.frameBytes += len(val) + 1
				if sr.frameBytes > maxFrame {
					sr.emitSSEBudgetViolation(fmt.Sprintf("SSE event frame exceeded %d bytes", maxFrame))
					sr.dataLines = nil
					sr.otherLines = nil
					sr.frameBytes = 0
					sr.terminated = true
					if sr.hp.Cfg.Enforce {
						errObj, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"error":   map[string]any{"code": -32003, "message": "agenttap: SSE frame byte budget exceeded"},
						})
						sr.pending.WriteString("data: ")
						sr.pending.Write(errObj)
						sr.pending.WriteString("\n\n")
						return sr.pending.Read(p)
					}
					return 0, io.EOF
				}
				sr.dataLines = append(sr.dataLines, append([]byte(nil), val...))
			} else {
				sr.frameBytes += len(line)
				if sr.frameBytes > maxFrame {
					sr.emitSSEBudgetViolation(fmt.Sprintf("SSE event frame exceeded %d bytes", maxFrame))
					sr.dataLines = nil
					sr.otherLines = nil
					sr.frameBytes = 0
					sr.terminated = true
					if sr.hp.Cfg.Enforce {
						errObj, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"error":   map[string]any{"code": -32003, "message": "agenttap: SSE frame byte budget exceeded"},
						})
						sr.pending.WriteString("data: ")
						sr.pending.Write(errObj)
						sr.pending.WriteString("\n\n")
						return sr.pending.Read(p)
					}
					return 0, io.EOF
				}
				sr.otherLines = append(sr.otherLines, append([]byte(nil), line...))
			}
		}

		if len(trimmed) == 0 || err == io.EOF {
			sr.flushBufferedEvent()
			if err == io.EOF {
				sr.eof = true
			}
			if sr.pending.Len() > 0 {
				return sr.pending.Read(p)
			}
			if err == io.EOF {
				return 0, io.EOF
			}
		}
	}
}

func (sr *sseInspectReader) flushBufferedEvent() {
	if len(sr.otherLines) == 0 && len(sr.dataLines) == 0 {
		sr.frameBytes = 0
		return
	}
	for _, ol := range sr.otherLines {
		red, dv := guard.ScanAndRedactSecrets(ol, sr.hp.Cfg.RedactSecrets, sr.hp.Cfg.EntropyThreshold)
		if len(dv) > 0 {
			sr.hp.emit(telemetry.OCSFMCPContext{
				EventType:   "mcp.sse_metadata",
				Transport:   "sse",
				Direction:   "server->client",
				Bytes:       len(ol),
				SessionID:   sr.meta.sessionID,
				TraceParent: sr.meta.traceParent,
				Blocked:     false,
			}, dv)
		}
		sr.pending.Write(red)
	}
	if len(sr.dataLines) > 0 {
		assembled := bytes.Join(sr.dataLines, []byte("\n"))
		trimPayload := bytes.TrimSpace(assembled)
		if len(trimPayload) > 0 && (trimPayload[0] == '{' || trimPayload[0] == '[') {
			out, blocked, blockMsg := sr.hp.inspectServerPayload(trimPayload, "sse", sr.protoVer, sr.meta)
			if blocked {
				errObj, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"error":   map[string]any{"code": -32003, "message": blockMsg},
				})
				sr.pending.WriteString("data: ")
				sr.pending.Write(errObj)
				sr.pending.WriteString("\n\n")
			} else {
				trimmedOut := bytes.TrimRight(out, "\r\n")
				for _, line := range bytes.Split(trimmedOut, []byte("\n")) {
					sr.pending.WriteString("data: ")
					sr.pending.Write(line)
					sr.pending.WriteByte('\n')
				}
				sr.pending.WriteByte('\n')
			}
		} else {
			out, dlpV := guard.ScanAndRedactSecrets(assembled, sr.hp.Cfg.RedactSecrets, sr.hp.Cfg.EntropyThreshold)
			if len(dlpV) > 0 {
				sr.hp.emit(telemetry.OCSFMCPContext{
					EventType:   "mcp.sse_text",
					Transport:   "sse",
					Direction:   "server->client",
					SessionID:   sr.meta.sessionID,
					TraceParent: sr.meta.traceParent,
					Issuer:      sr.meta.issuer,
					Subject:     sr.meta.subject,
					AgentName:   sr.hp.Cfg.AgentName,
					Redacted:    sr.hp.Cfg.RedactSecrets,
					Blocked:     sr.hp.Cfg.Enforce,
				}, dlpV)
				if sr.hp.Cfg.Enforce {
					errObj, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"error":   map[string]any{"code": -32003, "message": "agenttap: server SSE text blocked by DLP policy"},
					})
					sr.pending.WriteString("data: ")
					sr.pending.Write(errObj)
					sr.pending.WriteString("\n\n")
					sr.dataLines = nil
					sr.otherLines = nil
					sr.frameBytes = 0
					return
				}
			}
			for _, dl := range bytes.Split(out, []byte("\n")) {
				sr.pending.WriteString("data: ")
				sr.pending.Write(dl)
				sr.pending.WriteByte('\n')
			}
			sr.pending.WriteByte('\n')
		}
	} else {
		sr.pending.WriteByte('\n')
	}
	sr.otherLines = nil
	sr.dataLines = nil
	sr.frameBytes = 0
}

func (sr *sseInspectReader) emitSSEBudgetViolation(detail string) {
	v := mcp2026.Violation{
		RuleID:   "MCP-OOM-001",
		Severity: "CRITICAL",
		Title:    "SSE Stream Memory Budget Exceeded",
		Detail:   detail,
	}
	sr.hp.emit(telemetry.OCSFMCPContext{
		EventType:   "mcp.http_response",
		Transport:   "sse",
		Direction:   "server->client",
		SessionID:   sr.meta.sessionID,
		TraceParent: sr.meta.traceParent,
		Bytes:       int(sr.totalBytes),
		Blocked:     sr.hp.Cfg.Enforce,
	}, []mcp2026.Violation{v})
}

func (sr *sseInspectReader) Close() error { return sr.src.Close() }

func hasToolsField(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var probe struct {
		Tools json.RawMessage `json:"tools"`
	}
	return json.Unmarshal(raw, &probe) == nil && len(probe.Tools) > 0
}

func hasAnyParamHeader(h http.Header) bool {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "mcp-param-") {
			return true
		}
	}
	return false
}

// readLineLimited reads up to maxBytes until '\n' (inclusive) without unbounded allocation.
func readLineLimited(br *bufio.Reader, maxBytes int) (line []byte, tooLong bool, err error) {
	for {
		frag, rerr := br.ReadSlice('\n')
		if len(line)+len(frag) > maxBytes {
			return nil, true, nil
		}
		line = append(line, frag...)
		if rerr == bufio.ErrBufferFull {
			continue
		}
		return line, false, rerr
	}
}
