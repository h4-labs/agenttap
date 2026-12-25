package mcp2026

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	// ProtocolVersionStateless is the 2026-07-28 stateless MCP revision.
	ProtocolVersionStateless = "2026-07-28"

	HeaderProtocolVersion = "Mcp-Protocol-Version"
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"
	HeaderParamPrefix     = "Mcp-Param-"

	base64Prefix = "=?base64?"
	base64Suffix = "?="
)

// Violation describes a deterministic MCP 2026-07-28 protocol or header invariant violation.
type Violation struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ValidateStreamableRequest checks strict MCP 2026-07-28 Streamable HTTP invariants:
//   - Rejects non-JSON Content-Type on POST (prevents text/plain CORS/CSRF bypasses).
//   - Rejects repeated singleton MCP headers (Mcp-Protocol-Version, Mcp-Method, Mcp-Name).
//   - Verifies exact parity between Mcp-Method and JSON-RPC body method (with duplicate-key protection).
//   - Verifies exact parity between Mcp-Name (including SEP-2243 =?base64?...?= decoding) and tools/call,
//     resources/read, or prompts/get target name/uri.
//   - Verifies Mcp-Param-* headers against the last "arguments" member in JSON-RPC params.
func ValidateStreamableRequest(req *http.Request, body []byte) []Violation {
	var out []Violation

	if req.Method == http.MethodPost {
		ct := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Type")))
		mediaType := strings.TrimSpace(strings.SplitN(ct, ";", 2)[0])
		if mediaType != "application/json" {
			out = append(out, Violation{
				RuleID:   "MCP-2026-CT-001",
				Severity: "CRITICAL",
				Title:    "Disallowed or Missing Content-Type on MCP POST Request",
				Detail:   fmt.Sprintf("POST Content-Type %q must be application/json (prevents text/plain CSRF)", mediaType),
			})
		}
	}

	protoVer, _, err := singletonHeader(req.Header, HeaderProtocolVersion)
	if err != nil {
		out = append(out, Violation{
			RuleID:   "MCP-2026-HDR-001",
			Severity: "CRITICAL",
			Title:    "Repeated Singleton MCP Header",
			Detail:   err.Error(),
		})
		return out
	}

	// Enforce strict 2026-07-28 header invariants when the header declares >= 2026-07-28
	// OR when any Mcp-Method / Mcp-Name / Mcp-Param-* header is supplied.
	hasStatelessHeaders := protoVer >= ProtocolVersionStateless ||
		len(req.Header.Values(HeaderMethod)) > 0 ||
		len(req.Header.Values(HeaderName)) > 0 ||
		hasAnyParamHeader(req.Header)

	if !hasStatelessHeaders || len(bytes.TrimSpace(body)) == 0 {
		return out
	}

	// Parse top-level JSON-RPC object tracking exact last occurrence of keys (case-sensitive).
	top, dupKeys, err := parseStrictTopObject(body)
	if err != nil {
		out = append(out, Violation{
			RuleID:   "MCP-2026-JSON-001",
			Severity: "HIGH",
			Title:    "Malformed JSON-RPC Request Body",
			Detail:   err.Error(),
		})
		return out
	}
	if len(dupKeys) > 0 {
		out = append(out, Violation{
			RuleID:   "MCP-2026-JSON-002",
			Severity: "CRITICAL",
			Title:    "Duplicate JSON-RPC Top-Level Keys (Parser Differential Risk)",
			Detail:   fmt.Sprintf("duplicate top-level keys detected: %s", strings.Join(dupKeys, ", ")),
		})
	}

	var bodyMethod string
	if rawMethod, ok := top["method"]; ok {
		_ = json.Unmarshal(rawMethod, &bodyMethod)
	}
	_, isCall := top["id"]

	hdrMethod, hdrMethodPresent, err := singletonHeader(req.Header, HeaderMethod)
	if err != nil {
		out = append(out, Violation{
			RuleID:   "MCP-2026-HDR-001",
			Severity: "CRITICAL",
			Title:    "Repeated Mcp-Method Header",
			Detail:   err.Error(),
		})
	} else if protoVer >= ProtocolVersionStateless && isCall && !hdrMethodPresent {
		out = append(out, Violation{
			RuleID:   "MCP-2026-HDR-002",
			Severity: "HIGH",
			Title:    "Missing Required Mcp-Method Header",
			Detail:   fmt.Sprintf("protocol %s requires Mcp-Method header for call %q", protoVer, bodyMethod),
		})
	} else if hdrMethodPresent && !isHeaderSafe(hdrMethod) {
		out = append(out, Violation{
			RuleID:   "MCP-2026-HDR-007",
			Severity: "CRITICAL",
			Title:    "Unsafe Characters in Mcp-Method Header",
			Detail:   fmt.Sprintf("Mcp-Method %q contains non-ASCII or control bytes", hdrMethod),
		})
	} else if hdrMethodPresent && hdrMethod != bodyMethod {
		out = append(out, Violation{
			RuleID:   "MCP-2026-HDR-003",
			Severity: "CRITICAL",
			Title:    "Mcp-Method Header/Body Mismatch",
			Detail:   fmt.Sprintf("Mcp-Method %q does not match JSON-RPC method %q", hdrMethod, bodyMethod),
		})
	}

	// Validate Mcp-Name for tools/call, prompts/get, resources/read.
	if bodyMethod == "tools/call" || bodyMethod == "prompts/get" || bodyMethod == "resources/read" {
		hdrName, hdrNamePresent, err := singletonHeader(req.Header, HeaderName)
		if err != nil {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-001",
				Severity: "CRITICAL",
				Title:    "Repeated Mcp-Name Header",
				Detail:   err.Error(),
			})
		} else if protoVer >= ProtocolVersionStateless && !hdrNamePresent {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-004",
				Severity: "HIGH",
				Title:    "Missing Required Mcp-Name Header",
				Detail:   fmt.Sprintf("method %q requires Mcp-Name header under %s", bodyMethod, protoVer),
			})
		} else if hdrNamePresent {
			if !isHeaderSafe(hdrName) {
				out = append(out, Violation{
					RuleID:   "MCP-2026-HDR-007",
					Severity: "CRITICAL",
					Title:    "Unsafe Characters in Mcp-Name Header",
					Detail:   fmt.Sprintf("Mcp-Name %q contains non-ASCII or control bytes", hdrName),
				})
			} else if decodedName, ok := DecodeHeaderValue(hdrName); !ok {
				out = append(out, Violation{
					RuleID:   "MCP-2026-HDR-005",
					Severity: "CRITICAL",
					Title:    "Invalid Base64 Encoding in Mcp-Name Header",
					Detail:   fmt.Sprintf("Mcp-Name %q has malformed =?base64?...?= encoding", hdrName),
				})
			} else if bodyName, ok := extractStrictTargetName(bodyMethod, top["params"]); ok && decodedName != bodyName {
				out = append(out, Violation{
					RuleID:   "MCP-2026-HDR-006",
					Severity: "CRITICAL",
					Title:    "Mcp-Name Header/Body Mismatch",
					Detail:   fmt.Sprintf("Mcp-Name %q does not match JSON-RPC target %q", decodedName, bodyName),
				})
			}
		}
		if _, dupParams, perr := parseStrictTopObject(top["params"]); perr == nil && len(dupParams) > 0 && !hasAnyParamHeader(req.Header) {
			out = append(out, Violation{
				RuleID:   "MCP-2026-JSON-003",
				Severity: "CRITICAL",
				Title:    "Duplicate Keys in MCP Call Params (Parser Differential Risk)",
				Detail:   fmt.Sprintf("duplicate params keys detected: %s", strings.Join(dupParams, ", ")),
			})
		}
	}

	// Validate Mcp-Param-* syntax on all stateless requests and body parity on tools/call.
	if hasAnyParamHeader(req.Header) {
		out = append(out, validateParamHeaderSyntax(req.Header)...)
		if bodyMethod == "tools/call" {
			out = append(out, validateParamHeaders(req.Header, top["params"])...)
		}
	}

	return out
}

func validateParamHeaderSyntax(h http.Header) []Violation {
	var out []Violation
	for key, vals := range h {
		if !strings.HasPrefix(strings.ToLower(key), strings.ToLower(HeaderParamPrefix)) {
			continue
		}
		if len(vals) > 1 {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-001",
				Severity: "CRITICAL",
				Title:    "Repeated Mcp-Param Header",
				Detail:   fmt.Sprintf("header %s must not be repeated", key),
			})
			continue
		}
		if !isHeaderSafe(vals[0]) {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-007",
				Severity: "CRITICAL",
				Title:    "Unsafe Characters in Mcp-Param Header",
				Detail:   fmt.Sprintf("header %s contains non-ASCII or control bytes outside =?base64?...?=", key),
			})
			continue
		}
		if _, ok := DecodeHeaderValue(vals[0]); !ok {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-005",
				Severity: "CRITICAL",
				Title:    "Invalid Base64 Encoding in Mcp-Param Header",
				Detail:   fmt.Sprintf("header %s has invalid base64 payload", key),
			})
		}
	}
	return out
}

func validateParamHeaders(h http.Header, rawParams json.RawMessage) []Violation {
	var out []Violation
	paramsObj, dupParams, err := parseStrictTopObject(rawParams)
	if err != nil {
		return out
	}
	if len(dupParams) > 0 {
		out = append(out, Violation{
			RuleID:   "MCP-2026-JSON-003",
			Severity: "CRITICAL",
			Title:    "Duplicate Keys in tools/call Params (Mcp-Param Bypass Vector)",
			Detail:   fmt.Sprintf("duplicate params keys detected: %s", strings.Join(dupParams, ", ")),
		})
	}
	argsObj, dupArgs, err := parseStrictTopObject(paramsObj["arguments"])
	if err != nil {
		return out
	}
	if len(dupArgs) > 0 {
		out = append(out, Violation{
			RuleID:   "MCP-2026-JSON-004",
			Severity: "CRITICAL",
			Title:    "Duplicate Keys in tools/call Arguments",
			Detail:   fmt.Sprintf("duplicate arguments keys detected: %s", strings.Join(dupArgs, ", ")),
		})
	}

	// Build case-insensitive map of top-level argument values for header matching.
	lowerArgs := make(map[string]json.RawMessage, len(argsObj))
	for k, v := range argsObj {
		lowerArgs[strings.ToLower(k)] = v
	}

	for key, vals := range h {
		if !strings.HasPrefix(strings.ToLower(key), strings.ToLower(HeaderParamPrefix)) {
			continue
		}
		if len(vals) > 1 {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-001",
				Severity: "CRITICAL",
				Title:    "Repeated Mcp-Param Header",
				Detail:   fmt.Sprintf("header %s must not be repeated", key),
			})
			continue
		}
		paramName := key[len(HeaderParamPrefix):]
		hdrVal := vals[0]
		if !isHeaderSafe(hdrVal) {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-007",
				Severity: "CRITICAL",
				Title:    "Unsafe Characters in Mcp-Param Header",
				Detail:   fmt.Sprintf("header %s contains non-ASCII or control bytes outside =?base64?...?=", key),
			})
			continue
		}
		decoded, ok := DecodeHeaderValue(hdrVal)
		if !ok {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-005",
				Severity: "CRITICAL",
				Title:    "Invalid Base64 Encoding in Mcp-Param Header",
				Detail:   fmt.Sprintf("header %s has invalid base64 payload", key),
			})
			continue
		}
		argRaw, exists := lowerArgs[strings.ToLower(paramName)]
		if !exists || string(bytes.TrimSpace(argRaw)) == "null" {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-008",
				Severity: "CRITICAL",
				Title:    "Mcp-Param Header Present for Absent or Null Argument",
				Detail:   fmt.Sprintf("header %s sent but argument %q is absent or null in last arguments member", key, paramName),
			})
			continue
		}
		bodyStr, ok := canonicalPrimitiveString(argRaw)
		if !ok || bodyStr != decoded {
			out = append(out, Violation{
				RuleID:   "MCP-2026-HDR-009",
				Severity: "CRITICAL",
				Title:    "Mcp-Param Header/Body Mismatch",
				Detail:   fmt.Sprintf("header %s=%q does not match body argument %q", key, decoded, bodyStr),
			})
		}
	}
	return out
}

// DecodeHeaderValue decodes SEP-2243 =?base64?...?= wrapped header values.
func DecodeHeaderValue(v string) (string, bool) {
	if len(v) == 0 {
		return v, true
	}
	if enc, ok := strings.CutPrefix(v, base64Prefix); ok {
		if enc, ok = strings.CutSuffix(enc, base64Suffix); ok {
			b, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				return "", false
			}
			return string(b), true
		}
	}
	return v, true
}

func isHeaderSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}

func singletonHeader(h http.Header, name string) (string, bool, error) {
	vals := h.Values(name)
	switch len(vals) {
	case 0:
		return "", false, nil
	case 1:
		return vals[0], true, nil
	default:
		return "", false, fmt.Errorf("header %s must appear at most once (got %d)", name, len(vals))
	}
}

func hasAnyParamHeader(h http.Header) bool {
	prefix := strings.ToLower(HeaderParamPrefix)
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), prefix) {
			return true
		}
	}
	return false
}

func extractStrictTargetName(method string, rawParams json.RawMessage) (string, bool) {
	obj, _, err := parseStrictTopObject(rawParams)
	if err != nil {
		return "", false
	}
	key := "name"
	if method == "resources/read" {
		key = "uri"
	}
	rawVal, ok := obj[key]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(rawVal, &s); err != nil {
		return "", false
	}
	return s, true
}

func canonicalPrimitiveString(raw json.RawMessage) (string, bool) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case json.Number:
		return x.String(), true
	default:
		return "", false
	}
}

// parseStrictTopObject parses a JSON object into its members while keeping the last
// occurrence of each key (matching Go json.RawMessage dispatch) and reporting any
// duplicate keys that could trigger parser-differential attacks.
func parseStrictTopObject(data []byte) (map[string]json.RawMessage, []string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("empty JSON payload")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, nil, errors.New("expected JSON object")
	}

	out := make(map[string]json.RawMessage)
	seen := make(map[string]bool)
	var dups []string

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, nil, errors.New("expected string key in JSON object")
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, nil, err
		}
		if seen[key] {
			dups = append(dups, key)
		}
		seen[key] = true
		out[key] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, nil, err
	}
	if extra, err := dec.Token(); err != io.EOF {
		return nil, nil, fmt.Errorf("unexpected trailing data after JSON object: %v", extra)
	}
	return out, dups, nil
}

// HeaderMismatchErrorCode is the JSON-RPC error code mandated by SEP-2243 on Mcp-Method/Mcp-Name mismatch.
const HeaderMismatchErrorCode = -32020

// HasHeaderMismatch reports whether any violation represents a SEP-2243 header mismatch or missing header.
func HasHeaderMismatch(vs []Violation) bool {
	for _, v := range vs {
		switch v.RuleID {
		case "MCP-2026-HDR-002", "MCP-2026-HDR-003", "MCP-2026-HDR-004", "MCP-2026-HDR-006", "MCP-2026-HDR-008":
			return true
		}
	}
	return false
}
