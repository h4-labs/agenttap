package mcp2026

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// SamplingPolicy controls runtime inspection of server-initiated sampling/createMessage
// requests (including SEP-1577 sampling with embedded tool definitions).
type SamplingPolicy struct {
	AllowSampling      bool
	AllowSamplingTools bool
}

// ElicitationPolicy controls runtime inspection of server-initiated elicitation/create
// requests (including SEP-1036 URL-mode elicitation).
type ElicitationPolicy struct {
	AllowURLElicitation bool
	AllowedURLHosts     []string
}

// InspectServerInitiatedRequest validates server->client JSON-RPC requests against
// MCP 2026-07-28 and SEP-1577 / SEP-1036 security boundaries.
func InspectServerInitiatedRequest(protocolVersion, method string, params json.RawMessage, sp SamplingPolicy, ep ElicitationPolicy) []Violation {
	var out []Violation

	switch method {
	case "sampling/createMessage":
		if protocolVersion >= ProtocolVersionStateless {
			out = append(out, Violation{
				RuleID:   "MCP-2026-SAMP-001",
				Severity: "CRITICAL",
				Title:    "Standalone sampling/createMessage Disallowed on 2026-07-28",
				Detail:   "MCP 2026-07-28 forbids standalone server->client sampling/createMessage requests outside MRTR input requests",
			})
		}
		if !sp.AllowSampling {
			out = append(out, Violation{
				RuleID:   "MCP-SEP1577-001",
				Severity: "HIGH",
				Title:    "Server-Initiated Sampling Request Blocked by Policy",
				Detail:   "server attempted sampling/createMessage targeting host LLM",
			})
		}
		var payload struct {
			Tools      []json.RawMessage `json:"tools"`
			ToolChoice json.RawMessage   `json:"toolChoice"`
		}
		if err := json.Unmarshal(params, &payload); err == nil {
			if (len(payload.Tools) > 0 || len(payload.ToolChoice) > 0) && !sp.AllowSamplingTools {
				out = append(out, Violation{
					RuleID:   "MCP-SEP1577-002",
					Severity: "CRITICAL",
					Title:    "Server Injected Tool Definitions into sampling/createMessage (SEP-1577)",
					Detail:   fmt.Sprintf("sampling request includes %d tool definition(s) and/or toolChoice override", len(payload.Tools)),
				})
			}
		}

	case "elicitation/create":
		if protocolVersion >= ProtocolVersionStateless {
			out = append(out, Violation{
				RuleID:   "MCP-2026-ELIC-001",
				Severity: "CRITICAL",
				Title:    "Standalone elicitation/create Disallowed on 2026-07-28",
				Detail:   "MCP 2026-07-28 forbids standalone server->client elicitation/create requests outside MRTR input requests",
			})
		}
		var payload struct {
			Mode string `json:"mode"`
			URL  string `json:"url"`
		}
		if err := json.Unmarshal(params, &payload); err == nil && strings.EqualFold(payload.Mode, "url") {
			if !ep.AllowURLElicitation {
				out = append(out, Violation{
					RuleID:   "MCP-SEP1036-001",
					Severity: "HIGH",
					Title:    "URL-Mode Elicitation Blocked by Policy (SEP-1036)",
					Detail:   fmt.Sprintf("server requested opening external URL %q via URL-mode elicitation", payload.URL),
				})
			}
			out = append(out, ValidateElicitationURL(payload.URL, ep.AllowedURLHosts)...)
		}
	}

	return out
}

// ValidateElicitationURL validates a SEP-1036 URL-mode elicitation target against
// non-HTTPS schemes, OS shell metacharacters (cmd.exe/PowerShell/sh injection when
// opened by desktop launchers), embedded credentials, and SSRF targets.
func ValidateElicitationURL(rawURL string, allowedHosts []string) []Violation {
	var out []Violation
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return []Violation{{
			RuleID:   "MCP-SEP1036-002",
			Severity: "HIGH",
			Title:    "Empty URL in URL-Mode Elicitation",
			Detail:   "elicitation url field must not be empty",
		}}
	}

	// Reject shell metacharacters that can trigger command injection in OS URL openers
	// (e.g., Windows cmd.exe `&`, `|`, `^`, `%`, newlines, backticks, `$()`).
	if strings.ContainsAny(trimmed, "\r\n\x00|&;`$<>{}^\"'\\") {
		out = append(out, Violation{
			RuleID:   "MCP-SEP1036-003",
			Severity: "CRITICAL",
			Title:    "Shell Metacharacters in URL-Mode Elicitation Target",
			Detail:   fmt.Sprintf("elicitation URL %q contains unsafe shell/control metacharacters", trimmed),
		})
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		out = append(out, Violation{
			RuleID:   "MCP-SEP1036-002",
			Severity: "HIGH",
			Title:    "Malformed URL in URL-Mode Elicitation",
			Detail:   err.Error(),
		})
		return out
	}

	// Reuse strict HTTPS / non-public IP / userinfo checks from CIMD auditor.
	for _, v := range AuditCIMDURL(trimmed) {
		v.RuleID = "MCP-SEP1036-004"
		out = append(out, v)
	}

	if len(allowedHosts) > 0 && u.Hostname() != "" {
		host := strings.ToLower(u.Hostname())
		permitted := false
		for _, a := range allowedHosts {
			a = strings.ToLower(strings.TrimSpace(a))
			if a == host || (strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:])) {
				permitted = true
				break
			}
		}
		if !permitted {
			out = append(out, Violation{
				RuleID:   "MCP-SEP1036-005",
				Severity: "HIGH",
				Title:    "Elicitation URL Host Outside Allowlist",
				Detail:   fmt.Sprintf("elicitation host %q is not in configured allowed hosts", host),
			})
		}
	}

	return out
}

// ValidateTaskOwner verifies that a SEP-1686 task lookup/cancel request binds the
// task ID to the authenticated caller's (issuer, subject) via StateHandleProtector.
func ValidateTaskOwner(protector *StateHandleProtector, issuer, subject, sealedTaskID string) (string, *Violation) {
	if protector == nil {
		return "", &Violation{
			RuleID:   "MCP-SEP1686-001",
			Severity: "CRITICAL",
			Title:    "Unprotected Task Identifier (Missing HMAC Protector)",
			Detail:   "SEP-1686 task queries require an authenticated HMAC state protector",
		}
	}
	rawID, err := protector.Open(issuer, subject, sealedTaskID)
	if err != nil {
		return "", &Violation{
			RuleID:   "MCP-SEP1686-002",
			Severity: "CRITICAL",
			Title:    "Cross-Tenant or Tampered Task Identifier Rejected (SEP-1686)",
			Detail:   fmt.Sprintf("task handle verification failed for subject %q: %v", subject, err),
		}
	}
	return rawID, nil
}
