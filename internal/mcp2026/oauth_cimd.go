package mcp2026

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// AuditCIMDURL validates an MCP Client ID Metadata Document (CIMD, SEP-991) or
// OAuth metadata URL offline against SSRF, scheme downgrade, opaque URLs, and
// alternate IP literal encodings (decimal, hex, octal, IPv4-mapped IPv6, link-local,
// cloud IMDS, and RFC 3879 site-local fec0::/10).
func AuditCIMDURL(rawURL string) []Violation {
	var out []Violation
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return []Violation{{
			RuleID:   "MCP-CIMD-001",
			Severity: "HIGH",
			Title:    "Empty CIMD / Metadata URL",
			Detail:   "metadata URL must not be empty",
		}}
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return []Violation{{
			RuleID:   "MCP-CIMD-001",
			Severity: "HIGH",
			Title:    "Malformed CIMD / Metadata URL",
			Detail:   err.Error(),
		}}
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		out = append(out, Violation{
			RuleID:   "MCP-CIMD-002",
			Severity: "CRITICAL",
			Title:    "Non-HTTPS Scheme in CIMD / Metadata URL",
			Detail:   fmt.Sprintf("URL %q uses scheme %q; CIMD requires https", trimmed, u.Scheme),
		})
	}
	if u.Opaque != "" || u.Host == "" {
		out = append(out, Violation{
			RuleID:   "MCP-CIMD-003",
			Severity: "CRITICAL",
			Title:    "Opaque or Hostless CIMD URL",
			Detail:   fmt.Sprintf("URL %q lacks a valid authority host", trimmed),
		})
		return out
	}
	if u.User != nil {
		out = append(out, Violation{
			RuleID:   "MCP-CIMD-004",
			Severity: "HIGH",
			Title:    "Userinfo Embedded in CIMD URL",
			Detail:   fmt.Sprintf("URL %q embeds userinfo credentials (potential authority confusion)", trimmed),
		})
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || host == "metadata.goog" {
		out = append(out, Violation{
			RuleID:   "MCP-CIMD-005",
			Severity: "CRITICAL",
			Title:    "Loopback or Cloud Metadata Host in CIMD URL",
			Detail:   fmt.Sprintf("host %q targets localhost or cloud metadata", host),
		})
		return out
	}

	if ip, ok := parseAnyIP(host); ok {
		if isNonPublicOrReserved(ip) {
			out = append(out, Violation{
				RuleID:   "MCP-CIMD-006",
				Severity: "CRITICAL",
				Title:    "Non-Public or Alternate-Encoded IP in CIMD URL (SSRF)",
				Detail:   fmt.Sprintf("host %q resolves to non-public IP %s", host, ip.String()),
			})
		}
	}
	return out
}

// ValidateOAuthIssuerAndAudience enforces strict RFC 9207 issuer comparison (exact string match,
// no normalization) and RFC 8707 canonical Resource Indicator audience binding.
func ValidateOAuthIssuerAndAudience(expectedIssuer, tokenIssuer, canonicalResourceURI string, tokenAudiences []string) []Violation {
	var out []Violation
	if expectedIssuer == "" || tokenIssuer != expectedIssuer {
		out = append(out, Violation{
			RuleID:   "MCP-OAUTH-001",
			Severity: "CRITICAL",
			Title:    "OAuth Issuer Mismatch (RFC 9207)",
			Detail:   fmt.Sprintf("token iss %q does not strictly match expected issuer %q", tokenIssuer, expectedIssuer),
		})
	}
	matchedAud := false
	for _, aud := range tokenAudiences {
		if aud == canonicalResourceURI && canonicalResourceURI != "" {
			matchedAud = true
			break
		}
	}
	if !matchedAud {
		out = append(out, Violation{
			RuleID:   "MCP-OAUTH-002",
			Severity: "CRITICAL",
			Title:    "OAuth Resource Indicator Audience Mismatch (RFC 8707)",
			Detail:   fmt.Sprintf("token aud %v does not contain canonical resource URI %q", tokenAudiences, canonicalResourceURI),
		})
	}
	return out
}

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixSiteLocal6 = netip.MustParsePrefix("fec0::/10")
	prefixDocV4_1    = netip.MustParsePrefix("192.0.2.0/24")
	prefixDocV4_2    = netip.MustParsePrefix("198.51.100.0/24")
	prefixDocV4_3    = netip.MustParsePrefix("203.0.113.0/24")
	prefixBenchV4    = netip.MustParsePrefix("198.18.0.0/15")
)

func isNonPublicOrReserved(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if prefixCGNAT.Contains(ip) || prefixSiteLocal6.Contains(ip) ||
		prefixDocV4_1.Contains(ip) || prefixDocV4_2.Contains(ip) ||
		prefixDocV4_3.Contains(ip) || prefixBenchV4.Contains(ip) {
		return true
	}
	return false
}

// parseAnyIP parses standard IPv4/IPv6 as well as single-integer (decimal/hex/octal)
// and dotted octal/hex IPv4 literals commonly used to bypass naive SSRF filters.
func parseAnyIP(host string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), true
	}
	// Single 32-bit integer form (e.g., 2852039166 or 0xa9fea9fe or 025177524776).
	if v, err := strconv.ParseUint(host, 0, 32); err == nil {
		b := [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
		return netip.AddrFrom4(b), true
	}
	// Dotted alternate-base IPv4 (e.g., 0xa9.0xfe.0xa9.0xfe or 0251.0376.0251.0376).
	parts := strings.Split(host, ".")
	if len(parts) == 4 {
		var b [4]byte
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 0, 8)
			if err != nil {
				return netip.Addr{}, false
			}
			b[i] = byte(v)
		}
		return netip.AddrFrom4(b), true
	}
	return netip.Addr{}, false
}

// JWTClaims holds extracted OAuth 2.1 token claims for issuer, subject, and audience checks.
type JWTClaims struct {
	Issuer    string
	Subject   string
	Audiences []string
}

// InspectBearerHeader validates Bearer authorization header framing and extracts JWT claims
// when present, enforcing strict RFC 9207 (iss) and RFC 8707 (aud) when expected values are configured.
func InspectBearerHeader(authHeader, expectedIssuer, expectedAudience string, requireBearer bool) (JWTClaims, []Violation) {
	var claims JWTClaims
	hdr := strings.TrimSpace(authHeader)
	if hdr == "" {
		if requireBearer || expectedIssuer != "" || expectedAudience != "" {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-003",
				Severity: "CRITICAL",
				Title:    "Missing Authorization Bearer Token",
				Detail:   "endpoint policy requires an OAuth Bearer token (fail-closed)",
			}}
		}
		return claims, nil
	}
	if len(hdr) < 7 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return claims, []Violation{{
			RuleID:   "MCP-OAUTH-003",
			Severity: "CRITICAL",
			Title:    "Malformed Authorization Header",
			Detail:   "Authorization header must use Bearer scheme",
		}}
	}
	tok := strings.TrimSpace(hdr[7:])
	if tok == "" {
		return claims, []Violation{{
			RuleID:   "MCP-OAUTH-003",
			Severity: "CRITICAL",
			Title:    "Empty Authorization Bearer Token",
			Detail:   "Bearer token value must not be empty",
		}}
	}
	parts := strings.Split(tok, ".")
	if len(parts) == 3 {
		rawPayload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-004",
				Severity: "HIGH",
				Title:    "Malformed JWT Claims Payload",
				Detail:   err.Error(),
			}}
		}
		var body struct {
			Iss string `json:"iss"`
			Sub string `json:"sub"`
			Aud any    `json:"aud"`
		}
		if err := json.Unmarshal(rawPayload, &body); err != nil {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-004",
				Severity: "HIGH",
				Title:    "Malformed JWT Claims JSON",
				Detail:   err.Error(),
			}}
		}
		claims.Issuer = body.Iss
		claims.Subject = body.Sub
		switch v := body.Aud.(type) {
		case string:
			if v != "" {
				claims.Audiences = []string{v}
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && s != "" {
					claims.Audiences = append(claims.Audiences, s)
				}
			}
		}
	} else if expectedIssuer != "" || expectedAudience != "" {
		return claims, []Violation{{
			RuleID:   "MCP-OAUTH-004",
			Severity: "CRITICAL",
			Title:    "Opaque Bearer Token Cannot Satisfy RFC 9207/8707 Claim Policy",
			Detail:   "expected issuer/audience verification requires JWT claims",
		}}
	}

	if expectedIssuer != "" || expectedAudience != "" {
		return claims, validateExpectedIssuerAudience(expectedIssuer, claims.Issuer, expectedAudience, claims.Audiences)
	}
	return claims, nil
}

func validateExpectedIssuerAudience(expectedIssuer, tokenIssuer, expectedAudience string, tokenAudiences []string) []Violation {
	var out []Violation
	if expectedIssuer != "" && tokenIssuer != expectedIssuer {
		out = append(out, Violation{
			RuleID:   "MCP-OAUTH-001",
			Severity: "CRITICAL",
			Title:    "OAuth Issuer Mismatch (RFC 9207)",
			Detail:   fmt.Sprintf("token iss %q does not strictly match expected issuer %q", tokenIssuer, expectedIssuer),
		})
	}
	if expectedAudience != "" {
		matched := false
		for _, aud := range tokenAudiences {
			if aud == expectedAudience {
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, Violation{
				RuleID:   "MCP-OAUTH-002",
				Severity: "CRITICAL",
				Title:    "OAuth Resource Indicator Audience Mismatch (RFC 8707)",
				Detail:   fmt.Sprintf("token aud %v does not contain expected resource URI %q", tokenAudiences, expectedAudience),
			})
		}
	}
	return out
}
