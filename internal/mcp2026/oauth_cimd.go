package mcp2026

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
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
		host == "metadata.google.internal" || host == "metadata.goog" ||
		host == "metadata.azure.internal" || host == "instance-data" {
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
	prefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	prefixV4Compat6  = netip.MustParsePrefix("::/96")
	prefixV4Trans6   = netip.MustParsePrefix("::ffff:0:0:0/96")
	prefix6to4       = netip.MustParsePrefix("2002::/16")
	prefixTeredo     = netip.MustParsePrefix("2001::/32")
	prefixDocV4_1    = netip.MustParsePrefix("192.0.2.0/24")
	prefixDocV4_2    = netip.MustParsePrefix("198.51.100.0/24")
	prefixDocV4_3    = netip.MustParsePrefix("203.0.113.0/24")
	prefixBenchV4    = netip.MustParsePrefix("198.18.0.0/15")
	prefixIETFProto  = netip.MustParsePrefix("192.0.0.0/24")
	prefixReservedV4 = netip.MustParsePrefix("240.0.0.0/4")
)

func isNonPublicOrReserved(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if prefixCGNAT.Contains(ip) || prefixSiteLocal6.Contains(ip) ||
		prefixNAT64Well.Contains(ip) || prefixNAT64Local.Contains(ip) ||
		prefixV4Compat6.Contains(ip) || prefixV4Trans6.Contains(ip) || prefix6to4.Contains(ip) ||
		prefixTeredo.Contains(ip) ||
		prefixDocV4_1.Contains(ip) || prefixDocV4_2.Contains(ip) ||
		prefixDocV4_3.Contains(ip) || prefixBenchV4.Contains(ip) ||
		prefixIETFProto.Contains(ip) || prefixReservedV4.Contains(ip) {
		return true
	}
	return false
}

func isPrivateOrMetadataIP(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	return prefixCGNAT.Contains(ip) || prefixSiteLocal6.Contains(ip) ||
		prefixNAT64Well.Contains(ip) || prefixNAT64Local.Contains(ip) ||
		prefixV4Compat6.Contains(ip) || prefixV4Trans6.Contains(ip) ||
		prefix6to4.Contains(ip) || prefixTeredo.Contains(ip) ||
		prefixIETFProto.Contains(ip) || prefixReservedV4.Contains(ip)
}

// CheckSSRFURL checks a runtime URL argument for dangerous schemes or
// loopback, private, link-local, or cloud metadata IP/hostname targets.
// Documentation IP ranges (RFC 5737) are permitted to avoid false positives
// on benign fixtures.
func CheckSSRFURL(rawURL string, allowedHosts []string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if !strings.Contains(trimmed, "://") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "file", "gopher", "dict", "ftp", "ldap", "ldaps", "php", "jar", "netdoc", "expect":
		return fmt.Sprintf("dangerous URL scheme %q blocked", scheme), true
	case "http", "https":
	default:
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", false
	}
	for _, entry := range allowedHosts {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if e == "*" || host == e || (strings.HasPrefix(e, ".") && strings.HasSuffix(host, e)) {
			return "", false
		}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || host == "metadata.goog" ||
		host == "metadata.azure.internal" || host == "instance-data" {
		return fmt.Sprintf("loopback or cloud metadata host %q blocked", host), true
	}
	if ip, ok := parseAnyIP(host); ok && isPrivateOrMetadataIP(ip) {
		return fmt.Sprintf("non-public or metadata IP %s (%q) blocked", ip.String(), host), true
	}
	return "", false
}

// parseAnyIP parses standard IPv4/IPv6 as well as single-integer (decimal/hex/octal)
// and 2/3/4-part inet_aton shorthand/alternate-base IPv4 literals commonly used to bypass naive SSRF filters.
func parseAnyIP(host string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.WithZone("").Unmap(), true
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var ip uint32
	switch len(vals) {
	case 1:
		ip = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return netip.Addr{}, false
			}
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}

// JWTClaims holds extracted OAuth 2.1 token claims for issuer, subject, and audience checks.
type JWTClaims struct {
	Issuer    string
	Subject   string
	Audiences []string
	Verified  bool
}

// JWTVerifyConfig configures pure-Go HS256 / RS256 / ES256 JWT signature and lifetime checks.
type JWTVerifyConfig struct {
	HMACSecret   []byte
	PublicKeyPEM []byte
}

// InspectBearerHeader validates Bearer authorization header framing and extracts JWT claims
// without signature verification unless JWTVerifyConfig is supplied via InspectBearerHeaderVerified.
func InspectBearerHeader(authHeader, expectedIssuer, expectedAudience string, requireBearer bool) (JWTClaims, []Violation) {
	return InspectBearerHeaderVerified(authHeader, expectedIssuer, expectedAudience, requireBearer, JWTVerifyConfig{})
}

// InspectBearerHeaderVerified enforces Bearer presence, optional HS256/RS256/ES256 signature verification,
// exp/nbf time checks, and strict RFC 9207 (iss) / RFC 8707 (aud) binding.
func InspectBearerHeaderVerified(authHeader, expectedIssuer, expectedAudience string, requireBearer bool, verifyCfg JWTVerifyConfig) (JWTClaims, []Violation) {
	var claims JWTClaims
	hdr := strings.TrimSpace(authHeader)
	sigRequired := len(verifyCfg.HMACSecret) > 0 || len(verifyCfg.PublicKeyPEM) > 0
	if hdr == "" {
		if requireBearer || sigRequired || expectedIssuer != "" || expectedAudience != "" {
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
		rawHdr, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-004",
				Severity: "HIGH",
				Title:    "Malformed JWT Header",
				Detail:   err.Error(),
			}}
		}
		var jwtHdr struct {
			Alg  string   `json:"alg"`
			Crit []string `json:"crit"`
		}
		if err := json.Unmarshal(rawHdr, &jwtHdr); err != nil {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-004",
				Severity: "HIGH",
				Title:    "Malformed JWT Header JSON",
				Detail:   err.Error(),
			}}
		}
		if len(jwtHdr.Crit) > 0 {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-005",
				Severity: "CRITICAL",
				Title:    "Unsupported Critical JWT Header (RFC 7515)",
				Detail:   fmt.Sprintf("JWT header declares unsupported crit parameters: %v", jwtHdr.Crit),
			}}
		}
		if strings.EqualFold(jwtHdr.Alg, "none") {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-005",
				Severity: "CRITICAL",
				Title:    "Unsecured JWT alg=none Rejected",
				Detail:   "unsigned alg=none JWT tokens are prohibited",
			}}
		}
		if sigRequired {
			if verr := verifyJWTSignature(parts[0]+"."+parts[1], parts[2], jwtHdr.Alg, verifyCfg); verr != nil {
				return claims, []Violation{{
					RuleID:   "MCP-OAUTH-005",
					Severity: "CRITICAL",
					Title:    "JWT Cryptographic Signature Verification Failed",
					Detail:   verr.Error(),
				}}
			}
			claims.Verified = true
		}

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
			Exp *int64 `json:"exp"`
			Nbf *int64 `json:"nbf"`
		}
		if err := json.Unmarshal(rawPayload, &body); err != nil {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-004",
				Severity: "HIGH",
				Title:    "Malformed JWT Claims JSON",
				Detail:   err.Error(),
			}}
		}
		now := time.Now().Unix()
		const skewSec = 30
		if sigRequired && body.Exp == nil {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-005",
				Severity: "CRITICAL",
				Title:    "Missing Required JWT Expiration (exp) Claim",
				Detail:   "signature-verified OAuth JWT tokens must include an exp claim",
			}}
		}
		if body.Exp != nil && *body.Exp < now-skewSec {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-005",
				Severity: "CRITICAL",
				Title:    "Expired OAuth JWT Token",
				Detail:   fmt.Sprintf("token exp=%d expired relative to now=%d", *body.Exp, now),
			}}
		}
		if body.Nbf != nil && *body.Nbf > now+skewSec {
			return claims, []Violation{{
				RuleID:   "MCP-OAUTH-005",
				Severity: "CRITICAL",
				Title:    "JWT Token Not Yet Valid (nbf)",
				Detail:   fmt.Sprintf("token nbf=%d precedes current time %d", *body.Nbf, now),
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
	} else if expectedIssuer != "" || expectedAudience != "" || sigRequired {
		return claims, []Violation{{
			RuleID:   "MCP-OAUTH-004",
			Severity: "CRITICAL",
			Title:    "Opaque Bearer Token Cannot Satisfy JWT Verification Policy",
			Detail:   "expected issuer/audience/signature verification requires a 3-segment JWT",
		}}
	}

	if expectedIssuer != "" || expectedAudience != "" {
		return claims, validateExpectedIssuerAudience(expectedIssuer, claims.Issuer, expectedAudience, claims.Audiences)
	}
	return claims, nil
}

func verifyJWTSignature(signingInput, b64Sig, alg string, cfg JWTVerifyConfig) error {
	sig, err := base64.RawURLEncoding.DecodeString(b64Sig)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	sum := sha256.Sum256([]byte(signingInput))

	switch alg {
	case "HS256":
		if len(cfg.HMACSecret) == 0 {
			return fmt.Errorf("JWT alg HS256 rejected: HMAC secret not configured")
		}
		mac := hmac.New(sha256.New, cfg.HMACSecret)
		mac.Write([]byte(signingInput))
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return fmt.Errorf("invalid HS256 signature")
		}
		return nil
	case "RS256":
		pub, err := parsePublicKey(cfg.PublicKeyPEM)
		if err != nil {
			return err
		}
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("configured public key is not RSA for RS256")
		}
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig)
	case "ES256":
		pub, err := parsePublicKey(cfg.PublicKeyPEM)
		if err != nil {
			return err
		}
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("configured public key is not ECDSA for ES256")
		}
		if len(sig) != 64 {
			return fmt.Errorf("invalid ES256 signature length %d", len(sig))
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ecPub, sum[:], r, s) {
			return fmt.Errorf("invalid ES256 signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported JWT signature algorithm %q", alg)
	}
}

func parsePublicKey(pemBytes []byte) (any, error) {
	if len(pemBytes) == 0 {
		return nil, fmt.Errorf("public key PEM not configured")
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM public key")
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		return pub, nil
	}
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		return cert.PublicKey, nil
	}
	return nil, fmt.Errorf("unsupported public key format")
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
