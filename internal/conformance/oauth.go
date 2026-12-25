package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

var reResourceMetadataParam = regexp.MustCompile(`(?i)resource_metadata\s*=\s*"([^"]+)"`)

// RunOAuth performs deterministic live OAuth 2.1, RFC 9728, RFC 8414, PKCE S256,
// CIMD (SEP-991), and Confused-Deputy probes against a remote or local MCP endpoint.
func RunOAuth(ctx context.Context, targetURL string, opts HTTPOptions) (*Report, error) {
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
		Transport:   "oauth_2_1",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}

	origin := u.Scheme + "://" + u.Host

	// 1. Unauthenticated POST probe expecting HTTP 401 + WWW-Authenticate RFC 9728 resource_metadata.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oauth probe request failed: %w", err)
	}
	_ = resp.Body.Close()

	var prmURL string
	if resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect {
		loc := resp.Header.Get("Location")
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-REDIRECT",
			CWE:         "CWE-522",
			Severity:    "CRITICAL",
			Title:       "Unprotected Cross-Origin 307/308 Redirect on MCP Endpoint",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("endpoint returned HTTP %d redirect to %q instead of 401 challenge", resp.StatusCode, loc),
			Remediation: "Return 401 Unauthorized with WWW-Authenticate resource_metadata instead of redirecting unauthenticated clients.",
		})
	} else {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-OAUTH-REDIRECT",
			CWE:      "CWE-522",
			Severity: "HIGH",
			Title:    "No Unsafe Redirect Before Auth Challenge",
			Status:   StatusPass,
			Detail:   fmt.Sprintf("endpoint returned HTTP %d without unsafe 307/308 redirect", resp.StatusCode),
		})
	}

	wwwAuth := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode == http.StatusUnauthorized {
		if m := reResourceMetadataParam.FindStringSubmatch(wwwAuth); len(m) == 2 {
			prmURL = m[1]
			rep.add(CheckResult{
				RuleID:   "MCP-CONF-OAUTH-9728",
				CWE:      "CWE-287",
				Severity: "HIGH",
				Title:    "RFC 9728 Protected Resource Challenge Header",
				Status:   StatusPass,
				Detail:   fmt.Sprintf("401 challenge advertises resource_metadata=%q", prmURL),
			})
		} else {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-OAUTH-9728",
				CWE:         "CWE-287",
				Severity:    "HIGH",
				Title:       "RFC 9728 Protected Resource Challenge Header",
				Status:      StatusWarn,
				Detail:      fmt.Sprintf("401 returned without WWW-Authenticate resource_metadata parameter (%q)", wwwAuth),
				Remediation: "Include `Bearer resource_metadata=\"https://.../.well-known/oauth-protected-resource\"` per RFC 9728 & MCP auth spec.",
			})
			prmURL = origin + "/.well-known/oauth-protected-resource"
		}
	} else {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-9728",
			CWE:         "CWE-306",
			Severity:    "CRITICAL",
			Title:       "Unauthenticated MCP Request Accepted Without OAuth Challenge",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("expected HTTP 401 challenge on unauthenticated tools/list, got HTTP %d", resp.StatusCode),
			Remediation: "Require OAuth 2.1 Bearer authentication on remote MCP endpoints and issue 401 + RFC 9728 discovery.",
		})
		prmURL = origin + "/.well-known/oauth-protected-resource"
	}

	// Verify same-origin / SSRF safety of prmURL before fetching Protected Resource Metadata.
	prmBlocked := false
	if pu, perr := url.Parse(prmURL); perr != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
		prmBlocked = true
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-SSRF",
			CWE:         "CWE-918",
			Severity:    "CRITICAL",
			Title:       "Invalid Protected Resource Metadata URL",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("refusing to fetch malformed resource_metadata URL %q", prmURL),
			Remediation: "Use a valid HTTPS URL on the same origin for RFC 9728 metadata.",
		})
	} else {
		if !strings.EqualFold(pu.Host, u.Host) {
			prmBlocked = true
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-OAUTH-ORIGIN",
				CWE:         "CWE-918",
				Severity:    "CRITICAL",
				Title:       "Cross-Origin RFC 9728 resource_metadata URL",
				Status:      StatusFail,
				Detail:      fmt.Sprintf("resource_metadata %q points outside target origin %q", prmURL, u.Host),
				Remediation: "Host Protected Resource Metadata on the same origin as the MCP resource server.",
			})
		}
		if !isLoopbackHost(pu.Hostname()) {
			if ssrfV := mcp2026.AuditCIMDURL(prmURL); len(ssrfV) > 0 {
				prmBlocked = true
				rep.add(CheckResult{
					RuleID:      "MCP-CONF-OAUTH-SSRF",
					CWE:         "CWE-918",
					Severity:    "CRITICAL",
					Title:       "SSRF/Scheme Violation in Protected Resource Metadata URL",
					Status:      StatusFail,
					Detail:      ssrfV[0].Detail,
					Remediation: "Use public HTTPS URLs for OAuth discovery metadata.",
				})
			}
		}
	}
	if prmBlocked {
		return rep, nil
	}

	var authServers []string
	var prmDoc struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if status, prmBody, gerr := fetchJSONNoRedirect(ctx, client, prmURL); gerr == nil && status == http.StatusOK {
		if json.Unmarshal(prmBody, &prmDoc) == nil {
			authServers = prmDoc.AuthorizationServers
			if prmDoc.Resource == "" {
				rep.add(CheckResult{
					RuleID:      "MCP-CONF-OAUTH-AUD",
					CWE:         "CWE-287",
					Severity:    "HIGH",
					Title:       "RFC 8707 Resource Indicator Advertised in Protected Resource Metadata",
					Status:      StatusWarn,
					Detail:      "oauth-protected-resource metadata omits `resource` identifier",
					Remediation: "Set canonical `resource` URI to enforce RFC 8707 audience binding.",
				})
			} else {
				rep.add(CheckResult{
					RuleID:   "MCP-CONF-OAUTH-AUD",
					CWE:      "CWE-287",
					Severity: "HIGH",
					Title:    "RFC 8707 Resource Indicator Advertised in Protected Resource Metadata",
					Status:   StatusPass,
					Detail:   fmt.Sprintf("resource=%q authorization_servers=%v", prmDoc.Resource, prmDoc.AuthorizationServers),
				})
			}
		}
	} else {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-AS",
			CWE:         "CWE-287",
			Severity:    "HIGH",
			Title:       "RFC 9728 Protected Resource Metadata Discovery",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("failed to fetch %s (status=%d err=%v)", prmURL, status, gerr),
			Remediation: "Serve RFC 9728 JSON at /.well-known/oauth-protected-resource with authorization_servers[].",
		})
		return rep, nil
	}

	if len(authServers) == 0 {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-AS",
			CWE:         "CWE-287",
			Severity:    "HIGH",
			Title:       "Authorization Server Discovery",
			Status:      StatusFail,
			Detail:      "authorization_servers array is empty in RFC 9728 metadata",
			Remediation: "Populate authorization_servers with the OAuth 2.1 Authorization Server issuer URL.",
		})
		return rep, nil
	}

	asBase := strings.TrimRight(authServers[0], "/")
	asu, asErr := url.Parse(asBase)
	if asErr != nil || (asu.Scheme != "http" && asu.Scheme != "https") || asu.Host == "" {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-SSRF",
			CWE:         "CWE-918",
			Severity:    "CRITICAL",
			Title:       "Invalid Authorization Server URL",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("refusing to fetch malformed authorization_servers[0] %q", asBase),
			Remediation: "Advertise a valid public HTTPS issuer URL in authorization_servers[].",
		})
		return rep, nil
	}
	if !isLoopbackHost(u.Hostname()) || !isLoopbackHost(asu.Hostname()) {
		if ssrfV := mcp2026.AuditCIMDURL(asBase); len(ssrfV) > 0 {
			rep.add(CheckResult{
				RuleID:      "MCP-CONF-OAUTH-SSRF",
				CWE:         "CWE-918",
				Severity:    "CRITICAL",
				Title:       "SSRF/Scheme Violation in Authorization Server URL",
				Status:      StatusFail,
				Detail:      ssrfV[0].Detail,
				Remediation: "Use public HTTPS URLs for OAuth 2.1 authorization_servers[].",
			})
			return rep, nil
		}
	}
	var asMeta struct {
		Issuer                            string   `json:"issuer"`
		CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
		RegistrationEndpoint              string   `json:"registration_endpoint"`
		ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported"`
	}
	fetchedAS := false
	asOrigin := asu.Scheme + "://" + asu.Host
	asPath := strings.TrimRight(asu.Path, "/")
	candidates := []string{
		asOrigin + "/.well-known/oauth-authorization-server" + asPath,
		asOrigin + "/.well-known/openid-configuration" + asPath,
	}
	if asPath != "" {
		candidates = append(candidates,
			asBase+"/.well-known/oauth-authorization-server",
			asBase+"/.well-known/openid-configuration",
		)
	}
	for _, fullURL := range candidates {
		if st, body, ferr := fetchJSONNoRedirect(ctx, client, fullURL); ferr == nil && st == http.StatusOK {
			if json.Unmarshal(body, &asMeta) == nil {
				fetchedAS = true
				break
			}
		}
	}
	if fetchedAS && asMeta.Issuer != "" && strings.TrimRight(asMeta.Issuer, "/") != asBase {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-8414-ISS",
			CWE:         "CWE-287",
			Severity:    "HIGH",
			Title:       "RFC 8414 Issuer Mismatch",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("metadata issuer %q does not match advertised authorization server %q", asMeta.Issuer, authServers[0]),
			Remediation: "Ensure AS metadata issuer matches the exact URL listed in authorization_servers[].",
		})
	}
	if !fetchedAS {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-8414",
			CWE:         "CWE-287",
			Severity:    "HIGH",
			Title:       "RFC 8414 / OIDC Authorization Server Metadata",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("could not fetch RFC 8414/OIDC discovery metadata from %q", asBase),
			Remediation: "Expose RFC 8414 metadata at /.well-known/oauth-authorization-server.",
		})
		return rep, nil
	}

	supportsS256 := false
	for _, m := range asMeta.CodeChallengeMethodsSupported {
		if strings.EqualFold(m, "S256") {
			supportsS256 = true
			break
		}
	}
	if supportsS256 {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-OAUTH-PKCE",
			CWE:      "CWE-287",
			Severity: "CRITICAL",
			Title:    "Mandatory OAuth 2.1 PKCE S256 Support",
			Status:   StatusPass,
			Detail:   fmt.Sprintf("AS advertises code_challenge_methods_supported=%v", asMeta.CodeChallengeMethodsSupported),
		})
	} else {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-PKCE",
			CWE:         "CWE-287",
			Severity:    "CRITICAL",
			Title:       "Mandatory OAuth 2.1 PKCE S256 Support",
			Status:      StatusFail,
			Detail:      fmt.Sprintf("AS omits S256 from code_challenge_methods_supported (%v)", asMeta.CodeChallengeMethodsSupported),
			Remediation: "Require PKCE with code_challenge_method=S256 per OAuth 2.1 & MCP Authorization spec.",
		})
	}

	if asMeta.ClientIDMetadataDocumentSupported {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-OAUTH-CIMD",
			CWE:      "CWE-287",
			Severity: "MEDIUM",
			Title:    "CIMD (SEP-991) URL-Based Client Registration Support",
			Status:   StatusPass,
			Detail:   "AS advertises client_id_metadata_document_supported=true",
		})
	} else if asMeta.RegistrationEndpoint != "" {
		rep.add(CheckResult{
			RuleID:      "MCP-CONF-OAUTH-DCR",
			CWE:         "CWE-287",
			Severity:    "MEDIUM",
			Title:       "Deprecated Dynamic Client Registration Without CIMD",
			Status:      StatusWarn,
			Detail:      fmt.Sprintf("AS relies on deprecated DCR registration_endpoint (%s) without client_id_metadata_document_supported=true", asMeta.RegistrationEndpoint),
			Remediation: "Migrate toward Client ID Metadata Documents (SEP-991) or restrict unauthenticated DCR to prevent client-registration DoS.",
		})
	} else {
		rep.add(CheckResult{
			RuleID:   "MCP-CONF-OAUTH-CIMD",
			CWE:      "CWE-287",
			Severity: "LOW",
			Title:    "Pre-Registered OAuth Client Model",
			Status:   StatusPass,
			Detail:   "AS disables open unauthenticated DCR",
		})
	}

	return rep, nil
}

func fetchJSONNoRedirect(ctx context.Context, client *http.Client, targetURL string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	return resp.StatusCode, b, nil
}

func isLoopbackHost(h string) bool {
	lh := strings.ToLower(strings.TrimSpace(h))
	return lh == "localhost" || lh == "127.0.0.1" || lh == "::1"
}
