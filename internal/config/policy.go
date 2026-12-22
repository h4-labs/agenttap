package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Policy defines declarative runtime governance for agenttap wrap and agenttap proxy.
type Policy struct {
	Enforce              *bool    `json:"enforce,omitempty"`
	RedactSecrets        *bool    `json:"redact_secrets,omitempty"`
	EntropyThreshold     float64  `json:"entropy_threshold,omitempty"`
	StrictSchema         *bool    `json:"strict_schema,omitempty"`
	BlockCLIFlags        *bool    `json:"block_cli_flags,omitempty"`
	EnforceReadOnlySQL   *bool    `json:"enforce_readonly_sql,omitempty"`
	ReadOnlyOnly         bool     `json:"read_only_only,omitempty"`
	DenyDestructive      bool     `json:"deny_destructive,omitempty"`
	TaintGuard           *bool    `json:"taint_guard,omitempty"`
	TaintSources         []string `json:"taint_sources,omitempty"`
	TaintSinks           []string `json:"taint_sinks,omitempty"`
	TaintExemptSinks     []string `json:"taint_exempt_sinks,omitempty"`
	AllowTools           []string `json:"allow_tools,omitempty"`
	DenyTools            []string `json:"deny_tools,omitempty"`
	Roots                []string `json:"roots,omitempty"`
	AllowedHosts         []string `json:"allowed_hosts,omitempty"`
	AllowedOrigins       []string `json:"allowed_origins,omitempty"`
	AllowSamplingTools   bool     `json:"allow_sampling_tools,omitempty"`
	AllowElicitationHost []string `json:"allow_elicitation_hosts,omitempty"`
	MaxBodyBytes         int64    `json:"max_body_bytes,omitempty"`
	MaxBatchSize         int      `json:"max_batch_size,omitempty"`
	MaxSSEBytes          int64    `json:"max_sse_bytes,omitempty"`
	RateLimitPerMin      int      `json:"rate_limit_per_min,omitempty"`
	ExpectedIssuer       string   `json:"expected_issuer,omitempty"`
	ExpectedAudience     string   `json:"expected_audience,omitempty"`
	RequireBearer        bool     `json:"require_bearer,omitempty"`
	JWTHMACSecret        string   `json:"jwt_hmac_secret,omitempty"`
	JWTPublicKeyPEMPath  string   `json:"jwt_pubkey_pem,omitempty"`
	StateHandleKey       string   `json:"state_handle_key,omitempty"`
	BridgeProtocol       string   `json:"bridge_protocol,omitempty"`
	OCSFPath             string   `json:"ocsf_path,omitempty"`
	HMACKey              string   `json:"hmac_key,omitempty"`
	SigmaRulesDir        string   `json:"sigma_rules_dir,omitempty"`
	Lockfile             string   `json:"lockfile,omitempty"`
	AgentName            string   `json:"agent_name,omitempty"`
}

// LoadPolicy parses a JSON (.json) or simple key-value/list YAML (.yml/.yaml) policy file.
func LoadPolicy(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return &Policy{}, nil
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" || strings.HasPrefix(trimmed, "{") {
		var p Policy
		if err := json.Unmarshal([]byte(trimmed), &p); err != nil {
			return nil, fmt.Errorf("parse JSON policy %q: %w", path, err)
		}
		return &p, nil
	}
	return parseSimpleYAMLPolicy(trimmed)
}

func parseSimpleYAMLPolicy(src string) (*Policy, error) {
	var p Policy
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	curKey := ""
	setBoolPtr := func(v string) *bool {
		b := strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
		return &b
	}
	appendList := func(key, val string) {
		val = trimYAMLQuotes(val)
		if val == "" {
			return
		}
		switch key {
		case "taint_sources":
			p.TaintSources = append(p.TaintSources, val)
		case "taint_sinks":
			p.TaintSinks = append(p.TaintSinks, val)
		case "taint_exempt_sinks":
			p.TaintExemptSinks = append(p.TaintExemptSinks, val)
		case "allow_tools":
			p.AllowTools = append(p.AllowTools, val)
		case "deny_tools":
			p.DenyTools = append(p.DenyTools, val)
		case "roots":
			p.Roots = append(p.Roots, val)
		case "allowed_hosts":
			p.AllowedHosts = append(p.AllowedHosts, val)
		case "allowed_origins":
			p.AllowedOrigins = append(p.AllowedOrigins, val)
		case "allow_elicitation_hosts":
			p.AllowElicitationHost = append(p.AllowElicitationHost, val)
		}
	}

	for _, raw := range lines {
		clean := strings.TrimSpace(raw)
		if clean == "" || strings.HasPrefix(clean, "#") {
			continue
		}
		if strings.HasPrefix(clean, "-") && curKey != "" {
			appendList(curKey, strings.TrimSpace(clean[1:]))
			continue
		}
		idx := strings.IndexByte(clean, ':')
		if idx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(clean[:idx]))
		v := strings.TrimSpace(clean[idx+1:])
		v = stripInlineYAMLComment(v)
		curKey = k
		if v == "" {
			continue
		}
		vClean := trimYAMLQuotes(v)
		switch k {
		case "enforce":
			p.Enforce = setBoolPtr(vClean)
		case "redact_secrets":
			p.RedactSecrets = setBoolPtr(vClean)
		case "strict_schema":
			p.StrictSchema = setBoolPtr(vClean)
		case "block_cli_flags":
			p.BlockCLIFlags = setBoolPtr(vClean)
		case "enforce_readonly_sql":
			p.EnforceReadOnlySQL = setBoolPtr(vClean)
		case "read_only_only":
			p.ReadOnlyOnly = strings.EqualFold(vClean, "true")
		case "deny_destructive":
			p.DenyDestructive = strings.EqualFold(vClean, "true")
		case "taint_guard":
			p.TaintGuard = setBoolPtr(vClean)
		case "allow_sampling_tools":
			p.AllowSamplingTools = strings.EqualFold(vClean, "true")
		case "require_bearer":
			p.RequireBearer = strings.EqualFold(vClean, "true")
		case "jwt_hmac_secret":
			p.JWTHMACSecret = vClean
		case "jwt_pubkey_pem":
			p.JWTPublicKeyPEMPath = vClean
		case "entropy_threshold":
			if f, err := strconv.ParseFloat(vClean, 64); err == nil {
				p.EntropyThreshold = f
			}
		case "max_body_bytes":
			if n, err := strconv.ParseInt(vClean, 10, 64); err == nil {
				p.MaxBodyBytes = n
			}
		case "max_batch_size":
			if n, err := strconv.Atoi(vClean); err == nil {
				p.MaxBatchSize = n
			}
		case "max_sse_bytes":
			if n, err := strconv.ParseInt(vClean, 10, 64); err == nil {
				p.MaxSSEBytes = n
			}
		case "rate_limit_per_min":
			if n, err := strconv.Atoi(vClean); err == nil {
				p.RateLimitPerMin = n
			}
		case "expected_issuer":
			p.ExpectedIssuer = vClean
		case "expected_audience":
			p.ExpectedAudience = vClean
		case "state_handle_key":
			p.StateHandleKey = vClean
		case "bridge_protocol":
			p.BridgeProtocol = vClean
		case "ocsf_path":
			p.OCSFPath = vClean
		case "hmac_key":
			p.HMACKey = vClean
		case "sigma_rules_dir":
			p.SigmaRulesDir = vClean
		case "lockfile":
			p.Lockfile = vClean
		case "agent_name":
			p.AgentName = vClean
		}
	}
	return &p, nil
}

func stripInlineYAMLComment(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		for i := 1; i < len(v); i++ {
			if v[i] == q && (q == '\'' || v[i-1] != '\\') {
				return strings.TrimSpace(v[:i+1])
			}
		}
		return v
	}
	if i := strings.Index(v, " #"); i >= 0 {
		return strings.TrimSpace(v[:i])
	}
	return v
}

func trimYAMLQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
