package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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
	BlockSSRF            *bool    `json:"block_ssrf,omitempty"`
	AllowSSRFHosts       []string `json:"allow_ssrf_hosts,omitempty"`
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
		dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("parse JSON policy %q: %w", path, err)
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return nil, fmt.Errorf("parse JSON policy %q: unexpected trailing content", path)
		}
		return &p, nil
	}
	return parseSimpleYAMLPolicy(trimmed)
}

var yamlListKeys = map[string]bool{
	"taint_sources":           true,
	"taint_sinks":             true,
	"taint_exempt_sinks":      true,
	"allow_tools":             true,
	"deny_tools":              true,
	"roots":                   true,
	"allowed_hosts":           true,
	"allowed_origins":         true,
	"allow_elicitation_hosts": true,
	"allow_ssrf_hosts":        true,
}

func parseStrictBool(key, v string, lineNo int) (bool, error) {
	switch strings.ToLower(v) {
	case "true", "yes", "1":
		return true, nil
	case "false", "no", "0":
		return false, nil
	default:
		return false, fmt.Errorf("policy line %d: invalid boolean %q for %q", lineNo, v, key)
	}
}

func parseSimpleYAMLPolicy(src string) (*Policy, error) {
	var p Policy
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	curKey := ""
	appendList := func(key, val string, lineNo int) error {
		if !yamlListKeys[key] {
			return fmt.Errorf("policy line %d: key %q does not accept list items", lineNo, key)
		}
		val = trimYAMLQuotes(stripInlineYAMLComment(val))
		if val == "" {
			return fmt.Errorf("policy line %d: empty list item for %q", lineNo, key)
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
		case "allow_ssrf_hosts":
			p.AllowSSRFHosts = append(p.AllowSSRFHosts, val)
		}
		return nil
	}

	for i, raw := range lines {
		lineNo := i + 1
		clean := strings.TrimSpace(raw)
		if clean == "" || strings.HasPrefix(clean, "#") {
			continue
		}
		if strings.HasPrefix(clean, "-") {
			if curKey == "" {
				return nil, fmt.Errorf("policy line %d: list item before any key", lineNo)
			}
			if err := appendList(curKey, strings.TrimSpace(clean[1:]), lineNo); err != nil {
				return nil, err
			}
			continue
		}
		idx := strings.IndexByte(clean, ':')
		if idx <= 0 {
			return nil, fmt.Errorf("policy line %d: expected key: value, got %q", lineNo, clean)
		}
		k := strings.ToLower(strings.TrimSpace(clean[:idx]))
		v := strings.TrimSpace(clean[idx+1:])
		v = stripInlineYAMLComment(v)
		curKey = k
		if v == "" {
			if !yamlListKeys[k] {
				return nil, fmt.Errorf("policy line %d: unknown or empty scalar key %q", lineNo, k)
			}
			continue
		}
		vClean := trimYAMLQuotes(v)
		switch k {
		case "enforce":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.Enforce = &b
		case "redact_secrets":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.RedactSecrets = &b
		case "strict_schema":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.StrictSchema = &b
		case "block_cli_flags":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.BlockCLIFlags = &b
		case "enforce_readonly_sql":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.EnforceReadOnlySQL = &b
		case "block_ssrf":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.BlockSSRF = &b
		case "read_only_only":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.ReadOnlyOnly = b
		case "deny_destructive":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.DenyDestructive = b
		case "taint_guard":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.TaintGuard = &b
		case "allow_sampling_tools":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.AllowSamplingTools = b
		case "require_bearer":
			b, err := parseStrictBool(k, vClean, lineNo)
			if err != nil {
				return nil, err
			}
			p.RequireBearer = b
		case "jwt_hmac_secret":
			p.JWTHMACSecret = vClean
		case "jwt_pubkey_pem":
			p.JWTPublicKeyPEMPath = vClean
		case "entropy_threshold":
			f, err := strconv.ParseFloat(vClean, 64)
			if err != nil {
				return nil, fmt.Errorf("policy line %d: invalid float %q for %q", lineNo, vClean, k)
			}
			p.EntropyThreshold = f
		case "max_body_bytes":
			n, err := strconv.ParseInt(vClean, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("policy line %d: invalid integer %q for %q", lineNo, vClean, k)
			}
			p.MaxBodyBytes = n
		case "max_batch_size":
			n, err := strconv.Atoi(vClean)
			if err != nil {
				return nil, fmt.Errorf("policy line %d: invalid integer %q for %q", lineNo, vClean, k)
			}
			p.MaxBatchSize = n
		case "max_sse_bytes":
			n, err := strconv.ParseInt(vClean, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("policy line %d: invalid integer %q for %q", lineNo, vClean, k)
			}
			p.MaxSSEBytes = n
		case "rate_limit_per_min":
			n, err := strconv.Atoi(vClean)
			if err != nil {
				return nil, fmt.Errorf("policy line %d: invalid integer %q for %q", lineNo, vClean, k)
			}
			p.RateLimitPerMin = n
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
		default:
			if yamlListKeys[k] {
				if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
					inner := strings.TrimSpace(v[1 : len(v)-1])
					if inner != "" {
						for _, part := range strings.Split(inner, ",") {
							if err := appendList(k, part, lineNo); err != nil {
								return nil, err
							}
						}
					}
					continue
				}
				return nil, fmt.Errorf("policy line %d: key %q expects a YAML list", lineNo, k)
			}
			return nil, fmt.Errorf("policy line %d: unknown policy key %q", lineNo, k)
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
