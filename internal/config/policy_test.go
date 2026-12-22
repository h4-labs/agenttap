package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPolicy_JSONAndYAML(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(jsonPath, []byte(`{"enforce":true,"read_only_only":true,"rate_limit_per_min":30,"allow_tools":["read_*"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	jp, err := LoadPolicy(jsonPath)
	if err != nil || jp.Enforce == nil || !*jp.Enforce || !jp.ReadOnlyOnly || jp.RateLimitPerMin != 30 || len(jp.AllowTools) != 1 {
		t.Fatalf("unexpected JSON policy: %+v err=%v", jp, err)
	}

	yamlPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(yamlPath, []byte("enforce: true\ndeny_destructive: true\nstrict_schema: true\nbridge_protocol: 2026-07-28\nroots:\n  - /workspace\nallow_tools:\n  - read_file\n  - list_dir\n"), 0600); err != nil {
		t.Fatal(err)
	}
	yp, err := LoadPolicy(yamlPath)
	if err != nil || yp.Enforce == nil || !*yp.Enforce || !yp.DenyDestructive || yp.StrictSchema == nil || !*yp.StrictSchema || yp.BridgeProtocol != "2026-07-28" || len(yp.AllowTools) != 2 || len(yp.Roots) != 1 {
		t.Fatalf("unexpected YAML policy: %+v err=%v", yp, err)
	}
}

func TestLoadPolicy_AllFieldsAndErrors(t *testing.T) {
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(emptyPath, []byte("   \n\t "), 0600); err != nil {
		t.Fatal(err)
	}
	if p, err := LoadPolicy(emptyPath); err != nil || p == nil {
		t.Fatalf("expected empty policy, got %+v err=%v", p, err)
	}

	fullYAML := `# full policy
enforce: yes
redact_secrets: false
block_cli_flags: 1
enforce_readonly_sql: true
read_only_only: true
taint_guard: true
allow_sampling_tools: true
require_bearer: true
entropy_threshold: 4.25
max_body_bytes: 2048
max_batch_size: 16
max_sse_bytes: 8192
rate_limit_per_min: 120
expected_issuer: "https://idp.example.com" # inline comment
expected_audience: 'https://mcp.example.com'
jwt_hmac_secret: secret-key
jwt_pubkey_pem: /etc/mcp/pub.pem
state_handle_key: state-key-0123456789
ocsf_path: /tmp/ocsf.jsonl
hmac_key: witness-key
sigma_rules_dir: /tmp/sigma
lockfile: /tmp/lock.json
agent_name: test-agent
taint_sources:
  - fetch_url
taint_sinks:
  - exec_cmd
taint_exempt_sinks:
  - log_note
deny_tools:
  - rm_rf
allowed_hosts:
  - 127.0.0.1:8080
allowed_origins:
  - http://localhost:3000
allow_elicitation_hosts:
  - auth.example.com
`
	fp := filepath.Join(dir, "full.yaml")
	if err := os.WriteFile(fp, []byte(fullYAML), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicy(fp)
	if err != nil {
		t.Fatalf("LoadPolicy(full.yaml): %v", err)
	}
	if p.Enforce == nil || !*p.Enforce || p.RedactSecrets == nil || *p.RedactSecrets || p.BlockCLIFlags == nil || !*p.BlockCLIFlags || p.EnforceReadOnlySQL == nil || !*p.EnforceReadOnlySQL {
		t.Fatalf("bool ptr mismatch: %+v", p)
	}
	if p.EntropyThreshold != 4.25 || p.MaxBodyBytes != 2048 || p.MaxBatchSize != 16 || p.MaxSSEBytes != 8192 || p.RateLimitPerMin != 120 {
		t.Fatalf("numeric mismatch: %+v", p)
	}
	if p.ExpectedIssuer != "https://idp.example.com" || p.ExpectedAudience != "https://mcp.example.com" || p.AgentName != "test-agent" || !p.RequireBearer || !p.AllowSamplingTools {
		t.Fatalf("string/bool mismatch: %+v", p)
	}
	if len(p.TaintSources) != 1 || len(p.TaintSinks) != 1 || len(p.TaintExemptSinks) != 1 || len(p.DenyTools) != 1 || len(p.AllowedHosts) != 1 || len(p.AllowedOrigins) != 1 || len(p.AllowElicitationHost) != 1 {
		t.Fatalf("list mismatch: %+v", p)
	}

	badJSON := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{"enforce": "nope"`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(badJSON); err == nil {
		t.Fatal("expected error on malformed JSON policy")
	}
	if _, err := LoadPolicy(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected error on missing policy file")
	}
}
