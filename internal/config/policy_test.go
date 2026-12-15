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
