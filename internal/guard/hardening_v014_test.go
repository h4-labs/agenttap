package guard

import (
	"strings"
	"testing"
)

func TestV014ModernAIAndInfraTokenRedaction(t *testing.T) {
	cases := []struct {
		name string
		tok  string
		rule string
	}{
		{"cerebras", "csk-" + strings.Repeat("a1B2", 12), "DLP-AI-001"},
		{"together", "tgp_v1_" + strings.Repeat("Xy09_-", 7), "DLP-AI-001"},
		{"wandb", "wandb_v1_" + strings.Repeat("9a8b", 10), "DLP-AI-001"},
		{"voyage", "pa-" + strings.Repeat("QwErTy12", 5), "DLP-AI-001"},
		{"neon", "napi_" + strings.Repeat("z9y8x7", 9), "DLP-SAAS-001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"token":"` + tc.tok + `"}`)
			red, vs := ScanAndRedactSecrets(raw, true, 0)
			if strings.Contains(string(red), tc.tok) {
				t.Fatalf("%s token leaked: %s", tc.name, string(red))
			}
			hit := false
			for _, v := range vs {
				if v.RuleID == tc.rule {
					hit = true
				}
			}
			if !hit {
				t.Fatalf("expected %s for %s, got %+v", tc.rule, tc.name, vs)
			}
		})
	}
	raw, vs := ScanAndRedactSecrets([]byte(`{"note":"csk-short"}`), true, 0)
	if len(vs) != 0 || !strings.Contains(string(raw), "csk-short") {
		t.Fatalf("short placeholder falsely matched: vs=%+v raw=%s", vs, string(raw))
	}
}
