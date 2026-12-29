package guard

import (
	"strings"
	"testing"
)

func TestDLPV011FragmentAndModernSecrets(t *testing.T) {
	t.Run("redacts OAuth URL fragment secrets while preserving benign state", func(t *testing.T) {
		raw := []byte(`{"redirect":"https://app.example.com/cb#access_token=fragSecretTok99&id_token=idSecretTok88&state=keepme"}`)
		redacted, vs := ScanAndRedactSecrets(raw, true, 0)
		s := string(redacted)
		if strings.Contains(s, "fragSecretTok99") || strings.Contains(s, "idSecretTok88") {
			t.Fatalf("fragment secret leaked in %s", s)
		}
		if !strings.Contains(s, "state=keepme") {
			t.Fatalf("benign fragment state lost in %s", s)
		}
		found := false
		for _, v := range vs {
			if v.RuleID == "DLP-URI-QUERY-001" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected DLP-URI-QUERY-001 violation, got %+v", vs)
		}
	})

	t.Run("detects and redacts modern AI, SaaS, and age private keys", func(t *testing.T) {
		cases := []struct {
			rule string
			tok  string
		}{
			{"DLP-AI-001", "sk-svcacct-" + strings.Repeat("A", 36)},
			{"DLP-AI-001", "sk-admin-" + strings.Repeat("B", 36)},
			{"DLP-AI-001", "pplx-" + strings.Repeat("C", 44)},
			{"DLP-AI-001", "xai-" + strings.Repeat("D", 44)},
			{"DLP-SAAS-001", "dop_v1_" + strings.Repeat("a", 64)},
			{"DLP-SAAS-001", "lin_api_" + strings.Repeat("E", 40)},
			{"DLP-SAAS-001", "dapi" + strings.Repeat("0123456789abcdef", 2)},
			{"DLP-SAAS-001", "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58)},
		}
		for _, tc := range cases {
			raw := []byte(`{"leak":"prefix ` + tc.tok + ` suffix"}`)
			redacted, vs := ScanAndRedactSecrets(raw, true, 0)
			if strings.Contains(string(redacted), tc.tok) {
				t.Fatalf("%s leaked token in %s", tc.rule, string(redacted))
			}
			hit := false
			for _, v := range vs {
				if v.RuleID == tc.rule {
					hit = true
				}
			}
			if !hit {
				t.Fatalf("expected rule %s for %s, got %+v", tc.rule, tc.tok[:8], vs)
			}
		}
	})
}
