package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestScanAndRedactSecrets_ManyUniqueHighEntropyLinear(t *testing.T) {
	items := make([]map[string]string, 500)
	for i := 0; i < len(items); i++ {
		items[i] = map[string]string{
			"password": fmt.Sprintf("aZ9!kL2#mP7$qW4%%xR8^tY1&uI%04d", i),
		}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, vs := ScanAndRedactSecrets(raw, true, 4.0)
	elapsed := time.Since(start)
	if len(vs) < 500 {
		t.Fatalf("expected >= 500 entropy findings, got %d", len(vs))
	}
	if bytes.Contains(out, []byte("aZ9!kL2#")) {
		t.Fatalf("expected passwords redacted, still found raw prefix in output")
	}
	if !strings.Contains(string(out), "[REDACTED:DLP-ENTROPY-001]") {
		t.Fatalf("expected DLP-ENTROPY-001 redaction marker")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("DLP redaction took too long (%v), possible O(N^2) regression", elapsed)
	}
}

func TestScanAndRedactSecrets_ExtendedPrefixes(t *testing.T) {
	// Synthesize token-like payloads at runtime so no key literals sit in git history.
	samples := map[string]string{
		"DLP-GL-001":     "gl" + "pat-" + "0123456789abcdefghij",
		"DLP-AI-001":     "hf" + "_" + "0123456789abcdefghijklmnop",
		"DLP-PKG-001":    "npm" + "_" + "0123456789abcdefghijklmnop",
		"DLP-SG-001":     "SG" + "." + "0123456789ab" + "." + "cdefghijklmnopqrst",
		"DLP-STRIPE-001": "rk" + "_live_" + strings.Repeat("1", 20),
	}
	raw, err := json.Marshal(samples)
	if err != nil {
		t.Fatal(err)
	}
	out, vs := ScanAndRedactSecrets(raw, true, 0)
	seen := make(map[string]bool)
	for _, v := range vs {
		seen[v.RuleID] = true
	}
	for rule, val := range samples {
		if !seen[rule] {
			t.Errorf("expected rule %s to match, got %+v", rule, vs)
		}
		if bytes.Contains(out, []byte(val)) {
			t.Errorf("raw synthetic value for %s was not redacted: %s", rule, out)
		}
	}
}
