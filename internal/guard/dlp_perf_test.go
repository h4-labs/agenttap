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

func TestScanAndRedactSecrets_NDJSONPreservesAllLines(t *testing.T) {
	ghTok := "gh" + "p_" + "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz"
	entTok := "9xQ!mL4#pR7$wZ2%kT8^nY1&bV5*cF0d"
	line1 := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"note":"tok=%s"}}`, ghTok)
	line2 := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"result":{"api_key":"%s","keep":"line-two"}}`, entTok)
	line3 := `{"jsonrpc":"2.0","id":3,"result":{"keep":"line-three"}}`
	input := []byte(line1 + "\n" + line2 + "\n" + line3)

	out, vs := ScanAndRedactSecrets(input, true, 4.0)
	if bytes.Contains(out, []byte(ghTok)) || bytes.Contains(out, []byte(entTok)) {
		t.Fatalf("expected all NDJSON secrets redacted, got:\n%s", out)
	}
	if !bytes.Contains(out, []byte("line-two")) || !bytes.Contains(out, []byte("line-three")) {
		t.Fatalf("NDJSON redaction truncated subsequent lines:\n%s", out)
	}
	rules := map[string]bool{}
	for _, v := range vs {
		rules[v.RuleID] = true
	}
	if !rules["DLP-GH-001"] || !rules["DLP-ENTROPY-001"] {
		t.Fatalf("expected both DLP-GH-001 and DLP-ENTROPY-001 on NDJSON lines, got %+v", vs)
	}

	// Verify malformed trailing fragment after valid JSON falls back without dropping bytes.
	mixed := []byte(line1 + "\nTRAILING_RAW_MARKER")
	outMixed, _ := ScanAndRedactSecrets(mixed, true, 0)
	if bytes.Contains(outMixed, []byte(ghTok)) {
		t.Fatalf("expected secret redacted in mixed JSON+raw payload: %s", outMixed)
	}
	if !bytes.Contains(outMixed, []byte("TRAILING_RAW_MARKER")) {
		t.Fatalf("expected trailing non-JSON bytes preserved, got: %s", outMixed)
	}
}
