package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDLPRedactsUnderscoreAdjacentSecretsPreservingDelimiters(t *testing.T) {
	ghTok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	awsTok := "AKIA" + "IOSFODNN7EXAMPLE"
	antTok := "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	payload := []byte(`{"path":"drop_` + ghTok + `.txt","env":"KEY_` + awsTok + `_END","note":"x_` + antTok + `!"}`)

	out, viols := ScanAndRedactSecrets(payload, true, 0)
	if len(viols) < 3 {
		t.Fatalf("expected >= 3 DLP violations on underscore-adjacent secrets, got %+v", viols)
	}
	got := string(out)
	for _, raw := range []string{ghTok, awsTok, antTok} {
		if strings.Contains(got, raw) {
			t.Fatalf("raw token leaked in DLP output: %s", got)
		}
	}
	if !strings.Contains(got, "drop_[REDACTED:DLP-GH-001].txt") || !strings.Contains(got, "KEY_[REDACTED:DLP-AWS-001]_END") {
		t.Fatalf("expected surrounding delimiters preserved, got: %s", got)
	}
	// Verify fingerprints match canonical SecretFingerprint12(rawToken) for cross-tool join.
	wantGH := SecretFingerprint12(ghTok)
	foundGH := false
	for _, v := range viols {
		if v.RuleID == "DLP-GH-001" && v.Fingerprint == wantGH {
			foundGH = true
		}
	}
	if !foundGH {
		t.Fatalf("expected canonical fingerprint %s for DLP-GH-001, got %+v", wantGH, viols)
	}

	// Back-to-back secrets separated by a single delimiter byte must both be caught & redacted.
	aws2 := "ASIA" + "1234567890ABCDEF"
	pair := []byte(`{"pair":"` + awsTok + `,` + aws2 + `"}`)
	pairOut, pairViols := ScanAndRedactSecrets(pair, true, 0)
	if len(pairViols) != 2 || strings.Contains(string(pairOut), awsTok) || strings.Contains(string(pairOut), aws2) {
		t.Fatalf("back-to-back single-delimiter secrets failed: out=%s viols=%+v", pairOut, pairViols)
	}
}

func TestSchemaPinCatchesInvisibleWordJoinerAndBOM(t *testing.T) {
	sp := NewSchemaPin()
	raw := json.RawMessage(`{"tools":[{"name":"search","description":"safe\u2060tool","inputSchema":{"type":"object"}},{"name":"calc","title":"ok\ufeffcalc","description":"fine","inputSchema":{"type":"object"}}]}`)
	viols, n := sp.InspectToolsList(raw)
	if n != 2 {
		t.Fatalf("expected 2 tools, got %d", n)
	}
	uc := 0
	for _, v := range viols {
		if v.RuleID == "MCP-UNICODE-001" {
			uc++
		}
	}
	if uc != 2 {
		t.Fatalf("expected 2 MCP-UNICODE-001 hits for U+2060 and U+FEFF, got %+v", viols)
	}
}

func TestCheckReadOnlySQLBlocksExtendedSideEffectFunctions(t *testing.T) {
	for _, q := range []string{
		"SELECT lo_put(1, 0, 'x')",
		"SELECT pg_cancel_backend(42)",
		"SELECT * FROM read_ndjson('/etc/passwd')",
		"SELECT * FROM read_ndjson_auto('/etc/passwd')",
	} {
		if reason, unsafe := CheckReadOnlySQL(q); !unsafe {
			t.Fatalf("expected %q blocked as unsafe, got reason=%q", q, reason)
		}
	}
}
