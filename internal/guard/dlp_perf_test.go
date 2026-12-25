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
