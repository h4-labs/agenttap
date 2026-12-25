package guard

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

func FuzzScanAndRedactSecrets(f *testing.F) {
	f.Add([]byte(`{"token":"sk-or-v1-1234567890abcdef1234567890abcdef"}`))
	f.Add([]byte(`data: AKIAZ9X8C7V6B5N4M3L2`))
	f.Add([]byte(`ghp_1234567890abcdefghijklmnopqrstuvwxyz`))
	f.Add([]byte(`-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			return
		}
		out, _ := ScanAndRedactSecrets(data, true, 4.5)
		if utf8.Valid(data) && !utf8.Valid(out) {
			t.Fatalf("ScanAndRedactSecrets produced invalid UTF-8 on valid UTF-8 input")
		}
	})
}

func FuzzRootsPolicy(f *testing.F) {
	f.Add(`{"name":"read_file","arguments":{"path":"file:///C:/Windows/System32/config/SAM"}}`)
	f.Add(`{"name":"fetch","arguments":{"note":"curl gopher://169.254.169.254/latest/meta-data/"}}`)
	f.Add(`{"name":"read","arguments":{"path":"//evil/share/a.txt"}}`)
	rp := DefaultRootsPolicy("/workspace")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 64*1024 {
			return
		}
		_ = rp.InspectToolArgs("tool", json.RawMessage(raw))
	})
}
