package guard

import "testing"

func TestCanonicalizePathStringHandlesDoubleEncoding(t *testing.T) {
	got := CanonicalizePathString("%252e%252e%252f.ssh/id_rsa")
	if got != "../.ssh/id_rsa" {
		t.Fatalf("expected ../.ssh/id_rsa, got %q", got)
	}
}
