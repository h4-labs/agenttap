package mcp2026

import "testing"

func TestAuditCIMDURLBlocksShorthandIPv4AndNAT64(t *testing.T) {
	cases := []string{
		"https://127.1/callback",
		"https://169.254.43518/latest/meta-data/",
		"https://10.1/internal",
		"https://0x7f.1/loopback",
		"https://[64:ff9b::169.254.169.254]/latest/meta-data/",
		"https://[64:ff9b:1::1]/internal",
		"https://[::ffff:0:a9fe:a9fe]/translated",
		"https://[::127.0.0.1]/compat",
	}
	for _, u := range cases {
		vs := AuditCIMDURL(u)
		found := false
		for _, v := range vs {
			if v.RuleID == "MCP-CIMD-006" {
				found = true
			}
		}
		if !found {
			t.Errorf("expected MCP-CIMD-006 for %q, got %+v", u, vs)
		}
	}
}
