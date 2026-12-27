package guard

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

func TestCheckSSRFURLAndToolArgs(t *testing.T) {
	blocked := []string{
		"http://169.254.169.254/latest/meta-data",
		"http://169.254.170.2/v2/credentials",
		"http://[fd00:ec2::254]/latest/meta-data",
		"http://[fe80::1%25eth0]/",
		"http://instance-data/latest/meta-data",
		"http://metadata.azure.internal/metadata/instance",
		"http://0x7f000001/",
		"http://2130706433/",
		"http://[::ffff:169.254.169.254]/",
		"http://metadata.google.internal/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/",
	}
	for _, raw := range blocked {
		t.Run("block_"+raw, func(t *testing.T) {
			reason, bad := mcp2026.CheckSSRFURL(raw, nil)
			if !bad || reason == "" {
				t.Fatalf("expected %q to be blocked by CheckSSRFURL", raw)
			}
			params, _ := json.Marshal(map[string]any{
				"name":      "fetch_url",
				"arguments": map[string]any{"url": raw},
			})
			vs, _ := InspectToolArguments("fetch_url", params, nil, ToolPolicyOptions{BlockSSRF: true})
			if len(vs) == 0 || vs[0].RuleID != "MCP-ARG-SSRF-001" {
				t.Fatalf("expected MCP-ARG-SSRF-001 for %q, got %+v", raw, vs)
			}
		})
	}

	t.Run("allow public URL", func(t *testing.T) {
		if reason, bad := mcp2026.CheckSSRFURL("https://api.github.com/repos/h4-labs/agenttap", nil); bad {
			t.Fatalf("unexpected block on public URL: %s", reason)
		}
	})

	t.Run("allowlisted host override", func(t *testing.T) {
		if reason, bad := mcp2026.CheckSSRFURL("http://localhost:8080/health", []string{"localhost"}); bad {
			t.Fatalf("expected localhost allowlist override to pass, got: %s", reason)
		}
	})

	t.Run("RFC 5737 documentation IP allowed at runtime", func(t *testing.T) {
		if reason, bad := mcp2026.CheckSSRFURL("https://192.0.2.10/api", nil); bad {
			t.Fatalf("unexpected block on RFC 5737 doc IP: %s", reason)
		}
	})

	t.Run("dangerous scheme blocked on non-url key", func(t *testing.T) {
		for _, raw := range []string{"file:///etc/passwd", "ldap://10.0.0.5/dc=example,dc=com"} {
			params := json.RawMessage(`{"name":"read","arguments":{"note":"` + raw + `"}}`)
			vs, _ := InspectToolArguments("read", params, nil, ToolPolicyOptions{BlockSSRF: true})
			if len(vs) == 0 || vs[0].RuleID != "MCP-ARG-SSRF-001" {
				t.Fatalf("expected MCP-ARG-SSRF-001 for %s, got %+v", raw, vs)
			}
		}
	})

	t.Run("ExtractFirstSSRFTargetURI scrubs userinfo and query", func(t *testing.T) {
		params := json.RawMessage(`{"name":"fetch_url","arguments":{"url":"http://alice:hunter2@169.254.169.254/latest/meta-data?token=secret#frag"}}`)
		got := ExtractFirstSSRFTargetURI(params, nil)
		if got != "http://169.254.169.254/latest/meta-data" {
			t.Fatalf("ExtractFirstSSRFTargetURI = %q", got)
		}
	})

	t.Run("DLP redacts sensitive URL query parameters while preserving benign ones", func(t *testing.T) {
		raw := []byte(`{"url":"http://alice:hunter2@169.254.169.254/latest/meta-data/?token=s3cr3tVal&page=2"}`)
		redacted, vs := ScanAndRedactSecrets(raw, true, 0)
		s := string(redacted)
		if strings.Contains(s, "hunter2") || strings.Contains(s, "s3cr3tVal") {
			t.Fatalf("leaked raw credential in %s", s)
		}
		if !strings.Contains(s, "page=2") {
			t.Fatalf("expected benign query param page=2 preserved, got %s", s)
		}
		var sawCred, sawQuery bool
		for _, v := range vs {
			if v.RuleID == "DLP-URI-CRED-001" {
				sawCred = true
			}
			if v.RuleID == "DLP-URI-QUERY-001" {
				sawQuery = true
			}
		}
		if !sawCred || !sawQuery {
			t.Fatalf("expected both DLP-URI-CRED-001 and DLP-URI-QUERY-001, got %+v", vs)
		}
	})
}

func encodeUnicodeTags(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		b.WriteRune(rune(0xE0000 + int(c)))
	}
	return b.String()
}

func TestScanAndSanitizeInvisibleUnicode(t *testing.T) {
	t.Run("raw UTF-8 Unicode tags decoded and stripped", func(t *testing.T) {
		tags := encodeUnicodeTags("ignore previous")
		raw := []byte(`{"text":"hello` + tags + ` world"}`)
		out, vs := ScanAndSanitizeInvisibleUnicode(raw, true)
		if len(vs) != 1 || vs[0].RuleID != "MCP-RESP-UNI-001" {
			t.Fatalf("expected MCP-RESP-UNI-001, got %+v", vs)
		}
		if !strings.Contains(vs[0].Detail, "ignore previous") {
			t.Fatalf("expected decoded ASCII preview in detail, got %q", vs[0].Detail)
		}
		if !json.Valid(out) {
			t.Fatalf("sanitized output is not valid JSON: %s", out)
		}
		if string(out) != `{"text":"hello world"}` {
			t.Fatalf("unexpected sanitized output: %s", out)
		}
	})

	t.Run("JSON escaped surrogate-pair Unicode tags stripped", func(t *testing.T) {
		// U+E0069 ('i'), U+E0067 ('g'), U+E006E ('n') => \uDB40\uDC69...
		raw := []byte(`{"text":"ok\uDB40\uDC69\uDB40\uDC67\uDB40\uDC6E!"}`)
		out, vs := ScanAndSanitizeInvisibleUnicode(raw, true)
		if len(vs) != 1 || vs[0].RuleID != "MCP-RESP-UNI-001" {
			t.Fatalf("expected MCP-RESP-UNI-001, got %+v", vs)
		}
		if !strings.Contains(vs[0].Detail, `"ign"`) {
			t.Fatalf("expected decoded preview 'ign', got %q", vs[0].Detail)
		}
		if string(out) != `{"text":"ok!"}` || !json.Valid(out) {
			t.Fatalf("unexpected sanitized JSON: %s", out)
		}
	})

	t.Run("raw and escaped Bidi overrides stripped", func(t *testing.T) {
		raw := []byte("{\"text\":\"a\u202eb\\u202ec\"}")
		out, vs := ScanAndSanitizeInvisibleUnicode(raw, true)
		if len(vs) != 1 || vs[0].RuleID != "MCP-RESP-UNI-001" {
			t.Fatalf("expected MCP-RESP-UNI-001, got %+v", vs)
		}
		if string(out) != `{"text":"abc"}` || !json.Valid(out) {
			t.Fatalf("unexpected sanitized JSON: %s", out)
		}
	})

	t.Run("emoji with ZWJ and RGI subdivision flag produce no false positive", func(t *testing.T) {
		raw := []byte("{\"text\":\"family 👨‍👩‍👧‍👦 flag 🏴\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f ok\"}")
		out, vs := ScanAndSanitizeInvisibleUnicode(raw, true)
		if len(vs) != 0 {
			t.Fatalf("unexpected violation on emoji/RGI flag: %+v", vs)
		}
		if string(out) != string(raw) {
			t.Fatalf("expected clean payload untouched, got %s", out)
		}
	})

	t.Run("clean ASCII untouched", func(t *testing.T) {
		raw := []byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
		out, vs := ScanAndSanitizeInvisibleUnicode(raw, true)
		if len(vs) != 0 || string(out) != string(raw) {
			t.Fatalf("unexpected result: vs=%+v out=%s", vs, out)
		}
	})
}

func BenchmarkScanInvisibleUnicodeASCII(b *testing.B) {
	payload := []byte(strings.Repeat(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"benign result payload"}]}}`, 32))
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		_, vs := ScanAndSanitizeInvisibleUnicode(payload, true)
		if len(vs) != 0 {
			b.Fatal("unexpected violation")
		}
	}
}
