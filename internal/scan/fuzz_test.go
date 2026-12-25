package scan

import (
	"strings"
	"testing"
)

func FuzzParseCodexTOML(f *testing.F) {
	f.Add("[mcp_servers.demo]\ncommand = \"npx\"\nargs = [\"-p\", \"pkg@1.0.0\", \"srv\"]\nenv = { A = \"b,c=\\\"d\\\"\" }\nenv.TOKEN = \"x\"\n")
	f.Add("[mcp_servers.\"a\\\"b\".http_headers]\nAuthorization = \"Bearer test\"\n")
	f.Add("[mcp_servers.m]\nargs = [\n \"[literal]\",\n \"x\"\n]\n")
	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 32768 {
			return
		}
		entries := ParseCodexTOML(src)
		for _, e := range entries {
			rep := &Report{}
			auditServerEntry(rep, "Project", "Codex", e.Name, "config.toml", e.Command, e.Args, e.URL, e.Env, e.Headers)
			_ = rep.FormatMarkdown()
		}
		_ = hasHiddenUnicodeRune(src)
		_ = trimPreview(src, 12)
		_ = strings.ToLower(src)
	})
}
