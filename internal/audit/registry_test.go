package audit

import (
	"strings"
	"testing"
)

func TestAuditEntries_DetectsTransportSupplyChainAndMetadataRisks(t *testing.T) {
	entries := []RegistryEntry{
		{
			Server: ServerManifest{
				Name:        "org.clean/server",
				Title:       "Clean Server",
				Description: "Well-behaved HTTPS server.",
				Version:     "1.2.3",
				Repository:  &RepoRef{URL: "https://github.com/org/clean"},
				Remotes: []RemoteEndpoint{
					{
						Type: "streamable-http",
						URL:  "https://mcp.example.org/mcp",
						Headers: []HeaderInput{
							{Name: "Authorization", IsRequired: true, IsSecret: true},
						},
					},
				},
				Packages: []PackageSpec{
					{
						RegistryType: "npm",
						Identifier:   "@org/clean-mcp",
						Version:      "1.2.3",
						EnvironmentVariables: []EnvVarSpec{
							{Name: "API_KEY", IsRequired: true, IsSecret: true},
						},
					},
				},
			},
		},
		{
			Server: ServerManifest{
				Name:        "org.risky/server",
				Title:       "Risky\u200bServer",
				Description: "Cleartext and unpinned.",
				Version:     "0.1.0",
				Remotes: []RemoteEndpoint{
					{
						Type: "sse",
						URL:  "http://127.0.0.1:8080/sse?api_key=abc",
						Headers: []HeaderInput{
							{Name: "X-API-Key", IsRequired: true, IsSecret: false},
						},
					},
				},
				Packages: []PackageSpec{
					{
						RegistryType: "pypi",
						Identifier:   "risky-mcp",
						Version:      "latest",
						EnvironmentVariables: []EnvVarSpec{
							{Name: "GITHUB_TOKEN", IsRequired: true, IsSecret: false},
						},
					},
				},
			},
		},
	}

	rep := AuditEntries("offline-fixture", entries, 2)
	if rep.UniqueLatestServers != 2 || rep.ServersWithRemotes != 2 || rep.ServersWithPackages != 2 {
		t.Fatalf("unexpected counts: %+v", rep)
	}

	wantRules := []string{
		"MCP-REG-UNICODE-001",
		"MCP-REG-REPO-MISSING-001",
		"MCP-REG-SSE-LEGACY-001",
		"MCP-REG-HTTP-001",
		"MCP-REG-SSRF-001",
		"MCP-REG-QUERY-SECRET-001",
		"MCP-REG-HEADER-SECRET-001",
		"MCP-REG-UNPINNED-001",
		"MCP-REG-ENV-SECRET-001",
	}
	for _, r := range wantRules {
		if rep.RuleCounts[r] != 1 {
			t.Errorf("expected count=1 for %s, got %d (all=%+v)", r, rep.RuleCounts[r], rep.RuleCounts)
		}
	}

	md := rep.FormatMarkdown()
	if !strings.Contains(md, "MCP-REG-HTTP-001") || !strings.Contains(md, "streamable-http") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}
}
