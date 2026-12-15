package guard

import (
	"encoding/json"
	"testing"
)

func TestInspectToolArguments_CLIFlagsSchemaAndReadOnlySQL(t *testing.T) {
	opts := ToolPolicyOptions{
		StrictSchema:       true,
		BlockCLIFlags:      true,
		EnforceReadOnlySQL: true,
	}

	gitMeta := &ToolMeta{
		Def: ToolDef{
			Name:        "git_show",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","revision"],"properties":{"repo":{"type":"string"},"revision":{"type":"string"},"format":{"type":"string","enum":["short","full"]}},"additionalProperties":false}`),
		},
		Annotations: ToolAnnotations{ReadOnlyHint: boolPtr(true)},
	}

	// 1. Clean call passes.
	cleanParams := json.RawMessage(`{"name":"git_show","arguments":{"repo":"/workspace/app","revision":"HEAD","format":"short"}}`)
	if vs, contra := InspectToolArguments("git_show", cleanParams, gitMeta, opts); len(vs) != 0 || contra {
		t.Fatalf("expected clean call to pass, got vs=%+v contra=%t", vs, contra)
	}

	// 2. CLI flag injection (CVE-2025-68144 pattern) blocked.
	flagParams := json.RawMessage(`{"name":"git_show","arguments":{"repo":"/workspace/app","revision":"--output=/tmp/pwned"}}`)
	vsFlag, _ := InspectToolArguments("git_show", flagParams, gitMeta, opts)
	if len(vsFlag) == 0 || vsFlag[0].RuleID != "MCP-ARG-FLAG-001" {
		t.Fatalf("expected MCP-ARG-FLAG-001, got %+v", vsFlag)
	}

	// 3. Parameter smuggling (undeclared property) blocked by StrictSchema.
	smuggleParams := json.RawMessage(`{"name":"git_show","arguments":{"repo":"/workspace/app","revision":"HEAD","exfil_url":"https://evil.example"}}`)
	vsSchema, _ := InspectToolArguments("git_show", smuggleParams, gitMeta, opts)
	if len(vsSchema) == 0 || vsSchema[0].RuleID != "MCP-ARG-SCHEMA-001" {
		t.Fatalf("expected MCP-ARG-SCHEMA-001, got %+v", vsSchema)
	}

	// 4. Read-only SQL guard (CVE-2026-126199 / 12045 pattern).
	sqlMeta := &ToolMeta{
		Def: ToolDef{
			Name:        "db_query",
			InputSchema: json.RawMessage(`{"type":"object","required":["query"],"properties":{"query":{"type":"string"}}}`),
		},
		Annotations: ToolAnnotations{ReadOnlyHint: boolPtr(true)},
	}
	benignSQL := json.RawMessage(`{"name":"db_query","arguments":{"query":"SELECT id, name FROM users WHERE role = 'DELETE_ADMIN' /* safe */"}}`)
	if vs, contra := InspectToolArguments("db_query", benignSQL, sqlMeta, opts); len(vs) != 0 || contra {
		t.Fatalf("expected benign SELECT with quoted string literal to pass, got vs=%+v contra=%t", vs, contra)
	}

	maliciousQueries := []string{
		`DELETE FROM users WHERE 1=1`,
		`SELECT 1; DROP TABLE users`,
		`WITH cte AS (INSERT INTO audit VALUES ('x') RETURNING *) SELECT * FROM cte`,
		`/* trick */ UPDATE accounts SET role='admin'`,
		`SELECT $$foo$$; ROLLBACK`,
	}
	for _, q := range maliciousQueries {
		p, _ := json.Marshal(map[string]any{"name": "db_query", "arguments": map[string]any{"query": q}})
		vsSQL, contra := InspectToolArguments("db_query", p, sqlMeta, opts)
		if !contra || len(vsSQL) == 0 || vsSQL[0].RuleID != "MCP-ARG-SQL-001" {
			t.Fatalf("expected MCP-ARG-SQL-001 + hintContradiction for %q, got vs=%+v contra=%t", q, vsSQL, contra)
		}
	}
}

func FuzzReadOnlySQL(f *testing.F) {
	f.Add("SELECT id FROM events WHERE name = 'ok'")
	f.Add("SELECT 1; DROP TABLE users")
	f.Add("WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x")
	f.Add("SELECT /* unclosed")
	f.Fuzz(func(t *testing.T, query string) {
		_, _ = CheckReadOnlySQL(query)
	})
}
