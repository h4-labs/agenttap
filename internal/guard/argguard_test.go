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
		`/*M!50000 DROP TABLE users */`,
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

func TestInspectToolArguments_NestedObjectsAndArrayItems(t *testing.T) {
	opts := ToolPolicyOptions{StrictSchema: true}
	meta := &ToolMeta{
		Def: ToolDef{
			Name: "deploy",
			InputSchema: json.RawMessage(`{
				"type":"object",
				"required":["cfg"],
				"properties":{
					"cfg":{
						"type":"object",
						"required":["env"],
						"properties":{
							"env":{"type":"string","enum":["dev","prod"]},
							"targets":{"type":"array","items":{"type":"object","required":["host"],"properties":{"host":{"type":"string"}},"additionalProperties":false}}
						},
						"additionalProperties":false
					}
				}
			}`),
		},
	}

	okParams := json.RawMessage(`{"name":"deploy","arguments":{"cfg":{"env":"dev","targets":[{"host":"a.internal"}]}}}`)
	if vs, _ := InspectToolArguments("deploy", okParams, meta, opts); len(vs) != 0 {
		t.Fatalf("expected clean nested call to pass, got %+v", vs)
	}

	badNested := json.RawMessage(`{"name":"deploy","arguments":{"cfg":{"env":"staging","extra":1,"targets":[{"host":"a.internal","shell":"sh"}]}}}`)
	vs, _ := InspectToolArguments("deploy", badNested, meta, opts)
	if len(vs) < 3 {
		t.Fatalf("expected at least 3 nested schema violations (enum, extra, array item extra), got %+v", vs)
	}

	// Depth > 16 must terminate cleanly with a schema violation.
	var deep any = map[string]any{"v": 1}
	var deepSchema any = map[string]any{"type": "object"}
	for i := 0; i < 20; i++ {
		deep = map[string]any{"next": deep}
		deepSchema = map[string]any{"type": "object", "properties": map[string]any{"next": deepSchema}}
	}
	rawDeepSchema, _ := json.Marshal(deepSchema)
	deepMeta := &ToolMeta{Def: ToolDef{Name: "deep", InputSchema: rawDeepSchema}}
	rawDeepParams, _ := json.Marshal(map[string]any{"name": "deep", "arguments": deep})
	vsDeep, _ := InspectToolArguments("deep", rawDeepParams, deepMeta, opts)
	if len(vsDeep) == 0 {
		t.Fatal("expected max schema depth violation for 20-level nested object")
	}
}
