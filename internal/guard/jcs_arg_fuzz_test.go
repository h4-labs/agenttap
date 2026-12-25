package guard

import (
	"encoding/json"
	"testing"
)

func FuzzCanonicalizeJSON(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":[true,null,"x",1e2]}`))
	f.Add([]byte(`{"dup":1,"dup":2}`))
	f.Add([]byte(`{"nested":{"k":"\u0041"}} trailing`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = CanonicalizeJSON(raw)
	})
}

func FuzzInspectToolArguments(f *testing.F) {
	f.Add("db_query", []byte(`{"name":"db_query","arguments":{"query":"SELECT 1"}}`), []byte(`{"type":"object","properties":{"query":{"type":"string"}},"additionalProperties":false}`), true)
	f.Add("git_show", []byte(`{"name":"git_show","arguments":{"repo":"--output=/tmp/x"}}`), []byte(`{"type":"object","properties":{"repo":{"type":"string"}}}`), false)
	f.Fuzz(func(t *testing.T, toolName string, params, schema []byte, readOnly bool) {
		ro := readOnly
		meta := &ToolMeta{
			Def:         ToolDef{Name: toolName, InputSchema: json.RawMessage(schema)},
			Annotations: ToolAnnotations{ReadOnlyHint: &ro},
		}
		_, _ = InspectToolArguments(toolName, json.RawMessage(params), meta, ToolPolicyOptions{
			StrictSchema:       true,
			BlockCLIFlags:      true,
			EnforceReadOnlySQL: true,
		})
	})
}
