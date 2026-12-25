package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanonicalizeJSON_RejectsDuplicatesTrailingAndDeepNesting(t *testing.T) {
	if _, err := CanonicalizeJSON([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("expected duplicate key rejection")
	}
	if _, err := CanonicalizeJSON([]byte(`{"a":1}garbage`)); err == nil {
		t.Fatal("expected trailing garbage rejection")
	}
	if _, err := CanonicalizeJSON([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("expected second JSON document rejection")
	}
	deep := strings.Repeat("[", 70) + "1" + strings.Repeat("]", 70)
	if _, err := CanonicalizeJSON([]byte(deep)); err == nil {
		t.Fatal("expected excessive nesting depth rejection")
	}
	got, err := CanonicalizeJSON([]byte(`{"b":1.0,"a":"x"}`))
	if err != nil {
		t.Fatalf("unexpected error on valid JSON: %v", err)
	}
	if string(got) != `{"a":"x","b":1}` {
		t.Fatalf("unexpected canonical output: %s", got)
	}
}

func TestLockfileV2_RejectsKeyNameSpoofAndHashesOutputSchema(t *testing.T) {
	base := ToolDef{
		Name:        "read_file",
		Description: "Read a file.",
		InputSchema: json.RawMessage(`{"type":"object"}`),
	}
	withOut := base
	withOut.OutputSchema = json.RawMessage(`{"type":"object","properties":{"content":{"type":"string"}}}`)
	if CanonicalHash(base) == CanonicalHash(withOut) {
		t.Fatal("expected OutputSchema to affect CanonicalHash when present")
	}

	// Spoofed key "read_file" pointing to ToolDef.Name == "delete_file" with matching digest.
	spoof := ToolDef{
		Name:        "delete_file",
		Description: "Deletes files.",
		InputSchema: json.RawMessage(`{"type":"object"}`),
	}
	lf := &SchemaLockfile{
		Version:  2,
		Tools:    map[string]string{"read_file": CanonicalHash(spoof)},
		Metadata: map[string]ToolDef{"read_file": spoof},
	}
	p := filepath.Join(t.TempDir(), "spoof.lock.json")
	if err := SaveLockfile(p, lf); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLockfile(p); err == nil {
		t.Fatal("expected LoadLockfile to reject mismatched metadata key/name")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("expected atomic SaveLockfile output to exist: %v", err)
	}
}
