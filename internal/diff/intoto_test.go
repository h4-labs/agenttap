package diff

import (
	"encoding/json"
	"testing"
)

func TestRenderIntoto(t *testing.T) {
	if !isHex64("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatal("expected valid lowercase hex64")
	}
	if isHex64("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatal("expected uppercase hex64 to be rejected")
	}
	rep := &Report{
		Schema:          Schema,
		Base:            "base.json",
		Head:            "head.json",
		Verdict:         "regressed",
		RegressionScore: 200,
		IntroducedCount: 1,
		Items: []DiffItem{
			{State: "introduced", Category: "finding", RuleID: "MCP-001", Severity: "HIGH", Client: "cursor"},
		},
	}
	raw, err := RenderIntoto(rep, "0.19.0")
	if err != nil {
		t.Fatalf("RenderIntoto: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc["_type"] != "https://in-toto.io/Statement/v1" {
		t.Fatalf("unexpected _type: %v", doc["_type"])
	}
	if doc["predicateType"] != "https://h4-labs.github.io/agenttap/predicates/diff/v1" {
		t.Fatalf("unexpected predicateType: %v", doc["predicateType"])
	}
	subs := doc["subject"].([]any)
	digest := subs[0].(map[string]any)["digest"].(map[string]any)["sha256"].(string)
	if !isHex64(digest) {
		t.Fatalf("invalid sha256 subject digest: %q", digest)
	}
}
