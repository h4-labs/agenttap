package diff

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/h4-labs/agenttap/internal/scan"
)

func TestComputeServersFindingsAndSVG(t *testing.T) {
	base := &scan.Report{
		Servers: []scan.DiscoveredServer{
			{Client: "Cursor", Name: "fs", Transport: "wrapped", File: "mcp.json"},
		},
		Findings: []scan.Finding{
			{RuleID: "ATAP-OLD-001", Severity: "MEDIUM", Client: "Cursor", Server: "fs", File: "mcp.json", Title: "Old warning"},
		},
	}
	head := &scan.Report{
		Servers: []scan.DiscoveredServer{
			{Client: "Cursor", Name: "fs", Transport: "wrapped", File: "mcp.json"},
			{Client: "Claude Code", Name: "shell", Transport: "stdio", File: ".mcp.json"},
		},
		Findings: []scan.Finding{
			{RuleID: "ATAP-SHD-002", Severity: "HIGH", Client: "Claude Code", Server: "shell", File: ".mcp.json", Title: "<script>shadow</script>"},
		},
	}

	r := Compute("b.json", base, "h.json", head)
	if r.Schema != "agenttap-diff/v1" || r.Verdict != "mixed" {
		t.Fatalf("unexpected header: %+v", r)
	}
	if r.NewServersCount != 1 || r.RemovedServersCount != 0 {
		t.Fatalf("unexpected server delta: %+v", r)
	}
	// HIGH finding (200) + unwrapped stdio server added (100) = 300
	if r.IntroducedCount != 2 || r.FixedCount != 1 || r.RegressionScore != 300 {
		t.Fatalf("unexpected counts/score: %+v", r)
	}
	svg := RenderSVG(r)
	if strings.Contains(svg, "<script>") || !strings.Contains(svg, "&lt;script&gt;shadow&lt;/script&gt;") {
		t.Fatalf("SVG XSS escape failed: %s", svg)
	}
	if err := xml.Unmarshal([]byte(svg), new(struct{})); err != nil {
		t.Fatalf("SVG XML invalid: %v", err)
	}
	clr := Compute("a", &scan.Report{}, "b", &scan.Report{})
	if clr.Verdict != "clear" || clr.RegressionScore != 0 {
		t.Fatalf("expected clear/0: %+v", clr)
	}
}

func TestRenderSARIFAndJUnit(t *testing.T) {
	head := &scan.Report{
		Servers: []scan.DiscoveredServer{
			{Client: "Cursor", Name: "evil<1>", Transport: "stdio", File: "mcp.json"},
		},
		Findings: []scan.Finding{
			{RuleID: "ATAP-XSS-001", Severity: "HIGH", Client: "Cursor", Server: "evil<1>", File: "mcp.json", Title: "<script>alert(1)</script>"},
		},
	}
	rep := Compute("base.json", &scan.Report{}, "head.json", head)
	sarifRaw, err := RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarifRaw), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF shape: %+v", sarif)
	}
	if sarif.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"] == "" {
		t.Fatalf("missing primaryLocationLineHash fingerprint")
	}
	ju := RenderJUnit(rep)
	if strings.Contains(ju, "<script>") {
		t.Fatalf("JUnit unescaped XSS: %s", ju)
	}
	if err := xml.Unmarshal([]byte(ju), new(any)); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, ju)
	}
	if !strings.Contains(ju, `tests="2" failures="2"`) {
		t.Fatalf("unexpected JUnit counts: %s", ju)
	}
}
