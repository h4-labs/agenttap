package diff

import (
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
