package conformance

import (
	"encoding/json"
	"strings"
)

// SARIFLog represents a schema-valid SARIF 2.1.0 document for GitHub Code Scanning
// and CI security gates.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID               string         `json:"id"`
	ShortDescription SARIFMessage   `json:"shortDescription"`
	Help             *SARIFMessage  `json:"help,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	Locations           []SARIFLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// ToSARIF converts a conformance Report into a SARIF 2.1.0 JSON payload containing
// all FAIL and WARN findings mapped to SARIF levels ("error" / "warning").
func (r Report) ToSARIF(toolVersion string) ([]byte, error) {
	if toolVersion == "" {
		toolVersion = "0.2.0"
	}
	var rules []SARIFRule
	var results []SARIFResult
	seenRule := make(map[string]bool)

	for _, c := range r.Checks {
		if !seenRule[c.RuleID] {
			seenRule[c.RuleID] = true
			tags := []string{"security", "mcp"}
			if c.CWE != "" {
				tags = append(tags, "external/cwe/"+strings.ToLower(c.CWE))
			}
			sr := SARIFRule{
				ID:               c.RuleID,
				ShortDescription: SARIFMessage{Text: c.Title},
				Properties: map[string]any{
					"tags":              tags,
					"security-severity": sarifSecuritySeverity(c.Severity),
				},
			}
			if c.Remediation != "" {
				sr.Help = &SARIFMessage{Text: c.Remediation}
			}
			rules = append(rules, sr)
		}

		if c.Status != StatusFail && c.Status != StatusWarn {
			continue
		}
		level := "warning"
		if c.Status == StatusFail {
			level = "error"
		}
		results = append(results, SARIFResult{
			RuleID:  c.RuleID,
			Level:   level,
			Message: SARIFMessage{Text: c.Detail},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{URI: r.Target},
					},
				},
			},
		})
	}
	if results == nil {
		results = []SARIFResult{}
	}
	if rules == nil {
		rules = []SARIFRule{}
	}

	log := SARIFLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "agenttap",
						InformationURI: "https://github.com/h4-labs/agenttap",
						Version:        toolVersion,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func sarifSecuritySeverity(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return "9.0"
	case "HIGH":
		return "7.5"
	case "MEDIUM":
		return "5.0"
	case "LOW":
		return "3.0"
	default:
		return "1.0"
	}
}
