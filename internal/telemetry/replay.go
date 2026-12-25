package telemetry

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// ReplayHit captures a historical Sigma v2 detection hit from OCSF JSONL replay.
type ReplayHit struct {
	Line       int      `json:"line"`
	TimeISO    string   `json:"time_iso"`
	RuleID     string   `json:"rule_id"`
	Title      string   `json:"title"`
	Level      string   `json:"level"`
	Tags       []string `json:"tags,omitempty"`
	Transport  string   `json:"transport,omitempty"`
	Method     string   `json:"method,omitempty"`
	ToolName   string   `json:"tool_name,omitempty"`
	SessionUID string   `json:"session_uid,omitempty"`
	Action     string   `json:"action,omitempty"`
}

// ReplayReport summarizes offline Sigma hunting and optional hash-chain verification over OCSF logs.
type ReplayReport struct {
	TotalEvents int          `json:"total_events"`
	TotalHits   int          `json:"total_hits"`
	RulesLoaded int          `json:"rules_loaded"`
	Chain       *ChainReport `json:"chain,omitempty"`
	Hits        []ReplayHit  `json:"hits"`
}

// ReplayOCSF reads an OCSF JSONL stream, runs single-event and correlation Sigma v2 rules,
// and collects hits with exact line numbers and forensic context.
func ReplayOCSF(r io.Reader, eng *SigmaEngine) (*ReplayReport, error) {
	rep := &ReplayReport{Hits: []ReplayHit{}}
	if eng != nil {
		rep.RulesLoaded = len(eng.Rules)
	}
	br := bufio.NewReaderSize(r, 1024*1024)
	lineNo := 0
	for {
		line, err := readLineBounded(br, maxOCSFLineBytes)
		if len(line) > 0 {
			lineNo++
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var ev OCSFEvent
				if jerr := json.Unmarshal([]byte(trimmed), &ev); jerr != nil {
					return nil, fmt.Errorf("line %d: invalid OCSF JSONL: %w", lineNo, jerr)
				}
				rep.TotalEvents++
				if eng != nil {
					sess := ev.MCP.SessionID
					if sess == "" && ev.AIAgent != nil {
						sess = ev.AIAgent.SessionUID
					}
					for _, m := range eng.ObserveEvent(ev) {
						rep.TotalHits++
						rep.Hits = append(rep.Hits, ReplayHit{
							Line:       lineNo,
							TimeISO:    ev.TimeISO,
							RuleID:     m.RuleID,
							Title:      m.Title,
							Level:      m.Level,
							Tags:       m.Tags,
							Transport:  ev.MCP.Transport,
							Method:     ev.MCP.Method,
							ToolName:   ev.MCP.ToolName,
							SessionUID: sess,
							Action:     ev.Action,
						})
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
	}
	return rep, nil
}

// FormatMarkdown renders a ReplayReport cleanly for CLI terminal or CI logs.
func (r *ReplayReport) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# agenttap OCSF Replay & Sigma Hunt\n\n")
	fmt.Fprintf(&b, "- **Events Scanned:** %d\n", r.TotalEvents)
	fmt.Fprintf(&b, "- **Sigma Rules Loaded:** %d\n", r.RulesLoaded)
	fmt.Fprintf(&b, "- **Detections Fired:** %d\n", r.TotalHits)
	if r.Chain != nil {
		fmt.Fprintf(&b, "- **Record Integrity Chain:** valid=%t (%d/%d verified)\n", r.Chain.Valid, r.Chain.VerifiedEvents, r.Chain.TotalEvents)
		for _, f := range r.Chain.Failures {
			fmt.Fprintf(&b, "  - Chain Error: %s\n", f)
		}
	}
	b.WriteByte('\n')
	if len(r.Hits) > 0 {
		b.WriteString("| Line | Time | Level | Rule | Tool | Session |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, h := range r.Hits {
			fmt.Fprintf(&b, "| %d | %s | %s | `%s` (%s) | %s | %s |\n",
				h.Line, h.TimeISO, strings.ToUpper(h.Level), h.Title, h.RuleID, h.ToolName, h.SessionUID)
		}
	} else {
		b.WriteString("No Sigma detections matched.\n")
	}
	return b.String()
}
