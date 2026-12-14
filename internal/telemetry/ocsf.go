package telemetry

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// OCSFEvent represents a vendor-neutral OCSF 1.3 JSONL security event for MCP runtime
// telemetry (Application Activity / Detection Finding), directly ingestible by SIEMs,
// Tenzir pipelines, and Velociraptor server artifacts.
type OCSFEvent struct {
	Time            int64               `json:"time"`
	TimeISO         string              `json:"time_iso"`
	ClassUID        int                 `json:"class_uid"`
	ClassName       string              `json:"class_name"`
	CategoryUID     int                 `json:"category_uid"`
	ActivityName    string              `json:"activity_name"`
	SeverityID      int                 `json:"severity_id"`
	Severity        string              `json:"severity"`
	Action          string              `json:"action"`
	Metadata        OCSFMetadata        `json:"metadata"`
	MCP             OCSFMCPContext      `json:"mcp"`
	Violations      []mcp2026.Violation `json:"violations,omitempty"`
	SigmaMatches    []SigmaMatch        `json:"sigma_matches,omitempty"`
}

type OCSFMetadata struct {
	Version string `json:"version"`
	Product struct {
		Name       string `json:"name"`
		VendorName string `json:"vendor_name"`
		Version    string `json:"version"`
	} `json:"product"`
}

type OCSFMCPContext struct {
	EventType       string `json:"event_type"` // mcp.tool_call, mcp.tool_response, mcp.sampling, mcp.elicitation, mcp.http_request
	Transport       string `json:"transport"`  // stdio | streamable_http | sse
	Direction       string `json:"direction"`  // client->server | server->client
	ProtocolVersion string `json:"protocol_version,omitempty"`
	Method          string `json:"method,omitempty"`
	ToolName        string `json:"tool_name,omitempty"`
	TargetURI       string `json:"target_uri,omitempty"`
	RequestID       string `json:"request_id,omitempty"`
	Bytes           int    `json:"bytes"`
	Blocked         bool   `json:"blocked"`
	Redacted        bool   `json:"redacted"`
	Subject         string `json:"subject,omitempty"`
	Issuer          string `json:"issuer,omitempty"`
	ArgumentsRaw    string `json:"arguments_raw,omitempty"`
}

// FlatFields projects an OCSFEvent into a flat key->string map for offline Sigma v2 evaluation.
func (e OCSFEvent) FlatFields() map[string]string {
	return map[string]string{
		"event_type":           e.MCP.EventType,
		"mcp.event_type":       e.MCP.EventType,
		"mcp.transport":        e.MCP.Transport,
		"mcp.direction":        e.MCP.Direction,
		"mcp.protocol_version": e.MCP.ProtocolVersion,
		"mcp.method":           e.MCP.Method,
		"mcp.tool_name":        e.MCP.ToolName,
		"mcp.target_uri":       e.MCP.TargetURI,
		"mcp.arguments":        e.MCP.ArgumentsRaw,
		"mcp.subject":          e.MCP.Subject,
		"mcp.issuer":           e.MCP.Issuer,
		"action":               e.Action,
		"severity":             e.Severity,
	}
}

// NewOCSFEvent builds a normalized OCSF 1.3 event ready for JSONL emission.
func NewOCSFEvent(ctx OCSFMCPContext, violations []mcp2026.Violation, matches []SigmaMatch) OCSFEvent {
	now := time.Now().UTC()
	sevID, sevName := highestSeverity(violations, matches)
	action := "Allowed"
	if ctx.Blocked {
		action = "Blocked"
	} else if ctx.Redacted {
		action = "Redacted"
	}

	ev := OCSFEvent{
		Time:         now.UnixMilli(),
		TimeISO:      now.Format(time.RFC3339Nano),
		ClassUID:     2004, // Detection Finding
		ClassName:    "Detection Finding",
		CategoryUID:  2, // Findings
		ActivityName: ctx.EventType,
		SeverityID:   sevID,
		Severity:     sevName,
		Action:       action,
		MCP:          ctx,
		Violations:   violations,
		SigmaMatches: matches,
	}
	ev.Metadata.Version = "1.3.0"
	ev.Metadata.Product.Name = "agenttap"
	ev.Metadata.Product.VendorName = "h4-labs"
	ev.Metadata.Product.Version = "2.0.0-dev"
	return ev
}

func highestSeverity(vs []mcp2026.Violation, ms []SigmaMatch) (int, string) {
	bestID, bestName := 1, "Informational"
	rank := func(s string) (int, string) {
		switch s {
		case "CRITICAL", "critical":
			return 5, "Critical"
		case "HIGH", "high":
			return 4, "High"
		case "MEDIUM", "medium":
			return 3, "Medium"
		case "LOW", "low":
			return 2, "Low"
		default:
			return 1, "Informational"
		}
	}
	for _, v := range vs {
		if id, name := rank(v.Severity); id > bestID {
			bestID, bestName = id, name
		}
	}
	for _, m := range ms {
		if id, name := rank(m.Level); id > bestID {
			bestID, bestName = id, name
		}
	}
	return bestID, bestName
}

// OCSFWriter writes thread-safe NDJSON OCSF events.
type OCSFWriter struct {
	mu  sync.Mutex
	out io.Writer
}

func NewOCSFWriter(w io.Writer) *OCSFWriter {
	return &OCSFWriter{out: w}
}

func (w *OCSFWriter) Write(ev OCSFEvent) error {
	if w == nil || w.out == nil {
		return nil
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.out.Write(b)
	return err
}
