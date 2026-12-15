package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// ProductVersion is injected from cmd/agenttap/main.go at startup.
var ProductVersion = "0.5.0-dev"

// OCSFAIAgent models the ocsf/ocsf-schema#1641 ai_agent object.
type OCSFAIAgent struct {
	Name       string `json:"name,omitempty"`
	Type       string `json:"type,omitempty"`
	SessionUID string `json:"session_uid,omitempty"`
}

// OCSFAICapability models the ocsf/ocsf-schema#1728 ai_capability object under ai_operation.
type OCSFAICapability struct {
	TypeID                 int    `json:"type_id"`                // 1=Tool, 2=Resource, 3=Prompt, 0=Unknown
	Type                   string `json:"type"`                   // Tool | Resource | Prompt | Unknown
	Name                   string `json:"name,omitempty"`         // Tool name / resource URI / prompt name
	TransportID            int    `json:"transport_id,omitempty"` // 1=stdio, 2=streamable_http, 3=sse
	Transport              string `json:"transport,omitempty"`
	IsReadOnly             *bool  `json:"is_readonly,omitempty"`
	IsDestructive          *bool  `json:"is_destructive,omitempty"`
	IsOpenWorld            *bool  `json:"is_open_world,omitempty"`
	InputSchemaFingerprint string `json:"input_schema_fingerprint,omitempty"`
	HintContradiction      bool   `json:"hint_contradiction,omitempty"`
}

// OCSFRecordIntegrity models the tamper-evident chain defined in ocsf/ocsf-schema#1724.
type OCSFRecordIntegrity struct {
	ChainUID      string `json:"chain_uid"`
	Seq           uint64 `json:"seq"`
	PrevEventHash string `json:"prev_event_hash,omitempty"`
	EventHash     string `json:"event_hash"`
	HMACSHA256    string `json:"hmac_sha256,omitempty"`
}

// OCSFEvent represents a vendor-neutral OCSF 1.3+ JSONL security event for MCP runtime
// and DFIR telemetry (Detection Finding, class_uid: 2004), enriched with OCSF agentic profiles
// (ai_operation, record_integrity) and W3C traceparent correlation.
type OCSFEvent struct {
	Time            int64                `json:"time"`
	TimeISO         string               `json:"time_iso"`
	ClassUID        int                  `json:"class_uid"`
	ClassName       string               `json:"class_name"`
	CategoryUID     int                  `json:"category_uid"`
	ActivityName    string               `json:"activity_name"`
	SeverityID      int                  `json:"severity_id"`
	Severity        string               `json:"severity"`
	Action          string               `json:"action"`
	Profiles        []string             `json:"profiles,omitempty"`
	MessageTraceUID string               `json:"message_trace_uid,omitempty"`
	Metadata        OCSFMetadata         `json:"metadata"`
	MCP             OCSFMCPContext       `json:"mcp"`
	AIAgent         *OCSFAIAgent         `json:"ai_agent,omitempty"`
	AICapability    *OCSFAICapability    `json:"ai_capability,omitempty"`
	RecordIntegrity *OCSFRecordIntegrity `json:"record_integrity,omitempty"`
	Violations      []mcp2026.Violation  `json:"violations,omitempty"`
	SigmaMatches    []SigmaMatch         `json:"sigma_matches,omitempty"`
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
	EventType         string `json:"event_type"` // mcp.tool_call, mcp.tool_response, mcp.sampling, mcp.elicitation, mcp.http_request
	Transport         string `json:"transport"`  // stdio | streamable_http | sse
	Direction         string `json:"direction"`  // client->server | server->client
	ProtocolVersion   string `json:"protocol_version,omitempty"`
	SessionID         string `json:"session_id,omitempty"`
	Method            string `json:"method,omitempty"`
	ToolName          string `json:"tool_name,omitempty"`
	TargetURI         string `json:"target_uri,omitempty"`
	RequestID         string `json:"request_id,omitempty"`
	Bytes             int    `json:"bytes"`
	Blocked           bool   `json:"blocked"`
	Redacted          bool   `json:"redacted"`
	Subject           string `json:"subject,omitempty"`
	Issuer            string `json:"issuer,omitempty"`
	ArgumentsRaw      string `json:"arguments_raw,omitempty"`
	SchemaFingerprint string `json:"schema_fingerprint,omitempty"`
	HintContradiction bool   `json:"hint_contradiction,omitempty"`
	IsReadOnly        *bool  `json:"is_readonly,omitempty"`
	IsDestructive     *bool  `json:"is_destructive,omitempty"`
	IsOpenWorld       *bool  `json:"is_open_world,omitempty"`
	TraceParent       string `json:"traceparent,omitempty"`
	AgentName         string `json:"agent_name,omitempty"`
	AgentType         string `json:"agent_type,omitempty"`
}

// FlatFields projects an OCSFEvent into a flat key->string map for offline Sigma v2 evaluation.
func (e OCSFEvent) FlatFields() map[string]string {
	var ruleIDs []string
	for _, v := range e.Violations {
		if v.RuleID != "" {
			ruleIDs = append(ruleIDs, v.RuleID)
		}
	}
	hintContra := "false"
	if e.MCP.HintContradiction || (e.AICapability != nil && e.AICapability.HintContradiction) {
		hintContra = "true"
	}
	schemaFP := e.MCP.SchemaFingerprint
	if schemaFP == "" && e.AICapability != nil {
		schemaFP = e.AICapability.InputSchemaFingerprint
	}
	sessUID := e.MCP.SessionID
	if sessUID == "" && e.AIAgent != nil {
		sessUID = e.AIAgent.SessionUID
	}
	agentName := e.MCP.AgentName
	if agentName == "" && e.AIAgent != nil {
		agentName = e.AIAgent.Name
	}

	return map[string]string{
		"event_type":                             e.MCP.EventType,
		"mcp.event_type":                         e.MCP.EventType,
		"mcp.transport":                          e.MCP.Transport,
		"mcp.direction":                          e.MCP.Direction,
		"mcp.protocol_version":                   e.MCP.ProtocolVersion,
		"mcp.method":                             e.MCP.Method,
		"mcp.tool_name":                          e.MCP.ToolName,
		"mcp.target_uri":                         e.MCP.TargetURI,
		"mcp.arguments":                          e.MCP.ArgumentsRaw,
		"mcp.subject":                            e.MCP.Subject,
		"mcp.issuer":                             e.MCP.Issuer,
		"mcp.session_id":                         sessUID,
		"ai_agent.name":                          agentName,
		"ai_agent.session_uid":                   sessUID,
		"ai_capability.input_schema_fingerprint": schemaFP,
		"ai_capability.hint_contradiction":       hintContra,
		"message_trace_uid":                      e.MessageTraceUID,
		"violation_rules":                        strings.Join(ruleIDs, ","),
		"action":                                 e.Action,
		"severity":                               e.Severity,
	}
}

// NewOCSFEvent builds a normalized OCSF 1.3+ event enriched with ai_operation profiles.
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
		Time:            now.UnixMilli(),
		TimeISO:         now.Format(time.RFC3339Nano),
		ClassUID:        2004, // Detection Finding
		ClassName:       "Detection Finding",
		CategoryUID:     2, // Findings
		ActivityName:    ctx.EventType,
		SeverityID:      sevID,
		Severity:        sevName,
		Action:          action,
		Profiles:        []string{"ai_operation", "record_integrity"},
		MessageTraceUID: ctx.TraceParent,
		MCP:             ctx,
		Violations:      violations,
		SigmaMatches:    matches,
	}
	if ctx.AgentName != "" || ctx.AgentType != "" || ctx.SessionID != "" || ctx.Subject != "" {
		sess := ctx.SessionID
		if sess == "" {
			sess = "default"
		}
		aType := ctx.AgentType
		if aType == "" {
			aType = "mcp_client"
		}
		ev.AIAgent = &OCSFAIAgent{
			Name:       ctx.AgentName,
			Type:       aType,
			SessionUID: sess,
		}
	}
	if ctx.ToolName != "" || ctx.TargetURI != "" || ctx.Method == "tools/call" || ctx.Method == "resources/read" || ctx.Method == "prompts/get" {
		ev.AICapability = buildAICapability(ctx)
	}
	ev.Metadata.Version = "1.3.0"
	ev.Metadata.Product.Name = "agenttap"
	ev.Metadata.Product.VendorName = "h4-labs"
	ev.Metadata.Product.Version = ProductVersion
	return ev
}

func buildAICapability(ctx OCSFMCPContext) *OCSFAICapability {
	capObj := &OCSFAICapability{
		TypeID:                 1,
		Type:                   "Tool",
		Name:                   ctx.ToolName,
		IsReadOnly:             ctx.IsReadOnly,
		IsDestructive:          ctx.IsDestructive,
		IsOpenWorld:            ctx.IsOpenWorld,
		InputSchemaFingerprint: ctx.SchemaFingerprint,
		HintContradiction:      ctx.HintContradiction,
		Transport:              ctx.Transport,
	}
	switch ctx.Method {
	case "resources/read":
		capObj.TypeID = 2
		capObj.Type = "Resource"
		if capObj.Name == "" {
			capObj.Name = ctx.TargetURI
		}
	case "prompts/get":
		capObj.TypeID = 3
		capObj.Type = "Prompt"
	}
	switch ctx.Transport {
	case "stdio":
		capObj.TransportID = 1
	case "streamable_http":
		capObj.TransportID = 2
	case "sse":
		capObj.TransportID = 3
	}
	return capObj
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

// OCSFWriter writes thread-safe NDJSON OCSF events linked with record_integrity hash chains.
type OCSFWriter struct {
	mu       sync.Mutex
	out      io.Writer
	chainUID string
	seq      uint64
	prevHash string
	hmacKey  []byte
}

func NewOCSFWriter(w io.Writer) *OCSFWriter {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &OCSFWriter{
		out:      w,
		chainUID: "chain-" + hex.EncodeToString(b[:]),
	}
}

// SetHMACKey configures an external witness HMAC key for tamper-evident event sealing.
func (w *OCSFWriter) SetHMACKey(key []byte) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hmacKey = append([]byte(nil), key...)
}

func (w *OCSFWriter) Write(ev OCSFEvent) error {
	_, err := w.WriteAndSeal(ev)
	return err
}

// WriteAndSeal attaches a sequential SHA-256 hash chain (and optional HMAC-SHA256) under
// record_integrity and writes the JSONL record atomically.
func (w *OCSFWriter) WriteAndSeal(ev OCSFEvent) (OCSFEvent, error) {
	if w == nil || w.out == nil {
		return ev, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	w.seq++
	ev.RecordIntegrity = nil
	evHash := CanonicalEventHash(ev)
	ri := &OCSFRecordIntegrity{
		ChainUID:      w.chainUID,
		Seq:           w.seq,
		PrevEventHash: w.prevHash,
		EventHash:     evHash,
	}
	if len(w.hmacKey) > 0 {
		ri.HMACSHA256 = ComputeEventHMAC(w.hmacKey, w.chainUID, w.seq, w.prevHash, evHash)
	}
	ev.RecordIntegrity = ri
	w.prevHash = evHash

	b, err := json.Marshal(ev)
	if err != nil {
		return ev, err
	}
	b = append(b, '\n')
	_, err = w.out.Write(b)
	return ev, err
}
