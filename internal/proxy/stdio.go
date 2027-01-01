package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"sync"

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/jsonrpc"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

// StdioProxy transparently wraps a local stdio MCP server (such as @modelcontextprotocol/server-filesystem
// or `velociraptor mcp`), inspecting bidirectional JSON-RPC 2.0 frames and emitting OCSF JSONL telemetry.
type StdioProxy struct {
	Cfg             Config
	Pin             *guard.SchemaPin
	Taint           *guard.TaintTracker
	RL              *rateLimiter
	Proto           *mcp2026.SessionProtocolTracker
	mu              sync.Mutex
	translatedIDs   map[string]string
	translatedOrder []string
}

func (sp *StdioProxy) recordTranslatedID(id, from string) {
	if id == "" || from == "" {
		return
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if _, exists := sp.translatedIDs[id]; !exists {
		if len(sp.translatedIDs) >= 4096 && len(sp.translatedOrder) > 0 {
			oldest := sp.translatedOrder[0]
			sp.translatedOrder = sp.translatedOrder[1:]
			delete(sp.translatedIDs, oldest)
		}
		sp.translatedOrder = append(sp.translatedOrder, id)
	}
	sp.translatedIDs[id] = from
}

func (sp *StdioProxy) popTranslatedID(id string) string {
	if id == "" {
		return ""
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	tf := sp.translatedIDs[id]
	if tf != "" {
		delete(sp.translatedIDs, id)
		for i, oid := range sp.translatedOrder {
			if oid == id {
				sp.translatedOrder = append(sp.translatedOrder[:i], sp.translatedOrder[i+1:]...)
				break
			}
		}
	}
	return tf
}

func NewStdioProxy(cfg Config) *StdioProxy {
	if cfg.SessionID == "" {
		cfg.SessionID = "stdio-local"
	}
	return &StdioProxy{
		Cfg:           cfg,
		Pin:           newPinFromConfig(cfg),
		Taint:         guard.NewTaintTracker(cfg.Taint),
		RL:            newRateLimiter(cfg.RateLimitPerMin),
		Proto:         mcp2026.NewSessionProtocolTracker(),
		translatedIDs: make(map[string]string),
	}
}

// Run spawns cmdName with args, bridges clientIn/clientOut <-> child stdin/stdout, and enforces policy
// with concurrent buffered I/O (safe against large >10MB multi-frame stdio payloads).
func (sp *StdioProxy) Run(ctx context.Context, cmdName string, args []string, clientIn io.Reader, clientOut, errOut io.Writer) error {
	cmd := exec.CommandContext(ctx, cmdName, args...)
	cmd.Stderr = errOut
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	var clientOutMu sync.Mutex
	writeClient := func(raw []byte, fr jsonrpc.Framing) error {
		clientOutMu.Lock()
		defer clientOutMu.Unlock()
		return jsonrpc.WriteFrame(clientOut, raw, fr)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// client -> server
	go func() {
		defer wg.Done()
		defer childIn.Close()
		br := bufio.NewReaderSize(clientIn, 256*1024)
		for {
			raw, fr, rerr := jsonrpc.ReadFrame(br)
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					return
				}
				return
			}
			out, blocked, blockedIDs := sp.inspectClientFrame(raw, fr)
			if blocked {
				for _, idRaw := range blockedIDs {
					if len(idRaw) == 0 {
						continue
					}
					errObj, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      json.RawMessage(idRaw),
						"error":   map[string]any{"code": -32003, "message": "agenttap: blocked by MCP security policy"},
					})
					_ = writeClient(errObj, fr)
				}
				continue
			}
			if err := jsonrpc.WriteFrame(childIn, out, fr); err != nil {
				return
			}
		}
	}()

	// server -> client
	go func() {
		defer wg.Done()
		br := bufio.NewReaderSize(childOut, 256*1024)
		for {
			raw, fr, rerr := jsonrpc.ReadFrame(br)
			if rerr != nil {
				return
			}
			out, blocked, blockedIDs := sp.inspectServerFrame(raw, fr)
			if blocked {
				for _, idRaw := range blockedIDs {
					if len(idRaw) == 0 {
						continue
					}
					errObj, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      json.RawMessage(idRaw),
						"error":   map[string]any{"code": -32003, "message": "agenttap: server message blocked by MCP security policy"},
					})
					_ = writeClient(errObj, fr)
				}
				continue
			}
			if err := writeClient(out, fr); err != nil {
				return
			}
		}
	}()

	wg.Wait()
	return cmd.Wait()
}

func (sp *StdioProxy) inspectClientFrame(raw []byte, fr jsonrpc.Framing) ([]byte, bool, []json.RawMessage) {
	ctx := telemetry.OCSFMCPContext{
		EventType: "mcp.stdio_request",
		Transport: "stdio",
		Direction: "client->server",
		SessionID: sp.Cfg.SessionID,
		AgentName: sp.Cfg.AgentName,
		Bytes:     len(raw),
	}
	var violations []mcp2026.Violation
	var blockedIDs []json.RawMessage
	wasTranslated := false

	if sp.Cfg.BridgeMode != "" && sp.Cfg.BridgeMode != mcp2026.BridgeOff {
		tr := mcp2026.TranslateRequest(raw, "", sp.Cfg.BridgeMode)
		raw = tr.Body
		if tr.TranslatedFrom != "" {
			wasTranslated = true
			if msgTmp, err := jsonrpc.ParseMessage(raw, fr); err == nil && msgTmp.IDString() != "" {
				sp.recordTranslatedID(msgTmp.IDString(), tr.TranslatedFrom)
			}
		}
		if tr.InjectProtoHeader != "" && sp.Proto != nil {
			sp.Proto.Observe(sp.Cfg.SessionID, tr.InjectProtoHeader)
		}
	}

	batchSkipParse := false
	if maxBatch := sp.Cfg.effectiveMaxBatchSize(); maxBatch > 0 && len(raw) > 0 {
		for _, b := range raw {
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				continue
			}
			if b == '[' {
				if n, err := countBatchItems(raw); err == nil && n > maxBatch {
					violations = append(violations, mcp2026.Violation{
						RuleID:   "MCP-DOS-BATCH-001",
						Severity: "HIGH",
						Title:    "JSON-RPC Batch Exceeded MaxBatchSize",
						Detail:   "stdio client batch exceeded configured MaxBatchSize limit",
					})
					parseCap := maxBatch
					if parseCap < 256 {
						parseCap = 256
					}
					if n > parseCap {
						batchSkipParse = true
					}
				}
			}
			break
		}
	}

	if msgs, _, err := func() ([]*jsonrpc.Message, bool, error) {
		if batchSkipParse {
			return nil, true, errors.New("batch exceeded MaxBatchSize parse cap")
		}
		return jsonrpc.ParseBatchOrMessage(raw, fr)
	}(); err == nil {
		for _, msg := range msgs {
			if len(msg.ID) > 0 && string(msg.ID) != "null" {
				blockedIDs = append(blockedIDs, msg.ID)
			}
			if ctx.RequestID == "" {
				ctx.RequestID = msg.IDString()
			}
			if msg.Method != "" {
				ctx.Method = msg.Method
			}
			if tp := mcp2026.ExtractTraceParent(nil, msg.Params); tp != "" {
				ctx.TraceParent = tp
			}
			if msg.Method == "tools/call" {
				ctx.EventType = "mcp.tool_call"
				ctx.ToolName = extractToolName(msg.Params)
				ctx.ArgumentsRaw = string(msg.Params)
				violations = append(violations, inspectToolCallContext(sp.Cfg, sp.Pin, sp.Taint, sp.RL, &ctx, msg.Params)...)
			} else if msg.Method == "resources/read" || msg.Method == "prompts/get" {
				ctx.TargetURI = extractTargetURI(msg.Params)
			}
			if !wasTranslated {
				if rpVer, metaV := mcp2026.InspectRequestMeta(sp.Proto, sp.Cfg.SessionID, "", msg.Method, msg.Params); rpVer != "" {
					ctx.ProtocolVersion = rpVer
					violations = append(violations, metaV...)
				} else {
					violations = append(violations, metaV...)
				}
			}
		}
	} else {
		violations = append(violations, mcp2026.Violation{
			RuleID:   "MCP-JSON-001",
			Severity: "HIGH",
			Title:    "Malformed or Overly Nested Stdio JSON-RPC Frame",
			Detail:   err.Error(),
		})
	}

	redacted, dlpV := guard.ScanAndRedactSecrets(raw, sp.Cfg.RedactSecrets, sp.Cfg.EntropyThreshold)
	violations = append(violations, dlpV...)
	if len(dlpV) > 0 && sp.Cfg.RedactSecrets {
		ctx.Redacted = true
		raw = redacted
	}

	if sp.Cfg.Enforce && len(violations) > 0 {
		ctx.Blocked = true
	}
	ev := sp.emit(ctx, violations)
	if sp.Cfg.Enforce && (len(violations) > 0 || len(ev.SigmaMatches) > 0) {
		return nil, true, blockedIDs
	}
	return raw, false, blockedIDs
}

func (sp *StdioProxy) inspectServerFrame(raw []byte, fr jsonrpc.Framing) ([]byte, bool, []json.RawMessage) {
	effectiveProto := sp.Proto.Get(sp.Cfg.SessionID)
	ctx := telemetry.OCSFMCPContext{
		EventType:       "mcp.tool_response",
		Transport:       "stdio",
		Direction:       "server->client",
		ProtocolVersion: effectiveProto,
		SessionID:       sp.Cfg.SessionID,
		AgentName:       sp.Cfg.AgentName,
		Bytes:           len(raw),
	}
	var violations []mcp2026.Violation
	var blockedIDs []json.RawMessage
	var respResults []json.RawMessage
	translatedFrom := ""

	if msgs, _, err := jsonrpc.ParseBatchOrMessage(raw, fr); err != nil {
		violations = append(violations, mcp2026.Violation{
			RuleID:   "MCP-JSON-001",
			Severity: "HIGH",
			Title:    "Malformed or Overly Nested Stdio Server Frame",
			Detail:   err.Error(),
		})
	} else {
		for _, msg := range msgs {
			if len(msg.ID) > 0 && string(msg.ID) != "null" {
				blockedIDs = append(blockedIDs, msg.ID)
			}
			msgID := msg.IDString()
			if ctx.RequestID == "" {
				ctx.RequestID = msgID
			}
			if tf := sp.popTranslatedID(msgID); tf != "" && translatedFrom == "" {
				translatedFrom = tf
			}
			if msg.IsResponse() {
				if resPV := mcp2026.ExtractResultProtocolVersion(msg.Result); resPV != "" {
					sp.Proto.Observe(sp.Cfg.SessionID, resPV)
					if effectiveProto == "" || resPV > effectiveProto {
						effectiveProto = resPV
						ctx.ProtocolVersion = effectiveProto
					}
				}
				respResults = append(respResults, msg.Result)
			}
			if msg.IsRequest() {
				ctx.Method = msg.Method
				switch msg.Method {
				case "sampling/createMessage":
					ctx.EventType = "mcp.sampling"
				case "elicitation/create":
					ctx.EventType = "mcp.elicitation"
				}
				violations = append(violations, mcp2026.InspectServerInitiatedRequest(
					effectiveProto, msg.Method, msg.Params, sp.Cfg.Sampling, sp.Cfg.Elicitation,
				)...)
			}
			if msg.IsResponse() && hasToolsField(msg.Result) {
				pinV, _ := sp.Pin.InspectToolsList(msg.Result)
				violations = append(violations, pinV...)
			}
		}
	}

	if translatedFrom != "" {
		raw = mcp2026.TranslateResponse(raw, translatedFrom, sp.Cfg.BridgeMode)
	}

	redacted, dlpV := guard.ScanAndRedactSecrets(raw, sp.Cfg.RedactSecrets, sp.Cfg.EntropyThreshold)
	violations = append(violations, dlpV...)
	if len(dlpV) > 0 && sp.Cfg.RedactSecrets {
		ctx.Redacted = true
		raw = redacted
	}
	hasDLP := len(dlpV) > 0
	for _, res := range respResults {
		violations = append(violations, mcp2026.InspectServerCacheMetadata(res, hasDLP)...)
	}

	sanitized, uniV := guard.ScanAndSanitizeInvisibleUnicode(raw, sp.Cfg.RedactSecrets)
	violations = append(violations, uniV...)
	if len(uniV) > 0 && sp.Cfg.RedactSecrets {
		ctx.Redacted = true
		raw = sanitized
	}

	ev := sp.emit(ctx, violations)
	if sp.Cfg.Enforce && (len(violations) > 0 || len(ev.SigmaMatches) > 0) {
		return nil, true, blockedIDs
	}
	return raw, false, blockedIDs
}

func (sp *StdioProxy) emit(ctx telemetry.OCSFMCPContext, violations []mcp2026.Violation) telemetry.OCSFEvent {
	if sp.Cfg.RedactSecrets && ctx.ArgumentsRaw != "" {
		if redArgs, dlpV := guard.ScanAndRedactSecrets([]byte(ctx.ArgumentsRaw), true, sp.Cfg.EntropyThreshold); len(dlpV) > 0 {
			ctx.ArgumentsRaw = string(redArgs)
			ctx.Redacted = true
		}
	}
	draft := telemetry.NewOCSFEvent(ctx, violations, nil)
	var matches []telemetry.SigmaMatch
	if sp.Cfg.Sigma != nil {
		matches = sp.Cfg.Sigma.ObserveEvent(draft)
	}
	if sp.Cfg.Enforce && (len(violations) > 0 || len(matches) > 0) {
		ctx.Blocked = true
	}
	ev := telemetry.NewOCSFEvent(ctx, violations, matches)
	_ = sp.Cfg.OCSF.Write(ev)
	if sp.Cfg.OnEvent != nil {
		sp.Cfg.OnEvent(ev)
	}
	return ev
}
