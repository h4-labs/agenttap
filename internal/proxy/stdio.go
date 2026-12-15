package proxy

import (
	"bufio"
	"bytes"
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
	Cfg            Config
	Pin            *guard.SchemaPin
	Taint          *guard.TaintTracker
	RL             *rateLimiter
	mu             sync.Mutex
	translatedIDs  map[string]string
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
			out, blocked, idRaw := sp.inspectClientFrame(raw, fr)
			if blocked {
				if len(idRaw) > 0 {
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
			out, blocked, idRaw := sp.inspectServerFrame(raw, fr)
			if blocked {
				if len(idRaw) > 0 {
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

func (sp *StdioProxy) inspectClientFrame(raw []byte, fr jsonrpc.Framing) ([]byte, bool, json.RawMessage) {
	ctx := telemetry.OCSFMCPContext{
		EventType: "mcp.stdio_request",
		Transport: "stdio",
		Direction: "client->server",
		SessionID: sp.Cfg.SessionID,
		AgentName: sp.Cfg.AgentName,
		Bytes:     len(raw),
	}
	var violations []mcp2026.Violation
	var idRaw json.RawMessage

	if sp.Cfg.BridgeMode != "" && sp.Cfg.BridgeMode != mcp2026.BridgeOff {
		tr := mcp2026.TranslateRequest(raw, "", sp.Cfg.BridgeMode)
		raw = tr.Body
		if tr.TranslatedFrom != "" {
			if msgTmp, err := jsonrpc.ParseMessage(raw, fr); err == nil && msgTmp.IDString() != "" {
				sp.mu.Lock()
				sp.translatedIDs[msgTmp.IDString()] = tr.TranslatedFrom
				sp.mu.Unlock()
			}
		}
	}

	if msgs, _, err := jsonrpc.ParseBatchOrMessage(raw, fr); err == nil {
		for _, msg := range msgs {
			if len(idRaw) == 0 {
				idRaw = msg.ID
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
		return nil, true, idRaw
	}
	return raw, false, idRaw
}

func (sp *StdioProxy) inspectServerFrame(raw []byte, fr jsonrpc.Framing) ([]byte, bool, json.RawMessage) {
	ctx := telemetry.OCSFMCPContext{
		EventType: "mcp.tool_response",
		Transport: "stdio",
		Direction: "server->client",
		SessionID: sp.Cfg.SessionID,
		AgentName: sp.Cfg.AgentName,
		Bytes:     len(raw),
	}
	var violations []mcp2026.Violation
	var idRaw json.RawMessage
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
			if len(idRaw) == 0 {
				idRaw = msg.ID
			}
			if ctx.RequestID == "" {
				ctx.RequestID = msg.IDString()
			}
			if ctx.RequestID != "" {
				sp.mu.Lock()
				if tf := sp.translatedIDs[ctx.RequestID]; tf != "" {
					translatedFrom = tf
					delete(sp.translatedIDs, ctx.RequestID)
				}
				sp.mu.Unlock()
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
					"", msg.Method, msg.Params, sp.Cfg.Sampling, sp.Cfg.Elicitation,
				)...)
			}
			if msg.IsResponse() && len(msg.Result) > 0 && bytes.Contains(msg.Result, []byte(`"tools"`)) {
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

	ev := sp.emit(ctx, violations)
	if sp.Cfg.Enforce && (len(violations) > 0 || len(ev.SigmaMatches) > 0) {
		return nil, true, idRaw
	}
	return raw, false, idRaw
}

func (sp *StdioProxy) emit(ctx telemetry.OCSFMCPContext, violations []mcp2026.Violation) telemetry.OCSFEvent {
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
