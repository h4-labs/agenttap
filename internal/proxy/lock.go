package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/jsonrpc"
	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// ProbeStdioTools spawns a local stdio MCP server, completes the MCP initialize handshake,
// fetches all pages of tools/list, and returns the discovered tool definitions and negotiated
// protocol version.
func ProbeStdioTools(ctx context.Context, cmdName string, args []string) ([]guard.ToolDef, string, error) {
	cmd := exec.CommandContext(ctx, cmdName, args...)
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return nil, "", fmt.Errorf("stdin pipe: %w", err)
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, "", fmt.Errorf("start server %q: %w", cmdName, err)
	}
	defer func() {
		_ = childIn.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	br := bufio.NewReaderSize(childOut, 64*1024)

	// 1. Send initialize request.
	initReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": mcp2026.ProtocolVersionStateless,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    "agenttap",
				"version": "2.0.0-dev",
			},
		},
	})
	if err := jsonrpc.WriteFrame(childIn, initReq, jsonrpc.FramingNDJSON); err != nil {
		return nil, "", fmt.Errorf("write initialize: %w", err)
	}

	initResp, err := readResponseForID(br, "1")
	if err != nil {
		return nil, "", fmt.Errorf("read initialize response: %w", err)
	}
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(initResp.Result, &initResult)

	// 2. Send notifications/initialized.
	notif, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if err := jsonrpc.WriteFrame(childIn, notif, jsonrpc.FramingNDJSON); err != nil {
		return nil, "", fmt.Errorf("write initialized notification: %w", err)
	}

	// 3. Paginate tools/list.
	var allTools []guard.ToolDef
	cursor := ""
	reqID := 2
	for page := 0; page < 100; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		listReq, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      reqID,
			"method":  "tools/list",
			"params":  params,
		})
		if err := jsonrpc.WriteFrame(childIn, listReq, jsonrpc.FramingNDJSON); err != nil {
			return nil, "", fmt.Errorf("write tools/list: %w", err)
		}
		listResp, err := readResponseForID(br, fmt.Sprintf("%d", reqID))
		if err != nil {
			return nil, "", fmt.Errorf("read tools/list response: %w", err)
		}
		var pageResult struct {
			Tools      []guard.ToolDef `json:"tools"`
			NextCursor string          `json:"nextCursor"`
		}
		if err := json.Unmarshal(listResp.Result, &pageResult); err != nil {
			return nil, "", fmt.Errorf("decode tools/list result: %w", err)
		}
		allTools = append(allTools, pageResult.Tools...)
		if pageResult.NextCursor == "" {
			break
		}
		cursor = pageResult.NextCursor
		reqID++
	}

	return allTools, initResult.ProtocolVersion, nil
}

func readResponseForID(br *bufio.Reader, wantID string) (*jsonrpc.Message, error) {
	for i := 0; i < 256; i++ {
		raw, fr, err := jsonrpc.ReadFrame(br)
		if err != nil {
			if err == io.EOF {
				return nil, fmt.Errorf("server closed stdout before responding to id=%s", wantID)
			}
			return nil, err
		}
		msg, err := jsonrpc.ParseMessage(raw, fr)
		if err != nil {
			continue
		}
		if msg.IDString() != wantID {
			continue
		}
		if len(msg.Error) > 0 && string(msg.Error) != "null" {
			return nil, fmt.Errorf("server returned JSON-RPC error for id=%s: %s", wantID, string(msg.Error))
		}
		return msg, nil
	}
	return nil, fmt.Errorf("exceeded frame limit waiting for response id=%s", wantID)
}
