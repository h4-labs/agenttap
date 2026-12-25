package guard

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// TaintSource records the exact tool call that introduced untrusted external content into a session.
type TaintSource struct {
	SessionID string `json:"session_id"`
	ToolName  string `json:"tool_name"`
	RequestID string `json:"request_id,omitempty"`
	Reason    string `json:"reason"`
	Timestamp string `json:"timestamp"`
}

// TaintConfig controls deterministic cross-server toxic-flow taint tracking.
type TaintConfig struct {
	Enabled         bool
	SourcePatterns  []string
	SinkPatterns    []string
	ExemptSinkTools []string
}

// DefaultTaintConfig enables toxic-flow taint tracking using deterministic open-world
// and untrusted ingress source patterns vs external mutation/egress sinks.
func DefaultTaintConfig() TaintConfig {
	return TaintConfig{
		Enabled: true,
		SourcePatterns: []string{
			"fetch", "http", "browse", "curl", "scrape", "crawl",
			"search_web", "web_search", "get_issue", "read_issue", "list_issues",
			"get_pr", "get_pull_request", "read_email", "get_email", "get_ticket",
			"read_message", "get_comment", "list_comments",
		},
		SinkPatterns: []string{
			"exec", "shell", "bash", "run_command", "write_file", "create_file",
			"send_email", "send_message", "post_", "create_pr", "create_issue",
			"push_files", "merge_pull_request", "upload", "http_post", "sql_write",
			"delete_", "update_webhook", "create_commit",
		},
	}
}

type sessionTaint struct {
	tainted bool
	sources []TaintSource
}

// TaintTracker implements a per-session deterministic state machine (CLEAN -> TAINTED)
// that stops cross-server toxic-flow exfiltration without relying on LLM judges.
type TaintTracker struct {
	mu       sync.Mutex
	cfg      TaintConfig
	sessions map[string]*sessionTaint
}

func NewTaintTracker(cfg TaintConfig) *TaintTracker {
	return &TaintTracker{
		cfg:      cfg,
		sessions: make(map[string]*sessionTaint),
	}
}

func normalizeSession(sessionID string) string {
	if strings.TrimSpace(sessionID) == "" {
		return "default"
	}
	return sessionID
}

// ResetSession clears taint state (e.g. after explicit out-of-band confirmation).
func (tt *TaintTracker) ResetSession(sessionID string) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	delete(tt.sessions, normalizeSession(sessionID))
}

// IsTainted reports whether sessionID has consumed untrusted external input.
func (tt *TaintTracker) IsTainted(sessionID string) (bool, []TaintSource) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	st, ok := tt.sessions[normalizeSession(sessionID)]
	if !ok || !st.tainted {
		return false, nil
	}
	cp := make([]TaintSource, len(st.sources))
	copy(cp, st.sources)
	return true, cp
}

// InspectToolCall evaluates whether calling toolName violates toxic-flow constraints in a
// tainted session, and records taint provenance if toolName is an untrusted ingress source.
func (tt *TaintTracker) InspectToolCall(sessionID, toolName, requestID string, meta *ToolMeta) []mcp2026.Violation {
	if tt == nil || !tt.cfg.Enabled || toolName == "" {
		return nil
	}
	sid := normalizeSession(sessionID)

	tt.mu.Lock()
	defer tt.mu.Unlock()

	st := tt.sessions[sid]
	var out []mcp2026.Violation

	// 1. If session is already TAINTED and this tool is a mutation/egress sink, flag MCP-TAINT-001.
	if st != nil && st.tainted && !matchesAnyPattern(toolName, tt.cfg.ExemptSinkTools) {
		if sinkReason, isSink := tt.classifySink(toolName, meta); isSink {
			// Skip self-invocation only if it is purely the same read-only source, already checked in classifySink.
			latest := st.sources[len(st.sources)-1]
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-TAINT-001",
				Severity: "CRITICAL",
				Title:    "Cross-Server Toxic-Flow Sink Blocked in Tainted Session",
				Detail: fmt.Sprintf(
					"session %q was tainted by %q (%s) and attempted %s tool %q",
					sid, latest.ToolName, latest.Reason, sinkReason, toolName,
				),
			})
		}
	}

	// 2. Check if this tool introduces untrusted external data into session context.
	if srcReason, isSrc := tt.classifySource(toolName, meta); isSrc {
		if st == nil {
			// Bound tracked sessions while never letting untainted floods evict active tainted state.
			if len(tt.sessions) >= 4096 {
				for k, v := range tt.sessions {
					if v == nil || !v.tainted {
						delete(tt.sessions, k)
					}
					if len(tt.sessions) < 3584 {
						break
					}
				}
				if len(tt.sessions) >= 4096 {
					// All 4,096 slots are tainted: evict the oldest tainted entry by last source timestamp.
					oldestKey := ""
					oldestTS := ""
					for k, v := range tt.sessions {
						ts := ""
						if v != nil && len(v.sources) > 0 {
							ts = v.sources[len(v.sources)-1].Timestamp
						}
						if oldestKey == "" || ts < oldestTS {
							oldestKey = k
							oldestTS = ts
						}
					}
					if oldestKey != "" {
						delete(tt.sessions, oldestKey)
					}
				}
			}
			st = &sessionTaint{}
			tt.sessions[sid] = st
		}
		st.tainted = true
		// Cap stored provenance chain cleanly to bound memory.
		if len(st.sources) >= 32 {
			copy(st.sources, st.sources[1:])
			st.sources = st.sources[:31]
		}
		st.sources = append(st.sources, TaintSource{
			SessionID: sid,
			ToolName:  toolName,
			RequestID: requestID,
			Reason:    srcReason,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	return out
}

func (tt *TaintTracker) classifySource(toolName string, meta *ToolMeta) (string, bool) {
	if meta != nil && meta.Annotations.OpenWorldHint != nil && *meta.Annotations.OpenWorldHint {
		// Only classify openWorld tools as ingress taint sources if they read/fetch/search OR aren't explicitly pure sinks,
		// so calling an openWorld write tool still flags taint AFTER sink evaluation above.
		return "openWorldHint=true", true
	}
	if matchesAnyPattern(toolName, tt.cfg.SourcePatterns) {
		return "untrusted ingress pattern", true
	}
	return "", false
}

func (tt *TaintTracker) classifySink(toolName string, meta *ToolMeta) (string, bool) {
	if meta != nil {
		if meta.Annotations.DestructiveHint != nil && *meta.Annotations.DestructiveHint {
			return "destructiveHint=true", true
		}
		if meta.Annotations.ReadOnlyHint != nil && *meta.Annotations.ReadOnlyHint {
			return "", false
		}
	}
	if matchesAnyPattern(toolName, tt.cfg.SinkPatterns) {
		return "external mutation/egress sink", true
	}
	return "", false
}

func matchesAnyPattern(name string, patterns []string) bool {
	lower := strings.ToLower(name)
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}
