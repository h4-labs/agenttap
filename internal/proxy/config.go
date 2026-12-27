package proxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

const (
	DefaultMaxBodyBytes  int64 = 4 * 1024 * 1024
	DefaultMaxBatchSize  int   = 64
	DefaultMaxSSEBytes   int64 = 16 * 1024 * 1024
	DefaultMaxFrameBytes int   = 4 * 1024 * 1024
)

// Config controls enforcement, protocol bridging, OAuth checks, and telemetry behavior
// for both stdio and Streamable HTTP/SSE proxies.
type Config struct {
	Enforce              bool
	RedactSecrets        bool
	EntropyThreshold     float64
	AllowedHosts         []string
	AllowedOrigins       []string
	Roots                guard.RootsPolicy
	Sampling             mcp2026.SamplingPolicy
	Elicitation          mcp2026.ElicitationPolicy
	ToolPolicy           guard.ToolPolicyOptions
	Taint                guard.TaintConfig
	RateLimitPerMin      int
	ExpectedIssuer       string
	ExpectedAudience     string
	RequireBearer        bool
	JWTVerify            mcp2026.JWTVerifyConfig
	StateHandleProtector *mcp2026.StateHandleProtector
	BridgeMode           string
	AgentName            string
	SessionID            string
	MaxBodyBytes         int64
	MaxBatchSize         int
	MaxSSEBytes          int64
	MaxFrameBytes        int
	Sigma                *telemetry.SigmaEngine
	OCSF                 *telemetry.OCSFWriter
	LockfilePins         map[string]string
	LockfileMetadata     map[string]guard.ToolDef
	StrictLock           bool
	OnEvent              func(telemetry.OCSFEvent)
}

func DefaultConfig() Config {
	return Config{
		Enforce:          false,
		RedactSecrets:    true,
		EntropyThreshold: 4.5,
		Roots:            guard.DefaultRootsPolicy(),
		ToolPolicy: guard.ToolPolicyOptions{
			BlockCLIFlags:      true,
			EnforceReadOnlySQL: true,
			BlockSSRF:          true,
		},
		Taint:         guard.DefaultTaintConfig(),
		MaxBodyBytes:  DefaultMaxBodyBytes,
		MaxBatchSize:  DefaultMaxBatchSize,
		MaxSSEBytes:   DefaultMaxSSEBytes,
		MaxFrameBytes: DefaultMaxFrameBytes,
	}
}

func (c Config) effectiveMaxBodyBytes() int64 {
	if c.MaxBodyBytes > 0 {
		return c.MaxBodyBytes
	}
	return DefaultMaxBodyBytes
}

func (c Config) effectiveMaxBatchSize() int {
	if c.MaxBatchSize > 0 {
		return c.MaxBatchSize
	}
	return DefaultMaxBatchSize
}

func (c Config) effectiveMaxSSEBytes() int64 {
	if c.MaxSSEBytes > 0 {
		return c.MaxSSEBytes
	}
	return DefaultMaxSSEBytes
}

func (c Config) effectiveMaxFrameBytes() int {
	if c.MaxFrameBytes > 0 {
		return c.MaxFrameBytes
	}
	return DefaultMaxFrameBytes
}

type rateLimiter struct {
	mu    sync.Mutex
	limit int
	hits  map[string][]int64
}

func newRateLimiter(limitPerMin int) *rateLimiter {
	if limitPerMin <= 0 {
		return nil
	}
	return &rateLimiter{
		limit: limitPerMin,
		hits:  make(map[string][]int64),
	}
}

func (rl *rateLimiter) allow(key string) bool {
	if rl == nil || rl.limit <= 0 {
		return true
	}
	now := time.Now().UnixMilli()
	cutoff := now - 60_000

	rl.mu.Lock()
	defer rl.mu.Unlock()
	prev := rl.hits[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts >= cutoff {
			kept = append(kept, ts)
		}
	}
	allowed := len(kept) < rl.limit
	if len(kept) <= rl.limit {
		kept = append(kept, now)
	}
	if _, exists := rl.hits[key]; !exists && len(rl.hits) >= 4096 {
		// Evict only expired buckets; refuse to create new buckets while 4,096 active buckets exist
		// so dummy tool-name floods cannot evict a real tool's live rate-limit state.
		for k, s := range rl.hits {
			var last int64
			if len(s) > 0 {
				last = s[len(s)-1]
			}
			if last < cutoff {
				delete(rl.hits, k)
			}
		}
		if len(rl.hits) >= 4096 {
			return false
		}
	}
	rl.hits[key] = kept
	return allowed
}

func newPinFromConfig(cfg Config) *guard.SchemaPin {
	pin := guard.NewSchemaPin()
	if len(cfg.LockfilePins) > 0 {
		if cfg.StrictLock {
			pin.SeedStrict(cfg.LockfilePins)
		} else {
			pin.Seed(cfg.LockfilePins)
		}
		if len(cfg.LockfileMetadata) > 0 {
			pin.SeedMetadata(cfg.LockfileMetadata)
		}
	}
	return pin
}

// inspectToolCallContext centralizes shared Roots, ArgGuard, SchemaPin enrichment,
// TaintTracker, RateLimiter, and StateHandle unwrapping across stdio and HTTP transports.
func inspectToolCallContext(
	cfg Config,
	pin *guard.SchemaPin,
	taint *guard.TaintTracker,
	rl *rateLimiter,
	ctx *telemetry.OCSFMCPContext,
	params json.RawMessage,
) []mcp2026.Violation {
	var out []mcp2026.Violation
	toolName := ctx.ToolName

	var metaPtr *guard.ToolMeta
	if pin != nil && toolName != "" {
		if meta, ok := pin.LookupTool(toolName); ok {
			metaPtr = &meta
			ctx.SchemaFingerprint = meta.SchemaFingerprint
			ctx.IsReadOnly = meta.Annotations.ReadOnlyHint
			ctx.IsDestructive = meta.Annotations.DestructiveHint
			ctx.IsOpenWorld = meta.Annotations.OpenWorldHint
		}
	}

	out = append(out, cfg.Roots.InspectToolArgs(toolName, params)...)

	argV, hintContra := guard.InspectToolArguments(toolName, params, metaPtr, cfg.ToolPolicy)
	out = append(out, argV...)
	if hintContra {
		ctx.HintContradiction = true
	}
	if ctx.TargetURI == "" {
		for _, v := range argV {
			if v.RuleID == "MCP-ARG-SSRF-001" {
				ctx.TargetURI = guard.ExtractFirstSSRFTargetURI(params, cfg.ToolPolicy.AllowSSRFHosts)
				break
			}
		}
	}

	if rl != nil && toolName != "" && !rl.allow(ctx.SessionID+":"+toolName) {
		out = append(out, mcp2026.Violation{
			RuleID:   "MCP-RATE-001",
			Severity: "HIGH",
			Title:    "MCP Tool Call Rate Limit Exceeded",
			Detail:   fmt.Sprintf("tool %q exceeded %d calls/min limit", toolName, cfg.RateLimitPerMin),
		})
	}

	if taint != nil && toolName != "" {
		out = append(out, taint.InspectToolCall(ctx.SessionID, toolName, ctx.RequestID, metaPtr)...)
	}

	return out
}

var protectedStateFields = []string{"requestState", "stateHandle", "taskId"}

// verifyIncomingStateHandles checks and unwraps HMAC-sealed requestState/stateHandle/taskId
// fields across a single JSON-RPC object or batch array when StateHandleProtector is enabled.
func verifyIncomingStateHandles(raw []byte, protector *mcp2026.StateHandleProtector, issuer, subject string) ([]byte, []mcp2026.Violation) {
	if protector == nil || len(raw) == 0 {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var docs []map[string]any
		if err := json.Unmarshal(raw, &docs); err != nil {
			return raw, nil
		}
		var allV []mcp2026.Violation
		anyChanged := false
		for _, doc := range docs {
			ch, vs := unwrapStateDoc(doc, protector, issuer, subject)
			allV = append(allV, vs...)
			if ch {
				anyChanged = true
			}
		}
		if !anyChanged {
			return raw, allV
		}
		if b, err := json.Marshal(docs); err == nil {
			return b, allV
		}
		return raw, allV
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw, nil
	}
	changed, out := unwrapStateDoc(doc, protector, issuer, subject)
	if !changed {
		return raw, out
	}
	if b, err := json.Marshal(doc); err == nil {
		return b, out
	}
	return raw, out
}

func unwrapStateDoc(doc map[string]any, protector *mcp2026.StateHandleProtector, issuer, subject string) (bool, []mcp2026.Violation) {
	params, ok := doc["params"].(map[string]any)
	if !ok {
		return false, nil
	}
	var out []mcp2026.Violation
	changed := false
	for _, key := range protectedStateFields {
		val, exists := params[key].(string)
		if !exists || strings.TrimSpace(val) == "" {
			continue
		}
		opened, err := protector.Open(issuer, subject, val)
		if err != nil {
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-STATE-001",
				Severity: "CRITICAL",
				Title:    "Invalid or Cross-Subject MCP State Handle",
				Detail:   fmt.Sprintf("field %q failed HMAC verification: %v", key, err),
			})
		} else {
			params[key] = opened
			changed = true
		}
	}
	return changed, out
}

// sealOutgoingStateHandles binds requestState/stateHandle/taskId fields across single objects
// or JSON-RPC batch arrays with HMAC-SHA256 bound to (issuer, subject).
func sealOutgoingStateHandles(raw []byte, protector *mcp2026.StateHandleProtector, issuer, subject string) []byte {
	if protector == nil || len(raw) == 0 {
		return raw
	}
	sealDoc := func(doc map[string]any) bool {
		changed := false
		sealInMap := func(m map[string]any) {
			for _, key := range protectedStateFields {
				if val, ok := m[key].(string); ok && strings.TrimSpace(val) != "" && !strings.HasPrefix(val, "v1.") {
					m[key] = protector.Seal(issuer, subject, val)
					changed = true
				}
			}
		}
		if params, ok := doc["params"].(map[string]any); ok {
			sealInMap(params)
		}
		if result, ok := doc["result"].(map[string]any); ok {
			sealInMap(result)
		}
		return changed
	}

	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var docs []map[string]any
		if err := json.Unmarshal(raw, &docs); err != nil {
			return raw
		}
		anyChanged := false
		for _, doc := range docs {
			if sealDoc(doc) {
				anyChanged = true
			}
		}
		if !anyChanged {
			return raw
		}
		if b, err := json.Marshal(docs); err == nil {
			return b
		}
		return raw
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw
	}
	if !sealDoc(doc) {
		return raw
	}
	if b, err := json.Marshal(doc); err == nil {
		return b
	}
	return raw
}
