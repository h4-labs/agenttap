package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// SecretFingerprint12 returns a stable 12-hex lowercase SHA-256 prefix matching
// agentir and casegraph so cross-tool correlation joins identical credentials
// without ever emitting raw secret bytes.
func SecretFingerprint12(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:6])
}

type secretRule struct {
	id        string
	name      string
	severity  string
	re        *regexp.Regexp
	tag       string
	prefilter []string // mandatory exact substrings; regex skipped if none present
}

var secretRules = []secretRule{
	{id: "DLP-AWS-001", name: "AWS Access Key ID", severity: "CRITICAL", re: regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), tag: "[REDACTED:DLP-AWS-001]", prefilter: []string{"AKIA", "ASIA"}},
	{id: "DLP-GH-001", name: "GitHub Token", severity: "CRITICAL", re: regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b`), tag: "[REDACTED:DLP-GH-001]", prefilter: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}},
	{id: "DLP-GL-001", name: "GitLab Token", severity: "CRITICAL", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9\-_]{20,}\b`), tag: "[REDACTED:DLP-GL-001]", prefilter: []string{"glpat-"}},
	{id: "DLP-AI-001", name: "LLM Provider API Key", severity: "CRITICAL", re: regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9\-_]{20,}|sk-or-v1-[A-Za-z0-9]{32,}|sk-(proj-)?[A-Za-z0-9\-_]{32,}|gsk_[A-Za-z0-9]{24,}|hf_[A-Za-z0-9]{24,}|AIza[0-9A-Za-z\-_]{35})\b`), tag: "[REDACTED:DLP-AI-001]", prefilter: []string{"sk-", "gsk_", "hf_", "AIza"}},
	{id: "DLP-PKG-001", name: "Package Registry Token", severity: "CRITICAL", re: regexp.MustCompile(`\b(?:npm_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9\-_]{24,})\b`), tag: "[REDACTED:DLP-PKG-001]", prefilter: []string{"npm_", "pypi-"}},
	{id: "DLP-SG-001", name: "SendGrid API Key", severity: "HIGH", re: regexp.MustCompile(`\bSG\.[A-Za-z0-9\-_]{12,}\.[A-Za-z0-9\-_]{16,}\b`), tag: "[REDACTED:DLP-SG-001]", prefilter: []string{"SG."}},
	{id: "DLP-SLACK-001", name: "Slack Token", severity: "CRITICAL", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{20,}\b`), tag: "[REDACTED:DLP-SLACK-001]", prefilter: []string{"xox"}},
	{id: "DLP-STRIPE-001", name: "Stripe Live Key", severity: "CRITICAL", re: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b`), tag: "[REDACTED:DLP-STRIPE-001]", prefilter: []string{"k_live_"}},
	{id: "DLP-PEM-001", name: "Private Key PEM Block", severity: "CRITICAL", re: regexp.MustCompile(`(?s)-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----.*?-----END\s+(?:RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----|-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----`), tag: "[REDACTED:DLP-PEM-001]", prefilter: []string{"PRIVATE KEY"}},
	{id: "DLP-JWT-001", name: "JSON Web Token", severity: "HIGH", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), tag: "[REDACTED:DLP-JWT-001]", prefilter: []string{"eyJ"}},
}

func hasAnySubstr(s string, subs []string) bool {
	if len(subs) == 0 {
		return true
	}
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hasAnyEntropyHintFold(s string) bool {
	// Zero-allocation ASCII case-insensitive scan for mandatory literal fragments
	// of reSecretAssignment ("key", "token", "secret", "passw", "bearer").
	hints := [...]string{"key", "token", "secret", "passw", "bearer"}
	n := len(s)
	for _, h := range hints {
		m := len(h)
		if m > n {
			continue
		}
		h0 := h[0]
		h0u := h0 - 32
		for i := 0; i <= n-m; i++ {
			c := s[i]
			if c != h0 && c != h0u {
				continue
			}
			ok := true
			for j := 1; j < m; j++ {
				b := s[i+j]
				if b >= 'A' && b <= 'Z' {
					b += 32
				}
				if b != h[j] {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

var (
	reSecretAssignment = regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|bearer)\s*["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-!@#$%^&*~.]{24,})["']?`)
	reSensitiveKeyName = regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|bearer|password|passwd|secret)`)
)

// ScanAndRedactSecrets detects structured credentials and contextual high-entropy secrets
// (including JSON \uXXXX-escaped strings) and optionally redacts them in flight while preserving valid JSON.
func ScanAndRedactSecrets(payload []byte, redact bool, entropyThreshold float64) ([]byte, []mcp2026.Violation) {
	if len(payload) == 0 {
		return payload, nil
	}
	text := string(payload)
	hasUnicodeEscape := bytes.Contains(payload, []byte(`\u`))
	scanView := text
	if hasUnicodeEscape {
		if sv := strings.Join(ExtractJSONStrings(payload), "\n"); sv != "" {
			scanView = sv
		}
	}

	var out []mcp2026.Violation
	matchedVals := make(map[string]bool)
	matchedRuleIDs := make(map[string]bool)
	recordMatch := func(r secretRule, m string) {
		matchedVals[m] = true
		matchedRuleIDs[r.id] = true
		out = append(out, mcp2026.Violation{
			RuleID:      r.id,
			Severity:    r.severity,
			Title:       fmt.Sprintf("%s Detected in Wire Traffic", r.name),
			Detail:      fmt.Sprintf("matched %s (len=%d, entropy=%.2f)", maskPreview(m), len(m), ShannonEntropy(m)),
			Fingerprint: SecretFingerprint12(m),
		})
	}

	sources := []string{text}
	if scanView != text {
		sources = append(sources, scanView)
	}

	for _, r := range secretRules {
		seen := make(map[string]bool)
		for _, source := range sources {
			if !hasAnySubstr(source, r.prefilter) {
				continue
			}
			for _, m := range r.re.FindAllString(source, -1) {
				if seen[m] {
					continue
				}
				seen[m] = true
				recordMatch(r, m)
			}
		}
	}

	seenEnt := make(map[string]bool)
	if entropyThreshold > 0 {
		for _, source := range sources {
			if !hasAnyEntropyHintFold(source) {
				continue
			}
			for _, sm := range reSecretAssignment.FindAllStringSubmatch(source, -1) {
				if len(sm) < 2 {
					continue
				}
				val := sm[1]
				if matchedVals[val] || seenEnt[val] || strings.HasPrefix(val, "[REDACTED:") {
					continue
				}
				ent := ShannonEntropy(val)
				if ent < entropyThreshold {
					continue
				}
				seenEnt[val] = true
				out = append(out, mcp2026.Violation{
					RuleID:      "DLP-ENTROPY-001",
					Severity:    "HIGH",
					Title:       "High-Entropy Credential Assignment Detected",
					Detail:      fmt.Sprintf("matched %s (len=%d, entropy=%.2f >= %.2f)", maskPreview(val), len(val), ent, entropyThreshold),
					Fingerprint: SecretFingerprint12(val),
				})
			}
		}
	}

	current := payload
	changedAny := false
	var entReplacer *strings.Replacer
	if redact && len(seenEnt) > 0 {
		pairs := make([]string, 0, len(seenEnt)*2)
		for val := range seenEnt {
			if val != "" && !matchedVals[val] {
				pairs = append(pairs, val, "[REDACTED:DLP-ENTROPY-001]")
			}
		}
		if len(pairs) > 0 {
			entReplacer = strings.NewReplacer(pairs...)
		}
	}
	if redact && len(out) > 0 {
		if redactedJSON, changed, ok := redactJSONPayload(current, matchedRuleIDs, seenEnt, entReplacer); ok && changed {
			current = redactedJSON
			changedAny = true
		} else {
			modified := redactPlainString(text, matchedRuleIDs, entReplacer)
			if modified != text {
				current = []byte(modified)
				changedAny = true
			}
		}
	}

	if hasUnicodeEscape || (len(current) <= 2*1024*1024 && bytes.ContainsAny(current, `"{`)) {
		if doc, changed, vExtra, ok := inspectStructuredJSON(current, redact, matchedVals, seenEnt, entropyThreshold); ok {
			out = append(out, vExtra...)
			if redact && changed {
				current = doc
				changedAny = true
			}
		}
	}

	if redact && changedAny {
		return current, out
	}
	return payload, out
}

func decodeJSONStream(payload []byte) ([]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var docs []any
	for {
		var root any
		if err := dec.Decode(&root); err != nil {
			if err == io.EOF {
				break
			}
			return nil, false
		}
		docs = append(docs, root)
	}
	if len(docs) == 0 {
		return nil, false
	}
	return docs, true
}

func marshalJSONStream(docs []any) ([]byte, error) {
	if len(docs) == 1 {
		return json.Marshal(docs[0])
	}
	var buf bytes.Buffer
	for i, d := range docs {
		b, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			buf.WriteByte('\n')
		}
		buf.Write(b)
	}
	return buf.Bytes(), nil
}

func inspectStructuredJSON(payload []byte, redact bool, matchedVals, seenEnt map[string]bool, entropyThreshold float64) ([]byte, bool, []mcp2026.Violation, bool) {
	docs, ok := decodeJSONStream(payload)
	if !ok {
		return nil, false, nil, false
	}
	var extra []mcp2026.Violation
	changed := false

	var walk func(key string, v any) any
	walk = func(key string, v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				x[k] = walk(k, child)
			}
			return x
		case []any:
			for i, child := range x {
				x[i] = walk(key, child)
			}
			return x
		case string:
			updated := x
			if entropyThreshold > 0 && reSensitiveKeyName.MatchString(key) && len(updated) >= 24 && !strings.HasPrefix(updated, "[REDACTED:") {
				if !matchedVals[updated] && !seenEnt[updated] {
					if ent := ShannonEntropy(updated); ent >= entropyThreshold {
						seenEnt[updated] = true
						extra = append(extra, mcp2026.Violation{
							RuleID:      "DLP-ENTROPY-001",
							Severity:    "HIGH",
							Title:       "High-Entropy Credential Assignment Detected",
							Detail:      fmt.Sprintf("matched %s (len=%d, entropy=%.2f >= %.2f)", maskPreview(updated), len(updated), ent, entropyThreshold),
							Fingerprint: SecretFingerprint12(updated),
						})
					}
				}
				if redact && seenEnt[updated] {
					updated = "[REDACTED:DLP-ENTROPY-001]"
					changed = true
				}
			}
			return updated
		default:
			return v
		}
	}
	for i := range docs {
		docs[i] = walk("", docs[i])
	}
	if len(extra) == 0 {
		return nil, false, nil, true
	}
	if redact && changed {
		b, err := marshalJSONStream(docs)
		if err == nil {
			return b, true, extra, true
		}
	}
	return nil, false, extra, true
}

func redactJSONPayload(payload []byte, matchedRuleIDs, seenEnt map[string]bool, entReplacer *strings.Replacer) ([]byte, bool, bool) {
	docs, ok := decodeJSONStream(payload)
	if !ok {
		return nil, false, false
	}
	changed := false
	var walk func(key string, v any) any
	walk = func(key string, v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				x[k] = walk(k, child)
			}
			return x
		case []any:
			for i, child := range x {
				x[i] = walk(key, child)
			}
			return x
		case string:
			next := redactPlainString(x, matchedRuleIDs, entReplacer)
			if reSensitiveKeyName.MatchString(key) && seenEnt[next] {
				next = "[REDACTED:DLP-ENTROPY-001]"
			}
			if next != x {
				changed = true
			}
			return next
		default:
			return v
		}
	}
	for i := range docs {
		docs[i] = walk("", docs[i])
	}
	if !changed {
		return payload, false, true
	}
	b, err := marshalJSONStream(docs)
	if err != nil {
		return payload, false, false
	}
	return b, true, true
}

func redactPlainString(s string, matchedRuleIDs map[string]bool, entReplacer *strings.Replacer) string {
	if len(s) < 20 {
		return s
	}
	out := s
	for _, r := range secretRules {
		if !matchedRuleIDs[r.id] {
			continue
		}
		out = r.re.ReplaceAllString(out, r.tag)
	}
	if entReplacer != nil {
		out = entReplacer.Replace(out)
	}
	return out
}

func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func maskPreview(s string) string {
	if len(s) <= 10 {
		return strings.Repeat("*", len(s))
	}
	return s[:6] + "..." + s[len(s)-4:]
}
