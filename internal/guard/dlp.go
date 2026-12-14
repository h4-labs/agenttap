package guard

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

type secretRule struct {
	id       string
	name     string
	severity string
	re       *regexp.Regexp
}

var secretRules = []secretRule{
	{id: "DLP-AWS-001", name: "AWS Access Key ID", severity: "CRITICAL", re: regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{id: "DLP-GH-001", name: "GitHub Token", severity: "CRITICAL", re: regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b`)},
	{id: "DLP-AI-001", name: "LLM Provider API Key", severity: "CRITICAL", re: regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9\-_]{20,}|sk-(proj-)?[A-Za-z0-9\-_]{32,})\b`)},
	{id: "DLP-STRIPE-001", name: "Stripe Live Secret Key", severity: "CRITICAL", re: regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{20,}\b`)},
	{id: "DLP-PEM-001", name: "Private Key PEM Block", severity: "CRITICAL", re: regexp.MustCompile(`-----BEGIN\s+(RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----`)},
	{id: "DLP-JWT-001", name: "JSON Web Token", severity: "HIGH", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
}

var reSecretAssignment = regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|bearer)\s*["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-!@#$%^&*~.]{24,})["']?`)

// ScanAndRedactSecrets detects structured credentials and contextual high-entropy secrets
// (decoding JSON \uXXXX escapes as well) and optionally redacts them in flight.
func ScanAndRedactSecrets(payload []byte, redact bool, entropyThreshold float64) ([]byte, []mcp2026.Violation) {
	text := string(payload)
	scanView := strings.Join(ExtractJSONStrings(payload), "\n")
	if scanView == "" {
		scanView = text
	}

	var out []mcp2026.Violation
	modified := text
	matchedVals := make(map[string]bool)

	for _, r := range secretRules {
		matches := r.re.FindAllString(text, -1)
		if len(matches) == 0 && scanView != text {
			matches = r.re.FindAllString(scanView, -1)
		}
		seen := make(map[string]bool)
		for _, m := range matches {
			if seen[m] {
				continue
			}
			seen[m] = true
			matchedVals[m] = true
			out = append(out, mcp2026.Violation{
				RuleID:   r.id,
				Severity: r.severity,
				Title:    fmt.Sprintf("%s Detected in Wire Traffic", r.name),
				Detail:   fmt.Sprintf("matched %s (len=%d, entropy=%.2f)", maskPreview(m), len(m), ShannonEntropy(m)),
			})
		}
		if redact && len(matches) > 0 {
			modified = r.re.ReplaceAllString(modified, fmt.Sprintf("[REDACTED:%s]", r.id))
		}
	}

	if entropyThreshold > 0 {
		seenEnt := make(map[string]bool)
		candidates := reSecretAssignment.FindAllStringSubmatch(text, -1)
		if scanView != text {
			candidates = append(candidates, reSecretAssignment.FindAllStringSubmatch(scanView, -1)...)
		}
		for _, sm := range candidates {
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
				RuleID:   "DLP-ENTROPY-001",
				Severity: "HIGH",
				Title:    "High-Entropy Credential Assignment Detected",
				Detail:   fmt.Sprintf("matched %s (len=%d, entropy=%.2f >= %.2f)", maskPreview(val), len(val), ent, entropyThreshold),
			})
			if redact {
				modified = strings.ReplaceAll(modified, val, "[REDACTED:DLP-ENTROPY-001]")
			}
		}
	}

	if redact && modified != text {
		return []byte(modified), out
	}
	return payload, out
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
