package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// RenderIntoto emits an in-toto Statement v1 envelope (`https://in-toto.io/Statement/v1`)
// binding the canonical agenttap-diff/v1 JSON SHA-256 digest in subject[].
func RenderIntoto(rep *Report, version string) (string, error) {
	if rep == nil {
		return "", fmt.Errorf("nil diff report")
	}
	canon, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	digest := hex.EncodeToString(sum[:])
	if !isHex64(digest) {
		return "", fmt.Errorf("invalid sha256 digest")
	}

	type itemSummary struct {
		State    string `json:"state"`
		Category string `json:"category"`
		RuleID   string `json:"ruleId"`
		Severity string `json:"severity"`
		Client   string `json:"client,omitempty"`
		Server   string `json:"server,omitempty"`
		File     string `json:"file,omitempty"`
	}
	limit := len(rep.Items)
	if limit > 256 {
		limit = 256
	}
	items := make([]itemSummary, 0, limit)
	for _, it := range rep.Items[:limit] {
		items = append(items, itemSummary{
			State:    it.State,
			Category: it.Category,
			RuleID:   it.RuleID,
			Severity: it.Severity,
			Client:   it.Client,
			Server:   it.Server,
			File:     it.File,
		})
	}

	env := map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []map[string]any{
			{
				"name":   fmt.Sprintf("agenttap-diff/v1:%s->%s", rep.Base, rep.Head),
				"digest": map[string]string{"sha256": digest},
			},
		},
		"predicateType": "https://h4-labs.github.io/agenttap/predicates/diff/v1",
		"predicate": map[string]any{
			"producer": map[string]string{
				"name":    "agenttap",
				"version": version,
			},
			"base":                rep.Base,
			"head":                rep.Head,
			"verdict":             rep.Verdict,
			"regressionScore":     rep.RegressionScore,
			"introducedCount":     rep.IntroducedCount,
			"fixedCount":          rep.FixedCount,
			"persistedCount":      rep.PersistedCount,
			"newServersCount":     rep.NewServersCount,
			"removedServersCount": rep.RemovedServersCount,
			"serversAdded":        rep.ServersAdded,
			"serversRemoved":      rep.ServersRemoved,
			"items":               items,
		},
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}
