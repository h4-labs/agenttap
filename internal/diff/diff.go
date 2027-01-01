package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/h4-labs/agenttap/internal/scan"
)

const Schema = "agenttap-diff/v1"

// DiffItem describes a single MCP/Skill finding or server delta between two scan reports.
type DiffItem struct {
	State    string `json:"state"`    // introduced | fixed | persisted
	Category string `json:"category"` // finding | server
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Client   string `json:"client,omitempty"`
	Server   string `json:"server,omitempty"`
	Label    string `json:"label"`
	File     string `json:"file,omitempty"`
}

// Report is the deterministic differential proof emitted under schema agenttap-diff/v1.
type Report struct {
	Schema              string     `json:"schema"`
	Base                string     `json:"base"`
	Head                string     `json:"head"`
	Verdict             string     `json:"verdict"`
	RegressionScore     int        `json:"regression_score"`
	IntroducedCount     int        `json:"introduced_count"`
	FixedCount          int        `json:"fixed_count"`
	PersistedCount      int        `json:"persisted_count"`
	NewServersCount     int        `json:"new_servers_count"`
	RemovedServersCount int        `json:"removed_servers_count"`
	ServersAdded        []string   `json:"servers_added"`
	ServersRemoved      []string   `json:"servers_removed"`
	Items               []DiffItem `json:"items"`
}

func sevWeight(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 300
	case "HIGH":
		return 200
	case "MEDIUM":
		return 100
	case "LOW":
		return 40
	default:
		return 25
	}
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 1000 {
		return 1000
	}
	return v
}

func trunc(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 2 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-2]) + ".."
}

func xmlEsc(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		default:
			if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 {
				b.WriteRune(r)
			} else {
				b.WriteByte(' ')
			}
		}
	}
	return b.String()
}

type itemEntry struct {
	count int
	item  DiffItem
}

func serverKey(s scan.DiscoveredServer) string {
	return fmt.Sprintf("%s/%s [%s]", strings.TrimSpace(s.Client), strings.TrimSpace(s.Name), strings.TrimSpace(s.Transport))
}

func collectFindings(rep *scan.Report) map[string]itemEntry {
	out := make(map[string]itemEntry)
	if rep == nil {
		return out
	}
	for _, f := range rep.Findings {
		rule := strings.TrimSpace(f.RuleID)
		client := strings.TrimSpace(f.Client)
		srv := strings.TrimSpace(f.Server)
		file := strings.TrimSpace(f.File)
		title := strings.TrimSpace(f.Title)
		key := fmt.Sprintf("f|%s|%s|%s|%s|%s", rule, client, srv, file, title)
		cur, ok := out[key]
		if !ok {
			lbl := title
			if lbl == "" {
				lbl = rule
			}
			cur = itemEntry{
				item: DiffItem{
					Category: "finding",
					RuleID:   rule,
					Severity: strings.ToLower(strings.TrimSpace(f.Severity)),
					Client:   client,
					Server:   srv,
					Label:    lbl,
					File:     file,
				},
			}
		}
		cur.count++
		out[key] = cur
	}
	return out
}

func collectServers(rep *scan.Report) map[string]scan.DiscoveredServer {
	out := make(map[string]scan.DiscoveredServer)
	if rep == nil {
		return out
	}
	for _, s := range rep.Servers {
		out[serverKey(s)] = s
	}
	return out
}

// Compute compares two agenttap scan.Reports deterministically.
func Compute(baseName string, base *scan.Report, headName string, head *scan.Report) Report {
	bm := collectFindings(base)
	hm := collectFindings(head)
	keys := make(map[string]struct{}, len(bm)+len(hm))
	for k := range bm {
		keys[k] = struct{}{}
	}
	for k := range hm {
		keys[k] = struct{}{}
	}
	sortedKeys := make([]string, 0, len(keys))
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)

	var (
		items     []DiffItem
		intro     int
		fixed     int
		persisted int
		score     int
	)
	for _, k := range sortedKeys {
		be := bm[k]
		he := hm[k]
		tmpl := he.item
		if tmpl.RuleID == "" && tmpl.Label == "" {
			tmpl = be.item
		}
		common := be.count
		if he.count < common {
			common = he.count
		}
		for i := 0; i < common; i++ {
			it := tmpl
			it.State = "persisted"
			items = append(items, it)
			persisted++
		}
		if he.count > be.count {
			for i := 0; i < he.count-be.count; i++ {
				it := tmpl
				it.State = "introduced"
				items = append(items, it)
				intro++
				score += sevWeight(it.Severity)
			}
		} else if be.count > he.count {
			for i := 0; i < be.count-he.count; i++ {
				it := tmpl
				it.State = "fixed"
				items = append(items, it)
				fixed++
			}
		}
	}

	bs := collectServers(base)
	hs := collectServers(head)
	srvAdded := []string{}
	srvRemoved := []string{}
	for k, s := range hs {
		if _, ok := bs[k]; !ok {
			srvAdded = append(srvAdded, k)
			if strings.ToLower(strings.TrimSpace(s.Transport)) != "wrapped" {
				score += 100
				items = append(items, DiffItem{
					State:    "introduced",
					Category: "server",
					RuleID:   "ATAP-SRV-NEW",
					Severity: "medium",
					Client:   s.Client,
					Server:   s.Name,
					Label:    "Unwrapped MCP server added: " + k,
					File:     s.File,
				})
				intro++
			}
		}
	}
	for k := range bs {
		if _, ok := hs[k]; !ok {
			srvRemoved = append(srvRemoved, k)
		}
	}
	sort.Strings(srvAdded)
	sort.Strings(srvRemoved)

	score = clampScore(score)
	verdict := "unchanged"
	switch {
	case intro > 0 && fixed > 0:
		verdict = "mixed"
	case intro > 0 || score > 0:
		verdict = "regressed"
	case fixed > 0 && persisted == 0:
		verdict = "remediated"
	case fixed > 0:
		verdict = "improved"
	case persisted == 0:
		verdict = "clear"
	}

	if items == nil {
		items = []DiffItem{}
	}
	return Report{
		Schema:              Schema,
		Base:                baseName,
		Head:                headName,
		Verdict:             verdict,
		RegressionScore:     score,
		IntroducedCount:     intro,
		FixedCount:          fixed,
		PersistedCount:      persisted,
		NewServersCount:     len(srvAdded),
		RemovedServersCount: len(srvRemoved),
		ServersAdded:        srvAdded,
		ServersRemoved:      srvRemoved,
		Items:               items,
	}
}

// RenderSummary emits a compact single-block summary.
func RenderSummary(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "agenttap diff | verdict=%s | score=%d/1000 | +%d intro -%d fixed =%d persisted | servers +%d -%d\n",
		r.Verdict, r.RegressionScore, r.IntroducedCount, r.FixedCount, r.PersistedCount, r.NewServersCount, r.RemovedServersCount)
	for _, it := range r.Items {
		if it.State == "persisted" {
			continue
		}
		sign := "+"
		if it.State == "fixed" {
			sign = "-"
		}
		fmt.Fprintf(&b, "  [%s %s] %s (%s): %s\n", sign, strings.ToUpper(it.Severity), it.RuleID, it.Client, it.Label)
	}
	return b.String()
}

// RenderMarkdown emits a PR-ready Markdown differential report.
func RenderMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## agenttap Differential Report — **`%s`** (score `%d/1000`)\n\n", r.Verdict, r.RegressionScore)
	fmt.Fprintf(&b, "- **Base:** `%s` -> **Head:** `%s`\n", r.Base, r.Head)
	fmt.Fprintf(&b, "- **Counts:** `+%d` introduced, `-%d` fixed, `=%d` persisted | servers `+%d` / `-%d`\n\n",
		r.IntroducedCount, r.FixedCount, r.PersistedCount, r.NewServersCount, r.RemovedServersCount)
	if len(r.Items) > 0 {
		b.WriteString("| State | Category | Severity | Client | Rule | Label |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, it := range r.Items {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | `%s` | %s |\n",
				it.State, it.Category, it.Severity, it.Client, it.RuleID, strings.ReplaceAll(it.Label, "|", "\\|"))
		}
	}
	return b.String()
}

// RenderSVG emits a zero-script, strictly XML-escaped Delta SVG card.
func RenderSVG(r Report) string {
	fg, bg, bd := "#58a6ff", "#102033", "#1f6feb"
	switch r.Verdict {
	case "regressed", "mixed":
		fg, bg, bd = "#ff7b72", "#2d1215", "#f85149"
	case "remediated", "improved":
		fg, bg, bd = "#3fb950", "#0f2417", "#238636"
	}
	var highlights []DiffItem
	for _, it := range r.Items {
		if it.State != "persisted" && len(highlights) < 4 {
			highlights = append(highlights, it)
		}
	}
	h := 162 + len(highlights)*20
	if h < 192 {
		h = 192
	}
	w := 920
	barW := w - 40
	fillW := (r.RegressionScore * barW) / 1000
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="agenttap differential report" data-verdict="%s" style="background:#0d1117;border:1px solid #30363d;border-radius:10px">`, w, h, w, h, xmlEsc(r.Verdict))
	fmt.Fprintf(&b, `<text x="20" y="29" fill="#e6edf3" font-size="15" font-weight="700" font-family="ui-monospace,monospace">agenttap-diff/v1 — MCP Fleet &amp; Runtime Drift</text>`)
	fmt.Fprintf(&b, `<text x="20" y="48" fill="#8b949e" font-size="10.5" font-family="ui-monospace,monospace">%s -&gt; %s | servers +%d -%d</text>`,
		xmlEsc(trunc(r.Base, 38)), xmlEsc(trunc(r.Head, 38)), r.NewServersCount, r.RemovedServersCount)
	fmt.Fprintf(&b, `<rect x="%d" y="14" width="146" height="36" rx="8" fill="%s" stroke="%s" stroke-width="1.6"/>`, w-166, bg, bd)
	fmt.Fprintf(&b, `<text x="%d" y="36" fill="%s" font-size="13" font-weight="700" text-anchor="middle" font-family="ui-monospace,monospace">%s</text>`, w-93, fg, xmlEsc(strings.ToUpper(r.Verdict)))
	fmt.Fprintf(&b, `<text x="20" y="84" fill="%s" font-size="22" font-weight="700" font-family="ui-monospace,monospace">%d<tspan fill="#8b949e" font-size="11">/1000</tspan></text>`, fg, r.RegressionScore)
	fmt.Fprintf(&b, `<text x="170" y="84" fill="#ff7b72" font-size="12" font-family="ui-monospace,monospace">+%d introduced</text>`, r.IntroducedCount)
	fmt.Fprintf(&b, `<text x="310" y="84" fill="#3fb950" font-size="12" font-family="ui-monospace,monospace">-%d fixed</text>`, r.FixedCount)
	fmt.Fprintf(&b, `<text x="415" y="84" fill="#8b949e" font-size="12" font-family="ui-monospace,monospace">=%d persisted</text>`, r.PersistedCount)
	fmt.Fprintf(&b, `<rect x="20" y="96" width="%d" height="9" rx="4" fill="#161b22" stroke="#30363d"/>`, barW)
	if fillW > 0 {
		fmt.Fprintf(&b, `<rect x="20" y="96" width="%d" height="9" rx="4" fill="%s"/>`, fillW, bd)
	}
	y := 126
	for _, it := range highlights {
		sign, col := "+", "#ff7b72"
		if it.State == "fixed" {
			sign, col = "-", "#3fb950"
		}
		line := fmt.Sprintf("%s [%s] %s (%s): %s", sign, strings.ToUpper(it.Severity), it.RuleID, it.Client, it.Label)
		fmt.Fprintf(&b, `<text x="20" y="%d" fill="%s" font-size="10.5" font-family="ui-monospace,monospace">%s</text>`, y, col, xmlEsc(trunc(line, 108)))
		y += 20
	}
	if len(highlights) == 0 {
		fmt.Fprintf(&b, `<text x="20" y="128" fill="#8b949e" font-size="10.5" font-family="ui-monospace,monospace">No introduced or fixed MCP/Skill findings between snapshots.</text>`)
	}
	fmt.Fprintf(&b, `<text x="20" y="%d" fill="#6e7681" font-size="9.5" font-family="ui-monospace,monospace">Zero-script offline SVG | agenttap-diff/v1</text></svg>`, h-14)
	return b.String()
}

func sarifLevel(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "note"
	}
}

func itemFingerprint(r Report, it DiffItem) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", r.Schema, it.State, it.Category, it.RuleID, it.Client, it.Server, it.Label)))
	return hex.EncodeToString(sum[:])
}

// RenderSARIF emits OASIS SARIF 2.1.0 for introduced differential findings and unwrapped MCP servers.
func RenderSARIF(r Report) (string, error) {
	ruleSeen := make(map[string]map[string]any)
	results := make([]map[string]any, 0, r.IntroducedCount)
	for _, it := range r.Items {
		if it.State != "introduced" {
			continue
		}
		if _, ok := ruleSeen[it.RuleID]; !ok {
			ruleSeen[it.RuleID] = map[string]any{
				"id":                   it.RuleID,
				"name":                 it.RuleID,
				"shortDescription":     map[string]any{"text": it.Label},
				"defaultConfiguration": map[string]any{"level": sarifLevel(it.Severity)},
				"properties":           map[string]any{"tags": []string{"security", "mcp", "diff", it.Category}},
			}
		}
		res := map[string]any{
			"ruleId":  it.RuleID,
			"level":   sarifLevel(it.Severity),
			"message": map[string]any{"text": fmt.Sprintf("[%s] %s (%s): %s", strings.ToUpper(it.Severity), it.Category, it.Client, it.Label)},
			"partialFingerprints": map[string]any{
				"primaryLocationLineHash": itemFingerprint(r, it),
			},
			"properties": map[string]any{
				"state":    it.State,
				"category": it.Category,
				"client":   it.Client,
				"server":   it.Server,
				"verdict":  r.Verdict,
			},
		}
		if it.File != "" {
			res["locations"] = []map[string]any{
				{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": it.File}}},
			}
		}
		results = append(results, res)
	}
	ruleIDs := make([]string, 0, len(ruleSeen))
	for id := range ruleSeen {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]map[string]any, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, ruleSeen[id])
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "agenttap",
						"informationUri": "https://github.com/h4-labs/agenttap",
						"rules":          rules,
					},
				},
				"properties": map[string]any{
					"schema":                r.Schema,
					"verdict":               r.Verdict,
					"regression_score":      r.RegressionScore,
					"introduced_count":      r.IntroducedCount,
					"fixed_count":           r.FixedCount,
					"persisted_count":       r.PersistedCount,
					"new_servers_count":     r.NewServersCount,
					"removed_servers_count": r.RemovedServersCount,
				},
				"results": results,
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// RenderJUnit emits strict XML-escaped JUnit XML for CI diff gating.
func RenderJUnit(r Report) string {
	tests := len(r.Items)
	if tests == 0 {
		tests = 1
	}
	failures := r.IntroducedCount
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<testsuites name="agenttap-diff" tests="%d" failures="%d" errors="0" skipped="0">`+"\n", tests, failures)
	fmt.Fprintf(&b, `  <testsuite name="agenttap-diff" tests="%d" failures="%d" errors="0" skipped="0">`+"\n", tests, failures)
	b.WriteString("    <properties>\n")
	fmt.Fprintf(&b, `      <property name="schema" value="%s"/>`+"\n", xmlEsc(r.Schema))
	fmt.Fprintf(&b, `      <property name="verdict" value="%s"/>`+"\n", xmlEsc(r.Verdict))
	fmt.Fprintf(&b, `      <property name="regression_score" value="%d"/>`+"\n", r.RegressionScore)
	fmt.Fprintf(&b, `      <property name="new_servers_count" value="%d"/>`+"\n", r.NewServersCount)
	b.WriteString("    </properties>\n")
	if len(r.Items) == 0 {
		b.WriteString(`    <testcase classname="agenttap.diff" name="baseline-clear"/>` + "\n")
	} else {
		for _, it := range r.Items {
			name := xmlEsc(fmt.Sprintf("%s (%s)", it.RuleID, it.Client))
			if it.State == "introduced" {
				msg := xmlEsc(fmt.Sprintf("[%s] %s", strings.ToUpper(it.Severity), it.Label))
				fmt.Fprintf(&b, `    <testcase classname="agenttap.diff" name="%s">`+"\n", name)
				fmt.Fprintf(&b, `      <failure type="%s" message="%s"/>`+"\n", xmlEsc(it.Category), msg)
				b.WriteString("    </testcase>\n")
			} else {
				fmt.Fprintf(&b, `    <testcase classname="agenttap.diff" name="%s"/>`+"\n", name)
			}
		}
	}
	b.WriteString("  </testsuite>\n</testsuites>\n")
	return b.String()
}
