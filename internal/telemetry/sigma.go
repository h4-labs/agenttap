package telemetry

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// SigmaRule is a lightweight, zero-dependency representation of a Sigma v2 detection rule
// targeting structured MCP runtime events (supports exact, contains, startswith, endswith,
// re, all, and condition expressions: selection, selection and not filter).
type SigmaRule struct {
	ID         string
	Title      string
	Level      string
	Tags       []string
	Selections map[string][]FieldMatcher
	Condition  string
}

type FieldMatcher struct {
	Field     string
	Modifiers []string
	Values    []string
	regexes   []*regexp.Regexp
}

type SigmaMatch struct {
	RuleID string   `json:"rule_id"`
	Title  string   `json:"title"`
	Level  string   `json:"level"`
	Tags   []string `json:"tags,omitempty"`
}

// SigmaEngine evaluates loaded Sigma rules against structured MCP OCSF events offline.
type SigmaEngine struct {
	Rules []SigmaRule
}

// LoadSigmaDir loads all .yml/.yaml Sigma rules from a directory.
func LoadSigmaDir(dir string) (*SigmaEngine, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	eng := &SigmaEngine{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		rule, err := ParseSigmaYAML(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		eng.Rules = append(eng.Rules, rule)
	}
	return eng, nil
}

// ParseSigmaYAML parses a standard single-document Sigma YAML rule without external YAML dependencies.
func ParseSigmaYAML(src string) (SigmaRule, error) {
	rule := SigmaRule{
		Level:      "medium",
		Selections: make(map[string][]FieldMatcher),
	}
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")

	var section string
	var curSel string
	var curField string
	var curMods []string
	var curVals []string

	flushField := func() error {
		if curSel == "" || curField == "" {
			return nil
		}
		fm := FieldMatcher{
			Field:     curField,
			Modifiers: append([]string(nil), curMods...),
			Values:    append([]string(nil), curVals...),
		}
		for _, m := range fm.Modifiers {
			if m == "re" {
				for _, v := range fm.Values {
					re, err := regexp.Compile(v)
					if err != nil {
						return fmt.Errorf("compile regex %q in field %s: %w", v, curField, err)
					}
					fm.regexes = append(fm.regexes, re)
				}
			}
		}
		rule.Selections[curSel] = append(rule.Selections[curSel], fm)
		curField = ""
		curMods = nil
		curVals = nil
		return nil
	}

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		if indent == 0 {
			if err := flushField(); err != nil {
				return rule, err
			}
			curSel = ""
			k, v, ok := splitKV(trimmed)
			if !ok {
				continue
			}
			section = k
			switch k {
			case "id":
				rule.ID = unquote(v)
			case "title":
				rule.Title = unquote(v)
			case "level":
				rule.Level = strings.ToLower(unquote(v))
			}
			continue
		}

		if section == "tags" && strings.HasPrefix(trimmed, "-") {
			rule.Tags = append(rule.Tags, unquote(strings.TrimSpace(trimmed[1:])))
			continue
		}

		if section == "detection" {
			if indent == 2 {
				if err := flushField(); err != nil {
					return rule, err
				}
				k, v, ok := splitKV(trimmed)
				if !ok {
					continue
				}
				if k == "condition" {
					rule.Condition = strings.TrimSpace(unquote(v))
					curSel = ""
				} else {
					curSel = k
				}
				continue
			}
			if indent == 4 && curSel != "" {
				if err := flushField(); err != nil {
					return rule, err
				}
				k, v, ok := splitKV(trimmed)
				if !ok {
					continue
				}
				parts := strings.Split(k, "|")
				curField = parts[0]
				curMods = parts[1:]
				curVals = nil
				if v != "" {
					curVals = append(curVals, unquote(v))
				}
				continue
			}
			if indent >= 6 && curSel != "" && curField != "" && strings.HasPrefix(trimmed, "-") {
				curVals = append(curVals, unquote(strings.TrimSpace(trimmed[1:])))
			}
		}
	}
	if err := flushField(); err != nil {
		return rule, err
	}
	if rule.Title == "" || rule.Condition == "" {
		return rule, fmt.Errorf("invalid sigma rule: missing title or detection.condition")
	}
	return rule, nil
}

// Evaluate checks all loaded Sigma rules against an OCSFEvent's flat fields.
func (e *SigmaEngine) Evaluate(fields map[string]string) []SigmaMatch {
	if e == nil || len(e.Rules) == 0 {
		return nil
	}
	var matches []SigmaMatch
	for _, r := range e.Rules {
		if evalRule(r, fields) {
			matches = append(matches, SigmaMatch{
				RuleID: r.ID,
				Title:  r.Title,
				Level:  r.Level,
				Tags:   r.Tags,
			})
		}
	}
	return matches
}

func evalRule(r SigmaRule, fields map[string]string) bool {
	cond := strings.TrimSpace(r.Condition)
	if strings.Contains(cond, " and not ") {
		parts := strings.SplitN(cond, " and not ", 2)
		return evalTerm(r, strings.TrimSpace(parts[0]), fields) && !evalTerm(r, strings.TrimSpace(parts[1]), fields)
	}
	if strings.Contains(cond, " and ") {
		for _, p := range strings.Split(cond, " and ") {
			if !evalTerm(r, strings.TrimSpace(p), fields) {
				return false
			}
		}
		return true
	}
	if strings.Contains(cond, " or ") {
		for _, p := range strings.Split(cond, " or ") {
			if evalTerm(r, strings.TrimSpace(p), fields) {
				return true
			}
		}
		return false
	}
	return evalTerm(r, cond, fields)
}

func evalTerm(r SigmaRule, term string, fields map[string]string) bool {
	matchers, ok := r.Selections[term]
	if !ok || len(matchers) == 0 {
		return false
	}
	for _, fm := range matchers {
		if !matchField(fm, fields[fm.Field]) {
			return false
		}
	}
	return true
}

func matchField(fm FieldMatcher, actual string) bool {
	hasMod := func(name string) bool {
		for _, m := range fm.Modifiers {
			if m == name {
				return true
			}
		}
		return false
	}
	requireAll := hasMod("all")
	isRegex := hasMod("re")
	isContains := hasMod("contains")
	isStarts := hasMod("startswith")
	isEnds := hasMod("endswith")
	lowerActual := strings.ToLower(actual)

	checkOne := func(idx int, v string) bool {
		if isRegex {
			return idx < len(fm.regexes) && fm.regexes[idx].MatchString(actual)
		}
		lv := strings.ToLower(v)
		switch {
		case isContains:
			return strings.Contains(lowerActual, lv)
		case isStarts:
			return strings.HasPrefix(lowerActual, lv)
		case isEnds:
			return strings.HasSuffix(lowerActual, lv)
		default:
			return lowerActual == lv
		}
	}

	if requireAll {
		for i, v := range fm.Values {
			if !checkOne(i, v) {
				return false
			}
		}
		return len(fm.Values) > 0
	}
	for i, v := range fm.Values {
		if checkOne(i, v) {
			return true
		}
	}
	return false
}

func splitKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquote(s string) string {
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}
