package telemetry

import (
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SigmaCorrelation models Sigma v2 temporal/count correlations (event_count / value_count).
type SigmaCorrelation struct {
	Type     string        // event_count | value_count
	Rules    []string      // referenced rule IDs or titles
	GroupBy  []string      // OCSF flat fields to group by
	Field    string        // distinct value field for value_count
	Timespan time.Duration // sliding time window
	GTE      int           // minimum threshold
}

// SigmaRule is a zero-dependency representation of a Sigma v2 detection or correlation rule.
type SigmaRule struct {
	ID          string
	Title       string
	Level       string
	Tags        []string
	Selections  map[string][]FieldMatcher
	Condition   string
	Correlation *SigmaCorrelation
}

type FieldMatcher struct {
	Field     string
	Modifiers []string
	Values    []string
	regexes   []*regexp.Regexp
	prefixes  []netip.Prefix
}

type SigmaMatch struct {
	RuleID string   `json:"rule_id"`
	Title  string   `json:"title"`
	Level  string   `json:"level"`
	Tags   []string `json:"tags,omitempty"`
}

type corrSample struct {
	ts  int64
	val string
}

// SigmaEngine evaluates loaded Sigma v2 detection and correlation rules offline and inline.
type SigmaEngine struct {
	Rules []SigmaRule

	mu     sync.Mutex
	window map[string][]corrSample // key: ruleID + "|" + groupKey
}

// LoadSigmaDir loads all .yml/.yaml Sigma rules from a directory on disk.
func LoadSigmaDir(dir string) (*SigmaEngine, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	eng := &SigmaEngine{window: make(map[string][]corrSample)}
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
		docs, err := ParseSigmaDocuments(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		eng.Rules = append(eng.Rules, docs...)
	}
	return eng, nil
}

// LoadSigmaFS loads all .yml/.yaml Sigma rules from an embedded or virtual fs.FS.
func LoadSigmaFS(fsys fs.FS, dir string) (*SigmaEngine, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	eng := &SigmaEngine{window: make(map[string][]corrSample)}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		raw, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		docs, err := ParseSigmaDocuments(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		eng.Rules = append(eng.Rules, docs...)
	}
	return eng, nil
}

// ParseSigmaDocuments parses single- or multi-document YAML Sigma files (separated by ---).
func ParseSigmaDocuments(src string) ([]SigmaRule, error) {
	normalized := strings.ReplaceAll(src, "\r\n", "\n")
	rawDocs := splitYAMLDocs(normalized)
	var out []SigmaRule
	for _, d := range rawDocs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		r, err := ParseSigmaYAML(d)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty Sigma YAML document")
	}
	return out, nil
}

func splitYAMLDocs(src string) []string {
	var docs []string
	var cur strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if strings.TrimSpace(line) == "---" {
			if strings.TrimSpace(cur.String()) != "" {
				docs = append(docs, cur.String())
			}
			cur.Reset()
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
	}
	if strings.TrimSpace(cur.String()) != "" {
		docs = append(docs, cur.String())
	}
	return docs
}

// ParseSigmaYAML parses a single Sigma v2 YAML rule (detection or correlation) without external dependencies.
func ParseSigmaYAML(src string) (SigmaRule, error) {
	rule := SigmaRule{
		Level:      "medium",
		Selections: make(map[string][]FieldMatcher),
	}
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")

	var section string
	var subSection string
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
			switch m {
			case "re":
				for _, v := range fm.Values {
					re, err := regexp.Compile(v)
					if err != nil {
						return fmt.Errorf("compile regex %q in field %s: %w", v, curField, err)
					}
					fm.regexes = append(fm.regexes, re)
				}
			case "cidr":
				for _, v := range fm.Values {
					p, err := netip.ParsePrefix(strings.TrimSpace(v))
					if err != nil {
						return fmt.Errorf("parse cidr %q in field %s: %w", v, curField, err)
					}
					fm.prefixes = append(fm.prefixes, p)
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
		cleaned := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		if indent == 0 {
			if err := flushField(); err != nil {
				return rule, err
			}
			curSel = ""
			subSection = ""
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
			case "correlation":
				rule.Correlation = &SigmaCorrelation{Timespan: 60 * time.Second, GTE: 1}
			case "tags":
				if vals := parseInlineList(v); len(vals) > 0 {
					rule.Tags = append(rule.Tags, vals...)
				}
			}
			continue
		}

		if section == "tags" && strings.HasPrefix(trimmed, "-") {
			rule.Tags = append(rule.Tags, unquote(strings.TrimSpace(trimmed[1:])))
			continue
		}

		if section == "correlation" && rule.Correlation != nil {
			if indent <= 2 {
				if strings.HasPrefix(trimmed, "-") && subSection != "" {
					val := unquote(strings.TrimSpace(trimmed[1:]))
					switch subSection {
					case "rules":
						rule.Correlation.Rules = append(rule.Correlation.Rules, val)
					case "group-by":
						rule.Correlation.GroupBy = append(rule.Correlation.GroupBy, val)
					}
					continue
				}
				k, v, ok := splitKV(trimmed)
				if !ok {
					continue
				}
				subSection = k
				switch k {
				case "type":
					ct := strings.ToLower(unquote(v))
					if ct != "event_count" && ct != "value_count" {
						return rule, fmt.Errorf("invalid sigma correlation type %q (expected event_count or value_count)", ct)
					}
					rule.Correlation.Type = ct
				case "field":
					rule.Correlation.Field = unquote(v)
				case "timespan":
					d, derr := parseSigmaDuration(unquote(v))
					if derr != nil || d <= 0 {
						return rule, fmt.Errorf("invalid sigma correlation timespan %q", unquote(v))
					}
					rule.Correlation.Timespan = d
				case "rules":
					if vals := parseInlineList(v); len(vals) > 0 {
						rule.Correlation.Rules = append(rule.Correlation.Rules, vals...)
					}
				case "group-by":
					if vals := parseInlineList(v); len(vals) > 0 {
						rule.Correlation.GroupBy = append(rule.Correlation.GroupBy, vals...)
					}
				}
				continue
			}
			if indent >= 4 {
				if strings.HasPrefix(trimmed, "-") {
					val := unquote(strings.TrimSpace(trimmed[1:]))
					switch subSection {
					case "rules":
						rule.Correlation.Rules = append(rule.Correlation.Rules, val)
					case "group-by":
						rule.Correlation.GroupBy = append(rule.Correlation.GroupBy, val)
					}
					continue
				}
				if subSection == "condition" {
					if k, v, ok := splitKV(trimmed); ok && (k == "gte" || k == "gt") {
						n, nerr := strconv.Atoi(unquote(v))
						if nerr != nil || n < 0 {
							return rule, fmt.Errorf("invalid sigma correlation %s value %q", k, unquote(v))
						}
						if k == "gt" {
							n++
						}
						if n < 1 {
							return rule, fmt.Errorf("sigma correlation threshold must be >= 1, got %d", n)
						}
						rule.Correlation.GTE = n
					}
				}
			}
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
					if listVals := parseInlineList(v); len(listVals) > 0 {
						curVals = append(curVals, listVals...)
					} else {
						curVals = append(curVals, unquote(v))
					}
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
	if rule.Title == "" {
		return rule, fmt.Errorf("invalid sigma rule: missing title")
	}
	if rule.Correlation == nil && rule.Condition == "" {
		return rule, fmt.Errorf("invalid sigma rule: missing detection.condition")
	}
	if rule.Correlation != nil && rule.Correlation.Type == "" {
		return rule, fmt.Errorf("invalid sigma correlation rule: missing correlation.type")
	}
	if rule.Correlation != nil && rule.Correlation.Type == "value_count" && strings.TrimSpace(rule.Correlation.Field) == "" {
		return rule, fmt.Errorf("invalid sigma value_count rule: missing correlation.field")
	}
	return rule, nil
}

// Evaluate checks all non-correlation Sigma rules against flat OCSF fields.
func (e *SigmaEngine) Evaluate(fields map[string]string) []SigmaMatch {
	if e == nil || len(e.Rules) == 0 {
		return nil
	}
	var matches []SigmaMatch
	for _, r := range e.Rules {
		if r.Correlation != nil {
			continue
		}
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

// ObserveEvent evaluates single-event rules AND stateful Sigma v2 correlation windows on ev.
func (e *SigmaEngine) ObserveEvent(ev OCSFEvent) []SigmaMatch {
	if e == nil || len(e.Rules) == 0 {
		return nil
	}
	fields := ev.FlatFields()
	baseMatches := e.Evaluate(fields)
	tsMs := ev.Time
	if tsMs == 0 {
		tsMs = time.Now().UTC().UnixMilli()
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.window == nil {
		e.window = make(map[string][]corrSample)
	}

	var all []SigmaMatch
	all = append(all, baseMatches...)

	for _, r := range e.Rules {
		if r.Correlation == nil {
			continue
		}
		// Match if any referenced rule fired in baseMatches, OR if Rules is empty and event has a violation/tool_call.
		hit := len(r.Correlation.Rules) == 0
		if !hit {
			for _, ref := range r.Correlation.Rules {
				for _, bm := range baseMatches {
					if bm.RuleID == ref || bm.Title == ref {
						hit = true
						break
					}
				}
				if hit {
					break
				}
			}
		}
		if !hit {
			continue
		}

		var grpParts []string
		for _, g := range r.Correlation.GroupBy {
			grpParts = append(grpParts, fields[g])
		}
		winKey := r.ID + "|" + strings.Join(grpParts, "|")
		cutoff := tsMs - r.Correlation.Timespan.Milliseconds()

		samples := e.window[winKey]
		kept := samples[:0]
		for _, s := range samples {
			if s.ts >= cutoff {
				kept = append(kept, s)
			}
		}
		val := ""
		if r.Correlation.Field != "" {
			val = fields[r.Correlation.Field]
		}
		kept = append(kept, corrSample{ts: tsMs, val: val})
		const maxWindowSamplesPerKey = 4096
		if len(kept) > maxWindowSamplesPerKey {
			kept = append([]corrSample(nil), kept[len(kept)-maxWindowSamplesPerKey:]...)
		}
		if _, exists := e.window[winKey]; !exists && len(e.window) >= 4096 {
			// Evict oldest window bucket deterministically by latest sample timestamp.
			oldestKey := ""
			var oldestTS int64 = 1<<62 - 1
			for k, s := range e.window {
				var last int64
				if len(s) > 0 {
					last = s[len(s)-1].ts
				}
				if oldestKey == "" || last < oldestTS || (last == oldestTS && k < oldestKey) {
					oldestKey = k
					oldestTS = last
				}
			}
			if oldestKey != "" {
				delete(e.window, oldestKey)
			}
		}
		e.window[winKey] = kept

		count := len(kept)
		if r.Correlation.Type == "value_count" {
			uniq := make(map[string]bool, len(kept))
			for _, s := range kept {
				if s.val != "" {
					uniq[s.val] = true
				}
			}
			count = len(uniq)
		}
		if count >= r.Correlation.GTE {
			all = append(all, SigmaMatch{
				RuleID: r.ID,
				Title:  r.Title,
				Level:  r.Level,
				Tags:   r.Tags,
			})
		}
	}
	return all
}

func evalRule(r SigmaRule, fields map[string]string) bool {
	tokens := tokenizeCondition(r.Condition)
	if len(tokens) == 0 {
		return false
	}
	pos := 0
	var parseOr func() bool
	var parseAnd func() bool
	var parseNot func() bool
	var parseAtom func() bool

	parseOr = func() bool {
		left := parseAnd()
		for pos < len(tokens) && strings.EqualFold(tokens[pos], "or") {
			pos++
			right := parseAnd()
			left = left || right
		}
		return left
	}
	parseAnd = func() bool {
		left := parseNot()
		for pos < len(tokens) && strings.EqualFold(tokens[pos], "and") {
			pos++
			right := parseNot()
			left = left && right
		}
		return left
	}
	parseNot = func() bool {
		if pos < len(tokens) && strings.EqualFold(tokens[pos], "not") {
			pos++
			return !parseNot()
		}
		return parseAtom()
	}
	parseAtom = func() bool {
		if pos >= len(tokens) {
			return false
		}
		if tokens[pos] == "(" {
			pos++
			val := parseOr()
			if pos < len(tokens) && tokens[pos] == ")" {
				pos++
			}
			return val
		}
		// Handle "1 of selection*" / "all of selection*"
		if pos+2 < len(tokens) && (tokens[pos] == "1" || strings.EqualFold(tokens[pos], "all")) && strings.EqualFold(tokens[pos+1], "of") {
			quant := strings.ToLower(tokens[pos])
			pat := tokens[pos+2]
			pos += 3
			return evalQuantifier(r, quant, pat, fields)
		}
		term := tokens[pos]
		pos++
		return evalTerm(r, term, fields)
	}

	return parseOr()
}

func tokenizeCondition(cond string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(cond); i++ {
		c := cond[i]
		switch c {
		case ' ', '\t', '\n', '\r':
			flush()
		case '(', ')':
			flush()
			toks = append(toks, string(c))
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return toks
}

func evalQuantifier(r SigmaRule, quant, pattern string, fields map[string]string) bool {
	matchedNames := 0
	total := 0
	isPrefix := strings.HasSuffix(pattern, "*")
	prefix := strings.TrimSuffix(pattern, "*")
	for name := range r.Selections {
		if name == "condition" {
			continue
		}
		if pattern == "them" || name == pattern || (isPrefix && strings.HasPrefix(name, prefix)) {
			total++
			if evalTerm(r, name, fields) {
				matchedNames++
				if quant == "1" {
					return true
				}
			} else if quant == "all" {
				return false
			}
		}
	}
	if quant == "all" {
		return total > 0 && matchedNames == total
	}
	return matchedNames > 0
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
	isCIDR := hasMod("cidr")
	isCased := hasMod("cased")
	isContains := hasMod("contains")
	isStarts := hasMod("startswith")
	isEnds := hasMod("endswith")

	cmpActual := actual
	if !isCased {
		cmpActual = strings.ToLower(actual)
	}

	checkOne := func(idx int, v string) bool {
		if isRegex {
			return idx < len(fm.regexes) && fm.regexes[idx].MatchString(actual)
		}
		if isCIDR {
			addr, err := netip.ParseAddr(strings.TrimSpace(actual))
			return err == nil && idx < len(fm.prefixes) && fm.prefixes[idx].Contains(addr.Unmap())
		}
		cv := v
		if !isCased {
			cv = strings.ToLower(v)
		}
		switch {
		case isContains:
			return strings.Contains(cmpActual, cv)
		case isStarts:
			return strings.HasPrefix(cmpActual, cv)
		case isEnds:
			return strings.HasSuffix(cmpActual, cv)
		default:
			return cmpActual == cv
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

func stripYAMLComment(line string) string {
	var inS, inD, esc bool
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inD {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inD = false
			}
			continue
		}
		if inS {
			if c == '\'' {
				if i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				inS = false
			}
			continue
		}
		if c == '"' {
			inD = true
			continue
		}
		if c == '\'' {
			inS = true
			continue
		}
		if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func parseInlineList(v string) []string {
	t := strings.TrimSpace(v)
	if !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]") {
		return nil
	}
	inner := strings.TrimSpace(t[1 : len(t)-1])
	if inner == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	var inS, inD, esc bool
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inD {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inD = false
			}
			cur.WriteByte(c)
			continue
		}
		if inS {
			if c == '\'' {
				if i+1 < len(inner) && inner[i+1] == '\'' {
					cur.WriteByte(c)
					i++
				} else {
					inS = false
				}
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\'' {
			inS = true
		} else if c == '"' {
			inD = true
		} else if c == ',' {
			if item := unquote(strings.TrimSpace(cur.String())); item != "" {
				out = append(out, item)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if item := unquote(strings.TrimSpace(cur.String())); item != "" {
		out = append(out, item)
	}
	return out
}

func parseSigmaDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, err
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func splitKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	return s
}
