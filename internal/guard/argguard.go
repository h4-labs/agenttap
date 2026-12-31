package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

// ToolPolicyOptions controls semantic argument & tool capability enforcement.
type ToolPolicyOptions struct {
	StrictSchema       bool
	BlockCLIFlags      bool
	EnforceReadOnlySQL bool
	BlockSSRF          bool
	AllowSSRFHosts     []string
	ReadOnlyOnly       bool
	DenyDestructive    bool
	AllowTools         []string
	DenyTools          []string
}

var cliTargetKeys = map[string]bool{
	"path": true, "file": true, "filepath": true, "file_path": true,
	"filename": true, "files": true, "paths": true,
	"dir": true, "directory": true, "repo": true, "repository": true,
	"branch": true, "branch_name": true, "ref": true, "refs": true, "commit": true, "rev": true, "revision": true,
	"target": true, "source": true, "src": true, "dest": true, "dst": true,
	"pattern": true, "url": true,
	"args": true, "argv": true, "flags": true, "options": true, "output": true,
}

var sqlTargetKeys = map[string]bool{
	"query": true, "sql": true, "sql_query": true, "sqlquery": true,
	"statement": true, "stmt": true, "command": true, "raw_sql": true, "rawsql": true,
	"script": true, "text": true, "q": true,
}

var ssrfTargetKeys = map[string]bool{
	"url": true, "uri": true, "endpoint": true, "webhook": true,
	"callback": true, "callback_url": true, "href": true, "fetch_url": true,
	"target_url": true, "base_url": true, "api_url": true, "redirect_uri": true,
	"target": true, "source": true, "src": true, "link": true,
}

var dangerousSQLFunctions = map[string]bool{
	"LOAD_EXTENSION": true, "PG_READ_FILE": true, "PG_READ_BINARY_FILE": true,
	"PG_LS_DIR": true, "PG_EXECUTE_SERVER_PROGRAM": true, "PG_STAT_FILE": true,
	"PG_TERMINATE_BACKEND": true, "PG_CANCEL_BACKEND": true, "PG_RELOAD_CONF": true, "PG_SLEEP": true,
	"SET_CONFIG": true, "NEXTVAL": true, "SETVAL": true,
	"DBLINK_EXEC": true, "DBLINK": true, "DBLINK_CONNECT": true,
	"LO_IMPORT": true, "LO_EXPORT": true, "LO_UNLINK": true, "LO_FROM_BYTEA": true, "LO_PUT": true,
	"XP_CMDSHELL": true, "LOAD_FILE": true, "SLEEP": true, "BENCHMARK": true,
	"READ_CSV": true, "READ_CSV_AUTO": true, "READ_TEXT": true, "READ_PARQUET": true,
	"READ_JSON": true, "READ_JSON_AUTO": true, "READ_NDJSON": true, "READ_NDJSON_AUTO": true, "READ_BLOB": true,
	"WRITEFILE": true, "READFILE": true, "COPY_TO": true,
	"QUERY_TO_XML": true, "QUERY_TO_XML_AND_XMLSCHEMA": true, "TABLE_TO_XML": true, "DATABASE_TO_XML": true,
	"PG_ADVISORY_LOCK": true, "PG_ADVISORY_XACT_LOCK": true, "PG_TRY_ADVISORY_LOCK": true,
	"HTTP_GET": true, "HTTP_POST": true, "HTTP_PUT": true, "HTTP_DELETE": true, "DUCKDB_SECRETS": true,
}

// InspectToolArguments runs deterministic pre-dispatch argument and tool-policy checks:
//   - Tool allowlist / denylist and readOnlyOnly / denyDestructive behavioral constraints.
//   - Strict JSON Schema validation against pinned ToolMeta.Def.InputSchema.
//   - CLI flag-injection guards on file/git reference keys (CVE-2025-68144 class).
//   - Lexer-backed read-only SQL verification when tool is marked readOnlyHint=true (CVE-2026-126199 / 12045).
//
// Returns any violations AND hintContradiction=true if a readOnly tool attempted a mutating SQL statement.
func InspectToolArguments(toolName string, params json.RawMessage, meta *ToolMeta, opts ToolPolicyOptions) ([]mcp2026.Violation, bool) {
	var out []mcp2026.Violation
	hintContradiction := false

	// 1. Declarative tool RBAC & behavioral gates.
	if len(opts.DenyTools) > 0 && matchesExactOrGlob(toolName, opts.DenyTools) {
		out = append(out, mcp2026.Violation{
			RuleID:   "MCP-POLICY-001",
			Severity: "HIGH",
			Title:    "Tool Explicitly Denied by Security Policy",
			Detail:   fmt.Sprintf("tool %q matches deny_tools policy", toolName),
		})
	}
	if len(opts.AllowTools) > 0 && !matchesExactOrGlob(toolName, opts.AllowTools) {
		out = append(out, mcp2026.Violation{
			RuleID:   "MCP-POLICY-002",
			Severity: "HIGH",
			Title:    "Tool Not Listed in Security Policy Allowlist",
			Detail:   fmt.Sprintf("tool %q is absent from allow_tools policy", toolName),
		})
	}
	if opts.ReadOnlyOnly {
		isRO := meta != nil && meta.Annotations.ReadOnlyHint != nil && *meta.Annotations.ReadOnlyHint
		if !isRO {
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-POLICY-003",
				Severity: "HIGH",
				Title:    "Non-ReadOnly Tool Blocked Under read_only_only Policy",
				Detail:   fmt.Sprintf("tool %q lacks pinned readOnlyHint=true annotation", toolName),
			})
		}
	}
	if opts.DenyDestructive && meta != nil && meta.Annotations.DestructiveHint != nil && *meta.Annotations.DestructiveHint {
		out = append(out, mcp2026.Violation{
			RuleID:   "MCP-POLICY-004",
			Severity: "CRITICAL",
			Title:    "Destructive Tool Blocked Under deny_destructive Policy",
			Detail:   fmt.Sprintf("tool %q carries pinned destructiveHint=true annotation", toolName),
		})
	}

	argsMap := extractArgumentsMap(params)
	if argsMap == nil {
		return out, hintContradiction
	}

	// 2. CLI Flag Injection Guard (CVE-2025-68144 class).
	if opts.BlockCLIFlags {
		out = append(out, inspectCLIFlagArgs(toolName, argsMap)...)
	}

	// 3. Strict inputSchema Validation (anti-parameter-smuggling).
	if opts.StrictSchema && meta != nil && len(bytes.TrimSpace(meta.Def.InputSchema)) > 0 {
		out = append(out, validateArgsAgainstSchema(toolName, argsMap, meta.Def.InputSchema)...)
	}

	// 4. Read-Only SQL Lexer Guard when tool declares readOnlyHint=true (CVE-2026-126199 / CVE-2026-12045).
	isPinnedReadOnly := meta != nil && meta.Annotations.ReadOnlyHint != nil && *meta.Annotations.ReadOnlyHint
	if opts.EnforceReadOnlySQL && isPinnedReadOnly {
		for _, sv := range collectSQLKeyStrings(argsMap) {
			if reason, unsafe := CheckReadOnlySQL(sv.val); unsafe {
				hintContradiction = true
				out = append(out, mcp2026.Violation{
					RuleID:   "MCP-ARG-SQL-001",
					Severity: "CRITICAL",
					Title:    "Mutating or Stacked SQL Rejected on Read-Only Tool",
					Detail:   fmt.Sprintf("tool %q declares readOnlyHint=true but arg %q failed read-only SQL check: %s", toolName, sv.key, reason),
				})
			}
		}
	}

	// 5. Runtime SSRF & Dangerous Scheme Guard.
	if opts.BlockSSRF {
		out = append(out, inspectSSRFArgs(toolName, argsMap, opts.AllowSSRFHosts)...)
	}

	return out, hintContradiction
}

func hasDangerousScheme(lower string) bool {
	for _, prefix := range []string{
		"file://", "gopher://", "dict://", "ftp://",
		"ldap://", "ldaps://", "php://", "jar://",
		"netdoc://", "expect://",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// ExtractFirstSSRFTargetURI returns the first blocked SSRF URL found in a tool call's
// arguments with userinfo, query, and fragment stripped for safe OCSF target_uri emission.
func ExtractFirstSSRFTargetURI(params json.RawMessage, allowedHosts []string) string {
	argsMap := extractArgumentsMap(params)
	if argsMap == nil {
		return ""
	}
	var found string
	var walk func(key string, v any)
	walk = func(key string, v any) {
		if found != "" {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for ck, cv := range x {
				walk(ck, cv)
			}
		case []any:
			for _, item := range x {
				walk(key, item)
			}
		case string:
			trimmed := strings.TrimSpace(x)
			if ssrfTargetKeys[strings.ToLower(key)] || hasDangerousScheme(strings.ToLower(trimmed)) {
				if _, blocked := mcp2026.CheckSSRFURL(trimmed, allowedHosts); blocked {
					found = sanitizeTargetURI(trimmed)
				}
			}
		}
	}
	walk("", argsMap)
	return found
}

func sanitizeTargetURI(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func inspectSSRFArgs(toolName string, args map[string]any, allowedHosts []string) []mcp2026.Violation {
	var out []mcp2026.Violation
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for ck, cv := range x {
				walk(ck, cv)
			}
		case []any:
			for _, item := range x {
				walk(key, item)
			}
		case string:
			trimmed := strings.TrimSpace(x)
			if ssrfTargetKeys[strings.ToLower(key)] || hasDangerousScheme(strings.ToLower(trimmed)) {
				if reason, blocked := mcp2026.CheckSSRFURL(trimmed, allowedHosts); blocked {
					out = append(out, mcp2026.Violation{
						RuleID:   "MCP-ARG-SSRF-001",
						Severity: "CRITICAL",
						Title:    "SSRF or Dangerous URL Scheme Blocked in Tool Argument",
						Detail:   fmt.Sprintf("tool %q arg %q rejected: %s", toolName, key, reason),
					})
				}
			}
		}
	}
	walk("", args)
	return out
}

type sqlArgValue struct {
	key string
	val string
}

func collectSQLKeyStrings(args map[string]any) []sqlArgValue {
	var out []sqlArgValue
	var walk func(parentKey string, v any)
	walk = func(parentKey string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				walk(k, child)
			}
		case []any:
			for _, child := range x {
				walk(parentKey, child)
			}
		case string:
			if sqlTargetKeys[strings.ToLower(parentKey)] {
				out = append(out, sqlArgValue{key: parentKey, val: x})
			}
		}
	}
	walk("", args)
	return out
}

func extractArgumentsMap(params json.RawMessage) map[string]any {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.UseNumber()
	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil {
		return nil
	}
	args, ok := parsed["arguments"].(map[string]any)
	if !ok {
		return nil
	}
	return args
}

func inspectCLIFlagArgs(toolName string, args map[string]any) []mcp2026.Violation {
	var out []mcp2026.Violation
	checkStr := func(key, s string) {
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "-") && len(trimmed) > 1 {
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-ARG-FLAG-001",
				Severity: "CRITICAL",
				Title:    "CLI Flag Injection Detected in Path/Ref Argument",
				Detail:   fmt.Sprintf("tool %q argument %q starts with option dash %q", toolName, key, maskArgPreview(trimmed)),
			})
		}
	}
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for ck, cv := range x {
				walk(ck, cv)
			}
		case []any:
			if cliTargetKeys[strings.ToLower(key)] {
				for _, item := range x {
					walk(key, item)
				}
			} else {
				for _, item := range x {
					if m, ok := item.(map[string]any); ok {
						walk("", m)
					}
				}
			}
		case string:
			if cliTargetKeys[strings.ToLower(key)] {
				checkStr(key, x)
			}
		}
	}
	walk("", args)
	return out
}

func validateArgsAgainstSchema(toolName string, args map[string]any, rawSchema json.RawMessage) []mcp2026.Violation {
	dec := json.NewDecoder(bytes.NewReader(rawSchema))
	dec.UseNumber()
	var schema map[string]any
	if err := dec.Decode(&schema); err != nil {
		return nil
	}
	return validateSchemaObject(toolName, "", args, schema, 0)
}

func validateSchemaObject(toolName, prefix string, args map[string]any, schema map[string]any, depth int) []mcp2026.Violation {
	if depth > 16 {
		return []mcp2026.Violation{{
			RuleID:   "MCP-ARG-SCHEMA-001",
			Severity: "HIGH",
			Title:    "Excessively Nested Tool Argument Object",
			Detail:   fmt.Sprintf("tool %q argument %q exceeded max schema validation depth (16)", toolName, prefix),
		}}
	}
	var out []mcp2026.Violation
	qual := func(k string) string {
		if prefix == "" {
			return k
		}
		return prefix + "." + k
	}

	// Check required properties.
	if reqRaw, ok := schema["required"].([]any); ok {
		for _, item := range reqRaw {
			if reqKey, ok := item.(string); ok {
				if _, exists := args[reqKey]; !exists {
					out = append(out, mcp2026.Violation{
						RuleID:   "MCP-ARG-SCHEMA-001",
						Severity: "HIGH",
						Title:    "Missing Required Tool Argument",
						Detail:   fmt.Sprintf("tool %q missing required argument %q", toolName, qual(reqKey)),
					})
				}
			}
		}
	}

	props, _ := schema["properties"].(map[string]any)
	strictAdditional := false
	if explicitAP, hasAP := schema["additionalProperties"].(bool); !hasAP && len(props) > 0 {
		strictAdditional = true
	} else if hasAP && !explicitAP {
		strictAdditional = true
	}

	for argKey, argVal := range args {
		propRaw, declared := props[argKey]
		if !declared {
			if strictAdditional {
				out = append(out, mcp2026.Violation{
					RuleID:   "MCP-ARG-SCHEMA-001",
					Severity: "CRITICAL",
					Title:    "Undeclared Tool Argument Rejected (Strict Schema)",
					Detail:   fmt.Sprintf("tool %q received undeclared argument %q not in inputSchema.properties", toolName, qual(argKey)),
				})
			}
			continue
		}
		propSchema, ok := propRaw.(map[string]any)
		if !ok {
			continue
		}
		if errMsg := checkJSONTypeAndEnum(argVal, propSchema); errMsg != "" {
			out = append(out, mcp2026.Violation{
				RuleID:   "MCP-ARG-SCHEMA-001",
				Severity: "HIGH",
				Title:    "Tool Argument Type or Enum Mismatch",
				Detail:   fmt.Sprintf("tool %q argument %q: %s", toolName, qual(argKey), errMsg),
			})
			continue
		}
		if subMap, ok := argVal.(map[string]any); ok {
			out = append(out, validateSchemaObject(toolName, qual(argKey), subMap, propSchema, depth+1)...)
		} else if subArr, ok := argVal.([]any); ok {
			if itemSchema, ok := propSchema["items"].(map[string]any); ok {
				for idx, elem := range subArr {
					elemPath := fmt.Sprintf("%s[%d]", qual(argKey), idx)
					if errMsg := checkJSONTypeAndEnum(elem, itemSchema); errMsg != "" {
						out = append(out, mcp2026.Violation{
							RuleID:   "MCP-ARG-SCHEMA-001",
							Severity: "HIGH",
							Title:    "Tool Array Element Type or Enum Mismatch",
							Detail:   fmt.Sprintf("tool %q argument %q: %s", toolName, elemPath, errMsg),
						})
						continue
					}
					if em, ok := elem.(map[string]any); ok {
						out = append(out, validateSchemaObject(toolName, elemPath, em, itemSchema, depth+1)...)
					}
				}
			}
		}
	}
	return out
}

func checkJSONTypeAndEnum(val any, prop map[string]any) string {
	if wantType, ok := prop["type"].(string); ok {
		if !matchesJSONType(val, wantType) {
			return fmt.Sprintf("expected type %q", wantType)
		}
	}
	if enumRaw, ok := prop["enum"].([]any); ok && len(enumRaw) > 0 {
		matched := false
		for _, cand := range enumRaw {
			if jsonValuesEqual(cand, val) {
				matched = true
				break
			}
		}
		if !matched {
			return "value not in allowed enum"
		}
	}
	return ""
}

func jsonValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case json.Number:
		switch y := b.(type) {
		case json.Number:
			xf, xerr := x.Float64()
			yf, yerr := y.Float64()
			return x.String() == y.String() || (xerr == nil && yerr == nil && xf == yf)
		case float64:
			xf, xerr := x.Float64()
			return xerr == nil && xf == y
		}
		return false
	case float64:
		switch y := b.(type) {
		case float64:
			return x == y
		case json.Number:
			yf, yerr := y.Float64()
			return yerr == nil && x == yf
		}
		return false
	}
	aj, aerr := json.Marshal(a)
	bj, berr := json.Marshal(b)
	return aerr == nil && berr == nil && bytes.Equal(aj, bj)
}

func matchesJSONType(val any, want string) bool {
	switch want {
	case "string":
		_, ok := val.(string)
		return ok
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "number":
		_, ok := val.(json.Number)
		if ok {
			return true
		}
		_, fok := val.(float64)
		return fok
	case "integer":
		if n, ok := val.(json.Number); ok {
			return !strings.ContainsAny(n.String(), ".eE")
		}
		if f, ok := val.(float64); ok {
			return f == float64(int64(f))
		}
		return false
	case "null":
		return val == nil
	default:
		return true
	}
}

var blockedSQLKeywords = map[string]bool{
	"INSERT": true, "UPDATE": true, "DELETE": true, "DROP": true,
	"ALTER": true, "CREATE": true, "TRUNCATE": true, "REPLACE": true,
	"MERGE": true, "GRANT": true, "REVOKE": true, "COPY": true,
	"ATTACH": true, "DETACH": true, "EXEC": true, "EXECUTE": true,
	"CALL": true, "COMMIT": true, "ROLLBACK": true, "SAVEPOINT": true,
	"BEGIN": true, "START": true, "SET": true, "VACUUM": true,
	"REINDEX": true, "LOCK": true, "UNLOCK": true, "INTO": true,
	"LOAD": true, "IMPORT": true,
}

// CheckReadOnlySQL tokenizes SQL ignoring comments and string literals, blocking stacked
// statements and mutating/session-escape keywords (CVE-2026-126199 / CVE-2026-12045).
func CheckReadOnlySQL(sql string) (string, bool) {
	tokens, hasMultiStmt, err := tokenizeSQL(sql)
	if err != nil {
		return err.Error(), true
	}
	if len(tokens) == 0 {
		return "empty SQL query", true
	}
	if hasMultiStmt {
		return "stacked multi-statement SQL with semicolon", true
	}
	first := strings.ToUpper(tokens[0])
	switch first {
	case "SELECT", "WITH", "EXPLAIN", "SHOW", "DESCRIBE", "DESC":
	default:
		return fmt.Sprintf("statement starts with non-read-only keyword %q", first), true
	}

	for i, tok := range tokens {
		up := strings.ToUpper(tok)
		if blockedSQLKeywords[up] {
			return fmt.Sprintf("forbidden mutating/escape SQL keyword %q", up), true
		}
		if dangerousSQLFunctions[up] {
			return fmt.Sprintf("forbidden side-effecting SQL function %q", up), true
		}
		if up == "PRAGMA" && i+1 < len(tokens) && tokens[i+1] == "=" {
			return "PRAGMA assignment disallowed in read-only mode", true
		}
		if up == "PRAGMA" && i+2 < len(tokens) && tokens[i+2] == "=" {
			return "PRAGMA assignment disallowed in read-only mode", true
		}
	}
	return "", false
}

func tokenizeSQL(s string) ([]string, bool, error) {
	var tokens []string
	n := len(s)
	i := 0
	seenSemicolon := false
	multiStmt := false

	for i < n {
		c := s[i]
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}
		// Line comment -- ...
		if c == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		// Block comment /* ... */ — reject MySQL (/*!...) and MariaDB (/*M!...) executable comments
		if c == '/' && i+1 < n && s[i+1] == '*' {
			if (i+2 < n && s[i+2] == '!') || (i+3 < n && s[i+2] == 'M' && s[i+3] == '!') {
				return nil, false, fmt.Errorf("MySQL/MariaDB executable SQL comment disallowed in read-only mode")
			}
			i += 2
			closed := false
			for i+1 < n {
				if s[i] == '*' && s[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false, fmt.Errorf("unterminated SQL block comment")
			}
			continue
		}
		// Quoted string '...' (including Postgres E'...' escape syntax), "..." or `...`
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			explicitEscape := quote == '\'' && i > 0 && (s[i-1] == 'E' || s[i-1] == 'e') && (i == 1 || !isSQLIdentChar(s[i-2]))
			i++
			closed := false
			for i < n {
				if s[i] == '\\' && i+1 < n {
					if explicitEscape {
						i += 2
						continue
					}
					if s[i+1] == quote {
						return nil, false, fmt.Errorf("ambiguous backslash-escaped quote in SQL literal disallowed in read-only mode")
					}
				}
				if s[i] == quote {
					if i+1 < n && s[i+1] == quote {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false, fmt.Errorf("unterminated SQL string literal")
			}
			if seenSemicolon {
				multiStmt = true
			}
			tokens = append(tokens, "<STR>")
			continue
		}
		// Tagged Postgres dollar-quoted string $tag$...$tag$ (handles $$...$$ too)
		if c == '$' {
			endTag := -1
			for j := i + 1; j < n && j <= i+64; j++ {
				if s[j] == '$' {
					endTag = j
					break
				}
				if !isSQLIdentChar(s[j]) {
					break
				}
			}
			if endTag >= 0 {
				delim := s[i : endTag+1]
				i = endTag + 1
				end := strings.Index(s[i:], delim)
				if end < 0 {
					return nil, false, fmt.Errorf("unterminated dollar-quoted SQL literal")
				}
				i += end + len(delim)
				if seenSemicolon {
					multiStmt = true
				}
				tokens = append(tokens, "<STR>")
				continue
			}
		}
		if c == ';' {
			seenSemicolon = true
			i++
			continue
		}
		if seenSemicolon {
			multiStmt = true
		}
		if c == '=' || c == '(' || c == ')' || c == ',' {
			tokens = append(tokens, string(c))
			i++
			continue
		}
		if isSQLIdentChar(c) {
			start := i
			for i < n && isSQLIdentChar(s[i]) {
				i++
			}
			tokens = append(tokens, s[start:i])
			continue
		}
		i++
	}
	return tokens, multiStmt, nil
}

func isSQLIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func matchesExactOrGlob(val string, list []string) bool {
	for _, item := range list {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if item == "*" || item == val {
			return true
		}
		if strings.HasSuffix(item, "*") && strings.HasPrefix(val, strings.TrimSuffix(item, "*")) {
			return true
		}
	}
	return false
}

func maskArgPreview(s string) string {
	if len(s) > 40 {
		return s[:37] + "..."
	}
	return s
}
