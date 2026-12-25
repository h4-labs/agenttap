package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

const DefaultRegistryURL = "https://registry.modelcontextprotocol.io/v0/servers"

// RegistryPage represents a single paginated response from the official MCP Registry API.
type RegistryPage struct {
	Servers  []RegistryEntry  `json:"servers"`
	Metadata RegistryMetadata `json:"metadata"`
}

type RegistryMetadata struct {
	NextCursor string `json:"nextCursor"`
	Count      int    `json:"count"`
}

type RegistryEntry struct {
	Server ServerManifest `json:"server"`
	Meta   map[string]any `json:"_meta,omitempty"`
}

type ServerManifest struct {
	Schema      string           `json:"$schema,omitempty"`
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Version     string           `json:"version,omitempty"`
	WebsiteURL  string           `json:"websiteUrl,omitempty"`
	Repository  *RepoRef         `json:"repository,omitempty"`
	Remotes     []RemoteEndpoint `json:"remotes,omitempty"`
	Packages    []PackageSpec    `json:"packages,omitempty"`
}

type RepoRef struct {
	URL    string `json:"url,omitempty"`
	Source string `json:"source,omitempty"`
}

type RemoteEndpoint struct {
	Type    string        `json:"type"`
	URL     string        `json:"url"`
	Headers []HeaderInput `json:"headers,omitempty"`
}

type HeaderInput struct {
	Name       string `json:"name"`
	IsRequired bool   `json:"isRequired,omitempty"`
	IsSecret   bool   `json:"isSecret,omitempty"`
}

type PackageSpec struct {
	RegistryType         string       `json:"registryType,omitempty"`
	RegistryName         string       `json:"registry_name,omitempty"`
	Identifier           string       `json:"identifier,omitempty"`
	Name                 string       `json:"name,omitempty"`
	Version              string       `json:"version,omitempty"`
	Transport            any          `json:"transport,omitempty"`
	EnvironmentVariables []EnvVarSpec `json:"environmentVariables,omitempty"`
}

type EnvVarSpec struct {
	Name       string `json:"name"`
	IsRequired bool   `json:"isRequired,omitempty"`
	IsSecret   bool   `json:"isSecret,omitempty"`
}

// Finding represents a single deterministic static finding on a registry entry.
type Finding struct {
	ServerName string `json:"serverName"`
	Version    string `json:"version,omitempty"`
	RuleID     string `json:"ruleId"`
	Severity   string `json:"severity"`
	Detail     string `json:"detail"`
}

// ServerSummary preserves repository and transport metadata for downstream research and CVE triage.
type ServerSummary struct {
	Name          string   `json:"name"`
	Version       string   `json:"version,omitempty"`
	RepositoryURL string   `json:"repositoryUrl,omitempty"`
	Remotes       []string `json:"remotes,omitempty"`
	Packages      []string `json:"packages,omitempty"`
}

// RegistryReport summarizes an empirical passive audit of MCP Registry metadata.
type RegistryReport struct {
	GeneratedAt          string          `json:"generatedAt"`
	SourceURL            string          `json:"sourceUrl"`
	TotalEntriesScanned  int             `json:"totalEntriesScanned"`
	UniqueLatestServers  int             `json:"uniqueLatestServers"`
	ServersWithRemotes   int             `json:"serversWithRemotes"`
	ServersWithPackages  int             `json:"serversWithPackages"`
	RemoteTransportCount map[string]int  `json:"remoteTransportCount"`
	PackageRegistryCount map[string]int  `json:"packageRegistryCount"`
	RuleCounts           map[string]int  `json:"ruleCounts"`
	Servers              []ServerSummary `json:"servers,omitempty"`
	Findings             []Finding       `json:"findings"`
}

// FetchRegistry fetches up to maxLatest unique latest active servers from the official MCP Registry API
// (passing version=latest and paginating past all pages cleanly; maxLatest <= 0 fetches all pages up to 1000).
func FetchRegistry(ctx context.Context, baseURL string, maxLatest int) ([]RegistryEntry, int, error) {
	if baseURL == "" {
		baseURL = DefaultRegistryURL
	}
	if maxLatest <= 0 {
		maxLatest = 50000
	}
	client := &http.Client{Timeout: 20 * time.Second}

	var latest []RegistryEntry
	seen := make(map[string]bool)
	seenCursors := make(map[string]bool)
	cursor := ""
	totalRaw := 0

	for page := 0; page < 1000 && len(latest) < maxLatest; page++ {
		u, err := url.Parse(baseURL)
		if err != nil {
			return nil, totalRaw, fmt.Errorf("invalid registry URL: %w", err)
		}
		q := u.Query()
		q.Set("limit", "100")
		if q.Get("version") == "" {
			q.Set("version", "latest")
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, totalRaw, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "agenttap-registry-auditor/0.1")

		resp, err := client.Do(req)
		if err != nil {
			return nil, totalRaw, fmt.Errorf("fetch page %d: %w", page, err)
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, totalRaw, rerr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, totalRaw, fmt.Errorf("registry returned HTTP %d", resp.StatusCode)
		}

		var rp RegistryPage
		if err := json.Unmarshal(body, &rp); err != nil {
			return nil, totalRaw, fmt.Errorf("decode page %d: %w", page, err)
		}
		totalRaw += len(rp.Servers)
		for _, entry := range rp.Servers {
			if !isLatestActive(entry) {
				continue
			}
			if seen[entry.Server.Name] {
				continue
			}
			seen[entry.Server.Name] = true
			latest = append(latest, entry)
			if len(latest) >= maxLatest {
				break
			}
		}
		if rp.Metadata.NextCursor == "" || len(rp.Servers) == 0 || seenCursors[rp.Metadata.NextCursor] {
			break
		}
		seenCursors[rp.Metadata.NextCursor] = true
		cursor = rp.Metadata.NextCursor
	}
	return latest, totalRaw, nil
}

func isLatestActive(e RegistryEntry) bool {
	if e.Meta == nil {
		return true
	}
	official, ok := e.Meta["io.modelcontextprotocol.registry/official"].(map[string]any)
	if !ok {
		return true
	}
	if status, ok := official["status"].(string); ok && status != "" && status != "active" {
		return false
	}
	if isLat, ok := official["isLatest"].(bool); ok {
		return isLat
	}
	return true
}

// AuditEntries runs deterministic offline static checks across MCP Registry entries.
func AuditEntries(sourceURL string, entries []RegistryEntry, totalRaw int) RegistryReport {
	rep := RegistryReport{
		GeneratedAt:          time.Now().UTC().Format(time.RFC3339),
		SourceURL:            sourceURL,
		TotalEntriesScanned:  totalRaw,
		UniqueLatestServers:  len(entries),
		RemoteTransportCount: make(map[string]int),
		PackageRegistryCount: make(map[string]int),
		RuleCounts:           make(map[string]int),
	}
	if rep.TotalEntriesScanned < len(entries) {
		rep.TotalEntriesScanned = len(entries)
	}

	addFinding := func(srv ServerManifest, ruleID, sev, detail string) {
		rep.RuleCounts[ruleID]++
		rep.Findings = append(rep.Findings, Finding{
			ServerName: srv.Name,
			Version:    srv.Version,
			RuleID:     ruleID,
			Severity:   sev,
			Detail:     detail,
		})
	}

	for _, e := range entries {
		s := e.Server
		sum := ServerSummary{
			Name:    s.Name,
			Version: s.Version,
		}
		if s.Repository != nil {
			sum.RepositoryURL = strings.TrimSpace(s.Repository.URL)
		}
		for _, rem := range s.Remotes {
			if rem.URL != "" {
				sum.Remotes = append(sum.Remotes, rem.Type+":"+rem.URL)
			}
		}
		for _, pk := range s.Packages {
			id := pk.Identifier
			if id == "" {
				id = pk.Name
			}
			if id != "" {
				sum.Packages = append(sum.Packages, id)
			}
		}
		rep.Servers = append(rep.Servers, sum)

		if len(s.Remotes) > 0 {
			rep.ServersWithRemotes++
		}
		if len(s.Packages) > 0 {
			rep.ServersWithPackages++
		}
		if hasHiddenUnicode(s.Name) || hasHiddenUnicode(s.Title) || hasHiddenUnicode(s.Description) {
			addFinding(s, "MCP-REG-UNICODE-001", "CRITICAL", "invisible or bidi control Unicode character in server metadata")
		}
		if s.Repository == nil || strings.TrimSpace(s.Repository.URL) == "" {
			addFinding(s, "MCP-REG-REPO-MISSING-001", "INFO", "published server manifest omits repository.url source link")
		}

		for _, rem := range s.Remotes {
			t := strings.ToLower(strings.TrimSpace(rem.Type))
			if t == "" {
				t = "unknown"
			}
			rep.RemoteTransportCount[t]++
			if t == "sse" {
				addFinding(s, "MCP-REG-SSE-LEGACY-001", "LOW", fmt.Sprintf("uses deprecated sse transport instead of streamable-http (%s)", rem.URL))
			}

			rawURL := strings.TrimSpace(rem.URL)
			// Skip template URLs with {placeholder} in hostname from strict host parsing, but still check scheme.
			if strings.HasPrefix(strings.ToLower(rawURL), "http://") {
				addFinding(s, "MCP-REG-HTTP-001", "HIGH", fmt.Sprintf("cleartext http:// remote endpoint: %s", rawURL))
			}
			if !strings.Contains(rawURL, "{") {
				for _, v := range mcp2026.AuditCIMDURL(rawURL) {
					if v.RuleID == "MCP-CIMD-002" {
						addFinding(s, "MCP-REG-SSRF-001", "HIGH", fmt.Sprintf("non-public/private/loopback remote URL (%s): %s", rawURL, v.Detail))
					}
				}
			}
			if u, err := url.Parse(rawURL); err == nil {
				for k := range u.Query() {
					lk := strings.ToLower(k)
					if strings.Contains(lk, "key") || strings.Contains(lk, "token") || strings.Contains(lk, "secret") {
						addFinding(s, "MCP-REG-QUERY-SECRET-001", "HIGH", fmt.Sprintf("remote URL passes credential-like parameter %q in query string", k))
					}
				}
			}
			for _, h := range rem.Headers {
				if isSensitiveName(h.Name) && !h.IsSecret {
					addFinding(s, "MCP-REG-HEADER-SECRET-001", "MEDIUM", fmt.Sprintf("sensitive header %q not marked isSecret=true", h.Name))
				}
			}
		}

		for _, pkg := range s.Packages {
			reg := strings.ToLower(strings.TrimSpace(pkg.RegistryType))
			if reg == "" {
				reg = strings.ToLower(strings.TrimSpace(pkg.RegistryName))
			}
			if reg == "" {
				reg = "unknown"
			}
			rep.PackageRegistryCount[reg]++

			ver := strings.TrimSpace(pkg.Version)
			pkgID := pkg.Identifier
			if pkgID == "" {
				pkgID = pkg.Name
			}
			switch reg {
			case "oci":
				if !strings.Contains(pkgID, "@sha256:") {
					if strings.HasSuffix(strings.ToLower(pkgID), ":latest") || !strings.Contains(pkgID, ":") {
						addFinding(s, "MCP-REG-UNPINNED-001", "MEDIUM", fmt.Sprintf("OCI package %s uses floating/untagged reference", pkgID))
					} else {
						addFinding(s, "MCP-REG-OCI-MUTABLE-TAG-001", "LOW", fmt.Sprintf("OCI package %s is pinned by mutable tag rather than @sha256 digest", pkgID))
					}
				}
			case "mcpb":
				if strings.HasPrefix(strings.ToLower(pkgID), "http://") {
					addFinding(s, "MCP-REG-HTTP-001", "HIGH", fmt.Sprintf("mcpb bundle uses cleartext http:// URL: %s", pkgID))
				}
			default:
				if ver == "" || strings.EqualFold(ver, "latest") || ver == "*" || strings.HasPrefix(ver, "^") || strings.HasPrefix(ver, "~") {
					addFinding(s, "MCP-REG-UNPINNED-001", "MEDIUM", fmt.Sprintf("package %s (%s) uses unpinned version %q", pkgID, reg, ver))
				}
			}
			for _, ev := range pkg.EnvironmentVariables {
				if isSensitiveName(ev.Name) && !ev.IsSecret {
					addFinding(s, "MCP-REG-ENV-SECRET-001", "LOW", fmt.Sprintf("credential-like env var %q not marked isSecret=true", ev.Name))
				}
			}
		}
	}
	return rep
}

// FormatMarkdown renders a sober, data-driven Markdown summary table of the audit report.
func (r RegistryReport) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# MCP Registry Passive Security Audit\n\n")
	fmt.Fprintf(&b, "- **Generated (UTC):** %s\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- **Source:** `%s`\n", r.SourceURL)
	fmt.Fprintf(&b, "- **Raw entries scanned:** %d\n", r.TotalEntriesScanned)
	fmt.Fprintf(&b, "- **Unique active latest servers:** %d\n", r.UniqueLatestServers)
	fmt.Fprintf(&b, "- **Servers with remote endpoints:** %d (%.1f%%)\n", r.ServersWithRemotes, pct(r.ServersWithRemotes, r.UniqueLatestServers))
	fmt.Fprintf(&b, "- **Servers with local packages:** %d (%.1f%%)\n\n", r.ServersWithPackages, pct(r.ServersWithPackages, r.UniqueLatestServers))

	fmt.Fprintf(&b, "## Finding Summary\n\n")
	fmt.Fprintf(&b, "| Rule ID | Count | Share of Servers |\n|---|---:|---:|\n")
	keys := make([]string, 0, len(r.RuleCounts))
	for k := range r.RuleCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "| `%s` | %d | %.1f%% |\n", k, r.RuleCounts[k], pct(r.RuleCounts[k], r.UniqueLatestServers))
	}

	if len(r.RemoteTransportCount) > 0 {
		fmt.Fprintf(&b, "\n## Remote Transport Breakdown\n\n| Transport | Count |\n|---|---:|\n")
		tkeys := make([]string, 0, len(r.RemoteTransportCount))
		for k := range r.RemoteTransportCount {
			tkeys = append(tkeys, k)
		}
		sort.Strings(tkeys)
		for _, k := range tkeys {
			fmt.Fprintf(&b, "| `%s` | %d |\n", k, r.RemoteTransportCount[k])
		}
	}

	if len(r.PackageRegistryCount) > 0 {
		fmt.Fprintf(&b, "\n## Package Registry Breakdown\n\n| Registry | Count |\n|---|---:|\n")
		pkeys := make([]string, 0, len(r.PackageRegistryCount))
		for k := range r.PackageRegistryCount {
			pkeys = append(pkeys, k)
		}
		sort.Strings(pkeys)
		for _, k := range pkeys {
			fmt.Fprintf(&b, "| `%s` | %d |\n", k, r.PackageRegistryCount[k])
		}
	}
	return b.String()
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) * 100.0 / float64(total)
}

func isSensitiveName(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	return strings.Contains(u, "TOKEN") ||
		strings.Contains(u, "SECRET") ||
		strings.Contains(u, "PASSWORD") ||
		strings.Contains(u, "PASSWD") ||
		strings.Contains(u, "API_KEY") ||
		strings.Contains(u, "APIKEY") ||
		strings.Contains(u, "PRIVATE_KEY") ||
		strings.Contains(u, "ACCESS_KEY") ||
		strings.Contains(u, "CREDENTIAL") ||
		u == "AUTHORIZATION" ||
		u == "X-API-KEY"
}

func hasHiddenUnicode(s string) bool {
	for i, r := range s {
		if r == 0xFEFF && i > 0 {
			return true
		}
		if (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2064) ||
			(r >= 0x2066 && r <= 0x2069) ||
			(r >= 0xE0000 && r <= 0xE007F) {
			return true
		}
	}
	return false
}
