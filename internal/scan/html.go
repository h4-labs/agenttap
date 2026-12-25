package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"strings"
)

const scanHTMLInlineScript = `(function(){
  var sev = "ALL";
  var btns = document.querySelectorAll(".btn[data-sev]");
  var q = document.getElementById("q");
  function apply(){
    var term = q ? q.value.toLowerCase() : "";
    document.querySelectorAll(".finding-row").forEach(function(row){
      var sOk = sev === "ALL" || row.getAttribute("data-sev") === sev;
      var qOk = !term || row.textContent.toLowerCase().indexOf(term) !== -1;
      row.style.display = (sOk && qOk) ? "" : "none";
    });
  }
  btns.forEach(function(b){
    b.addEventListener("click", function(){
      btns.forEach(function(x){ x.classList.remove("active"); });
      b.classList.add("active");
      sev = b.getAttribute("data-sev");
      apply();
    });
  });
  if(q) q.addEventListener("input", apply);
})();`

var scanHTMLCSPAttr = func() template.HTMLAttr {
	sum := sha256.Sum256([]byte(scanHTMLInlineScript))
	csp := "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-" +
		base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; form-action 'none';"
	return template.HTMLAttr(`content="` + csp + `"`)
}()

type htmlTemplateData struct {
	CSPAttr      template.HTMLAttr
	InlineScript template.JS
	Report       *Report
	ToolVersion  string
}

var scanHTMLTemplate = template.Must(template.New("agenttap_scan").Funcs(template.FuncMap{
	"upper": strings.ToUpper,
	"lower": strings.ToLower,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" {{.CSPAttr}}>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agenttap Security Audit Report</title>
<style>
  :root {
    --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3;
    --muted: #8b949e; --crit: #f85149; --high: #db6d28; --med: #d29922; --low: #58a6ff; --ok: #3fb950;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background: var(--bg); color: var(--text); padding: 24px; line-height: 1.5; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  h1, h2 { margin: 0 0 12px; font-weight: 600; }
  .meta { color: var(--muted); font-size: 13px; margin-bottom: 20px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  .card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; }
  .card .val { font-size: 26px; font-weight: 700; margin-top: 4px; }
  .sev-critical { color: var(--crit); } .sev-high { color: var(--high); }
  .sev-medium { color: var(--med); } .sev-low { color: var(--low); }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }
  .btn { background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; }
  .btn.active { border-color: var(--low); background: #1f2937; }
  input[type=search] { background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 6px 10px; border-radius: 6px; font-size: 13px; min-width: 240px; }
  table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; margin-bottom: 28px; font-size: 13px; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { background: #1c2128; color: var(--muted); font-weight: 600; }
  code { background: #0d1117; padding: 2px 5px; border-radius: 4px; font-size: 12px; word-break: break-all; }
  .pill { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); }
  .empty { color: var(--ok); padding: 16px; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 24px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>agenttap Local MCP &amp; Skill Audit</h1>
  <div class="meta">Version: <code>{{.ToolVersion}}</code> &middot; Workspace: <code>{{.Report.Workspace}}</code> &middot; Generated: <code>{{.Report.GeneratedAt}}</code></div>

  <div class="cards">
    <div class="card"><div class="label">Configs Scanned</div><div class="val">{{.Report.ConfigsScanned}}</div></div>
    <div class="card"><div class="label">Skills Scanned</div><div class="val">{{.Report.SkillsScanned}}</div></div>
    <div class="card"><div class="label">MCP Servers</div><div class="val">{{len .Report.Servers}}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val sev-critical">{{.Report.CriticalCount}}</div></div>
    <div class="card"><div class="label">High</div><div class="val sev-high">{{.Report.HighCount}}</div></div>
    <div class="card"><div class="label">Medium</div><div class="val sev-medium">{{.Report.MediumCount}}</div></div>
    <div class="card"><div class="label">Low</div><div class="val sev-low">{{.Report.LowCount}}</div></div>
  </div>

  <h2>Findings ({{len .Report.Findings}})</h2>
  {{if .Report.Findings}}
  <div class="controls">
    <button class="btn active" data-sev="ALL">All ({{len .Report.Findings}})</button>
    <button class="btn" data-sev="CRITICAL">Critical ({{.Report.CriticalCount}})</button>
    <button class="btn" data-sev="HIGH">High ({{.Report.HighCount}})</button>
    <button class="btn" data-sev="MEDIUM">Medium ({{.Report.MediumCount}})</button>
    <button class="btn" data-sev="LOW">Low ({{.Report.LowCount}})</button>
    <input id="q" type="search" placeholder="Filter by rule, client, file, or detail...">
  </div>
  <table id="findings-table">
    <thead>
      <tr><th>Severity</th><th>Rule / CWE</th><th>Client &amp; Scope</th><th>Location</th><th>Detail &amp; Remediation</th></tr>
    </thead>
    <tbody>
    {{range .Report.Findings}}
      <tr class="finding-row" data-sev="{{upper .Severity}}">
        <td><span class="pill sev-{{lower .Severity}}">{{upper .Severity}}</span></td>
        <td><code>{{.RuleID}}</code>{{if .CWE}}<br><span class="pill">{{.CWE}}</span>{{end}}</td>
        <td>{{.Client}}<br><span class="meta">{{.Scope}}</span></td>
        <td><code>{{.File}}</code>{{if .Server}}<br>Server: <code>{{.Server}}</code>{{end}}</td>
        <td><strong>{{.Title}}</strong><br>{{.Detail}}{{if .Remediation}}<br><em>Fix:</em> {{.Remediation}}{{end}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <div class="empty">No findings detected across scanned configurations or skill files.</div>
  {{end}}

  <h2>Discovered MCP Fleet ({{len .Report.Servers}})</h2>
  {{if .Report.Servers}}
  <table>
    <thead>
      <tr><th>Scope</th><th>Client</th><th>Server</th><th>Transport</th><th>Target</th><th>Config File</th></tr>
    </thead>
    <tbody>
    {{range .Report.Servers}}
      <tr>
        <td>{{.Scope}}</td>
        <td>{{.Client}}</td>
        <td><code>{{.Name}}</code></td>
        <td>{{.Transport}}</td>
        <td><code>{{if .Command}}{{.Command}}{{else}}{{.URL}}{{end}}</code></td>
        <td><code>{{.File}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <div class="empty">No MCP servers configured in the scanned scope.</div>
  {{end}}
</div>
<script>{{.InlineScript}}</script>
</body>
</html>
`))

// FormatHTML renders a self-contained, zero-CDN offline HTML audit dashboard with html/template auto-escaping.
func (r *Report) FormatHTML(toolVersion string) (string, error) {
	if toolVersion == "" {
		toolVersion = "dev"
	}
	var buf bytes.Buffer
	if err := scanHTMLTemplate.Execute(&buf, htmlTemplateData{
		CSPAttr:      scanHTMLCSPAttr,
		InlineScript: template.JS(scanHTMLInlineScript),
		Report:       r,
		ToolVersion:  toolVersion,
	}); err != nil {
		return "", err
	}
	return buf.String(), nil
}
