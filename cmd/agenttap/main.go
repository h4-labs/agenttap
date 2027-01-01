package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/h4-labs/agenttap/internal/audit"
	"github.com/h4-labs/agenttap/internal/config"
	"github.com/h4-labs/agenttap/internal/conformance"
	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/protect"
	"github.com/h4-labs/agenttap/internal/proxy"
	"github.com/h4-labs/agenttap/internal/scan"
	"github.com/h4-labs/agenttap/internal/telemetry"
	"github.com/h4-labs/agenttap/rules"
)

var version = "0.18.0"

func main() {
	telemetry.ProductVersion = version
	if len(os.Args) < 2 {
		os.Exit(runScan(nil))
	}

	switch os.Args[1] {
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "diff":
		os.Exit(runDiff(os.Args[2:]))
	case "protect":
		os.Exit(runProtect(os.Args[2:]))
	case "unprotect":
		os.Exit(runUnprotect(os.Args[2:]))
	case "wrap":
		os.Exit(runWrap(os.Args[2:]))
	case "proxy":
		os.Exit(runProxy(os.Args[2:]))
	case "replay":
		os.Exit(runReplay(os.Args[2:]))
	case "verify-chain":
		os.Exit(runVerifyChain(os.Args[2:]))
	case "lock":
		os.Exit(runLock(os.Args[2:]))
	case "verify":
		os.Exit(runVerify(os.Args[2:]))
	case "audit-cimd":
		os.Exit(runAuditCIMD(os.Args[2:]))
	case "audit-registry":
		os.Exit(runAuditRegistry(os.Args[2:]))
	case "conformance":
		os.Exit(runConformance(os.Args[2:]))
	case "demo":
		os.Exit(runDemo(os.Stdout))
	case "version", "-v", "--version":
		fmt.Printf("agenttap %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `agenttap — Zero-dependency MCP runtime security proxy, local fleet auditor, and OCSF/Sigma sensor

Usage:
  agenttap                                         Run zero-arg local MCP/Skill fleet scan (alias for 'scan')
  agenttap scan [flags]                            Audit local IDE configs, CODEX TOML, SKILL.md, and cross-server shadowing
  agenttap diff <base.json> <head.json> [flags]    Compare two scan JSON snapshots (summary|json|md|svg|sarif|junit)
  agenttap protect [flags]                         Safely wrap stdio MCP entries in a config with backup & optional --with-srt
  agenttap unprotect --config <path>               Restore original MCP config from backup or unwrap cleanly
  agenttap wrap [flags] -- <command> [args...]     Wrap a local stdio MCP server with policy, taint, lockfile & OCSF/Sigma
  agenttap proxy [flags]                           Reverse-proxy Streamable HTTP/SSE MCP (2026-07-28 + 2025-x bridge)
  agenttap replay --ocsf <file> [flags]            Retro-hunt OCSF JSONL telemetry with embedded Sigma v2 & chain check
  agenttap verify-chain --ocsf <file>              Verify record_integrity SHA-256 / HMAC chain on an OCSF log
  agenttap lock [flags] -- <command> [args...]     Pin RFC 8785 JCS SHA-256 tool schemas & annotations to a lockfile
  agenttap verify [flags] -- <command> [args...]   Verify live MCP server tools against a lockfile
  agenttap audit-cimd <url> [url...]               Audit CIMD / OAuth metadata URLs offline for SSRF
  agenttap audit-registry [flags]                  Passively audit official MCP Registry server metadata
  agenttap conformance [flags] [-- cmd...]         Run MCP 2026-07-28 / stdio / --oauth conformance & emit SARIF 2.1.0
  agenttap demo                                    Run 8-case offline guard demonstration with timings
  agenttap version                                 Print version`)
}

type proxyFlags struct {
	policyPath         string
	enforce            bool
	redact             bool
	roots              string
	allowedHosts       string
	allowedOrigins     string
	sigmaDir           string
	ocsfPath           string
	hmacKey            string
	lockfile           string
	stateHandleKey     string
	expectedIssuer     string
	expectedAudience   string
	requireBearer      bool
	jwtHMACSecret      string
	jwtPubKeyPEMPath   string
	allowSamplingTools bool
	allowElicitHosts   string
	bridgeProtocol     string
	strictSchema       bool
	readOnlyOnly       bool
	denyDestructive    bool
	blockSSRF          bool
	allowSSRFHosts     string
	taintGuard         bool
	rateLimit          int
	agentName          string
}

func registerCommonProxyFlags(fs *flag.FlagSet, pf *proxyFlags) {
	fs.StringVar(&pf.policyPath, "policy", "", "Declarative JSON/YAML policy file")
	fs.BoolVar(&pf.enforce, "enforce", false, "Block violating tool calls and server responses (default: audit)")
	fs.BoolVar(&pf.redact, "redact", true, "Redact detected secrets in flight")
	fs.StringVar(&pf.roots, "roots", "", "Comma-separated allowed filesystem root directories")
	fs.StringVar(&pf.allowedHosts, "allowed-hosts", "", "Comma-separated allowed Host headers (default: loopback only)")
	fs.StringVar(&pf.allowedOrigins, "allowed-origins", "", "Comma-separated allowed Origin headers (default: loopback only)")
	fs.StringVar(&pf.sigmaDir, "sigma-rules", "", "Directory of Sigma v2 YAML rules (default: built-in embedded rules; pass 'none' to disable)")
	fs.StringVar(&pf.ocsfPath, "ocsf", "", "Write OCSF 1.3+ JSONL telemetry (with record_integrity chain) to this file")
	fs.StringVar(&pf.hmacKey, "hmac-key", "", "Optional HMAC-SHA256 witness key for OCSF record_integrity chain")
	fs.StringVar(&pf.lockfile, "lockfile", "", "Path to schema lockfile for strict runtime tool pinning")
	fs.StringVar(&pf.stateHandleKey, "state-handle-key", "", "HMAC secret key (>=16 bytes) to seal/verify stateless MCP state handles")
	fs.StringVar(&pf.expectedIssuer, "expected-issuer", "", "Exact OAuth 2.1 token issuer URL (RFC 9207)")
	fs.StringVar(&pf.expectedAudience, "expected-audience", "", "Exact OAuth 2.1 Resource Indicator audience URI (RFC 8707)")
	fs.BoolVar(&pf.requireBearer, "require-bearer", false, "Fail closed with HTTP 401 when Authorization Bearer token is absent or invalid")
	fs.StringVar(&pf.jwtHMACSecret, "jwt-hmac-secret", "", "Optional HS256 secret to cryptographically verify Authorization JWTs")
	fs.StringVar(&pf.jwtPubKeyPEMPath, "jwt-pubkey-pem", "", "Optional RSA/ECDSA PEM public key file for RS256/ES256 JWT verification")
	fs.BoolVar(&pf.allowSamplingTools, "allow-sampling-tools", false, "Allow server-initiated sampling/createMessage embedded tool definitions (SEP-1577)")
	fs.StringVar(&pf.allowElicitHosts, "allow-elicitation-hosts", "", "Comma-separated allowed hostnames for URL-mode elicitation (SEP-1036)")
	fs.StringVar(&pf.bridgeProtocol, "bridge-protocol", "off", "Bidirectional MCP bridge mode: off, auto, 2026-07-28, or 2025-11-25")
	fs.BoolVar(&pf.strictSchema, "strict-schema", false, "Reject undeclared or mismatched tools/call arguments against pinned inputSchema")
	fs.BoolVar(&pf.readOnlyOnly, "read-only-only", false, "Allow only tools pinned with readOnlyHint=true")
	fs.BoolVar(&pf.denyDestructive, "deny-destructive", false, "Block tools pinned with destructiveHint=true")
	fs.BoolVar(&pf.blockSSRF, "block-ssrf", true, "Block SSRF targets and dangerous URL schemes in tool arguments")
	fs.StringVar(&pf.allowSSRFHosts, "allow-ssrf-hosts", "", "Comma-separated hostnames allowed by the runtime SSRF guard")
	fs.BoolVar(&pf.taintGuard, "taint-guard", true, "Track cross-server toxic-flow taint across open-world tools and sinks")
	fs.IntVar(&pf.rateLimit, "rate-limit", 0, "Maximum tool calls per minute per tool/session (0=unlimited)")
	fs.StringVar(&pf.agentName, "agent-name", "", "Agent label recorded in OCSF ai_agent telemetry")
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	path := fs.String("path", ".", "Workspace or project root directory to scan")
	noHome := fs.Bool("no-home", false, "Only scan workspace/project configs (skip user home/system configs)")
	format := fs.String("format", "markdown", "Output format: markdown, text, html, json, or sarif")
	outPath := fs.String("out", "", "Write output to file instead of stdout")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above severity: critical, high, medium, low, none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmtLow := strings.ToLower(strings.TrimSpace(*format))
	switch fmtLow {
	case "", "markdown", "md", "text", "html", "json", "sarif":
	default:
		fmt.Fprintf(os.Stderr, "agenttap scan: invalid --format %q (expected markdown, text, html, json, or sarif)\n", *format)
		return 2
	}

	rep, err := scan.Run(scan.Options{
		WorkspacePath: *path,
		IncludeHome:   !*noHome,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap scan: %v\n", err)
		return 1
	}

	var rendered []byte
	switch strings.ToLower(*format) {
	case "json":
		rendered, err = json.MarshalIndent(rep, "", "  ")
		if err == nil {
			rendered = append(rendered, '\n')
		}
	case "sarif":
		rendered, err = rep.ToSARIF(version)
	case "html":
		var htmlOut string
		htmlOut, err = rep.FormatHTML(version)
		rendered = []byte(htmlOut)
	default:
		rendered = []byte(rep.FormatMarkdown())
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap scan: render: %v\n", err)
		return 1
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, rendered, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "agenttap scan: write %s: %v\n", *outPath, err)
			return 1
		}
	} else {
		_, _ = os.Stdout.Write(rendered)
	}

	if shouldFailSeverity(rep, *failOn) {
		return 1
	}
	return 0
}

func shouldFailSeverity(rep *scan.Report, threshold string) bool {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "none", "":
		return false
	case "critical":
		return rep.CriticalCount > 0
	case "high":
		return rep.CriticalCount > 0 || rep.HighCount > 0
	case "medium":
		return rep.CriticalCount > 0 || rep.HighCount > 0 || rep.MediumCount > 0
	case "low":
		return len(rep.Findings) > 0
	default:
		return rep.CriticalCount > 0 || rep.HighCount > 0
	}
}

func runProtect(args []string) int {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	cfgPath := fs.String("config", ".mcp.json", "Path to MCP JSON configuration file to protect")
	binPath := fs.String("bin", "agenttap", "agenttap binary path to write into wrapped entries")
	enforce := fs.Bool("enforce", false, "Enable --enforce in wrapped server entries")
	lockfile := fs.String("lockfile", "", "Optional lockfile path passed to agenttap wrap")
	roots := fs.String("roots", "", "Comma-separated allowed root directories passed to agenttap wrap")
	ocsfPath := fs.String("ocsf", "", "Optional OCSF log path passed to agenttap wrap")
	withSRT := fs.Bool("with-srt", false, "Also write a hardened @anthropic-ai/sandbox-runtime settings JSON")
	srtOut := fs.String("srt-out", "", "Output path for srt settings (default: ~/.srt-settings.json)")
	force := fs.Bool("force", false, "Overwrite existing .agenttap.bak backup if present")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	res, err := protect.Apply(protect.ProtectOptions{
		ConfigPath:   *cfgPath,
		BinaryPath:   *binPath,
		Enforce:      *enforce,
		LockfilePath: *lockfile,
		Roots:        splitCSV(*roots),
		OCSFPath:     *ocsfPath,
		Force:        *force,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap protect: %v\n", err)
		return 1
	}

	if *withSRT {
		targetSRT := *srtOut
		if targetSRT == "" {
			if home, herr := os.UserHomeDir(); herr == nil {
				targetSRT = filepath.Join(home, ".srt-settings.json")
			} else {
				targetSRT = ".srt-settings.json"
			}
		}
		if err := protect.WriteSRTSettings(targetSRT, nil); err != nil {
			fmt.Fprintf(os.Stderr, "agenttap protect: write srt settings: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "wrote hardened srt profile to %s\n", targetSRT)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	return 0
}

func runUnprotect(args []string) int {
	fs := flag.NewFlagSet("unprotect", flag.ContinueOnError)
	cfgPath := fs.String("config", ".mcp.json", "Path to MCP JSON configuration file to restore")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	msg, err := protect.Restore(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap unprotect: %v\n", err)
		return 1
	}
	fmt.Println(msg)
	return 0
}

func runReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	ocsfPath := fs.String("ocsf", "", "Path to OCSF JSONL log file to replay")
	sigmaDir := fs.String("sigma-rules", "", "Optional Sigma rule directory override (default: embedded rules)")
	verifyChain := fs.Bool("verify-chain", true, "Verify record_integrity hash chain during replay")
	hmacKey := fs.String("hmac-key", "", "Optional HMAC witness key for chain verification")
	format := fs.String("format", "markdown", "Output format: markdown or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *ocsfPath == "" {
		fmt.Fprintln(os.Stderr, "replay requires --ocsf <file>")
		return 2
	}

	var (
		eng *telemetry.SigmaEngine
		err error
	)
	if *sigmaDir != "" {
		eng, err = telemetry.LoadSigmaDir(*sigmaDir)
	} else {
		eng, err = rules.LoadEmbeddedMCPRules()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap replay: load sigma rules: %v\n", err)
		return 1
	}

	f, err := os.Open(*ocsfPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap replay: %v\n", err)
		return 1
	}
	rep, err := telemetry.ReplayOCSF(f, eng)
	_ = f.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap replay: %v\n", err)
		return 1
	}

	if *verifyChain {
		f2, err := os.Open(*ocsfPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agenttap replay: reopen for chain check: %v\n", err)
			return 1
		}
		crep, cerr := telemetry.VerifyOCSFChain(f2, []byte(*hmacKey))
		_ = f2.Close()
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "agenttap replay: verify-chain: %v\n", cerr)
			return 1
		}
		rep.Chain = &crep
	}

	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Print(rep.FormatMarkdown())
	}

	if rep.TotalHits > 0 || (rep.Chain != nil && !rep.Chain.Valid) {
		return 1
	}
	return 0
}

func runVerifyChain(args []string) int {
	fs := flag.NewFlagSet("verify-chain", flag.ContinueOnError)
	ocsfPath := fs.String("ocsf", "", "Path to OCSF JSONL log file")
	hmacKey := fs.String("hmac-key", "", "Optional HMAC-SHA256 witness key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *ocsfPath == "" {
		fmt.Fprintln(os.Stderr, "verify-chain requires --ocsf <file>")
		return 2
	}
	f, err := os.Open(*ocsfPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap verify-chain: %v\n", err)
		return 1
	}
	defer f.Close()

	rep, err := telemetry.VerifyOCSFChain(f, []byte(*hmacKey))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap verify-chain: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	if !rep.Valid {
		return 1
	}
	return 0
}

func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	pf := proxyFlags{}
	registerCommonProxyFlags(fs, &pf)

	sep := findDashDash(args)
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "wrap requires -- <command> [args...]")
		return 2
	}
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}

	cfg, closer, err := buildProxyConfigFromFlags(pf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap: %v\n", err)
		return 1
	}
	defer closer()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sp := proxy.NewStdioProxy(cfg)
	if err := sp.Run(ctx, args[sep+1], args[sep+2:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "agenttap wrap: %v\n", err)
		return 1
	}
	return 0
}

func runProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8787", "Local bind address")
	target := fs.String("target", "", "Upstream Streamable HTTP / SSE MCP server URL")
	pf := proxyFlags{}
	registerCommonProxyFlags(fs, &pf)

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *target == "" {
		fmt.Fprintln(os.Stderr, "proxy requires --target <url>")
		return 2
	}

	cfg, closer, err := buildProxyConfigFromFlags(pf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap: %v\n", err)
		return 1
	}
	defer closer()

	hp, err := proxy.NewHTTPProxy(*target, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap: %v\n", err)
		return 1
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           hp.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()
	fmt.Fprintf(os.Stderr, "agenttap proxy listening on http://%s -> %s (enforce=%t, bridge=%s)\n", *listen, *target, cfg.Enforce, pf.bridgeProtocol)
	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "agenttap proxy: %v\n", err)
			return 1
		}
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}
	return 0
}

func runAuditCIMD(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "audit-cimd requires one or more URLs")
		return 2
	}
	type result struct {
		URL        string              `json:"url"`
		Violations []mcp2026.Violation `json:"violations"`
	}
	var results []result
	total := 0
	for _, u := range args {
		vs := mcp2026.AuditCIMDURL(u)
		total += len(vs)
		results = append(results, result{URL: u, Violations: vs})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(results)
	if total > 0 {
		return 1
	}
	return 0
}

func runAuditRegistry(args []string) int {
	fs := flag.NewFlagSet("audit-registry", flag.ContinueOnError)
	registryURL := fs.String("url", audit.DefaultRegistryURL, "MCP Registry v0/servers endpoint URL")
	limit := fs.Int("limit", 300, "Maximum unique active latest servers to audit")
	format := fs.String("format", "markdown", "Output format: markdown or json")
	outJSON := fs.String("json-out", "", "Optional path to write full JSON report")
	timeout := fs.Duration("timeout", 90*time.Second, "Total fetch timeout")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	entries, totalRaw, err := audit.FetchRegistry(ctx, *registryURL, *limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap audit-registry: %v\n", err)
		return 1
	}

	rep := audit.AuditEntries(*registryURL, entries, totalRaw)
	if *outJSON != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "agenttap audit-registry: marshal: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*outJSON, append(b, '\n'), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "agenttap audit-registry: write %s: %v\n", *outJSON, err)
			return 1
		}
	}

	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	default:
		fmt.Print(rep.FormatMarkdown())
	}
	return 0
}

func runConformance(args []string) int {
	fs := flag.NewFlagSet("conformance", flag.ContinueOnError)
	target := fs.String("target", "", "Target Streamable HTTP / SSE MCP server URL")
	stdio := fs.Bool("stdio", false, "Audit a local stdio MCP server (command after --)")
	oauthMode := fs.Bool("oauth", false, "Run OAuth 2.1 / RFC 9728 / RFC 8414 / PKCE S256 / CIMD conformance probes")
	bearer := fs.String("bearer", "", "Optional OAuth Bearer token for HTTP targets")
	format := fs.String("format", "markdown", "Output format: markdown, json, or sarif")
	outPath := fs.String("out", "", "Write conformance output (e.g. SARIF) to file instead of stdout")
	timeout := fs.Duration("timeout", 20*time.Second, "Probe timeout")

	sep := findDashDash(args)
	flagArgs := args
	var cmdArgs []string
	if sep >= 0 {
		flagArgs = args[:sep]
		cmdArgs = args[sep+1:]
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	var (
		rep *conformance.Report
		err error
	)
	switch {
	case *stdio:
		if len(cmdArgs) == 0 {
			fmt.Fprintln(os.Stderr, "conformance --stdio requires -- <command> [args...]")
			return 2
		}
		rep, err = conformance.RunStdio(ctx, cmdArgs[0], cmdArgs[1:])
	case *oauthMode && *target != "":
		rep, err = conformance.RunOAuth(ctx, *target, conformance.HTTPOptions{
			BearerToken: *bearer,
			Timeout:     *timeout,
		})
	case *target != "":
		rep, err = conformance.RunHTTP(ctx, *target, conformance.HTTPOptions{
			BearerToken: *bearer,
			Timeout:     *timeout,
		})
	default:
		fmt.Fprintln(os.Stderr, "conformance requires --target <url> or --stdio -- <command>")
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap conformance: %v\n", err)
		return 1
	}

	var rendered []byte
	switch strings.ToLower(*format) {
	case "json":
		rendered, err = json.MarshalIndent(rep, "", "  ")
		if err == nil {
			rendered = append(rendered, '\n')
		}
	case "sarif":
		rendered, err = rep.ToSARIF(version)
	default:
		rendered = []byte(rep.FormatMarkdown())
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap conformance: render: %v\n", err)
		return 1
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, rendered, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "agenttap conformance: write %s: %v\n", *outPath, err)
			return 1
		}
	} else {
		_, _ = os.Stdout.Write(rendered)
	}

	if rep.Failed > 0 {
		return 1
	}
	return 0
}

func runLock(args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	outPath := fs.String("out", "agenttap.lock.json", "Output lockfile path")
	timeout := fs.Duration("timeout", 15*time.Second, "Handshake and tools/list timeout")

	sep := findDashDash(args)
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "lock requires -- <command> [args...]")
		return 2
	}
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	cmdName := args[sep+1]
	cmdArgs := args[sep+2:]
	tools, protoVer, err := proxy.ProbeStdioTools(ctx, cmdName, cmdArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap lock: %v\n", err)
		return 1
	}

	serverLabel := strings.Join(args[sep+1:], " ")
	lf := guard.NewSchemaLockfile(serverLabel, protoVer, tools)
	if err := guard.SaveLockfile(*outPath, lf); err != nil {
		fmt.Fprintf(os.Stderr, "agenttap lock: write %s: %v\n", *outPath, err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "pinned %d tools to %s (protocol=%s)\n", len(lf.Tools), *outPath, protoVer)
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	lockPath := fs.String("lockfile", "agenttap.lock.json", "Path to schema lockfile")
	timeout := fs.Duration("timeout", 15*time.Second, "Handshake and tools/list timeout")

	sep := findDashDash(args)
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "verify requires -- <command> [args...]")
		return 2
	}
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}

	lf, err := guard.LoadLockfile(*lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap verify: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	tools, protoVer, err := proxy.ProbeStdioTools(ctx, args[sep+1], args[sep+2:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap verify: %v\n", err)
		return 1
	}

	violations := guard.VerifyTools(lf.Tools, tools)
	report := struct {
		Lockfile        string              `json:"lockfile"`
		ProtocolVersion string              `json:"protocolVersion,omitempty"`
		LockedTools     int                 `json:"lockedTools"`
		LiveTools       int                 `json:"liveTools"`
		Verified        bool                `json:"verified"`
		Violations      []mcp2026.Violation `json:"violations"`
	}{
		Lockfile:        *lockPath,
		ProtocolVersion: protoVer,
		LockedTools:     len(lf.Tools),
		LiveTools:       len(tools),
		Verified:        len(violations) == 0,
		Violations:      violations,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
	if len(violations) > 0 {
		return 1
	}
	return 0
}

func findDashDash(args []string) int {
	for i, a := range args {
		if a == "--" {
			return i
		}
	}
	return -1
}

func buildProxyConfigFromFlags(pf proxyFlags) (proxy.Config, func(), error) {
	cfg := proxy.DefaultConfig()

	if pf.policyPath != "" {
		pol, err := config.LoadPolicy(pf.policyPath)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("load policy: %w", err)
		}
		if pol.Enforce != nil {
			cfg.Enforce = *pol.Enforce
		}
		if pol.RedactSecrets != nil {
			cfg.RedactSecrets = *pol.RedactSecrets
		}
		if pol.EntropyThreshold > 0 {
			cfg.EntropyThreshold = pol.EntropyThreshold
		}
		if pol.StrictSchema != nil {
			cfg.ToolPolicy.StrictSchema = *pol.StrictSchema
		}
		if pol.BlockCLIFlags != nil {
			cfg.ToolPolicy.BlockCLIFlags = *pol.BlockCLIFlags
		}
		if pol.EnforceReadOnlySQL != nil {
			cfg.ToolPolicy.EnforceReadOnlySQL = *pol.EnforceReadOnlySQL
		}
		if pol.BlockSSRF != nil {
			cfg.ToolPolicy.BlockSSRF = *pol.BlockSSRF
		}
		if len(pol.AllowSSRFHosts) > 0 {
			cfg.ToolPolicy.AllowSSRFHosts = pol.AllowSSRFHosts
		}
		cfg.ToolPolicy.ReadOnlyOnly = pol.ReadOnlyOnly
		cfg.ToolPolicy.DenyDestructive = pol.DenyDestructive
		cfg.ToolPolicy.AllowTools = pol.AllowTools
		cfg.ToolPolicy.DenyTools = pol.DenyTools
		if pol.TaintGuard != nil {
			cfg.Taint.Enabled = *pol.TaintGuard
		}
		if len(pol.TaintSources) > 0 {
			cfg.Taint.SourcePatterns = pol.TaintSources
		}
		if len(pol.TaintSinks) > 0 {
			cfg.Taint.SinkPatterns = pol.TaintSinks
		}
		if len(pol.TaintExemptSinks) > 0 {
			cfg.Taint.ExemptSinkTools = pol.TaintExemptSinks
		}
		if len(pol.Roots) > 0 {
			cfg.Roots = guard.DefaultRootsPolicy(pol.Roots...)
		}
		if len(pol.AllowedHosts) > 0 {
			cfg.AllowedHosts = pol.AllowedHosts
		}
		if len(pol.AllowedOrigins) > 0 {
			cfg.AllowedOrigins = pol.AllowedOrigins
		}
		cfg.Sampling.AllowSamplingTools = pol.AllowSamplingTools
		if pol.AllowSamplingTools {
			cfg.Sampling.AllowSampling = true
		}
		if len(pol.AllowElicitationHost) > 0 {
			cfg.Elicitation.AllowURLElicitation = true
			cfg.Elicitation.AllowedURLHosts = pol.AllowElicitationHost
		}
		if pol.MaxBodyBytes > 0 {
			cfg.MaxBodyBytes = pol.MaxBodyBytes
		}
		if pol.MaxBatchSize > 0 {
			cfg.MaxBatchSize = pol.MaxBatchSize
		}
		if pol.MaxSSEBytes > 0 {
			cfg.MaxSSEBytes = pol.MaxSSEBytes
		}
		if pol.RateLimitPerMin > 0 {
			cfg.RateLimitPerMin = pol.RateLimitPerMin
		}
		if pol.ExpectedIssuer != "" {
			cfg.ExpectedIssuer = pol.ExpectedIssuer
		}
		if pol.ExpectedAudience != "" {
			cfg.ExpectedAudience = pol.ExpectedAudience
		}
		cfg.RequireBearer = pol.RequireBearer
		if pf.jwtHMACSecret == "" && pol.JWTHMACSecret != "" {
			pf.jwtHMACSecret = pol.JWTHMACSecret
		}
		if pf.jwtPubKeyPEMPath == "" && pol.JWTPublicKeyPEMPath != "" {
			pf.jwtPubKeyPEMPath = pol.JWTPublicKeyPEMPath
		}
		if pol.BridgeProtocol != "" {
			cfg.BridgeMode = pol.BridgeProtocol
		}
		if pol.AgentName != "" {
			cfg.AgentName = pol.AgentName
		}
		if pf.stateHandleKey == "" && pol.StateHandleKey != "" {
			pf.stateHandleKey = pol.StateHandleKey
		}
		if pf.ocsfPath == "" && pol.OCSFPath != "" {
			pf.ocsfPath = pol.OCSFPath
		}
		if pf.hmacKey == "" && pol.HMACKey != "" {
			pf.hmacKey = pol.HMACKey
		}
		if pf.sigmaDir == "" && pol.SigmaRulesDir != "" {
			pf.sigmaDir = pol.SigmaRulesDir
		}
		if pf.lockfile == "" && pol.Lockfile != "" {
			pf.lockfile = pol.Lockfile
		}
	}

	// Explicit CLI flags override policy defaults.
	if pf.enforce {
		cfg.Enforce = true
	}
	if !pf.redact {
		cfg.RedactSecrets = false
	}
	if pf.roots != "" {
		cfg.Roots = guard.DefaultRootsPolicy(splitCSV(pf.roots)...)
	}
	if pf.allowedHosts != "" {
		cfg.AllowedHosts = splitCSV(pf.allowedHosts)
	}
	if pf.allowedOrigins != "" {
		cfg.AllowedOrigins = splitCSV(pf.allowedOrigins)
	}
	if pf.allowSamplingTools {
		cfg.Sampling.AllowSampling = true
		cfg.Sampling.AllowSamplingTools = true
	}
	if pf.allowElicitHosts != "" {
		cfg.Elicitation.AllowURLElicitation = true
		cfg.Elicitation.AllowedURLHosts = splitCSV(pf.allowElicitHosts)
	}
	if pf.expectedIssuer != "" {
		cfg.ExpectedIssuer = pf.expectedIssuer
	}
	if pf.expectedAudience != "" {
		cfg.ExpectedAudience = pf.expectedAudience
	}
	if pf.requireBearer {
		cfg.RequireBearer = true
	}
	if pf.jwtHMACSecret != "" {
		cfg.JWTVerify.HMACSecret = []byte(pf.jwtHMACSecret)
	}
	if pf.jwtPubKeyPEMPath != "" {
		pemBytes, err := os.ReadFile(pf.jwtPubKeyPEMPath)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("jwt-pubkey-pem: %w", err)
		}
		cfg.JWTVerify.PublicKeyPEM = pemBytes
	}
	if pf.bridgeProtocol != "" && pf.bridgeProtocol != "off" {
		cfg.BridgeMode = pf.bridgeProtocol
	}
	if pf.strictSchema {
		cfg.ToolPolicy.StrictSchema = true
	}
	if pf.readOnlyOnly {
		cfg.ToolPolicy.ReadOnlyOnly = true
	}
	if pf.denyDestructive {
		cfg.ToolPolicy.DenyDestructive = true
	}
	if !pf.blockSSRF {
		cfg.ToolPolicy.BlockSSRF = false
	}
	if pf.allowSSRFHosts != "" {
		cfg.ToolPolicy.AllowSSRFHosts = splitCSV(pf.allowSSRFHosts)
	}
	if !pf.taintGuard {
		cfg.Taint.Enabled = false
	}
	if pf.rateLimit > 0 {
		cfg.RateLimitPerMin = pf.rateLimit
	}
	if pf.agentName != "" {
		cfg.AgentName = pf.agentName
	}

	if pf.stateHandleKey != "" {
		p, err := mcp2026.NewStateHandleProtector([]byte(pf.stateHandleKey))
		if err != nil {
			return cfg, func() {}, fmt.Errorf("state-handle-key: %w", err)
		}
		cfg.StateHandleProtector = p
	}

	switch strings.ToLower(strings.TrimSpace(pf.sigmaDir)) {
	case "none":
		cfg.Sigma = nil
	case "":
		eng, err := rules.LoadEmbeddedMCPRules()
		if err != nil {
			return cfg, func() {}, fmt.Errorf("load embedded sigma rules: %w", err)
		}
		cfg.Sigma = eng
	default:
		eng, err := telemetry.LoadSigmaDir(pf.sigmaDir)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("load sigma rules: %w", err)
		}
		cfg.Sigma = eng
	}

	if pf.lockfile != "" {
		lf, err := guard.LoadLockfile(pf.lockfile)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("load lockfile: %w", err)
		}
		cfg.LockfilePins = lf.Tools
		cfg.LockfileMetadata = lf.Metadata
		cfg.StrictLock = true
	}

	var closeFn = func() {}
	if pf.ocsfPath != "" {
		f, err := os.OpenFile(pf.ocsfPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("open ocsf file: %w", err)
		}
		cfg.OCSF = telemetry.NewOCSFWriter(f)
		if pf.hmacKey != "" {
			cfg.OCSF.SetHMACKey([]byte(pf.hmacKey))
		}
		closeFn = func() { _ = f.Close() }
	}
	return cfg, closeFn, nil
}

func buildProxyConfig(enforce, redact bool, rootsCSV, hostsCSV, originsCSV, sigmaDir, ocsfPath, lockfilePath string) (proxy.Config, func(), error) {
	return buildProxyConfigFromFlags(proxyFlags{
		enforce:        enforce,
		redact:         redact,
		roots:          rootsCSV,
		allowedHosts:   hostsCSV,
		allowedOrigins: originsCSV,
		sigmaDir:       sigmaDir,
		ocsfPath:       ocsfPath,
		lockfile:       lockfilePath,
		blockSSRF:      true,
		taintGuard:     true,
	})
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
