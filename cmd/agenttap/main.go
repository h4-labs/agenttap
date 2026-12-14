package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/h4-labs/agenttap/internal/audit"
	"github.com/h4-labs/agenttap/internal/conformance"
	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/proxy"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

var version = "0.2.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "wrap":
		os.Exit(runWrap(os.Args[2:]))
	case "proxy":
		os.Exit(runProxy(os.Args[2:]))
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
	case "version", "-v", "--version":
		fmt.Printf("agenttap %s\n", version)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `agenttap — Stateless MCP (2026-07-28) runtime security proxy, CIMD auditor, and OCSF/Sigma sensor

Usage:
  agenttap wrap [flags] -- <command> [args...]     Wrap a local stdio MCP server
  agenttap proxy [flags]                           Reverse-proxy a Streamable HTTP / SSE MCP server
  agenttap lock [flags] -- <command> [args...]     Pin SHA-256 tool schemas & annotations to a lockfile
  agenttap verify [flags] -- <command> [args...]   Verify live MCP server tools against a lockfile
  agenttap audit-cimd <url> [url...]               Audit CIMD / OAuth metadata URLs offline for SSRF
  agenttap audit-registry [flags]                  Passively audit official MCP Registry server metadata
  agenttap conformance [flags] [-- cmd...]         Run MCP 2026-07-28 security conformance & emit SARIF 2.1.0
  agenttap version                                 Print version`)
}

func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	enforce := fs.Bool("enforce", false, "Block violating tool calls and server responses (default: audit)")
	redact := fs.Bool("redact", true, "Redact detected secrets in flight")
	roots := fs.String("roots", "", "Comma-separated allowed filesystem root directories")
	sigmaDir := fs.String("sigma-rules", "", "Directory of Sigma v2 YAML rules for MCP events")
	ocsfPath := fs.String("ocsf", "", "Write OCSF 1.3 JSONL telemetry to this file")
	lockfile := fs.String("lockfile", "", "Path to schema lockfile for strict runtime tool pinning")

	sep := findDashDash(args)
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "wrap requires -- <command> [args...]")
		return 2
	}
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}

	cfg, closer, err := buildProxyConfig(*enforce, *redact, *roots, "", "", *sigmaDir, *ocsfPath, *lockfile)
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
	enforce := fs.Bool("enforce", false, "Block violating requests/responses (default: audit)")
	redact := fs.Bool("redact", true, "Redact detected secrets in flight")
	roots := fs.String("roots", "", "Comma-separated allowed filesystem root directories")
	allowedHosts := fs.String("allowed-hosts", "", "Comma-separated allowed Host headers (default: loopback only)")
	allowedOrigins := fs.String("allowed-origins", "", "Comma-separated allowed Origin headers (default: loopback only)")
	sigmaDir := fs.String("sigma-rules", "", "Directory of Sigma v2 YAML rules for MCP events")
	ocsfPath := fs.String("ocsf", "", "Write OCSF 1.3 JSONL telemetry to this file")
	lockfile := fs.String("lockfile", "", "Path to schema lockfile for strict runtime tool pinning")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *target == "" {
		fmt.Fprintln(os.Stderr, "proxy requires --target <url>")
		return 2
	}

	cfg, closer, err := buildProxyConfig(*enforce, *redact, *roots, *allowedHosts, *allowedOrigins, *sigmaDir, *ocsfPath, *lockfile)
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
	}
	fmt.Fprintf(os.Stderr, "agenttap proxy listening on http://%s -> %s (enforce=%t)\n", *listen, *target, *enforce)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "agenttap proxy: %v\n", err)
		return 1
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

func buildProxyConfig(enforce, redact bool, rootsCSV, hostsCSV, originsCSV, sigmaDir, ocsfPath, lockfilePath string) (proxy.Config, func(), error) {
	cfg := proxy.DefaultConfig()
	cfg.Enforce = enforce
	cfg.RedactSecrets = redact
	if rootsCSV != "" {
		cfg.Roots = guard.DefaultRootsPolicy(splitCSV(rootsCSV)...)
	}
	if hostsCSV != "" {
		cfg.AllowedHosts = splitCSV(hostsCSV)
	}
	if originsCSV != "" {
		cfg.AllowedOrigins = splitCSV(originsCSV)
	}
	if sigmaDir != "" {
		eng, err := telemetry.LoadSigmaDir(sigmaDir)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("load sigma rules: %w", err)
		}
		cfg.Sigma = eng
	}
	if lockfilePath != "" {
		lf, err := guard.LoadLockfile(lockfilePath)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("load lockfile: %w", err)
		}
		cfg.LockfilePins = lf.Tools
		cfg.StrictLock = true
	}

	var closeFn = func() {}
	if ocsfPath != "" {
		f, err := os.OpenFile(ocsfPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return cfg, func() {}, fmt.Errorf("open ocsf file: %w", err)
		}
		cfg.OCSF = telemetry.NewOCSFWriter(f)
		closeFn = func() { _ = f.Close() }
	}
	return cfg, closeFn, nil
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
