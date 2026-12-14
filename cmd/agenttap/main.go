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

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/mcp2026"
	"github.com/h4-labs/agenttap/internal/proxy"
	"github.com/h4-labs/agenttap/internal/telemetry"
)

const version = "2.0.0-dev"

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
	case "audit-cimd":
		os.Exit(runAuditCIMD(os.Args[2:]))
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
  agenttap wrap [flags] -- <command> [args...]   Wrap a local stdio MCP server
  agenttap proxy [flags]                         Reverse-proxy a Streamable HTTP / SSE MCP server
  agenttap audit-cimd <url> [url...]             Audit CIMD / OAuth metadata URLs offline for SSRF
  agenttap version                               Print version`)
}

func runWrap(args []string) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	enforce := fs.Bool("enforce", false, "Block violating tool calls and server responses (default: audit)")
	redact := fs.Bool("redact", true, "Redact detected secrets in flight")
	roots := fs.String("roots", "", "Comma-separated allowed filesystem root directories")
	sigmaDir := fs.String("sigma-rules", "", "Directory of Sigma v2 YAML rules for MCP events")
	ocsfPath := fs.String("ocsf", "", "Write OCSF 1.3 JSONL telemetry to this file")

	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "wrap requires -- <command> [args...]")
		return 2
	}
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}

	cfg, closer, err := buildProxyConfig(*enforce, *redact, *roots, "", "", *sigmaDir, *ocsfPath)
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

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *target == "" {
		fmt.Fprintln(os.Stderr, "proxy requires --target <url>")
		return 2
	}

	cfg, closer, err := buildProxyConfig(*enforce, *redact, *roots, *allowedHosts, *allowedOrigins, *sigmaDir, *ocsfPath)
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

func buildProxyConfig(enforce, redact bool, rootsCSV, hostsCSV, originsCSV, sigmaDir, ocsfPath string) (proxy.Config, func(), error) {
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
