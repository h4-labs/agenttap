package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/h4-labs/agenttap/internal/diff"
	"github.com/h4-labs/agenttap/internal/scan"
)

func loadScanReport(path string) (*scan.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep scan.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &rep, nil
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	format := fs.String("format", "summary", "Output format: summary|json|md|svg|sarif|junit|intoto")
	failOnReg := fs.Bool("fail-on-regression", false, "Exit 3 when verdict is regressed or mixed")
	// Allow flags after positional <BASE> <HEAD> arguments for CLI consistency.
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--format" || a == "-format" {
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else {
			posArgs = append(posArgs, a)
		}
	}
	if err := fs.Parse(append(flagArgs, posArgs...)); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "agenttap diff: requires <BASE_SCAN.json> <HEAD_SCAN.json>")
		return 2
	}
	basePath, headPath := fs.Arg(0), fs.Arg(1)
	base, err := loadScanReport(basePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap diff: %v\n", err)
		return 1
	}
	head, err := loadScanReport(headPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agenttap diff: %v\n", err)
		return 1
	}
	rep := diff.Compute(basePath, base, headPath, head)
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "summary", "text":
		fmt.Print(diff.RenderSummary(rep))
	case "json":
		enc, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "agenttap diff: %v\n", err)
			return 1
		}
		fmt.Println(string(enc))
	case "md", "markdown":
		fmt.Print(diff.RenderMarkdown(rep))
	case "svg":
		fmt.Println(diff.RenderSVG(rep))
	case "sarif":
		out, err := diff.RenderSARIF(rep)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agenttap diff: %v\n", err)
			return 1
		}
		fmt.Println(out)
	case "junit":
		fmt.Print(diff.RenderJUnit(rep))
	case "intoto":
		out, err := diff.RenderIntoto(&rep, version)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agenttap diff: %v\n", err)
			return 1
		}
		fmt.Println(out)
	default:
		fmt.Fprintf(os.Stderr, "agenttap diff: unsupported format %q (expected summary|json|md|svg|sarif|junit|intoto)\n", *format)
		return 2
	}
	if *failOnReg && (rep.Verdict == "regressed" || rep.Verdict == "mixed") {
		return 3
	}
	return 0
}
