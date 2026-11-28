// The scan command (FR-002, FR-014, FR-021): parse the options, scan every target with the
// selected rules and write the report to stdout or --output. Exit codes: 1 when any finding is at
// or above --fail-on; otherwise 2 when a target was unreachable or is not an MCP endpoint, because
// its result is missing; otherwise 0. Usage errors exit 2 with a pointer to -h (FR-004), and
// Ctrl-C cancels the scan. Servers from --config are scanned after the URL arguments. --format
// picks the text, JSON or SARIF writer. The report file gets mode 0600 because it lists the
// target's weaknesses.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/labibkamran/mcpwarden/internal/check"
	"github.com/labibkamran/mcpwarden/internal/engine"
	"github.com/labibkamran/mcpwarden/internal/probe"
	"github.com/labibkamran/mcpwarden/internal/report"
	"github.com/labibkamran/mcpwarden/internal/score"
	"github.com/labibkamran/mcpwarden/internal/target"
)

const projectURL = "https://github.com/labibkamran/mcpwarden"

func runScan(args []string, stdout, stderr io.Writer, version string) int {
	opts, err := ParseScanArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		printScanUsage(stdout)
		return ExitOK
	}
	var targets []target.Target
	if err == nil {
		targets, err = scanTargets(opts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mcpwarden scan: %v\nRun \"mcpwarden scan -h\" for usage.\n", err)
		return ExitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	results := engine.Run(ctx, targets, engineOptions(opts, version))
	if err := writeReport(opts, version, stdout, results); err != nil {
		fmt.Fprintf(stderr, "mcpwarden scan: write report: %v\n", err)
		return ExitError
	}
	return exitCode(results, opts.FailOn)
}

func engineOptions(opts ScanOptions, version string) engine.Options {
	return engine.Options{
		Concurrency: opts.Concurrency,
		Checks:      check.Select(opts.Rules),
		Probe: probe.Options{
			Timeout:       opts.Timeout,
			UserAgent:     fmt.Sprintf("mcpwarden/%s (+%s)", version, projectURL),
			ClientVersion: version,
			Headers:       opts.Headers,
		},
	}
}

func writeReport(opts ScanOptions, version string, stdout io.Writer, results []engine.Result) (err error) {
	if opts.Output == "" {
		return render(stdout, opts.Format, version, results)
	}
	f, err := os.OpenFile(filepath.Clean(opts.Output), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return render(f, opts.Format, version, results)
}

func render(w io.Writer, format, version string, results []engine.Result) error {
	switch format {
	case "json":
		return report.JSON(w, results, version)
	case "sarif":
		return report.SARIF(w, results, version)
	default:
		return report.Text(w, results)
	}
}

func exitCode(results []engine.Result, failOn check.Severity) int {
	incomplete := false
	for _, r := range results {
		if score.Fails(r.Findings, failOn) {
			return ExitFindings
		}
		incomplete = incomplete || r.Status != engine.StatusScanned
	}
	if incomplete {
		return ExitError
	}
	return ExitOK
}
