package cli_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/labibkamran/mcpwarden/internal/cli"
	"github.com/labibkamran/mcpwarden/test/mockserver"
)

const tokenHeader = "Authorization: Bearer " + mockserver.Token

func serve(t *testing.T, cfg mockserver.Config) string {
	t.Helper()
	srv := mockserver.New(cfg)
	t.Cleanup(srv.Close)
	return srv.URL + mockserver.Path
}

func unreachableURL() string {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	return srv.URL
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = cli.Run(args, &out, &errOut, "test")
	return code, out.String(), errOut.String()
}

func TestScanExitCodes(t *testing.T) {
	open := mockserver.Secure()
	open.RequireAuth = false
	open.ReadOnlyTools = true
	wildcard := mockserver.Secure()
	wildcard.AllowOrigin = "*"
	secureURL, openURL, wildcardURL := serve(t, mockserver.Secure()), serve(t, open), serve(t, wildcard)
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
	}{
		{name: "secure server passes", args: []string{secureURL}, wantCode: cli.ExitOK, wantStdout: "Grade A"},
		{name: "open server fails on MW001", args: []string{openURL}, wantCode: cli.ExitFindings, wantStdout: "CRITICAL  MW001"},
		{name: "disabled rule is not run", args: []string{openURL, "--disable", "MW001"}, wantCode: cli.ExitOK, wantStdout: "Grade A"},
		{name: "medium finding passes fail-on high", args: []string{wildcardURL}, wantCode: cli.ExitOK, wantStdout: "MEDIUM    MW003"},
		{name: "medium finding fails fail-on medium", args: []string{wildcardURL, "--fail-on", "medium"}, wantCode: cli.ExitFindings, wantStdout: "MW003"},
		{name: "unreachable target exits 2", args: []string{unreachableURL()}, wantCode: cli.ExitError, wantStdout: "Unreachable"},
		{name: "findings outrank an unreachable target", args: []string{openURL, unreachableURL()}, wantCode: cli.ExitFindings, wantStdout: "1 unreachable"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(append([]string{"scan"}, tt.args...)...)

			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr %q)", code, tt.wantCode, stderr)
			}
			if !strings.Contains(stdout, tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.wantStdout)
			}
		})
	}
}

func TestScanDoesNotGradeANonMCPURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<pre>Cannot POST /</pre>"))
	}))
	defer srv.Close()

	code, stdout, _ := runCLI("scan", srv.URL)

	if code != cli.ExitError || !strings.Contains(stdout, "Not an MCP endpoint") || strings.Contains(stdout, "Grade") {
		t.Errorf("exit %d, stdout %q; want 2, \"Not an MCP endpoint\" and no grade", code, stdout)
	}
}

func TestScanNeverPrintsTheToken(t *testing.T) {
	trusting := mockserver.Secure()
	trusting.ValidateOrigin = false

	code, stdout, stderr := runCLI("scan", serve(t, trusting), "--header", tokenHeader)

	if code != cli.ExitFindings || !strings.Contains(stdout, "MW002") {
		t.Fatalf("exit code %d, stdout %q; want 1 and an MW002 finding", code, stdout)
	}
	if strings.Contains(stdout+stderr, mockserver.Token) {
		t.Error("the token passed with --header appears in the output")
	}
}

func TestScanWritesReportFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.txt")

	code, stdout, _ := runCLI("scan", serve(t, mockserver.Secure()), "--output", path)

	report, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	info, _ := os.Stat(path)
	if code != cli.ExitOK || stdout != "" || !strings.Contains(string(report), "Grade A") {
		t.Errorf("exit %d, stdout %q, report %q; want 0, nothing on stdout, the report in the file", code, stdout, report)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("report file mode = %o, want 600", perm)
	}
}

func TestScanReportFileError(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "missing", "report.txt")

	code, _, stderr := runCLI("scan", serve(t, mockserver.Secure()), "--output", missingDir)

	if code != cli.ExitError || !strings.Contains(stderr, "write report") {
		t.Errorf("exit %d, stderr %q; want 2 and a write report error", code, stderr)
	}
}

func TestScanFormats(t *testing.T) {
	tests := []struct {
		format     string
		wantPrefix string
		wantText   string
	}{
		{format: "json", wantPrefix: "{\n  \"schema_version\": \"1.0\"", wantText: `"grade": "A"`},
		{format: "sarif", wantPrefix: "{\n  \"$schema\"", wantText: `"version": "2.1.0"`},
	}

	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			code, stdout, _ := runCLI("scan", serve(t, mockserver.Secure()), "--format", tt.format)

			if code != cli.ExitOK || !strings.HasPrefix(stdout, tt.wantPrefix) || !strings.Contains(stdout, tt.wantText) {
				t.Errorf("exit %d, stdout %q; want 0, a %s report containing %s", code, stdout, tt.format, tt.wantText)
			}
		})
	}
}

func TestScanWritesSARIFFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpwarden.sarif")
	config := writeConfig(t, `{"mcpServers": {"files": {"command": "sh", "args": ["-c", "npx server"]}}}`)

	code, _, _ := runCLI("scan", "--config", config, "--format", "sarif", "--output", path)

	report, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	if code != cli.ExitFindings || !strings.Contains(string(report), `"ruleId": "MW008"`) {
		t.Errorf("exit %d, report %s; want 1 and an MW008 result", code, report)
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestScanConfig(t *testing.T) {
	path := writeConfig(t, `{"mcpServers": {"files": {"command": "npx", "args": ["-y", "server-files"]}}}`)

	code, stdout, stderr := runCLI("scan", "--config", path)

	if code != cli.ExitOK || !strings.Contains(stdout, path+": files\n  Grade A") || stderr != "" {
		t.Errorf("exit %d, stdout %q, stderr %q; want 0 and the files entry graded A", code, stdout, stderr)
	}
}

func TestScanConfigErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	tooLarge := writeConfig(t, `{"mcpServers": {}, "pad": "`+strings.Repeat("x", 1<<20)+`"}`)
	empty := writeConfig(t, `{"mcpServers": {}}`)
	tests := []struct {
		name       string
		path       string
		wantStderr string
	}{
		{name: "missing file", path: missing, wantStderr: "--config: open " + missing},
		{name: "larger than 1 MB", path: tooLarge, wantStderr: "is larger than 1 MB"},
		{name: "no servers", path: empty, wantStderr: "no MCP servers found"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runCLI("scan", "--config", tt.path)

			if code != cli.ExitError || !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("exit %d, stderr %q; want 2 and %q", code, stderr, tt.wantStderr)
			}
		})
	}
}
