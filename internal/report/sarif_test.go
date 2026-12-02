package report_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/labibkamran/mcpwarden/internal/check"

	"github.com/labibkamran/mcpwarden/internal/engine"
	"github.com/labibkamran/mcpwarden/internal/report"
	"github.com/labibkamran/mcpwarden/internal/target"
)

func TestSARIF(t *testing.T) {
	var out bytes.Buffer

	err := report.SARIF(&out, sampleResults(t), "1.2.3")

	if err != nil {
		t.Fatalf("SARIF error: %v", err)
	}
	assertGolden(t, "report.sarif", out.Bytes())
}

func TestSARIFWithoutFindings(t *testing.T) {
	var out bytes.Buffer
	results := []engine.Result{{Target: mustTarget(t, "https://safe.example/mcp"), Status: engine.StatusScanned, Grade: "A"}}

	err := report.SARIF(&out, results, "1.2.3")

	if err != nil {
		t.Fatalf("SARIF error: %v", err)
	}
	assertGolden(t, "empty.sarif", out.Bytes())
}

func TestSARIFReportsTheWriteError(t *testing.T) {
	err := report.SARIF(&failingWriter{}, sampleResults(t), "1.2.3")

	if err == nil || err.Error() != "disk full" {
		t.Errorf("error = %v, want disk full", err)
	}
}

func TestSARIFLocationOfAURLIsARelativePath(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{url: "https://mcp.example.com/mcp?key=1", want: "mcp.example.com/mcp"},
		{url: "http://localhost:8080/mcp", want: "./localhost:8080/mcp"},
		{url: "https://mcp.example.com/a%20b", want: "mcp.example.com/a%20b"},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			var out bytes.Buffer
			finding := check.Finding{Rule: plainHTTP, Evidence: "plain http"}
			results := []engine.Result{{Target: mustTarget(t, tt.url), Status: engine.StatusScanned, Findings: []check.Finding{finding}}}

			if err := report.SARIF(&out, results, "1.2.3"); err != nil {
				t.Fatalf("SARIF error: %v", err)
			}

			if got := locationURI(t, out.Bytes()); got != tt.want {
				t.Errorf("location uri = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSARIFLocationOfAnAbsoluteConfigPathIsAFileURI(t *testing.T) {
	var out bytes.Buffer
	path := filepath.Join(t.TempDir(), "my config", "mcp.json")
	targets, err := target.ParseConfig(path, []byte(`{"mcpServers": {"files": {"command": "sh"}}}`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	finding := check.Finding{Rule: shellCommand, Evidence: "command sh runs a shell"}
	results := []engine.Result{{Target: targets[0], Status: engine.StatusScanned, Findings: []check.Finding{finding}}}

	if err := report.SARIF(&out, results, "1.2.3"); err != nil {
		t.Fatalf("SARIF error: %v", err)
	}

	got := locationURI(t, out.Bytes())
	if !strings.HasPrefix(got, "file:///") || !strings.HasSuffix(got, "/my%20config/mcp.json") {
		t.Errorf("location uri = %q, want a file:/// URI ending in /my%%20config/mcp.json", got)
	}
}

func locationURI(t *testing.T, sarif []byte) string {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif, &doc); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	return doc.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
}

func TestSARIFLevelFollowsSeverity(t *testing.T) {
	tests := []struct {
		severity     check.Severity
		wantLevel    string
		wantSecurity string
	}{
		{severity: check.SeverityCritical, wantLevel: "error", wantSecurity: "9.5"},
		{severity: check.SeverityHigh, wantLevel: "error", wantSecurity: "8.0"},
		{severity: check.SeverityMedium, wantLevel: "warning", wantSecurity: "5.5"},
		{severity: check.SeverityLow, wantLevel: "note", wantSecurity: "3.0"},
	}
	for _, tt := range tests {
		t.Run(tt.severity.String(), func(t *testing.T) {
			var out bytes.Buffer
			rule := check.Rule{ID: "MW900", Title: "Sample", Severity: tt.severity}
			finding := check.Finding{Rule: rule, Evidence: "seen"}
			results := []engine.Result{{Target: mustTarget(t, "https://a.example/mcp"), Status: engine.StatusScanned, Findings: []check.Finding{finding}}}

			if err := report.SARIF(&out, results, "1.2.3"); err != nil {
				t.Fatalf("SARIF error: %v", err)
			}

			var doc struct {
				Runs []struct {
					Tool struct {
						Driver struct {
							Rules []struct {
								Properties struct {
									SecuritySeverity string `json:"security-severity"`
								} `json:"properties"`
							} `json:"rules"`
						} `json:"driver"`
					} `json:"tool"`
					Results []struct {
						Level string `json:"level"`
					} `json:"results"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("decode SARIF: %v", err)
			}
			run := doc.Runs[0]
			if run.Results[0].Level != tt.wantLevel || run.Tool.Driver.Rules[0].Properties.SecuritySeverity != tt.wantSecurity {
				t.Errorf("level %q, security-severity %q; want %q, %q", run.Results[0].Level,
					run.Tool.Driver.Rules[0].Properties.SecuritySeverity, tt.wantLevel, tt.wantSecurity)
			}
		})
	}
}

func TestSARIFRuleTakesTheHighestSeverityOfItsFindings(t *testing.T) {
	var out bytes.Buffer
	medium := check.Rule{ID: "MW900", Title: "Sample", Severity: check.SeverityMedium}
	high := check.Rule{ID: "MW900", Title: "Sample", Severity: check.SeverityHigh}
	results := []engine.Result{
		{Target: mustTarget(t, "https://a.example/mcp"), Status: engine.StatusScanned, Findings: []check.Finding{{Rule: medium, Evidence: "seen"}}},
		{Target: mustTarget(t, "http://127.0.0.1/mcp"), Status: engine.StatusScanned, Findings: []check.Finding{{Rule: high, Evidence: "seen"}}},
	}

	if err := report.SARIF(&out, results, "1.2.3"); err != nil {
		t.Fatalf("SARIF error: %v", err)
	}

	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						Properties struct {
							SecuritySeverity string `json:"security-severity"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				Level string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].Properties.SecuritySeverity != "8.0" {
		t.Errorf("rules = %+v, want one at security-severity 8.0", run.Tool.Driver.Rules)
	}
	if run.Results[0].Level != "warning" || run.Results[1].Level != "error" {
		t.Errorf("levels %q, %q; want warning, error", run.Results[0].Level, run.Results[1].Level)
	}
}
