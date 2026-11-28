// The JSON report (FR-020, SRS 5.3): a schema_version, the tool, and one result per target in
// input order. schema_version changes its major number only on a breaking change (NFR-017); new
// optional fields are not breaking. findings is always an array, empty when there are none, so
// consumers need no null check. grade is set only for scanned targets, error only for targets
// that were not, and config only for targets from a config file. HTML escaping is off because
// OWASP labels contain "&".

package report

import (
	"encoding/json"
	"io"

	"github.com/labibkamran/mcpwarden/internal/check"
	"github.com/labibkamran/mcpwarden/internal/engine"
)

const (
	toolName          = "mcpwarden"
	jsonSchemaVersion = "1.0"
)

type jsonReport struct {
	SchemaVersion string       `json:"schema_version"`
	Tool          jsonTool     `json:"tool"`
	Results       []jsonResult `json:"results"`
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonResult struct {
	Target   string        `json:"target"`
	Config   *jsonConfig   `json:"config,omitempty"`
	Status   engine.Status `json:"status"`
	Error    string        `json:"error,omitempty"`
	Grade    string        `json:"grade,omitempty"`
	Findings []jsonFinding `json:"findings"`
	Notes    []string      `json:"notes,omitempty"`
}

type jsonConfig struct {
	Path   string `json:"path"`
	Line   int    `json:"line,omitempty"`
	Server string `json:"server"`
}

type jsonFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
	OWASP       string `json:"owasp,omitempty"`
	DocsURL     string `json:"docs_url"`
}

func JSON(w io.Writer, results []engine.Result, version string) error {
	doc := jsonReport{
		SchemaVersion: jsonSchemaVersion,
		Tool:          jsonTool{Name: toolName, Version: version},
		Results:       make([]jsonResult, 0, len(results)),
	}
	for _, r := range results {
		doc.Results = append(doc.Results, newJSONResult(r))
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func newJSONResult(r engine.Result) jsonResult {
	out := jsonResult{
		Target:   r.Target.String(),
		Status:   r.Status,
		Grade:    r.Grade,
		Findings: make([]jsonFinding, 0, len(r.Findings)),
	}
	if srv := r.Target.Server; srv != nil {
		out.Config = &jsonConfig{Path: srv.ConfigPath, Line: srv.Line, Server: srv.Name}
	}
	if r.Err != nil {
		out.Error = r.Err.Error()
	}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, newJSONFinding(f))
	}
	for _, note := range r.Notes {
		out.Notes = append(out.Notes, note.Error())
	}
	return out
}

func newJSONFinding(f check.Finding) jsonFinding {
	return jsonFinding{
		RuleID:      f.Rule.ID,
		Severity:    f.Rule.Severity.String(),
		Title:       f.Rule.Title,
		Evidence:    f.Evidence,
		Remediation: f.Rule.Remediation,
		OWASP:       f.Rule.OWASP,
		DocsURL:     f.Rule.DocURL(),
	}
}
