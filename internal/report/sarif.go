// The SARIF 2.1.0 report (FR-020, SRS 5.3) for GitHub code scanning (FR-023). One run lists the
// rules that produced findings, each with a short description, help text and helpUri. Critical
// and high map to level error, medium to warning, low to note. Rules carry the "security" tag and
// a security-severity score, which GitHub reads to rank alerts: above 9.0 is critical, 7.0-8.9
// high, 4.0-6.9 medium, below 4.0 low (GitHub's SARIF support page). A rule whose severity
// depends on the target (MW002) takes the highest severity among its findings; each result keeps
// its own level.
// A finding on a config file points at its server entry's line. A finding on a URL has no file,
// but GitHub shows only results with a physical location, so the location is the URL's host and
// path without the scheme or query: an https:// URI would not match the repository root and
// GitHub would reject the upload. The message names the full target.
// Targets that were not scanned, and probe notes, become tool execution notifications, and
// executionSuccessful is false when any target was not scanned.

package report

import (
	"cmp"
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/labibkamran/mcpwarden/internal/check"
	"github.com/labibkamran/mcpwarden/internal/engine"
	"github.com/labibkamran/mcpwarden/internal/target"
)

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	projectURL   = "https://github.com/labibkamran/mcpwarden"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	ShortDescription     sarifText         `json:"shortDescription"`
	FullDescription      sarifText         `json:"fullDescription"`
	Help                 sarifText         `json:"help"`
	HelpURI              string            `json:"helpUri"`
	DefaultConfiguration sarifRuleConfig   `json:"defaultConfiguration"`
	Properties           sarifRuleProperty `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRuleProperty struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func SARIF(w io.Writer, results []engine.Result, version string) error {
	rules := sarifRules(results)
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name: toolName, Version: version, InformationURI: projectURL, Rules: rules,
		}},
		Invocations: []sarifInvocation{sarifInvocationFor(results)},
		Results:     []sarifResult{},
	}
	for _, r := range results {
		for _, f := range r.Findings {
			run.Results = append(run.Results, newSARIFResult(r.Target, f, ruleIndex(rules, f.Rule.ID)))
		}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}})
}

func sarifRules(results []engine.Result) []sarifRule {
	worst := map[string]check.Rule{}
	for _, r := range results {
		for _, f := range r.Findings {
			if seen, ok := worst[f.Rule.ID]; !ok || f.Rule.Severity > seen.Severity {
				worst[f.Rule.ID] = f.Rule
			}
		}
	}
	rules := []sarifRule{}
	for _, rule := range worst {
		rules = append(rules, newSARIFRule(rule))
	}
	slices.SortFunc(rules, func(a, b sarifRule) int { return cmp.Compare(a.ID, b.ID) })
	return rules
}

func ruleIndex(rules []sarifRule, id string) int {
	return slices.IndexFunc(rules, func(r sarifRule) bool { return r.ID == id })
}

func newSARIFRule(r check.Rule) sarifRule {
	tags := []string{"security"}
	if r.OWASP != "" {
		tags = append(tags, r.OWASP)
	}
	return sarifRule{
		ID:                   r.ID,
		ShortDescription:     sarifText{Text: r.Title},
		FullDescription:      sarifText{Text: r.Title},
		Help:                 sarifText{Text: r.Remediation + " " + r.DocURL()},
		HelpURI:              r.DocURL(),
		DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(r.Severity)},
		Properties:           sarifRuleProperty{Tags: tags, SecuritySeverity: securitySeverity(r.Severity)},
	}
}

func sarifLevel(s check.Severity) string {
	switch s {
	case check.SeverityCritical, check.SeverityHigh:
		return "error"
	case check.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func securitySeverity(s check.Severity) string {
	switch s {
	case check.SeverityCritical:
		return "9.5"
	case check.SeverityHigh:
		return "8.0"
	case check.SeverityMedium:
		return "5.5"
	default:
		return "3.0"
	}
}

func sarifInvocationFor(results []engine.Result) sarifInvocation {
	inv := sarifInvocation{ExecutionSuccessful: true}
	for _, r := range results {
		if r.Status != engine.StatusScanned {
			inv.ExecutionSuccessful = false
			inv.Notifications = append(inv.Notifications, notification("error", r.Target, r.Err))
		}
		for _, note := range r.Notes {
			inv.Notifications = append(inv.Notifications, notification("warning", r.Target, note))
		}
	}
	return inv
}

func notification(level string, t target.Target, err error) sarifNotification {
	return sarifNotification{Level: level, Message: sarifText{Text: t.String() + ": " + err.Error()}}
}

func newSARIFResult(t target.Target, f check.Finding, index int) sarifResult {
	return sarifResult{
		RuleID:    f.Rule.ID,
		RuleIndex: index,
		Level:     sarifLevel(f.Rule.Severity),
		Message:   sarifText{Text: t.String() + ": " + f.Evidence},
		Locations: []sarifLocation{{PhysicalLocation: physicalLocation(t)}},
	}
}

func physicalLocation(t target.Target) sarifPhysicalLocation {
	if t.Server == nil {
		return sarifPhysicalLocation{
			ArtifactLocation: sarifArtifact{URI: (&url.URL{Path: t.URL.Host + t.URL.Path}).String()},
			Region:           sarifRegion{StartLine: 1},
		}
	}
	return sarifPhysicalLocation{
		ArtifactLocation: sarifArtifact{URI: fileURI(t.Server.ConfigPath)},
		Region:           sarifRegion{StartLine: max(t.Server.Line, 1)},
	}
}

func fileURI(path string) string {
	slashed := filepath.ToSlash(filepath.Clean(path))
	if !filepath.IsAbs(path) {
		return (&url.URL{Path: slashed}).String()
	}
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return (&url.URL{Scheme: "file", Path: slashed}).String()
}
