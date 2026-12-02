package check_test

import (
	"net/http"
	"testing"

	"github.com/labibkamran/mcpwarden/internal/check"
	"github.com/labibkamran/mcpwarden/internal/probe"
	"github.com/labibkamran/mcpwarden/internal/target"
)

func TestMW002(t *testing.T) {
	tests := []struct {
		name string
		ev   probe.Evidence
		want string
	}{
		{name: "foreign origin accepted", ev: probe.Evidence{ForeignOrigin: exchange(http.StatusOK)}, want: "Origin: https://evil.example returned 200 instead of 403"},
		{name: "foreign origin rejected", ev: probe.Evidence{ForeignOrigin: exchange(http.StatusForbidden)}},
		{name: "auth check answered first", ev: probe.Evidence{ForeignOrigin: exchange(http.StatusUnauthorized)}},
		{name: "probe failed", ev: probe.Evidence{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertSummary(t, catalogCheck(t, "MW002").Evaluate(&tt.ev), tt.want)
		})
	}
}

func TestMW002Severity(t *testing.T) {
	tests := []struct {
		name          string
		url           string
		noTokenStatus int
		want          check.Severity
	}{
		{name: "remote server that needs a token", url: "https://mcp.example/mcp", noTokenStatus: http.StatusUnauthorized, want: check.SeverityMedium},
		{name: "remote server that answers 403 without a token", url: "https://mcp.example/mcp", noTokenStatus: http.StatusForbidden, want: check.SeverityMedium},
		{name: "remote server open without a token", url: "https://mcp.example/mcp", noTokenStatus: http.StatusOK, want: check.SeverityHigh},
		{name: "local server that needs a token", url: "http://127.0.0.1:8080/mcp", noTokenStatus: http.StatusUnauthorized, want: check.SeverityHigh},
		{name: "localhost server that needs a token", url: "http://localhost:8080/mcp", noTokenStatus: http.StatusUnauthorized, want: check.SeverityHigh},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tgt, err := target.ParseURL(tt.url)
			if err != nil {
				t.Fatalf("ParseURL: %v", err)
			}
			ev := probe.Evidence{Target: tgt, ToolsList: exchange(tt.noTokenStatus), ForeignOrigin: exchange(http.StatusOK)}

			findings, _ := check.Run([]check.Check{catalogCheck(t, "MW002")}, &ev)

			if len(findings) != 1 || findings[0].Rule.Severity != tt.want {
				t.Errorf("findings = %v, want one at %v", findings, tt.want)
			}
		})
	}
}
