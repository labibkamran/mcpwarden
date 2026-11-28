package report_test

import (
	"bytes"
	"testing"

	"github.com/labibkamran/mcpwarden/internal/report"
)

func TestJSON(t *testing.T) {
	var out bytes.Buffer

	err := report.JSON(&out, sampleResults(t), "1.2.3")

	if err != nil {
		t.Fatalf("JSON error: %v", err)
	}
	assertGolden(t, "report.json", out.Bytes())
}

func TestJSONReportsTheWriteError(t *testing.T) {
	err := report.JSON(&failingWriter{}, sampleResults(t), "1.2.3")

	if err == nil || err.Error() != "disk full" {
		t.Errorf("error = %v, want disk full", err)
	}
}
