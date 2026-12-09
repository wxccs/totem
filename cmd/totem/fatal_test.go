package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFatalReportIncludesDiagnostics(t *testing.T) {
	report := fatalReport(errors.New("boom"), nil)

	for _, want := range []string{
		"error: boom",
		"platform: " + runtime.GOOS + "/" + runtime.GOARCH,
		"version: " + buildVersion,
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}

func TestFatalReportIncludesStack(t *testing.T) {
	report := fatalReport(errors.New("panic: boom"), []byte("goroutine 1 [running]:"))
	if !strings.Contains(report, "goroutine 1 [running]:") {
		t.Errorf("report lacks the stack:\n%s", report)
	}
}

func TestWriteFatalReportHonorsOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "totem.log")
	t.Setenv("TOTEM_LOG", path)

	written := writeFatalReport("report text")
	if written != path {
		t.Fatalf("writeFatalReport = %q, want %q", written, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the report: %v", err)
	}
	if string(data) != "report text" {
		t.Errorf("report content = %q", data)
	}
}
