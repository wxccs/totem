package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/wxccs/totem/internal/settings"
)

// fatalReport renders a startup failure with the build and platform
// details needed to diagnose a GUI launch that has no console.
func fatalReport(err error, stack []byte) string {
	var report strings.Builder
	fmt.Fprintf(&report, "time: %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&report, "version: %s\n", buildVersion)
	fmt.Fprintf(&report, "commit: %s\n", buildCommit)
	fmt.Fprintf(&report, "go: %s\n", runtime.Version())
	fmt.Fprintf(&report, "platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&report, "error: %v\n", err)
	if len(stack) > 0 {
		report.WriteString("\nstack:\n")
		report.Write(stack)
	}
	return report.String()
}

// fatalReportCandidates lists where a fatal report may be written, in
// preference order.
func fatalReportCandidates() []string {
	candidates := make([]string, 0, 4)
	if override := os.Getenv("TOTEM_LOG"); override != "" {
		candidates = append(candidates, override)
	}
	if settingsPath, _, err := settings.ResolvePaths(""); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(settingsPath), "totem-fatal.log"))
	}
	if executable, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(executable), "totem-fatal.log"))
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), "totem-fatal.log"))
	return candidates
}

// writeFatalReport writes the report to the first writable candidate and
// returns its path, or an empty string when none could be written.
func writeFatalReport(report string) string {
	for _, path := range fatalReportCandidates() {
		if err := os.WriteFile(path, []byte(report), 0o600); err == nil {
			return path
		}
	}
	return ""
}

// reportFatal records a startup failure and surfaces it where no console
// exists.
func reportFatal(err error, stack []byte) {
	report := fatalReport(err, stack)
	path := writeFatalReport(report)
	notifyFatal(report, path)
}
