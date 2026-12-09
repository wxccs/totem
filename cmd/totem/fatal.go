package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/platform/apppath"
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

// startupLogger opens the first writable persistent log, falling back to
// stderr-only logging when no location can be written.
func startupLogger() *slog.Logger {
	for _, path := range logPathCandidates("totem.log") {
		if logger, err := logging.InitFile(os.Stderr, slog.LevelInfo, path); err == nil {
			return logger
		}
	}
	return logging.Init(os.Stderr, slog.LevelInfo)
}

// logPathCandidates lists persistent log locations in preference order.
func logPathCandidates(name string) []string {
	candidates := make([]string, 0, 5)
	if override := os.Getenv("TOTEM_LOG"); override != "" {
		candidates = append(candidates, override)
	}
	if settingsPath, _, err := settings.ResolvePaths(""); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(settingsPath), name))
	}
	if executable, err := os.Executable(); err == nil {
		executable = apppath.OriginalExecutable(executable)
		candidates = append(candidates, filepath.Join(filepath.Dir(executable), name))
	}
	if dir, err := settings.DefaultDir(); err == nil {
		candidates = append(candidates, filepath.Join(dir, name))
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), name))
	return candidates
}

// fatalReportCandidates lists where a fatal report may be written, in
// preference order.
func fatalReportCandidates() []string {
	return logPathCandidates("totem-fatal.log")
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
