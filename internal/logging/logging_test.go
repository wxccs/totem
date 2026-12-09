package logging

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWithFnAttachesLocator(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	WithFn(logger, "internal.logging.TestWithFnAttachesLocator").Info("hello")

	if got := buf.String(); !strings.Contains(got, "fn=internal.logging.TestWithFnAttachesLocator") {
		t.Errorf("log output %q does not carry the fn locator", got)
	}
}

func TestInitHonorsTraceLevel(t *testing.T) {
	var buf bytes.Buffer
	logger := Init(&buf, LevelTrace)

	WithFn(logger, "internal.logging.TestInitHonorsTraceLevel").Log(
		context.Background(), LevelTrace, "trace message",
	)

	got := buf.String()
	if !strings.Contains(got, "level=TRACE") {
		t.Errorf("log output %q does not render the trace level", got)
	}
	if !strings.Contains(got, "trace message") {
		t.Errorf("log output %q does not contain the message", got)
	}
}

func TestInitFiltersBelowLevel(t *testing.T) {
	var buf bytes.Buffer
	logger := Init(&buf, slog.LevelInfo)

	logger.Debug("debug message")

	if strings.Contains(buf.String(), "debug message") {
		t.Errorf("debug log leaked at info level: %q", buf.String())
	}
}

func TestInitFileWritesToBothTargets(t *testing.T) {
	var buf bytes.Buffer
	path := filepath.Join(t.TempDir(), "totem.log")

	logger, err := InitFile(&buf, slog.LevelInfo, path)
	if err != nil {
		t.Fatalf("InitFile: %v", err)
	}
	logger.Info("file marker")

	if got := buf.String(); !strings.Contains(got, "file marker") {
		t.Errorf("buffer output %q lacks the message", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading log file: %v", err)
	}
	if !strings.Contains(string(data), "file marker") {
		t.Errorf("log file %q lacks the message", data)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("console unavailable")
}

func TestInitFileSurvivesFailingWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "totem.log")

	logger, err := InitFile(failingWriter{}, slog.LevelInfo, path)
	if err != nil {
		t.Fatalf("InitFile: %v", err)
	}
	logger.Info("survives")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading log file: %v", err)
	}
	if !strings.Contains(string(data), "survives") {
		t.Errorf("a failing console writer suppressed the log file: %q", data)
	}
}

func TestInitFileRotatesLargeLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "totem.log")
	old := bytes.Repeat([]byte("x"), maxLogFileSize)
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}

	logger, err := InitFile(io.Discard, slog.LevelInfo, path)
	if err != nil {
		t.Fatalf("InitFile: %v", err)
	}
	logger.Info("after rotation")

	if _, err := os.Stat(path + ".old"); err != nil {
		t.Fatalf("rotated log missing: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) >= len(old) || !strings.Contains(string(data), "after rotation") {
		t.Errorf("new log was not rotated: %d bytes", len(data))
	}
}
