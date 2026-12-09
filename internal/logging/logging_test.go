package logging

import (
	"bytes"
	"context"
	"log/slog"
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
