// Package logging initializes the application logger and provides helpers
// for attaching the mandatory function locator field to log records.
package logging

import (
	"io"
	"log/slog"
)

// LevelTrace is a custom level more verbose than slog.LevelDebug. At this
// level the application also records upstream HTTP request and response
// details with sensitive headers redacted.
const LevelTrace = slog.LevelDebug - 4

// Init creates a text logger writing to w with the given minimum level.
// Trace records are rendered as level=TRACE instead of the default
// numeric offset notation.
func Init(w io.Writer, level slog.Level) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.LevelKey {
				if lv, ok := attr.Value.Any().(slog.Level); ok && lv == LevelTrace {
					attr.Value = slog.StringValue("TRACE")
				}
			}
			return attr
		},
	}
	logger := slog.New(slog.NewTextHandler(w, opts))

	const fn = "internal.logging.Init"
	WithFn(logger, fn).Debug("logger initialized", "level", level.String())
	return logger
}

// WithFn returns a logger annotated with the locator field fn. The fn value
// is the dotted path from the repository root to the package directory plus
// the function name, for example "internal.otp.GenerateCode".
func WithFn(logger *slog.Logger, fn string) *slog.Logger {
	return logger.With(slog.String("fn", fn))
}
