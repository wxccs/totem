// Package logging initializes the application logger and provides helpers
// for attaching the mandatory function locator field to log records.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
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

// maxLogFileSize caps the persistent log before it rotates to ".old".
const maxLogFileSize = 1 << 20

// InitFile creates a logger writing to w and to path, rotating the file to
// path+".old" when it grows past maxLogFileSize. The file is opened with
// 0600 permissions.
func InitFile(w io.Writer, level slog.Level, path string) (*slog.Logger, error) {
	if err := rotateLogFile(path); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("logging: opening %s: %w", path, err)
	}
	return Init(tolerantWriter{w, file}, level), nil
}

// tolerantWriter writes to every target even when one of them fails. The
// Windows GUI subsystem build has no console, so stderr writes fail; the
// log file must still receive the record.
type tolerantWriter []io.Writer

func (w tolerantWriter) Write(p []byte) (int, error) {
	var firstErr error
	written := false
	for _, target := range w {
		n, err := target.Write(p)
		if err == nil && n > 0 {
			written = true
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if written {
		return len(p), nil
	}
	return 0, firstErr
}

// rotateLogFile renames an overgrown log to path+".old".
func rotateLogFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("logging: stating %s: %w", path, err)
	}
	if info.Size() < maxLogFileSize {
		return nil
	}
	_ = os.Remove(path + ".old")
	if err := os.Rename(path, path+".old"); err != nil {
		return fmt.Errorf("logging: rotating %s: %w", path, err)
	}
	return nil
}

// WithFn returns a logger annotated with the locator field fn. The fn value
// is the dotted path from the repository root to the package directory plus
// the function name, for example "internal.otp.GenerateCode".
func WithFn(logger *slog.Logger, fn string) *slog.Logger {
	return logger.With(slog.String("fn", fn))
}
