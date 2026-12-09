// Package clipboard writes text with retries for transient clipboard
// contention.
package clipboard

import (
	"fmt"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
)

const (
	retryAttempts = 4
	retryDelay    = 250 * time.Millisecond
)

// WriteText writes text to the clipboard, retrying up to four times when the
// clipboard is briefly held by another process.
func WriteText(text string) error {
	var lastErr error
	for attempt := 0; attempt < retryAttempts; attempt++ {
		err := mygo.Clipboard.Write(transfer.TextData(text))
		if err == nil {
			return nil
		}
		lastErr = err
		if attempt < retryAttempts-1 {
			time.Sleep(retryDelay)
		}
	}
	return fmt.Errorf("clipboard: writing text after %d attempts: %w", retryAttempts, lastErr)
}
