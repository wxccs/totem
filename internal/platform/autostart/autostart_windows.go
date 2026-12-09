//go:build windows

package autostart

import (
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/sys/windows/registry"
)

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

// setEnabled writes or removes the HKCU Run entry.
func setEnabled(enabled bool, execPath string) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("autostart: opening Run key: %w", err)
	}
	defer func() { _ = key.Close() }()

	if !enabled {
		if err := key.DeleteValue("totem"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("autostart: removing Run value: %w", err)
		}
		return nil
	}

	if err := key.SetStringValue("totem", strconv.Quote(execPath)); err != nil {
		return fmt.Errorf("autostart: writing Run value: %w", err)
	}
	return nil
}
