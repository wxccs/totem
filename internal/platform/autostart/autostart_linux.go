//go:build linux

package autostart

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// setEnabled writes or removes the XDG autostart desktop entry.
func setEnabled(enabled bool, execPath string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("autostart: locating home directory: %w", err)
	}
	path := filepath.Join(home, ".config", "autostart", "totem.desktop")

	if !enabled {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("autostart: removing %s: %w", path, err)
		}
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("autostart: creating autostart directory: %w", err)
	}
	entry := "[Desktop Entry]\n" +
		"Type=Application\n" +
		"Name=totem\n" +
		"Exec=" + quoteDesktopExec(execPath) + "\n" +
		"X-GNOME-Autostart-enabled=true\n"
	if err := os.WriteFile(path, []byte(entry), 0o644); err != nil {
		return fmt.Errorf("autostart: writing %s: %w", path, err)
	}
	return nil
}

// quoteDesktopExec escapes an executable path for the Exec key.
func quoteDesktopExec(path string) string {
	if !strings.ContainsAny(path, ` \t"'`) {
		return path
	}
	return `"` + strings.ReplaceAll(path, `"`, `\"`) + `"`
}
