// Package assets embeds the application's image resources.
package assets

import "embed"

// FS holds the embedded icons and images.
//
//go:embed icons/*.png
var FS embed.FS

// TrayIcon returns the tray icon PNG bytes.
func TrayIcon() []byte {
	data, err := FS.ReadFile("icons/tray.png")
	if err != nil {
		return nil
	}
	return data
}
