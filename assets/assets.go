// Package assets embeds the application's image and font resources.
package assets

import "embed"

// FS holds the embedded icons, preset logos and bundled fonts.
//
//go:embed icons/*.png icons/presets/*.png fonts/*.ttf fonts/*.otf
var FS embed.FS

// TrayIcon returns the tray icon PNG bytes.
func TrayIcon() []byte {
	data, err := FS.ReadFile("icons/tray.png")
	if err != nil {
		return nil
	}
	return data
}

// AppIcon returns the application logo PNG bytes used as the window and
// taskbar icon. A plain go build embeds no Windows icon resource, so the
// window sets this icon explicitly at startup.
func AppIcon() []byte {
	data, err := FS.ReadFile("icons/totem-logo.png")
	if err != nil {
		return nil
	}
	return data
}

// Font returns the bytes of a bundled font file, such as
// "JetBrainsMono-Regular.ttf" or "SourceHanSansSC-Regular.otf".
func Font(name string) []byte {
	data, err := FS.ReadFile("fonts/" + name)
	if err != nil {
		return nil
	}
	return data
}

// PresetIcon returns the PNG bytes of a preset brand logo.
func PresetIcon(name string) ([]byte, bool) {
	data, err := FS.ReadFile("icons/presets/" + name + ".png")
	if err != nil {
		return nil, false
	}
	return data, true
}

// PresetNames lists the preset brand logo names.
func PresetNames() []string {
	return []string{
		"totem", "google", "microsoft", "guildwars", "okta",
		"steam", "battlenet", "trion", "dropbox", "github",
	}
}
