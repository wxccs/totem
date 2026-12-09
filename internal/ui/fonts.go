package ui

import (
	"log/slog"
	"sync"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/assets"
)

// uiFontFamily lists the bundled fonts: JetBrains Mono draws digits and
// Latin text, and Source Han Sans SC (思源黑体) supplies the Chinese glyphs
// it lacks.
const uiFontFamily = "JetBrains Mono, Source Han Sans SC"

// codeFontFamily is the bundled monospaced font for codes and keys.
const codeFontFamily = "JetBrains Mono"

var fontsRegistered sync.Once

// registerUIFonts registers the embedded fonts with the native UI.
func registerUIFonts(logger *slog.Logger) {
	fontsRegistered.Do(func() {
		if err := myui.RegisterFont(assets.Font("JetBrainsMono-Regular.ttf"), "JetBrains Mono"); err != nil {
			logger.Warn("registering JetBrains Mono failed", "error", err)
		}
		if err := myui.RegisterFont(assets.Font("SourceHanSansSC-Regular.otf"), "Source Han Sans SC"); err != nil {
			logger.Warn("registering Source Han Sans SC failed", "error", err)
		}
	})
}

// applyUIFont points the frame's theme at the bundled font family.
func applyUIFont(c *myui.Context) {
	current := c.Theme()
	if current == nil || current.Font == uiFontFamily {
		return
	}
	updated := *current
	updated.Font = uiFontFamily
	c.SetTheme(&updated)
}
