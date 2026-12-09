package ui

import (
	"github.com/egoist/mygo"

	"github.com/wxccs/totem/internal/settings"
)

const (
	// minWindowWidth keeps the top bar and the hidden-code placeholder on
	// one line.
	minWindowWidth = 720
	// minWindowHeight keeps the list usable.
	minWindowHeight = 480
	// defaultWindowHeight is the height of a first launch.
	defaultWindowHeight = 640
	// searchBarWidth keeps the fixed-width search field from pushing the
	// About and Settings actions past the right edge at minWindowWidth.
	searchBarWidth = 260
)

// initialWindowPosition returns the saved top-left corner, or nil to center
// the window. A saved (0,0) counts as unset, matching the framework's own
// centering rule.
func initialWindowPosition(s settings.Settings) *mygo.Point {
	if s.Window.X == 0 && s.Window.Y == 0 {
		return nil
	}
	return &mygo.Point{X: s.Window.X, Y: s.Window.Y}
}

// initialWindowSize derives the startup geometry from the saved settings.
// A first launch opens at the minimum width; a saved size is restored when
// it is at least the minimum.
func initialWindowSize(s settings.Settings) (width, height int, maximized bool) {
	width, height, maximized = minWindowWidth, defaultWindowHeight, s.Window.Maximized
	if s.Window.W >= minWindowWidth {
		width = s.Window.W
	}
	if s.Window.H >= minWindowHeight {
		height = s.Window.H
	}
	return width, height, maximized
}

// trackWindowSize keeps the in-memory geometry current while the window is
// resized; the settings file is written on close and on quit.
func (a *App) trackWindowSize(window *mygo.Window) {
	window.OnResize(func() {
		if a.headless || window.IsMaximized() {
			return
		}
		width, height := window.Size()
		x, y := window.Position()
		updateWindowState(&a.settings.Window, x, y, width, height, false)
	})
	window.OnMove(func() {
		if a.headless || window.IsMaximized() {
			return
		}
		x, y := window.Position()
		if x != 0 || y != 0 {
			a.settings.Window.X, a.settings.Window.Y = x, y
		}
	})
}

// persistWindowSize stores the window geometry in the settings file.
func (a *App) persistWindowSize(window *mygo.Window) {
	if a.headless || window == nil {
		return
	}
	width, height := window.Size()
	x, y := window.Position()
	updateWindowState(&a.settings.Window, x, y, width, height, window.IsMaximized())
	a.saveSettings()
}

// updateWindowState records the geometry, keeping the last normal size
// while maximized.
func updateWindowState(w *settings.Window, x, y, width, height int, maximized bool) {
	w.Maximized = maximized
	if maximized {
		return
	}
	if width >= minWindowWidth && height >= minWindowHeight {
		w.W, w.H = width, height
	}
	if x != 0 || y != 0 {
		w.X, w.Y = x, y
	}
}
