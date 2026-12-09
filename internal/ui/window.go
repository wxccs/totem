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
)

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
		updateWindowState(&a.settings.Window, width, height, false)
	})
}

// persistWindowSize stores the window geometry in the settings file.
func (a *App) persistWindowSize(window *mygo.Window) {
	if a.headless || window == nil {
		return
	}
	width, height := window.Size()
	updateWindowState(&a.settings.Window, width, height, window.IsMaximized())
	a.saveSettings()
}

// updateWindowState records the geometry, keeping the last normal size
// while maximized.
func updateWindowState(w *settings.Window, width, height int, maximized bool) {
	w.Maximized = maximized
	if !maximized && width >= minWindowWidth && height >= minWindowHeight {
		w.W, w.H = width, height
	}
}
