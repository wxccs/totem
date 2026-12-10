package ui

import (
	"github.com/egoist/mygo"

	"github.com/wxccs/totem/internal/settings"
)

const (
	// minWindowWidth keeps the top bar and the hidden-code placeholder on
	// one line.
	minWindowWidth = 427
	// minWindowHeight keeps the list usable.
	minWindowHeight = 480
	// defaultWindowHeight is the height of a first launch.
	defaultWindowHeight = 640
	// searchBarWidth is the minimum width of the search field; it grows
	// with the window up to searchBarMaxWidth.
	searchBarWidth    = 70
	searchBarMaxWidth = 220
	// chromePaddingX is the horizontal padding of the top and bottom bars.
	chromePaddingX = 12
	// chromeViewSwitchMaxFraction caps the view switch width; longer
	// translations ellipsize instead of pushing the chrome past the
	// window edge.
	chromeViewSwitchMaxFraction = 0.40
	// chromeViewSwitchOverhead is the horizontal room the segmented control
	// spends on track and segment padding and the gap, in DIPs.
	chromeViewSwitchOverhead = 50
	// chromeDataButtonMaxFraction caps the import/export button width for
	// the same reason.
	chromeDataButtonMaxFraction = 0.46
	// chromeDataButtonChrome is the button's horizontal padding, in DIPs.
	chromeDataButtonChrome = 28
)

// initialWindowPosition returns the saved top-left corner, or nil to center
// the window. A saved (0,0) counts as unset, matching the framework's own
// centering rule.
func initialWindowPosition(state settings.Window) *mygo.Point {
	if state.X == 0 && state.Y == 0 {
		return nil
	}
	return &mygo.Point{X: state.X, Y: state.Y}
}

// initialWindowSize derives the startup geometry from the saved state.
// A first launch opens at the minimum width; a saved size is restored when
// it is at least the minimum.
func initialWindowSize(state settings.Window) (width, height int, maximized bool) {
	width, height, maximized = minWindowWidth, defaultWindowHeight, state.Maximized
	if state.W >= minWindowWidth {
		width = state.W
	}
	if state.H >= minWindowHeight {
		height = state.H
	}
	return width, height, maximized
}

// trackWindowSize keeps the in-memory geometry current while the window is
// resized; the machine's window state file is written on close and on quit.
func (a *App) trackWindowSize(window *mygo.Window) {
	window.OnResize(func() {
		if a.headless || window.IsMaximized() {
			return
		}
		width, height := window.Size()
		x, y := window.Position()
		updateWindowState(&a.windowState, x, y, width, height, false)
	})
	window.OnMove(func() {
		if a.headless || window.IsMaximized() {
			return
		}
		x, y := window.Position()
		if x != 0 || y != 0 {
			a.windowState.X, a.windowState.Y = x, y
		}
	})
}

// persistWindowSize stores the geometry in this machine's entry in
// settings.window.
func (a *App) persistWindowSize(window *mygo.Window) {
	if a.headless || window == nil {
		return
	}
	width, height := window.Size()
	x, y := window.Position()
	updateWindowState(&a.windowState, x, y, width, height, window.IsMaximized())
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
