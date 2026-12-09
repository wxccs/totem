//go:build windows

package main

import (
	"golang.org/x/sys/windows"
)

// notifyFatal shows the startup failure in a message box, because the
// release binary uses the GUI subsystem and has no console.
func notifyFatal(message, logPath string) {
	text := message
	if logPath != "" {
		text += "\n\nA log was written to:\n" + logPath
	}
	textPtr, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	caption, err := windows.UTF16PtrFromString("Totem failed to start")
	if err != nil {
		return
	}
	_, _ = windows.MessageBox(0, textPtr, caption, windows.MB_ICONERROR)
}
