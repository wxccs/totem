//go:build darwin

package autostart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetEnabledWritesAndRemovesLaunchAgent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	execPath := "/Applications/totem & co.app/Contents/MacOS/totem"
	if err := SetEnabled(true, execPath); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}

	path := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading plist: %v", err)
	}
	if !strings.Contains(string(data), "totem &amp; co.app") {
		t.Error("executable path was not XML-escaped")
	}
	if !strings.Contains(string(data), "<key>RunAtLoad</key>") {
		t.Error("plist lacks RunAtLoad")
	}

	if err := SetEnabled(false, execPath); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("plist was not removed")
	}
}
