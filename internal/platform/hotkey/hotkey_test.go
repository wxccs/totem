package hotkey

import (
	"testing"

	"github.com/wxccs/totem/internal/vault"
)

func TestAcceleratorFromWinAuthHotkey(t *testing.T) {
	h := &vault.Hotkey{Key: "0x4B", Mods: []string{"6"}, Action: "copy"}
	got, ok := Accelerator(h)
	if !ok || got != "Ctrl+Shift+K" {
		t.Fatalf("Accelerator = %q/%v, want Ctrl+Shift+K", got, ok)
	}
}

func TestAcceleratorFromHotkeyInput(t *testing.T) {
	tests := map[string]string{
		"mod+shift+k":  "CmdOrCtrl+Shift+K",
		"ctrl+alt+f12": "Ctrl+Alt+F12",
		"super+space":  "Super+Space",
	}
	for input, want := range tests {
		got, ok := Accelerator(&vault.Hotkey{Key: input, Action: "copy"})
		if !ok || got != want {
			t.Errorf("Accelerator(%q) = %q/%v, want %q", input, got, ok, want)
		}
	}
}

func TestAcceleratorRejectsEmpty(t *testing.T) {
	if _, ok := Accelerator(nil); ok {
		t.Error("nil hotkey produced an accelerator")
	}
	if _, ok := Accelerator(&vault.Hotkey{}); ok {
		t.Error("empty hotkey produced an accelerator")
	}
}
