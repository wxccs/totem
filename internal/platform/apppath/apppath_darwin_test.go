//go:build darwin

package apppath

import "testing"

func TestIsTranslocated(t *testing.T) {
	translocated := "/private/var/folders/ab/T/AppTranslocation/0123/d/Totem.app/Contents/MacOS/totem"
	if !isTranslocated(translocated) {
		t.Errorf("isTranslocated(%q) = false", translocated)
	}

	inPlace := "/Applications/Totem.app/Contents/MacOS/totem"
	if isTranslocated(inPlace) {
		t.Errorf("isTranslocated(%q) = true", inPlace)
	}
}
