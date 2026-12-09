package assets

import (
	"bytes"
	"image/png"
	"testing"
)

func TestPresetIconsAreDecodable(t *testing.T) {
	for _, name := range PresetNames() {
		data, ok := PresetIcon(name)
		if !ok || len(data) == 0 {
			t.Errorf("preset %q missing", name)
			continue
		}
		if _, err := png.Decode(bytes.NewReader(data)); err != nil {
			t.Errorf("preset %q is not a PNG: %v", name, err)
		}
	}
	if _, ok := PresetIcon("does-not-exist"); ok {
		t.Error("unknown preset unexpectedly found")
	}
}

func TestFontsAreEmbedded(t *testing.T) {
	if data := Font("JetBrainsMono-Regular.ttf"); len(data) < 1000 {
		t.Error("JetBrains Mono is missing or truncated")
	}
	if data := Font("SourceHanSansSC-Regular.otf"); len(data) < 1<<20 {
		t.Error("Source Han Sans SC is missing or truncated")
	}
	if data := Font("missing.ttf"); data != nil {
		t.Error("unknown font unexpectedly returned data")
	}
}
