package assets

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"os"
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

func TestWindowsIcon(t *testing.T) {
	data, err := os.ReadFile("icons/totem.ico")
	if err != nil {
		t.Fatalf("reading the Windows icon: %v", err)
	}
	if len(data) < 6 {
		t.Fatal("Windows icon is truncated")
	}
	if binary.LittleEndian.Uint16(data[0:2]) != 0 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		t.Error("not an ICO file")
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count != 6 {
		t.Errorf("ICO entries = %d, want 6", count)
	}
	for i := 0; i < count; i++ {
		entry := data[6+16*i : 22+16*i]
		size := int(binary.LittleEndian.Uint32(entry[8:12]))
		offset := int(binary.LittleEndian.Uint32(entry[12:16]))
		if offset+size > len(data) {
			t.Errorf("entry %d points outside the file", i)
			continue
		}
		if !bytes.HasPrefix(data[offset:offset+size], []byte("\x89PNG\r\n\x1a\n")) {
			t.Errorf("entry %d is not a PNG image", i)
		}
	}
}

func TestHiResLogo(t *testing.T) {
	data, err := os.ReadFile("icons/totem-logo-1024.png")
	if err != nil {
		t.Fatalf("reading the hi-res logo: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decoding the hi-res logo: %v", err)
	}
	if img.Bounds().Dx() != 1024 || img.Bounds().Dy() != 1024 {
		t.Errorf("hi-res logo size = %v", img.Bounds())
	}
}

func TestAppIconIsDecodable(t *testing.T) {
	data := AppIcon()
	if len(data) == 0 {
		t.Fatal("app icon is missing")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("app icon is not a PNG: %v", err)
	}
	if img.Bounds().Dx() < 64 || img.Bounds().Dy() < 64 {
		t.Errorf("app icon is too small for a title bar: %v", img.Bounds())
	}
}
