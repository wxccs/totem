package ui

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	"image/color"
	"image/png"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/assets"
	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/vault"
)

func TestPresetImageResolution(t *testing.T) {
	for _, name := range assets.PresetNames() {
		if presetImage(name) == nil {
			t.Errorf("preset %q did not decode", name)
		}
	}
	if presetImage("GoogleAuthenticatorIcon") == nil {
		t.Error("WinAuth skin name did not map to the google preset")
	}
	if presetImage("default") != nil {
		t.Error("default icon unexpectedly decoded")
	}
	if presetImage("unknown-brand") != nil {
		t.Error("unknown preset unexpectedly decoded")
	}
}

func TestEmbeddedImage(t *testing.T) {
	pngData, ok := assets.PresetIcon("steam")
	if !ok {
		t.Fatal("steam preset missing")
	}
	encoded := base64.StdEncoding.EncodeToString(pngData)
	if embeddedImage(encoded) == nil {
		t.Error("embedded icon did not decode")
	}
	if embeddedImage("not-base64!!!") != nil {
		t.Error("invalid embedded icon unexpectedly decoded")
	}
}

func TestReadIconBase64(t *testing.T) {
	dir := t.TempDir()

	small := image.NewRGBA(image.Rect(0, 0, 8, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			small.Set(x, y, color.RGBA{R: 10, G: 120, B: 200, A: 255})
		}
	}
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, small); err != nil {
		t.Fatal(err)
	}
	smallPath := filepath.Join(dir, "small.png")
	if err := os.WriteFile(smallPath, buffer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	encoded, err := readIconBase64(smallPath)
	if err != nil || encoded == "" {
		t.Fatalf("readIconBase64(small) = %q/%v", encoded, err)
	}

	invalidPath := filepath.Join(dir, "invalid.png")
	if err := os.WriteFile(invalidPath, []byte("not an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readIconBase64(invalidPath); !errors.Is(err, ErrIconFile) {
		t.Errorf("invalid image error = %v, want ErrIconFile", err)
	}

	large := image.NewNRGBA(image.Rect(0, 0, 900, 900))
	rng := rand.New(rand.NewSource(7))
	for y := 0; y < 900; y++ {
		for x := 0; x < 900; x++ {
			large.Set(x, y, color.NRGBA{
				R: uint8(rng.Intn(256)), G: uint8(rng.Intn(256)),
				B: uint8(rng.Intn(256)), A: 255,
			})
		}
	}
	var largeBuffer bytes.Buffer
	if err := png.Encode(&largeBuffer, large); err != nil {
		t.Fatal(err)
	}
	if largeBuffer.Len() <= maxIconFileBytes {
		t.Fatalf("large fixture is only %d bytes", largeBuffer.Len())
	}
	largePath := filepath.Join(dir, "large.png")
	if err := os.WriteFile(largePath, largeBuffer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readIconBase64(largePath); !errors.Is(err, ErrIconFile) {
		t.Errorf("oversized image error = %v, want ErrIconFile", err)
	}
}

func TestEditDialogStoresIconAndText(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	auth := app.vault.Authenticators[0]
	pngData, _ := assets.PresetIcon("github")
	encoded := base64.StdEncoding.EncodeToString(pngData)

	app.openEditDialog(auth)
	app.editName = "Renamed Account"
	app.editIssuer = "Example"
	app.editIcon = "custom"
	app.editCustom = encoded

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	if err := tester.Click("OK"); err != nil {
		t.Fatalf("Click(OK): %v", err)
	}
	if auth.Name != "Renamed Account" || auth.Issuer != "Example" {
		t.Errorf("text = %q/%q", auth.Name, auth.Issuer)
	}
	if auth.Icon.Kind != "embedded" || auth.Icon.Value != encoded {
		t.Errorf("icon = %+v", auth.Icon)
	}

	loaded, err := vault.LoadFile(app.vaultPath, "fake-vault-password")
	if err != nil {
		t.Fatalf("reloading vault: %v", err)
	}
	found := false
	for _, entry := range loaded.Authenticators {
		if entry.ID == auth.ID {
			found = true
			if entry.Name != "Renamed Account" || entry.Icon.Kind != "embedded" {
				t.Errorf("persisted entry = %q/%+v", entry.Name, entry.Icon)
			}
		}
	}
	if !found {
		t.Fatal("authenticator missing after reload")
	}
}

func TestEditDialogRejectsEmptyCustomImage(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	auth := app.vault.Authenticators[0]
	app.openEditDialog(auth)
	app.editIcon = "custom"
	app.editCustom = ""

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	if err := tester.Click("OK"); err != nil {
		t.Fatalf("Click(OK): %v", err)
	}
	if !app.editOpen {
		t.Error("dialog closed without a custom image")
	}
	if app.editError == "" {
		t.Error("missing error for an empty custom image")
	}
	if auth.Icon.Kind == "embedded" {
		t.Error("embedded icon applied without an image")
	}
}
