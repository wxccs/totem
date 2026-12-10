package ui

import (
	"image/png"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/internal/ui/listrow"
	"github.com/wxccs/totem/internal/vault"
)

// TestCaptureUIScreenshots renders the main UI states to PNG files for
// manual inspection. It is a development aid, skipped unless TOTEM_SHOTS
// names an output directory.
func TestCaptureUIScreenshots(t *testing.T) {
	dir := os.Getenv("TOTEM_SHOTS")
	if dir == "" {
		t.Skip("set TOTEM_SHOTS to an output directory")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	registerUIFonts(slog.New(slog.NewTextHandler(io.Discard, nil)))

	app := testViewApp(t)
	app.vault.Authenticators[0].AutoRefresh = true
	app.vault.Authenticators[0].Icon = vault.Icon{Kind: "preset", Value: "google"}
	app.vault.Authenticators[1].Icon = vault.Icon{Kind: "preset", Value: "totem"}
	app.vault.Authenticators[2].Icon = vault.Icon{Kind: "preset", Value: "steam"}
	app.vault.Authenticators[3].Icon = vault.Icon{Kind: "preset", Value: "battlenet"}
	app.vault.Authenticators[4].Icon = vault.Icon{Kind: "preset", Value: "trion"}

	capture := func(name string) {
		tester := myui.NewTester(app.view, 960, 720)
		tester.Frame()
		tester.Advance(600 * time.Millisecond)
		tester.Frame()
		tester.Advance(600 * time.Millisecond)
		tester.Frame()
		file, err := os.Create(filepath.Join(dir, name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		if err := png.Encode(file, tester.Image()); err != nil {
			t.Fatal(err)
		}
	}

	capture("01-flat")

	app.modeIndex = 1
	app.model.SetMode(listrow.ViewGrouped)
	capture("02-grouped")
	app.modeIndex = 0
	app.model.SetMode(listrow.ViewFlat)

	app.query = "steam"
	app.model.SetQuery(app.query)
	capture("03-search")
	app.query = ""
	app.model.ClearSearch()

	app.openWizard()
	capture("04-wizard")
	app.wizard.open = false

	app.openSettings()
	capture("05-settings")
	app.settingsOpen = false

	app.secretAuth = app.vault.Authenticators[0]
	app.secretOpen = true
	capture("06-secret")
	app.secretOpen = false

	app.hotkeyAuth = app.vault.Authenticators[0]
	app.hotkeyOpen = true
	capture("07-hotkey")
	app.hotkeyOpen = false

	app.dataFlow = dataFlowState{kind: dataFlowWinAuth, open: true, path: "winauth.xml"}
	capture("09-data-import")
	app.dataFlow = dataFlowState{}

	app.version = "1.0.0"
	app.commit = "abcdef1234567890"
	app.buildTime = "2026-12-09T00:00:00Z"
	app.buildEnv = "darwin/arm64"
	app.aboutOpen = true
	capture("11-about")
	app.aboutOpen = false

	// Narrow window: the hidden-code placeholder must stay on one line.
	narrowTester := myui.NewTester(app.view, minWindowWidth, defaultWindowHeight)
	narrowTester.Frame()
	file, err := os.Create(filepath.Join(dir, "10-narrow.png"))
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(file, narrowTester.Image()); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()

	// RTL rendering of the Arabic layout.
	tester := myui.NewTesterWith(app.view, 960, 720, myui.TesterOptions{})
	tester.SetDirection(myui.RightToLeft)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()
	file, err = os.Create(filepath.Join(dir, "08-rtl.png"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := png.Encode(file, tester.Image()); err != nil {
		t.Fatal(err)
	}
}
