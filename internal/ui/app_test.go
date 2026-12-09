package ui

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/ui/listrow"
	"github.com/wxccs/totem/internal/vault"
)

func testViewApp(t *testing.T) *App {
	t.Helper()
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	created := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	items := []*vault.Authenticator{
		{ID: "t1", Name: "TOTP Account", Issuer: "Google", Type: secret.TypeTOTP, Secret: []byte("12345678901234567890"), Digits: 6, Period: 30, Algorithm: "SHA1", CreatedAt: created},
		{ID: "h1", Name: "HOTP Account", Type: secret.TypeHOTP, Secret: []byte("12345678901234567890"), Digits: 6, Period: 30, Algorithm: "SHA1", Counter: 3},
		{ID: "s1", Name: "Steam Account", Issuer: "Steam", Type: secret.TypeSteam, Secret: []byte("12345678901234567890"), Digits: 5, Period: 30, Algorithm: "SHA1"},
		{ID: "b1", Name: "Battle.net Account", Issuer: "Battle.net", Type: secret.TypeBattleNet, Secret: []byte("12345678901234567890"), Digits: 8, Period: 30, Algorithm: "SHA1"},
		{ID: "r1", Name: "Trion Account", Issuer: "Trion", Type: secret.TypeTrion, Secret: []byte("FAKE-TRION-SECRET"), Digits: 6, Period: 30, Algorithm: "SHA1"},
	}

	dir := t.TempDir()
	app := &App{
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		settingsPath:   filepath.Join(dir, "settings.json"),
		vaultPath:      filepath.Join(dir, "vault.bin"),
		settings:       settings.Default(),
		vault:          &vault.Vault{Version: 1, UpdatedAt: created, NextOrder: len(items), Authenticators: items},
		vaultPassword:  "fake-vault-password",
		phase:          phaseReady,
		lastAutoCode:   map[string]string{},
		lockedPayloads: map[string]*vault.LockedPayload{},
		headless:       true,
	}
	app.model = listrow.New(items, listrow.ViewFlat, nil)
	return app
}

func TestViewRendersAuthenticatorRows(t *testing.T) {
	app := testViewApp(t)
	tester := myui.NewTester(app.view, 960, 720)

	for _, name := range []string{
		"TOTP Account", "HOTP Account", "Steam Account", "Battle.net Account", "Trion Account",
	} {
		if !tester.HasText(name) {
			t.Errorf("row %q not rendered; texts: %v", name, tester.Texts())
		}
	}
	if !tester.HasText("- - - - - -") {
		t.Errorf("hidden code placeholder not rendered; texts: %v", tester.Texts())
	}
	if img := tester.Image(); img == nil || img.Bounds().Dx() != 960 {
		t.Fatal("frame did not render to an image")
	}
}

func TestViewSearchFiltersRows(t *testing.T) {
	app := testViewApp(t)
	tester := myui.NewTester(app.view, 960, 720)

	app.query = "Steam"
	app.model.SetQuery(app.query)
	tester.Frame()

	if !tester.HasText("Steam") {
		t.Error("matching row missing after search")
	}
	if tester.HasText("TOTP Account") {
		t.Error("non-matching row still visible after search")
	}
}

func TestViewGroupedModeShowsTypeSections(t *testing.T) {
	app := testViewApp(t)
	app.modeIndex = 1
	app.model.SetMode(listrow.ViewGrouped)
	tester := myui.NewTester(app.view, 960, 720)

	for _, title := range []string{
		"TOTP (1)", "HOTP (1)", "Steam (1)", "Battle.net (1)", "Trion (1)",
	} {
		if !tester.HasText(title) {
			t.Errorf("group title %q missing; texts: %v", title, tester.Texts())
		}
	}
}

func TestViewShowsCodeWhenVisible(t *testing.T) {
	app := testViewApp(t)
	app.vault.Authenticators[0].AutoRefresh = true
	tester := myui.NewTester(app.view, 960, 720)

	if tester.HasText("- - - - - -") && tester.HasText("TOTP Account") {
		// The TOTP row should show a live code; other rows stay hidden.
		for _, text := range tester.Texts() {
			if len(text) == 7 && text[3] == ' ' {
				return
			}
		}
		t.Fatalf("TOTP code not rendered; texts: %v", tester.Texts())
	}
}

func TestSettingsApplyKeepsDialogOpenAndOKCloses(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.openSettings()

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	app.settingsDraft.Language = "de"
	tester.Frame()
	if err := tester.Click("Apply"); err != nil {
		t.Fatalf("Click(Apply): %v", err)
	}
	if !app.settingsOpen {
		t.Error("Apply closed the dialog")
	}
	if app.settings.Language != "de" {
		t.Errorf("settings.Language = %q after Apply, want de", app.settings.Language)
	}

	// The catalog switched with the applied settings; German keeps "OK"
	// as the confirm label.
	tester.Frame()
	if err := tester.Click("OK"); err != nil {
		t.Fatalf("Click(OK): %v", err)
	}
	if app.settingsOpen {
		t.Error("OK did not close the dialog")
	}
	if app.settings.Language != "de" {
		t.Errorf("settings.Language = %q after OK, want de", app.settings.Language)
	}
}

func TestSettingsCancelDiscardsDraft(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.openSettings()

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	app.settingsDraft.Language = "de"
	tester.Frame()
	if err := tester.Click("Cancel"); err != nil {
		t.Fatalf("Click(Cancel): %v", err)
	}
	if app.settingsOpen {
		t.Error("Cancel did not close the dialog")
	}
	if app.settings.Language != "en" {
		t.Errorf("settings.Language = %q after Cancel, want en", app.settings.Language)
	}
}

func TestSettingsProxyControlsAndValidation(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.openSettings()

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	if !tester.HasText("Proxy for upstream requests") {
		t.Errorf("proxy setting missing; texts: %v", tester.Texts())
	}

	app.settingsDraft.Proxy = settings.ProxySettings{Mode: "manual", URL: "not a proxy"}
	tester.Frame()
	if err := tester.Click("Apply"); err != nil {
		t.Fatalf("Click(Apply): %v", err)
	}
	if app.errorBanner == "" {
		t.Error("invalid proxy URL was accepted without a banner")
	}
	if app.settings.Proxy.Mode != "system" {
		t.Errorf("invalid proxy was applied: %+v", app.settings.Proxy)
	}
	if !app.settingsOpen {
		t.Error("settings dialog closed despite the invalid proxy")
	}

	app.settingsDraft.Proxy = settings.ProxySettings{Mode: "manual", URL: "http://127.0.0.1:8080"}
	tester.Frame()
	if err := tester.Click("Apply"); err != nil {
		t.Fatalf("Click(Apply): %v", err)
	}
	if app.settings.Proxy.URL != "http://127.0.0.1:8080" {
		t.Errorf("valid proxy not applied: %+v", app.settings.Proxy)
	}
}
