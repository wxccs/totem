package ui

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/ui/listrow"
	"github.com/wxccs/totem/internal/vault"
	"github.com/wxccs/totem/internal/winauthimport"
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

func TestWinAuthImportThroughUI(t *testing.T) {
	app := testViewApp(t)
	app.dataFlow = dataFlowState{kind: dataFlowWinAuth, open: true,
		path: "../../testdata/winauth_password.xml"}

	result, err := winauthimport.ImportFile(app.dataFlow.path, winauthimport.Options{
		Password: "totem-fixture-password-do-not-use",
	})
	app.finishWinAuthImport(result, err)

	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if !strings.Contains(app.updateBanner, "Imported 7") {
		t.Errorf("banner = %q", app.updateBanner)
	}
	if got := len(app.vault.Authenticators); got != 12 {
		t.Errorf("vault entries = %d, want 12 (5 fixtures + 7 imported)", got)
	}
	if app.dataFlow.open {
		t.Error("data dialog stayed open after a successful import")
	}

	loaded, loadErr := vault.LoadFile(app.vaultPath, "fake-vault-password")
	if loadErr != nil {
		t.Fatalf("reloading vault: %v", loadErr)
	}
	if len(loaded.Authenticators) != 12 {
		t.Errorf("persisted entries = %d, want 12", len(loaded.Authenticators))
	}
}

func TestWinAuthImportWrongPasswordKeepsDialogOpen(t *testing.T) {
	app := testViewApp(t)
	app.dataFlow = dataFlowState{kind: dataFlowWinAuth, open: true, busy: true}

	result, err := winauthimport.ImportFile("../../testdata/winauth_password.xml",
		winauthimport.Options{Password: "wrong"})
	app.finishWinAuthImport(result, err)

	if !app.dataFlow.open {
		t.Error("data dialog closed on a wrong password")
	}
	if app.dataFlow.errorMsg == "" {
		t.Error("wrong password produced no error message")
	}
	if app.dataFlow.busy {
		t.Error("busy flag was not cleared")
	}
}

func TestBackupExportAndImportThroughUI(t *testing.T) {
	source := testViewApp(t)
	if err := source.saveVaultForTest(); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "backup.zip")
	if err := exportBackupFile(source.vaultPath, source.settingsPath, zipPath, "backup-pass-123"); err != nil {
		t.Fatalf("exportBackupFile: %v", err)
	}

	archive, err := readBackupFile(zipPath, "backup-pass-123")
	if err != nil {
		t.Fatalf("readBackupFile: %v", err)
	}

	target := testViewApp(t)
	if err := target.saveVaultForTest(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(target.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.applyBackupArchive(archive); err != nil {
		t.Fatalf("applyBackupArchive: %v", err)
	}

	if target.phase != phaseLocked || !target.startupOpen {
		t.Errorf("app did not lock after import: phase=%d open=%v", target.phase, target.startupOpen)
	}
	if target.vault != nil || target.model != nil {
		t.Error("in-memory vault survived the import lock")
	}
	written, err := os.ReadFile(target.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(written) == string(before) {
		t.Error("vault file was not replaced")
	}
	if loaded, err := vault.LoadFile(target.vaultPath, "fake-vault-password"); err != nil {
		t.Errorf("imported vault cannot be unlocked: %v", err)
	} else if len(loaded.Authenticators) != len(source.vault.Authenticators) {
		t.Errorf("imported entries = %d", len(loaded.Authenticators))
	}

	matches, _ := filepath.Glob(target.vaultPath + ".pre-import-*")
	if len(matches) != 1 {
		t.Errorf("pre-import safety copies = %v", matches)
	}
}

func TestDataFlowExportValidation(t *testing.T) {
	app := testViewApp(t)
	app.dataFlow = dataFlowState{kind: dataFlowExport, open: true,
		password: "short", confirm: "short", path: "/tmp/unused.zip"}
	app.submitDataFlow()
	if app.dataFlow.errorMsg == "" || app.dataFlow.busy {
		t.Errorf("short password accepted: %+v", app.dataFlow)
	}

	app.dataFlow.password = "long-enough-password"
	app.dataFlow.confirm = "different-password"
	app.dataFlow.errorMsg = ""
	app.submitDataFlow()
	if app.dataFlow.errorMsg == "" || app.dataFlow.busy {
		t.Errorf("mismatched confirmation accepted: %+v", app.dataFlow)
	}
}

func TestWizardRejectsDuplicateSecret(t *testing.T) {
	app := testViewApp(t)
	app.openWizard()
	app.wizard.templateKey = "generic-totp"
	app.wizardNext(&app.wizard)

	app.wizard.secretText = otp.EncodeBase32([]byte("12345678901234567890"))
	app.wizardNext(&app.wizard)
	if app.wizard.step != 1 {
		t.Fatalf("wizard advanced to step %d on a duplicate secret", app.wizard.step)
	}
	if !strings.Contains(app.wizard.errorMsg, "same secret") {
		t.Errorf("error = %q", app.wizard.errorMsg)
	}
}

func TestWizardKeepsMetadataFromURI(t *testing.T) {
	app := testViewApp(t)
	app.openWizard()
	app.wizard.templateKey = "generic-totp"
	app.wizard.uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&color=blue"
	app.wizard.step = 1

	app.wizardNext(&app.wizard)
	if app.wizard.step != 2 {
		t.Fatalf("wizard stopped at step %d: %q", app.wizard.step, app.wizard.errorMsg)
	}
	if app.wizard.metadata["color"] != "blue" {
		t.Errorf("metadata = %+v", app.wizard.metadata)
	}
}

func TestWizardFinishStoresMetadata(t *testing.T) {
	app := testViewApp(t)
	secretBytes := []byte("metadata-secret-123")
	app.wizard = wizardState{
		open: true, step: 3,
		typ:         secret.TypeTOTP,
		name:        "Metadata Entry",
		secretBytes: secretBytes,
		secretText:  otp.EncodeBase32(secretBytes),
		digits:      6, period: 30, algorithm: "SHA1",
		icon:     "default",
		metadata: map[string]string{"color": "blue"},
	}

	tester := myui.NewTester(app.view, 960, 720)
	if err := tester.Click("Finish"); err != nil {
		t.Fatalf("Click Finish: %v", err)
	}

	var added *vault.Authenticator
	for _, auth := range app.vault.Authenticators {
		if auth.Name == "Metadata Entry" {
			added = auth
		}
	}
	if added == nil {
		t.Fatal("wizard did not add the authenticator")
	}
	if added.Metadata["color"] != "blue" {
		t.Errorf("metadata = %+v", added.Metadata)
	}
}

func TestOtpAuthExportImportFileSkipsDuplicates(t *testing.T) {
	source := testViewApp(t)
	source.vault.Authenticators[0].Metadata = map[string]string{"color": "blue"}
	source.vault.Authenticators[2].Extras.Steam = &vault.SteamExtras{
		DeviceID: "android:00112233-4455-6677-8899-aabbccddeeff",
	}
	source.vault.Authenticators[3].Extras.BattleNet = &vault.BattleNetExtras{
		Serial: "US-1234-5678-9012",
	}
	path := filepath.Join(t.TempDir(), "authenticators.txt")

	exported, locked, unsupported, err := exportOtpAuthFile(source.vault, path)
	if err != nil {
		t.Fatalf("exportOtpAuthFile: %v", err)
	}
	if exported != 4 || locked != 0 || unsupported != 1 {
		t.Errorf("export counts = %d/%d/%d, want 4/0/1", exported, locked, unsupported)
	}

	entries, err := readOtpAuthFile(path)
	if err != nil {
		t.Fatalf("readOtpAuthFile: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("parsed %d entries, want 4", len(entries))
	}

	target := testViewApp(t)
	target.vault = &vault.Vault{Version: 1, UpdatedAt: time.Now().UTC(), Authenticators: []*vault.Authenticator{}}
	target.model = listrow.New(target.vault.Authenticators, listrow.ViewFlat, nil)

	added, renamed, skipped := vault.MergeAuthenticators(target.vault, entries, time.Now())
	if added != 4 || renamed != 0 || skipped != 0 {
		t.Fatalf("added/renamed/skipped = %d/%d/%d, want 4/0/0", added, renamed, skipped)
	}

	var withMetadata *vault.Authenticator
	for _, auth := range target.vault.Authenticators {
		if auth.Metadata["color"] == "blue" {
			withMetadata = auth
		}
	}
	if withMetadata == nil {
		t.Error("metadata was not carried through the file round trip")
	}

	addedAgain, _, skippedAgain := vault.MergeAuthenticators(target.vault, entries, time.Now())
	if addedAgain != 0 || skippedAgain != 4 {
		t.Errorf("second import added/skipped = %d/%d, want 0/4", addedAgain, skippedAgain)
	}
}

// saveVaultForTest writes the test vault and settings to disk.
func (a *App) saveVaultForTest() error {
	if err := settings.Save(a.settingsPath, &a.settings); err != nil {
		return err
	}
	a.saveVault()
	return nil
}

// TestActionsStayVisibleAtMinimumWidth pins the chrome layout: at the
// minimum window width the About and Settings actions and every top-bar or
// bottom-bar label must stay inside the window in all languages. Long
// localized labels ellipsize, and system font metrics differ between
// platforms, so the test checks the window edge rather than the padded
// content area. The narrower check covers the real client area, which is
// smaller than the requested window width by the frame border.
func TestActionsStayVisibleAtMinimumWidth(t *testing.T) {
	// Texts whose box lies within this distance of the top or bottom edge
	// belong to the chrome bars.
	const chromeBand = 70

	app := testViewApp(t)
	t.Cleanup(func() { i18n.SetLanguage("en") })

	for _, language := range i18n.Available() {
		i18n.SetLanguage(language)
		for _, width := range []int{minWindowWidth, minWindowWidth - 16} {
			tester := myui.NewTester(app.view, width, 640)
			tester.Frame()

			for _, key := range []string{"about.title", "app.settings"} {
				if _, ok := tester.Find(i18n.T(key)); !ok {
					t.Fatalf("%q action not rendered at %dpx in %s; texts: %v",
						i18n.T(key), width, language, tester.Texts())
				}
			}

			texts := tester.Texts()
			for _, key := range []string{"view.flat", "view.grouped"} {
				if !hasTextPrefix(texts, i18n.T(key), 3) {
					t.Errorf("%q view switch label not rendered at %dpx in %s; texts: %v",
						i18n.T(key), width, language, texts)
				}
			}

			for _, text := range texts {
				rect, ok := tester.Find(text)
				if !ok {
					continue
				}
				if rect.Y >= chromeBand && rect.Y+rect.H <= 640-chromeBand {
					continue
				}
				if rect.X < 0 || rect.X+rect.W > float32(width)+0.5 {
					t.Errorf("%q ends at %.1fpx, outside the %dpx window in %s",
						text, rect.X+rect.W, width, language)
				}
			}
		}
	}
}

// hasTextPrefix reports whether a rendered text starts with the first n
// runes of label; ellipsized labels still match.
func hasTextPrefix(texts []string, label string, n int) bool {
	runes := []rune(label)
	if len(runes) > n {
		runes = runes[:n]
	}
	prefix := string(runes)
	for _, text := range texts {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

func TestInitialWindowSize(t *testing.T) {
	empty := settings.Window{}
	if width, height, maximized := initialWindowSize(empty); width != minWindowWidth || height != defaultWindowHeight || maximized {
		t.Errorf("first launch = %dx%d max=%v", width, height, maximized)
	}

	saved := settings.Window{W: 820, H: 700, Maximized: true}
	if width, height, maximized := initialWindowSize(saved); width != 820 || height != 700 || !maximized {
		t.Errorf("saved size = %dx%d max=%v", width, height, maximized)
	}

	tiny := settings.Window{W: 200, H: 100}
	if width, height, _ := initialWindowSize(tiny); width != minWindowWidth || height != defaultWindowHeight {
		t.Errorf("tiny saved size = %dx%d, want the minimum", width, height)
	}
}

func TestUpdateWindowState(t *testing.T) {
	window := settings.Window{W: 700, H: 600}
	updateWindowState(&window, 120, 80, 840, 660, false)
	if window.W != 840 || window.H != 660 || window.X != 120 || window.Y != 80 || window.Maximized {
		t.Errorf("normal resize = %+v", window)
	}

	updateWindowState(&window, 1920, 1080, 1920, 1080, true)
	if !window.Maximized || window.W != 840 || window.H != 660 || window.X != 120 || window.Y != 80 {
		t.Errorf("maximized resize = %+v, want the normal geometry kept", window)
	}

	updateWindowState(&window, 121, 81, 100, 100, false)
	if window.W != 840 || window.H != 660 || window.X != 121 || window.Y != 81 || window.Maximized {
		t.Errorf("tiny resize = %+v, want the size clamped and the position kept", window)
	}
}

func TestInitialWindowPosition(t *testing.T) {
	empty := settings.Window{}
	if point := initialWindowPosition(empty); point != nil {
		t.Errorf("first launch position = %+v, want centered", point)
	}

	saved := settings.Window{X: 240, Y: 120}
	point := initialWindowPosition(saved)
	if point == nil || point.X != 240 || point.Y != 120 {
		t.Errorf("saved position = %+v", point)
	}
}

func TestAboutDialogShowsBuildInfo(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.version = "1.0.0"
	app.commit = "abcdef1234567890"
	app.buildTime = "2026-12-09T00:00:00Z"
	app.buildEnv = "linux/amd64"
	app.aboutOpen = true

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	for _, want := range []string{
		"1.0.0", "abcdef1", "2026-12-09T00:00:00Z", "linux/amd64", "MIT",
		"© 2026 The wxccs Team",
	} {
		if !tester.HasText(want) {
			t.Errorf("about dialog missing %q; texts: %v", want, tester.Texts())
		}
	}
}

func TestSettingsLanguageOptionsUseNativeNames(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.openSettings()

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	if !tester.HasText("English") {
		t.Fatalf("default language label missing; texts: %v", tester.Texts())
	}
	if err := tester.Click("English"); err != nil {
		t.Fatalf("opening the language select: %v", err)
	}
	tester.Frame()

	for _, label := range []string{"Follow system language", "简体中文", "Deutsch", "Français"} {
		if !tester.HasText(label) {
			t.Errorf("language option %q missing; texts: %v", label, tester.Texts())
		}
	}
}

func TestSettingsSystemLanguageIsStoredNotFollowedByDefault(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	if app.settings.Language != "en" {
		t.Fatalf("default language = %q, want en (not following the system)", app.settings.Language)
	}

	app.openSettings()
	app.settingsDraft.Language = "system"
	app.applySettings()

	if app.settings.Language != "system" {
		t.Errorf("saved language = %q, want system", app.settings.Language)
	}
	// Headless tests cannot read the system languages and stay in English.
	if got := i18n.Language(); got != "en" {
		t.Errorf("active catalog = %q, want en", got)
	}
}

func TestWindowTitleIncludesVersion(t *testing.T) {
	if got := windowTitle("1.0.2"); got != "Totem 1.0.2" {
		t.Errorf("windowTitle = %q, want %q", got, "Totem 1.0.2")
	}
}

func TestSaveSettingsPersistsMachineWindowEntry(t *testing.T) {
	app := testViewApp(t)

	// Seed the file with another machine's geometry.
	stored := settings.Default()
	stored.Windows = map[string]settings.Window{
		"other-machine": {X: 1, Y: 2, W: 800, H: 600},
	}
	if err := settings.Save(app.settingsPath, &stored); err != nil {
		t.Fatalf("seeding settings: %v", err)
	}

	app.settings.Windows = map[string]settings.Window{}
	app.windowState = settings.Window{X: 100, Y: 200, W: 820, H: 680}
	app.saveSettings()

	loaded, err := settings.Load(app.settingsPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Windows[settings.MachineID()] != app.windowState {
		t.Errorf("this machine's entry = %+v, want %+v",
			loaded.Windows[settings.MachineID()], app.windowState)
	}
	if loaded.Windows["other-machine"] != stored.Windows["other-machine"] {
		t.Errorf("other machine's entry = %+v, want %+v",
			loaded.Windows["other-machine"], stored.Windows["other-machine"])
	}
}
