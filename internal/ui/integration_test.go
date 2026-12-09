package ui

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo"

	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/vault"
)

// fakeTray records the menus the app installs on its tray icon.
type fakeTray struct {
	menus []*mygo.Menu
}

func (f *fakeTray) Destroy() {}

func (f *fakeTray) SetMenu(menu *mygo.Menu) { f.menus = append(f.menus, menu) }

func (f *fakeTray) OnClick(func()) func() { return func() {} }

// TestUnlockRefreshesTrayMenu pins that the tray lists the vault's
// authenticators after a locked vault is unlocked. The tray icon is created
// before the vault password is entered, so its menu must be rebuilt once the
// vault becomes ready.
func TestUnlockRefreshesTrayMenu(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.bin")
	const password = "fixture-vault-password"
	items := []*vault.Authenticator{
		{
			ID: "s1", Name: "Steam Account", Issuer: "Steam", Type: secret.TypeSteam,
			Secret: []byte("12345678901234567890"), Digits: 5, Period: 30,
			Algorithm: "SHA1",
		},
	}
	fixture := &vault.Vault{
		Version: 1, UpdatedAt: time.Now().UTC(), NextOrder: len(items),
		Authenticators: items,
	}
	if err := vault.SaveFile(vaultPath, fixture, password, crypto.DefaultArgon2Params()); err != nil {
		t.Fatalf("saving fixture vault: %v", err)
	}

	tray := &fakeTray{}
	app := &App{
		logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		settingsPath:    filepath.Join(dir, "settings.json"),
		vaultPath:       vaultPath,
		settings:        settings.Default(),
		phase:           phaseLocked,
		startupOpen:     true,
		startupPassword: password,
		lastAutoCode:    map[string]string{},
		lockedPayloads:  map[string]*vault.LockedPayload{},
		headless:        true,
	}
	app.tray = tray

	app.submitStartup()

	if app.phase != phaseReady {
		t.Fatalf("phase = %d after unlock, want %d (error %q)", app.phase, phaseReady, app.startupError)
	}
	if len(tray.menus) == 0 {
		t.Fatal("tray menu was not rebuilt after unlocking the vault")
	}

	menu := tray.menus[len(tray.menus)-1]
	labels := authenticatorLabels(t, menu)
	if !labels["Steam Account"] {
		t.Errorf("tray authenticator menu = %v, want it to list %q", labels, "Steam Account")
	}
	if labels[i18n.T("tray.noAuthenticators")] {
		t.Errorf("tray still shows %q after unlock", i18n.T("tray.noAuthenticators"))
	}
}

// authenticatorLabels returns the labels in the menu's authenticator
// submenu.
func authenticatorLabels(t *testing.T, menu *mygo.Menu) map[string]bool {
	t.Helper()
	for _, item := range menu.Items() {
		if item.ID != "authenticators" {
			continue
		}
		labels := make(map[string]bool, len(item.Submenu))
		for _, child := range item.Submenu {
			labels[child.Label] = true
		}
		return labels
	}
	t.Fatal("tray menu has no authenticators item")
	return nil
}
