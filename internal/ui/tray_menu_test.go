package ui

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/egoist/mygo"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/vault"
)

// trayMenuApp builds an app with count authenticators ordered 0..count-1.
func trayMenuApp(t *testing.T, count int) *App {
	t.Helper()
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	items := make([]*vault.Authenticator, 0, count)
	for index := 0; index < count; index++ {
		items = append(items, &vault.Authenticator{
			ID:        fmt.Sprintf("auth-%02d", index),
			Order:     index,
			Name:      fmt.Sprintf("Account %02d", index),
			Type:      secret.TypeTOTP,
			Secret:    []byte("12345678901234567890"),
			Digits:    6,
			Period:    30,
			Algorithm: "SHA1",
		})
	}
	return &App{
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		settings:       settings.Default(),
		vault:          &vault.Vault{Version: 1, Authenticators: items},
		lastAutoCode:   map[string]string{},
		lockedPayloads: map[string]*vault.LockedPayload{},
		headless:       true,
	}
}

// trayAuthLabels returns the authenticator labels in the tray submenu.
func trayAuthLabels(items []*mygo.MenuItem) []string {
	labels := make([]string, 0, len(items))
	for _, item := range items {
		if strings.HasPrefix(item.ID, "auth-") {
			labels = append(labels, item.Label)
		}
	}
	return labels
}

// TestTrayAuthenticatorMenuListsAllAuthenticators pins that the submenu no
// longer truncates the list: every authenticator is listed so the native
// menu can provide its own up/down overflow scrolling and mouse-wheel
// scrolling when the list is taller than the screen.
func TestTrayAuthenticatorMenuListsAllAuthenticators(t *testing.T) {
	app := trayMenuApp(t, 45)

	labels := trayAuthLabels(app.trayAuthenticatorItems())
	if len(labels) != 45 {
		t.Fatalf("tray menu lists %d authenticators, want 45", len(labels))
	}
	for index, label := range labels {
		if want := fmt.Sprintf("Account %02d", index); label != want {
			t.Errorf("label %d = %q, want %q", index, label, want)
		}
	}
}

// TestTrayAuthenticatorMenuSortsByOrder pins that the menu follows the
// vault ordering rather than the slice order.
func TestTrayAuthenticatorMenuSortsByOrder(t *testing.T) {
	app := trayMenuApp(t, 3)
	app.vault.Authenticators[0].Order = 2
	app.vault.Authenticators[1].Order = 0
	app.vault.Authenticators[2].Order = 1

	labels := trayAuthLabels(app.trayAuthenticatorItems())
	want := []string{"Account 01", "Account 02", "Account 00"}
	if len(labels) != len(want) {
		t.Fatalf("labels = %v, want %v", labels, want)
	}
	for index := range want {
		if labels[index] != want[index] {
			t.Fatalf("labels = %v, want %v", labels, want)
		}
	}
}

// TestTrayAuthenticatorMenuSkipsPendingWithoutTruncating pins that pending
// entries are skipped and do not reduce how many usable entries are listed.
func TestTrayAuthenticatorMenuSkipsPending(t *testing.T) {
	app := trayMenuApp(t, 35)
	for _, index := range []int{0, 17, 34} {
		app.vault.Authenticators[index].Pending = true
	}

	labels := trayAuthLabels(app.trayAuthenticatorItems())
	if len(labels) != 32 {
		t.Fatalf("tray menu lists %d authenticators, want 32", len(labels))
	}
	for _, label := range labels {
		switch label {
		case "Account 00", "Account 17", "Account 34":
			t.Errorf("pending authenticator %q listed in the tray menu", label)
		}
	}
}

// TestTrayAuthenticatorMenuHasNoPageControls pins that pagination is gone.
func TestTrayAuthenticatorMenuHasNoPageControls(t *testing.T) {
	app := trayMenuApp(t, 25)

	for _, item := range app.trayAuthenticatorItems() {
		switch item.ID {
		case "auth-page-info", "auth-page-prev", "auth-page-next":
			t.Errorf("tray menu must not contain page control %q", item.ID)
		}
	}
}

// TestTrayAuthenticatorMenuNoAuthenticators pins the disabled placeholder
// when there is nothing to list.
func TestTrayAuthenticatorMenuNoAuthenticators(t *testing.T) {
	app := trayMenuApp(t, 2)
	for _, auth := range app.vault.Authenticators {
		auth.Pending = true
	}

	items := app.trayAuthenticatorItems()
	if len(items) != 1 || !items[0].Disabled {
		t.Fatalf("items = %+v, want one disabled placeholder", items)
	}
	if items[0].Label != i18n.T("tray.noAuthenticators") {
		t.Errorf("placeholder label = %q, want %q", items[0].Label, i18n.T("tray.noAuthenticators"))
	}
}
