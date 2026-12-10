package ui

import (
	"net/url"
	"testing"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

func steamLinkFixture() string {
	steamData := `{"account_name":"dw_cs147","identity_secret":"AAECAwQFBgcICQoLDA0ODxAREhM="}`
	return "otpauth://totp/Steam:dw_cs147?secret=JBSWY3DPEHPK3PXP&digits=5&issuer=Steam" +
		"&deviceid=android%3A00112233-4455-6677-8899-aabbccddeeff&data=" +
		url.QueryEscape(steamData)
}

func TestOtpAuthLinkAddsSteamAuthenticator(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.openOtpAuthLink()
	app.otpLink = steamLinkFixture()
	app.submitOtpAuthLink()

	if app.otpLinkOpen {
		t.Errorf("dialog stayed open after a valid link; error %q", app.otpLinkError)
	}
	if app.updateBanner == "" {
		t.Error("no banner reported after adding the link")
	}

	var added int
	for _, auth := range app.vault.Authenticators {
		if auth.Type == secret.TypeSteam && auth.Name == "dw_cs147" {
			added++
			if auth.Extras.Steam == nil || auth.Extras.Steam.DeviceID == "" {
				t.Errorf("steam extras missing: %+v", auth.Extras.Steam)
			}
			if auth.Digits != 5 {
				t.Errorf("digits = %d, want 5", auth.Digits)
			}
		}
	}
	if added != 1 {
		t.Errorf("added %d Steam authenticators, want 1", added)
	}

	loaded, err := vault.LoadFile(app.vaultPath, "fake-vault-password")
	if err != nil {
		t.Fatalf("reloading vault: %v", err)
	}
	if len(loaded.Authenticators) != len(app.vault.Authenticators) {
		t.Errorf("persisted entries = %d, want %d", len(loaded.Authenticators), len(app.vault.Authenticators))
	}
}

func TestOtpAuthLinkRejectsInvalidLink(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	before := len(app.vault.Authenticators)
	app.openOtpAuthLink()
	app.submitOtpAuthLink()

	if !app.otpLinkOpen || app.otpLinkError == "" {
		t.Fatalf("empty link: open=%v error=%q", app.otpLinkOpen, app.otpLinkError)
	}
	app.otpLink = "not a link"
	app.submitOtpAuthLink()
	if app.otpLinkError == "" {
		t.Error("invalid link produced no error")
	}
	if len(app.vault.Authenticators) != before {
		t.Error("invalid link changed the vault")
	}
}

func TestOtpAuthLinkDialogRenders(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.openOtpAuthLink()
	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * 1000 * 1000)
	tester.Frame()

	if !tester.HasText("Add from otpauth link") {
		t.Errorf("dialog title missing; texts: %v", tester.Texts())
	}
}
