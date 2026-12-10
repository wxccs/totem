package ui

import (
	"testing"
	"time"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

func pendingSteamAuth() *vault.Authenticator {
	return &vault.Authenticator{
		ID: "p1", Name: "dw_cs147", Issuer: "Steam", Type: secret.TypeSteam,
		Secret: []byte("12345678901234567890"), Digits: 5, Period: 30,
		Algorithm: "SHA1", Pending: true,
		Extras: vault.Extras{Steam: &vault.SteamExtras{
			DeviceID: "android:fixture", EnrollmentStep: 3,
		}},
	}
}

func TestPendingRowShowsActivationHint(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	auth := pendingSteamAuth()
	app.vault.Authenticators = append(app.vault.Authenticators, auth)
	app.model.SetItems(app.vault.Authenticators)

	tester := myui.NewTester(app.view, 960, 720)
	if !tester.HasText("Pending") {
		t.Errorf("pending tag missing; texts: %v", tester.Texts())
	}
	if !tester.HasText("Click to finish activation") {
		t.Errorf("pending hint missing; texts: %v", tester.Texts())
	}
}

func TestPendingRowsStayOutOfTray(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.vault.Authenticators = []*vault.Authenticator{pendingSteamAuth()}
	items := app.trayAuthenticatorItems()
	if len(items) != 1 || items[0].Label != i18n.T("tray.noAuthenticators") {
		t.Errorf("tray items = %+v, want only the empty label", items)
	}
}

func TestSteamEnrollDialogRendersAndValidates(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	app.openSteamEnrollment()
	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Advance(600 * time.Millisecond)
	tester.Frame()

	if !tester.HasText("Create Steam Guard authenticator") {
		t.Fatalf("dialog title missing; texts: %v", tester.Texts())
	}
	if err := tester.Click("Sign in"); err != nil {
		t.Fatalf("Click(Sign in): %v", err)
	}
	tester.Frame()
	if !tester.HasText(i18n.T("steam.loginRequired")) {
		t.Errorf("missing credentials error not shown; texts: %v", tester.Texts())
	}
}

func TestOpenSteamEnrollResumeFromPending(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	auth := pendingSteamAuth()
	app.vault.Authenticators = append(app.vault.Authenticators, auth)

	app.openSteamEnrollResume(auth)
	if !app.enroll.open || app.enroll.step != enrollStepActivation {
		t.Fatalf("resume state = %+v", app.enroll)
	}
	if app.enroll.authID != auth.ID || app.enroll.nextStep != 3 {
		t.Errorf("resume fields = %+v", app.enroll)
	}
}
