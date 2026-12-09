package ui

import (
	"net"
	"net/http"
	"testing"
	"time"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/steam"
)

// TestSteamLoginSubmitsOnEnter pins that pressing Enter in the login form
// starts the login, as clicking the Login button does.
func TestSteamLoginSubmitsOnEnter(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("en") })

	app := testViewApp(t)
	steamAuth := app.vault.Authenticators[2]
	app.openSteamDialog(steamAuth)
	// A listener that never answers keeps the background login waiting, so
	// the test observes the form's submitted state and nothing hits the
	// network.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("starting a stub listener: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	stubURL := "http://" + listener.Addr().String()
	app.steamClient = steam.New(steam.Config{
		CommunityURL: stubURL,
		APIURL:       stubURL,
		HTTPClient:   &http.Client{Timeout: time.Second},
	})
	app.steamDlg.username = "fixture-user"
	app.steamDlg.password = "fixture-password"

	tester := myui.NewTester(app.view, 960, 720)
	tester.Frame()
	tester.Key(0, myui.KeyEnter)
	tester.Frame()

	if app.steamDlg.busy {
		return
	}
	t.Fatal("Enter did not submit the Steam login form")
}
