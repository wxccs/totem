package ui

import (
	"context"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/egoist/mygo"
	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"

	"github.com/wxccs/totem/assets"
	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/platform/autostart"
	"github.com/wxccs/totem/internal/platform/clipboard"
	"github.com/wxccs/totem/internal/platform/hotkey"
	"github.com/wxccs/totem/internal/platform/notify"
	"github.com/wxccs/totem/internal/updatecheck"
	"github.com/wxccs/totem/internal/vault"
)

// refreshTray creates, updates or destroys the tray icon to match settings.
func (a *App) refreshTray() {
	if !a.settings.TrayEnabled {
		if a.tray != nil {
			a.tray.Destroy()
			a.tray = nil
		}
		return
	}
	if a.tray == nil {
		// Creating the native icon needs the running MyGo app loop, which a
		// window proves exists; updating an existing menu does not.
		if a.window == nil {
			return
		}
		tray, err := mygo.NewTray(mygo.TrayOptions{
			ID:             "main",
			Icon:           assets.TrayIcon(),
			IconIsTemplate: true,
			ToolTip:        "Totem",
			Menu:           a.trayMenu(),
		})
		if err != nil {
			a.errorBanner = i18n.Errorf(err)
			return
		}
		tray.OnClick(func() {
			if a.window != nil {
				a.window.Show()
				a.window.Focus()
			}
		})
		a.tray = tray
		return
	}
	a.tray.SetMenu(a.trayMenu())
}

// trayMenu builds the tray menu from the current state.
func (a *App) trayMenu() *mygo.Menu {
	window := a.window

	show := func(_ *mygo.MenuItem, _ *mygo.Window) {
		if window != nil {
			window.Show()
			window.Focus()
		}
	}
	setAction := func(value string) func(*mygo.MenuItem, *mygo.Window) {
		return func(_ *mygo.MenuItem, _ *mygo.Window) {
			a.settings.DefaultAction = value
			a.saveSettings()
			a.refreshTray()
		}
	}

	items := []*mygo.MenuItem{
		{ID: "show", Label: i18n.T("tray.show"), Click: show},
		mygo.Separator(),
		{ID: "authenticators", Label: i18n.T("tray.authenticators"), Submenu: a.trayAuthenticatorItems()},
		{ID: "default-action", Label: i18n.T("tray.defaultAction"), Submenu: []*mygo.MenuItem{
			{
				ID: "action-copy", Label: i18n.T("settings.defaultAction.copy"),
				Type: mygo.MenuItemRadio, Checked: a.settings.DefaultAction == "copy",
				Click: setAction("copy"),
			},
			{
				ID: "action-notify", Label: i18n.T("settings.defaultAction.notify"),
				Type: mygo.MenuItemRadio, Checked: a.settings.DefaultAction == "notify",
				Click: setAction("notify"),
			},
		}},
		mygo.Separator(),
		{ID: "about", Label: i18n.T("tray.about"), Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
			a.aboutOpen = true
		}},
		{ID: "quit", Label: i18n.T("tray.quit"), Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
			mygo.App.Quit()
		}},
	}
	return mygo.NewMenu(items)
}

// trayAuthenticatorItems lists every non-pending authenticator for the tray
// menu. The native menus scroll a list taller than the screen with their
// own up/down arrow indicators and the mouse wheel, so the list is never
// truncated in the app.
func (a *App) trayAuthenticatorItems() []*mygo.MenuItem {
	if a.vault == nil || len(a.vault.Authenticators) == 0 {
		return []*mygo.MenuItem{{Label: i18n.T("tray.noAuthenticators"), Disabled: true}}
	}

	ordered := append([]*vault.Authenticator(nil), a.vault.Authenticators...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Order < ordered[j].Order })

	items := make([]*mygo.MenuItem, 0, len(ordered))
	for _, auth := range ordered {
		if auth.Pending {
			continue
		}
		authCopy := auth
		items = append(items, &mygo.MenuItem{
			ID:    "auth-" + auth.ID,
			Label: auth.Name,
			Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
				a.performDefaultAction(authCopy)
			},
		})
	}
	if len(items) == 0 {
		return []*mygo.MenuItem{{Label: i18n.T("tray.noAuthenticators"), Disabled: true}}
	}
	return items
}

// performDefaultAction runs the configured default action for an
// authenticator.
func (a *App) performDefaultAction(auth *vault.Authenticator) {
	a.performAction(auth, a.settings.DefaultAction)
}

// performAction copies or notifies an authenticator's current code.
func (a *App) performAction(auth *vault.Authenticator, action string) {
	if auth == nil || auth.Locked || len(auth.Secret) == 0 {
		return
	}
	code, err := a.codeFor(auth, time.Now())
	if err != nil {
		return
	}
	if action == "notify" {
		_ = notify.Show(auth.Name, formatCode(code), func() {
			if a.window != nil {
				a.window.Show()
				a.window.Focus()
			}
		})
		return
	}
	_ = clipboard.WriteText(stripSpaces(code))
}

// applyAutostart syncs the login item with the saved setting.
func (a *App) applyAutostart() {
	executable, err := os.Executable()
	if err != nil {
		return
	}
	if err := autostart.SetEnabled(a.settings.Autostart, executable); err != nil {
		a.errorBanner = i18n.Errorf(err)
	}
}

// applyHotkeys re-registers every per-authenticator shortcut.
func (a *App) applyHotkeys() {
	if a.hotkeys == nil || a.vault == nil {
		return
	}
	a.hotkeys.UnregisterAll()
	for _, auth := range a.vault.Authenticators {
		if auth.Hotkey == nil || auth.Locked || auth.Pending || len(auth.Secret) == 0 {
			continue
		}
		accelerator, ok := hotkey.Accelerator(auth.Hotkey)
		if !ok {
			continue
		}
		action := auth.Hotkey.Action
		if action != "notify" {
			action = "copy"
		}
		authCopy := auth
		actionCopy := action
		if err := a.hotkeys.Register(accelerator, func() {
			a.performAction(authCopy, actionCopy)
		}); err != nil {
			a.errorBanner = i18n.Format("hotkey.conflict", map[string]string{
				"name": auth.Name, "error": err.Error(),
			})
		}
	}
}

// hotkeyConflicts lists shortcuts already used by other authenticators.
func (a *App) hotkeyConflicts(except *vault.Authenticator) []string {
	conflicts := make([]string, 0)
	for _, auth := range a.vault.Authenticators {
		if auth == except || auth.Hotkey == nil {
			continue
		}
		if accelerator, ok := hotkey.Accelerator(auth.Hotkey); ok {
			conflicts = append(conflicts, accelerator)
		}
	}
	return conflicts
}

// viewHotkeyDialog renders the per-authenticator shortcut editor.
func (a *App) viewHotkeyDialog(c *myui.Context) {
	if !a.hotkeyOpen || a.hotkeyAuth == nil {
		return
	}
	auth := a.hotkeyAuth

	current := ""
	if auth.Hotkey != nil {
		if accelerator, ok := hotkey.Accelerator(auth.Hotkey); ok {
			current = accelerator
		}
	}

	ok := feedback.Modal(c, &a.hotkeyOpen, feedback.ModalProps{
		Title: i18n.T("hotkey.title"), Width: 420,
		OkText: i18n.T("common.ok"), CancelText: i18n.T("common.cancel"),
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			display.Text(c, auth.Name, display.TextProps{Strong: true})
			if current != "" {
				display.Text(c, i18n.Format("hotkey.current", map[string]string{"keys": current}),
					display.TextProps{Type: display.TextSecondary})
			}
			field.HotkeyInput(c, &a.hotkeyValue, field.HotkeyInputProps{
				AllowClear: true,
				Conflicts:  a.hotkeyConflicts(auth),
			})
			if a.hotkeyError != "" {
				feedback.Alert(c, a.hotkeyError, feedback.AlertProps{Type: feedback.Error})
			}

			actionOptions := []field.SelectOption{
				{Value: "copy", Label: i18n.T("settings.defaultAction.copy")},
				{Value: "notify", Label: i18n.T("settings.defaultAction.notify")},
			}
			field.Select(c, &a.hotkeyAction, field.SelectProps{Options: actionOptions})
		})
	})

	if ok {
		if strings.TrimSpace(a.hotkeyValue) == "" {
			auth.Hotkey = nil
		} else {
			auth.Hotkey = &vault.Hotkey{Key: a.hotkeyValue, Action: a.hotkeyAction}
		}
		auth.UpdatedAt = a.now
		a.hotkeyError = ""
		a.saveVault()
	}
	a.hotkeyAuth = nil
}

// checkUpdates queries the latest release once at startup.
func (a *App) checkUpdates(version string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	result, err := updatecheck.CheckWithClient(ctx, a.upstreamClient(20*time.Second), "", version)
	if err != nil || result == nil || !result.UpdateAvailable {
		return
	}
	a.bgResults <- func() {
		a.updateBanner = i18n.Format("update.available", map[string]string{
			"version": result.LatestVersion,
		})
	}
}
