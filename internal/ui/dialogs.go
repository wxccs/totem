package ui

import (
	"encoding/json"
	"strings"

	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/code"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/otpauth"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/ui/listrow"
	"github.com/wxccs/totem/internal/vault"
)

// viewSettings renders the settings modal. Apply stores the draft and keeps
// the dialog open; OK stores the draft and closes the dialog; Cancel, the
// close button, Escape and a backdrop click discard the draft.
func (a *App) viewSettings(c *myui.Context) {
	if !a.settingsOpen {
		return
	}

	feedback.Modal(c, &a.settingsOpen, feedback.ModalProps{
		Title:    i18n.T("settings.title"),
		Width:    480,
		NoFooter: true,
	}, func() {
		draft := &a.settingsDraft
		myui.Column(c).Gap(12).Children(func() {
			myui.Scroll(c).MaxHeight(400).Children(func() {
				myui.Column(c).Gap(12).Children(func() {
					languageOptions := []field.SelectOption{
						{Value: "system", Label: i18n.T("settings.language.system")},
					}
					for _, name := range i18n.Available() {
						languageOptions = append(languageOptions, field.SelectOption{
							Value: name, Label: i18n.NativeName(name),
						})
					}
					a.settingsField(c, i18n.T("settings.language"), func() {
						field.Select(c, &draft.Language, field.SelectProps{Options: languageOptions})
					})

					themeOptions := []field.SelectOption{
						{Value: "auto", Label: i18n.T("settings.theme.auto")},
						{Value: "light", Label: i18n.T("settings.theme.light")},
						{Value: "dark", Label: i18n.T("settings.theme.dark")},
					}
					a.settingsField(c, i18n.T("settings.theme"), func() {
						field.Select(c, &draft.Theme, field.SelectProps{Options: themeOptions})
					})

					viewOptions := []field.SelectOption{
						{Value: "flat", Label: i18n.T("view.flat")},
						{Value: "grouped", Label: i18n.T("view.grouped")},
					}
					a.settingsField(c, i18n.T("settings.viewMode"), func() {
						field.Select(c, &draft.ViewMode, field.SelectProps{Options: viewOptions})
					})

					actionOptions := []field.SelectOption{
						{Value: "copy", Label: i18n.T("settings.defaultAction.copy")},
						{Value: "notify", Label: i18n.T("settings.defaultAction.notify")},
					}
					a.settingsField(c, i18n.T("settings.defaultAction"), func() {
						field.Select(c, &draft.DefaultAction, field.SelectProps{Options: actionOptions})
					})

					timeOptions := []field.SelectOption{
						{Value: "system", Label: i18n.T("settings.timeSource.system")},
						{Value: "ntp", Label: i18n.T("settings.timeSource.ntp")},
					}
					a.settingsField(c, i18n.T("settings.timeSource"), func() {
						field.Select(c, &draft.TimeSource, field.SelectProps{Options: timeOptions})
					})

					proxyOptions := []field.SelectOption{
						{Value: "system", Label: i18n.T("settings.proxy.system")},
						{Value: "none", Label: i18n.T("settings.proxy.none")},
						{Value: "manual", Label: i18n.T("settings.proxy.manual")},
					}
					a.settingsField(c, i18n.T("settings.proxy"), func() {
						field.Select(c, &draft.Proxy.Mode, field.SelectProps{Options: proxyOptions})
					})
					if draft.Proxy.Mode == "manual" {
						field.Input(c, &draft.Proxy.URL, field.InputProps{
							Placeholder: i18n.T("settings.proxy.url"),
							Invalid:     validateProxy(draft.Proxy) != nil,
						})
					}

					display.Text(c, i18n.T("settings.data"), display.TextProps{
						Type: display.TextSecondary, FontSize: 12,
					})
					myui.Row(c).Gap(8).Children(func() {
						if action.Button(c, i18n.T("data.importWinAuth"), action.ButtonProps{}).Clicked() {
							a.startWinAuthImport()
						}
						if action.Button(c, i18n.T("data.importOtpAuth"), action.ButtonProps{}).Clicked() {
							a.startOtpAuthImport()
						}
					})
					myui.Row(c).Gap(8).Children(func() {
						if action.Button(c, i18n.T("data.exportOtpAuth"), action.ButtonProps{}).Clicked() {
							a.startOtpAuthExport()
						}
						if action.Button(c, i18n.T("data.exportBackup"), action.ButtonProps{}).Clicked() {
							a.startBackupExport()
						}
						if action.Button(c, i18n.T("data.importBackup"), action.ButtonProps{}).Clicked() {
							a.startBackupImport()
						}
					})

					a.switchField(c, i18n.T("settings.trayEnabled"), &draft.TrayEnabled)
					a.switchField(c, i18n.T("settings.closeToTray"), &draft.CloseToTray)
					a.switchField(c, i18n.T("settings.autostart"), &draft.Autostart)
					a.switchField(c, i18n.T("settings.alwaysOnTop"), &draft.AlwaysOnTop)
				})
			})

			myui.Row(c).Gap(8).Justify(myui.End).PaddingTop(8).Children(func() {
				if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
					a.settingsOpen = false
				}
				if action.Button(c, i18n.T("settings.apply"), action.ButtonProps{}).Clicked() {
					a.applySettings()
				}
				if action.Button(c, i18n.T("common.ok"), action.ButtonProps{Variant: action.Primary}).Clicked() {
					a.applySettings()
					a.settingsOpen = false
				}
			})
		})
	})
}

// applySettings stores the draft settings and applies them to the running app
// without closing the dialog.
func (a *App) applySettings() {
	if err := validateProxy(a.settingsDraft.Proxy); err != nil {
		a.errorBanner = i18n.Format("settings.proxy.invalid", map[string]string{
			"error": err.Error(),
		})
		return
	}
	a.settings = a.settingsDraft
	applyLanguage(a.resolvedLanguage())
	if a.model != nil {
		if a.settings.ViewMode == "grouped" {
			a.modeIndex = 1
			a.model.SetMode(listrow.ViewGrouped)
		} else {
			a.modeIndex = 0
			a.model.SetMode(listrow.ViewFlat)
		}
	}
	a.saveSettings()
	if a.headless {
		return
	}
	applyThemeSource(a.settings.Theme)
	a.applyAutostart()
	a.refreshTray()
	if a.window != nil {
		applyAppLocale(a.settings.Language)
		a.window.SetAlwaysOnTop(a.settings.AlwaysOnTop)
	}
}

// settingsField renders a labeled settings row.
func (a *App) settingsField(c *myui.Context, label string, content func()) {
	myui.Column(c).Gap(4).Children(func() {
		display.Text(c, label, display.TextProps{Type: display.TextSecondary, FontSize: 12})
		content()
	})
}

// switchField renders a labeled switch row.
func (a *App) switchField(c *myui.Context, label string, value *bool) {
	tk := theme.TokensOf(c)
	myui.Row(c).AlignItems(myui.Center).Children(func() {
		display.Text(c, label, display.TextProps{}).Grow(1)
		choice.Switch(c, value, choice.SwitchProps{}).Label(label)
	})
	_ = tk
}

// viewSecretDialog renders the secret key with QR code and copy action.
func (a *App) viewSecretDialog(c *myui.Context) {
	if !a.secretOpen || a.secretAuth == nil {
		return
	}
	auth := a.secretAuth

	feedback.Modal(c, &a.secretOpen, feedback.ModalProps{
		Title: i18n.T("secret.title"), Width: 440, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			feedback.Alert(c, i18n.T("secret.warning"), feedback.AlertProps{Type: feedback.Warning})

			encoded := otp.EncodeBase32(auth.Secret)
			code.Snippet(c, groupSpaced(encoded), code.SnippetProps{Variant: code.Outlined}).Font(codeFontFamily)

			if uri, err := otpauth.Generate(&otpauth.Params{
				Type:      auth.Type,
				Label:     auth.Name,
				Issuer:    auth.Issuer,
				Secret:    auth.Secret,
				Digits:    auth.Digits,
				Period:    auth.Period,
				Algorithm: algorithmOf(auth),
				Metadata:  auth.Metadata,
			}); err == nil {
				display.Text(c, i18n.T("secret.qrTitle"), display.TextProps{
					Type: display.TextSecondary,
				})
				code.QRCode(c, uri, code.QRCodeProps{Size: 160})
			}

			if action.Button(c, i18n.T("common.close"), action.ButtonProps{}).Clicked() {
				a.secretOpen = false
			}
		})
	})
}

// viewLockDialog renders the lock or unlock password prompt.
func (a *App) viewLockDialog(c *myui.Context) {
	if !a.lockOpen || a.lockAuth == nil {
		return
	}

	title := i18n.T("lock.title")
	if a.lockUnlocking {
		title = i18n.T("lock.unlockTitle")
	}

	feedback.Modal(c, &a.lockOpen, feedback.ModalProps{
		Title: title, Width: 360, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			field.InputPassword(c, &a.lockPassword, field.InputProps{
				Placeholder: i18n.T("lock.passwordLabel"),
			}).OnSubmit(func() { a.submitLockDialog(c) })
			if a.lockError != "" {
				feedback.Alert(c, a.lockError, feedback.AlertProps{Type: feedback.Error})
			}
			myui.Row(c).Gap(8).Children(func() {
				if action.Button(c, i18n.T("common.ok"), action.ButtonProps{Variant: action.Primary}).Clicked() {
					a.submitLockDialog(c)
				}
				if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
					a.lockOpen = false
					a.lockCopyAfter = false
				}
			})
		})
	})
}

// submitLockDialog locks or unlocks the pending authenticator.
func (a *App) submitLockDialog(c *myui.Context) {
	if a.lockAuth == nil {
		a.lockOpen = false
		return
	}
	a.lockError = ""

	if a.lockUnlocking {
		payload := a.lockAuth.LockedPayload
		if err := vault.UnlockAuthenticator(a.lockAuth, a.lockPassword); err != nil {
			a.lockError = i18n.T("lock.wrong")
			return
		}
		if payload != nil {
			a.lockedPayloads[a.lockAuth.ID] = payload
		}
		a.model.MarkUnlocked(a.lockAuth, a.now)
		if a.lockCopyAfter {
			if code, err := a.codeFor(a.lockAuth, a.now); err == nil {
				a.copyText(c, stripSpaces(code))
			}
		}
		a.lockCopyAfter = false
		a.lockPassword = ""
		a.lockOpen = false
		return
	}

	if strings.TrimSpace(a.lockPassword) == "" {
		a.lockError = i18n.T("lock.wrong")
		return
	}
	if err := vault.LockAuthenticator(a.lockAuth, a.lockPassword, crypto.DefaultArgon2Params()); err != nil {
		a.lockError = i18n.Errorf(err)
		return
	}
	a.lockPassword = ""
	a.lockOpen = false
	a.saveVault()
}

// openEditDialog prepares the combined name, issuer and icon editor.
func (a *App) openEditDialog(auth *vault.Authenticator) {
	a.editAuth = auth
	a.editName = auth.Name
	a.editIssuer = auth.Issuer
	a.editIcon = auth.Icon.Value
	a.editCustom = ""
	a.editError = ""
	if auth.Icon.Kind == "embedded" {
		a.editIcon = "custom"
		a.editCustom = auth.Icon.Value
	}
	a.editOpen = true
}

// viewEditDialog renders the combined name, issuer and icon editor.
func (a *App) viewEditDialog(c *myui.Context) {
	if !a.editOpen || a.editAuth == nil {
		return
	}

	iconOptions := []field.SelectOption{
		{Value: "default", Label: i18n.T("wizard.details.iconDefault")},
		{Value: "totem", Label: "Totem"},
		{Value: "google", Label: "Google"},
		{Value: "microsoft", Label: "Microsoft"},
		{Value: "guildwars", Label: "Guild Wars 2"},
		{Value: "okta", Label: "Okta Verify"},
		{Value: "steam", Label: "Steam"},
		{Value: "battlenet", Label: "Battle.net"},
		{Value: "trion", Label: "Trion"},
		{Value: "dropbox", Label: "Dropbox"},
		{Value: "github", Label: "GitHub"},
		{Value: "custom", Label: i18n.T("wizard.details.iconCustom")},
	}

	ok := feedback.Modal(c, &a.editOpen, feedback.ModalProps{
		Title: i18n.T("row.edit"), Width: 400,
		OkText: i18n.T("common.ok"), CancelText: i18n.T("common.cancel"),
	}, func() {
		myui.Column(c).Gap(10).Children(func() {
			field.Input(c, &a.editName, field.InputProps{
				Placeholder: i18n.T("wizard.details.nameLabel"),
			})
			field.Input(c, &a.editIssuer, field.InputProps{
				Placeholder: i18n.T("wizard.details.issuerLabel"),
			})
			field.Select(c, &a.editIcon, field.SelectProps{Options: iconOptions})

			if a.editIcon == "custom" {
				myui.Row(c).Gap(8).AlignItems(myui.Center).Children(func() {
					if source := embeddedImage(a.editCustom); source != nil {
						display.Avatar(c, "", display.AvatarProps{
							Size: 40, Shape: display.AvatarCircle, Image: source,
						})
					}
					if action.Button(c, i18n.T("icon.choose"), action.ButtonProps{}).Clicked() {
						a.chooseOpenFile("image", []string{"png", "jpg", "jpeg"}, func(path string) {
							value, err := readIconBase64(path)
							if err != nil {
								a.editError = i18n.T("icon.error")
								return
							}
							a.editCustom = value
							a.editError = ""
						})
					}
				})
			} else if source := presetImage(a.editIcon); source != nil {
				display.Avatar(c, "", display.AvatarProps{
					Size: 40, Shape: display.AvatarCircle, Image: source,
				})
			}

			if a.editError != "" {
				feedback.Alert(c, a.editError, feedback.AlertProps{Type: feedback.Error})
			}
		})
	})

	if ok {
		if a.editIcon == "custom" && a.editCustom == "" {
			a.editError = i18n.T("icon.error")
			return
		}
		name := strings.TrimSpace(a.editName)
		if name != "" {
			a.editAuth.Name = name
		}
		a.editAuth.Issuer = strings.TrimSpace(a.editIssuer)
		switch a.editIcon {
		case "custom":
			a.editAuth.Icon = vault.Icon{Kind: "embedded", Value: a.editCustom}
		case "":
			a.editAuth.Icon = vault.Icon{Kind: "preset", Value: "default"}
		default:
			a.editAuth.Icon = vault.Icon{Kind: "preset", Value: a.editIcon}
		}
		a.editAuth.UpdatedAt = a.now
		a.saveVault()
		a.editAuth = nil
		return
	}
	if !a.editOpen {
		a.editAuth = nil
	}
}

// viewDeleteDialog renders the delete confirmation.
func (a *App) viewDeleteDialog(c *myui.Context) {
	if !a.deleteOpen || a.deleteAuth == nil {
		return
	}
	auth := a.deleteAuth

	feedback.Modal(c, &a.deleteOpen, feedback.ModalProps{
		Title: i18n.T("delete.title"), Width: 400, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			display.Text(c, i18n.Format("delete.message", map[string]string{
				"name": auth.Name,
			}), display.TextProps{Type: display.TextSecondary})
			myui.Row(c).Gap(8).Children(func() {
				if action.Button(c, i18n.T("common.delete"), action.ButtonProps{Variant: action.Primary}).Clicked() {
					a.deletePendingAuth(auth)
					a.deleteOpen = false
				}
				if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
					a.deleteOpen = false
				}
			})
		})
	})
	if !a.deleteOpen {
		a.deleteAuth = nil
	}
}

// deletePendingAuth removes an authenticator from the vault.
func (a *App) deletePendingAuth(auth *vault.Authenticator) {
	remaining := make([]*vault.Authenticator, 0, len(a.vault.Authenticators))
	for _, item := range a.vault.Authenticators {
		if item != auth {
			remaining = append(remaining, item)
		}
	}
	a.vault.Authenticators = remaining
	a.vault.UpdatedAt = a.now
	delete(a.lockedPayloads, auth.ID)
	a.saveVault()
}

// viewInfoDialog renders Battle.net or Steam details.
func (a *App) viewInfoDialog(c *myui.Context) {
	if !a.infoOpen || a.infoAuth == nil {
		return
	}
	auth := a.infoAuth

	title := i18n.T("row.showSteam")
	if auth.Type == secret.TypeBattleNet {
		title = i18n.T("row.showSerial")
	}

	feedback.Modal(c, &a.infoOpen, feedback.ModalProps{
		Title: title, Width: 460, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			switch auth.Type {
			case secret.TypeBattleNet:
				a.viewBattleNetInfo(c, auth)
			case secret.TypeSteam:
				a.viewSteamInfo(c, auth)
			}
			if action.Button(c, i18n.T("common.close"), action.ButtonProps{}).Clicked() {
				a.infoOpen = false
			}
		})
	})
	if !a.infoOpen {
		a.infoAuth = nil
	}
}

// viewBattleNetInfo shows the serial and derived restore code.
func (a *App) viewBattleNetInfo(c *myui.Context, auth *vault.Authenticator) {
	serial := ""
	if auth.Extras.BattleNet != nil {
		serial = auth.Extras.BattleNet.Serial
	}
	display.Text(c, i18n.T("battlenet.serial"), display.TextProps{Type: display.TextSecondary})
	code.Snippet(c, serial, code.SnippetProps{Variant: code.Outlined})

	if serial != "" {
		display.Text(c, i18n.T("battlenet.restoreCode"), display.TextProps{Type: display.TextSecondary})
		code.Snippet(c, secret.RestoreCode(serial, auth.Secret), code.SnippetProps{Variant: code.Outlined})
	}
	if auth.Extras.BattleNet == nil || !auth.Extras.BattleNet.RestoreCodeVerified {
		feedback.Alert(c, i18n.T("battlenet.restoreUnverified"), feedback.AlertProps{Type: feedback.Warning})
	}
}

// steamData is the subset of the SteamData JSON shown in the UI.
type steamData struct {
	RevocationCode string `json:"revocation_code"`
	SerialNumber   string `json:"serial_number"`
}

// viewSteamInfo shows the Steam device and recovery information.
func (a *App) viewSteamInfo(c *myui.Context, auth *vault.Authenticator) {
	var extras vault.SteamExtras
	if auth.Extras.Steam != nil {
		extras = *auth.Extras.Steam
	}

	display.Text(c, i18n.T("steam.deviceId"), display.TextProps{Type: display.TextSecondary})
	code.Snippet(c, extras.DeviceID, code.SnippetProps{Variant: code.Outlined})

	var data steamData
	if len(extras.SteamData) > 0 {
		_ = json.Unmarshal(extras.SteamData, &data)
	}
	if data.RevocationCode != "" {
		display.Text(c, i18n.T("steam.revocation"), display.TextProps{Type: display.TextSecondary})
		code.Snippet(c, data.RevocationCode, code.SnippetProps{Variant: code.Outlined})
	}
	if len(extras.SessionData) > 0 {
		feedback.Alert(c, i18n.T("steam.sessionActive"), feedback.AlertProps{Type: feedback.Info})
	}
}

// algorithmOf returns the authenticator's parsed algorithm, defaulting to
// SHA-1.
func algorithmOf(auth *vault.Authenticator) otp.Algorithm {
	algorithm, err := otp.ParseAlgorithm(auth.Algorithm)
	if err != nil {
		return otp.SHA1
	}
	return algorithm
}

// groupSpaced inserts a space every four characters for readability.
func groupSpaced(value string) string {
	var builder strings.Builder
	for index, r := range value {
		if index > 0 && index%4 == 0 {
			builder.WriteByte(' ')
		}
		builder.WriteRune(r)
	}
	return builder.String()
}
