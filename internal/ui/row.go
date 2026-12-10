package ui

import (
	"strconv"

	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/overlay"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

// viewRow renders one authenticator row.
func (a *App) viewRow(c *myui.Context, auth *vault.Authenticator) {
	a.viewRowWithHandle(c, auth, nil)
}

// viewRowWithHandle renders a row and, when handle is non-nil, lets the
// sortable list place its drag grip first.
func (a *App) viewRowWithHandle(c *myui.Context, auth *vault.Authenticator, handle func()) {
	tk := theme.TokensOf(c)
	row := myui.Row(c).Key(auth.ID).
		FillWidth().Clip().
		PaddingX(12).PaddingY(10).Gap(12).AlignItems(myui.Center).
		Radius(tk.BorderRadius).Border(1, tk.Border)

	row.Children(func() {
		if handle != nil {
			handle()
		}

		avatarProps := display.AvatarProps{Size: 44, Shape: display.AvatarCircle}
		if source := iconSource(auth); source != nil {
			avatarProps.Image = source
		}
		display.Avatar(c, auth.Name, avatarProps)

		myui.Column(c).Grow(1).Gap(4).Children(func() {
			myui.Row(c).Gap(8).AlignItems(myui.Center).Children(func() {
				a.viewRowName(c, auth)
				if auth.Issuer != "" {
					display.Tag(c, auth.Issuer, display.TagProps{})
				}
				if auth.Locked {
					display.Tag(c, i18n.T("row.locked"), display.TagProps{Color: display.TagWarning})
				}
				if auth.Pending {
					display.Tag(c, i18n.T("row.pending"), display.TagProps{Color: display.TagWarning})
				}
				if auth.Type == secret.TypeHOTP {
					display.Tag(c, i18n.Format("row.hotpCounter", map[string]string{
						"counter": strconv.FormatUint(auth.Counter, 10),
					}), display.TagProps{})
				}
			})

			if auth.Pending {
				display.Text(c, i18n.T("row.pendingHint"), display.TextProps{
					Type: display.TextSecondary, FontSize: 12,
				}).SingleLine()
				return
			}
			if a.model.CodeVisible(auth, a.now) {
				if code, err := a.codeFor(auth, a.now); err == nil {
					display.Text(c, formatCode(code), display.TextProps{
						FontSize: 24, Code: true, Strong: true,
					}).Font(codeFontFamily).SingleLine()
					return
				}
			}
			display.Text(c, "- - - - - -", display.TextProps{
				FontSize: 24, Code: true, Type: display.TextSecondary,
			}).Font(codeFontFamily).SingleLine()
		})

		if auth.AutoRefresh && auth.Type != secret.TypeHOTP {
			feedback.Progress(c, a.model.Remaining(auth, a.now)*100, feedback.ProgressProps{
				Type: feedback.ProgressCircle, Size: theme.Small,
			})
		}

		if row.Hovered() {
			if key := action.ActionIconGroup(c.Key(auth.ID+"-actions"), action.ActionIconGroupProps{
				Size: theme.Small,
				Items: []action.ActionGroupItem{
					{Key: "show", Icon: lucide.Eye(), Label: i18n.T("row.showCode")},
					{Key: "copy", Icon: lucide.Copy(), Label: i18n.T("row.copyCode")},
				},
			}); key != "" {
				a.handleRowAction(c, auth, key)
			}
		}
	})

	if key := overlay.ContextMenu(c, row, overlay.DropdownMenuProps{Items: a.rowMenu(auth)}); key != "" {
		a.handleRowAction(c, auth, key)
	}

	if row.DoubleClicked() {
		if auth.Pending {
			a.openSteamEnrollResume(auth)
			return
		}
		a.copyRowCode(c, auth, false)
	} else if row.Clicked() {
		if auth.Pending {
			a.openSteamEnrollResume(auth)
			return
		}
		a.showRowCode(auth)
	}
}

// viewRowName renders the name, highlighting the search match.
func (a *App) viewRowName(c *myui.Context, auth *vault.Authenticator) {
	if a.model.SearchActive() {
		if before, match, after, ok := a.model.SplitMatch(auth.Name); ok {
			if before != "" {
				display.Text(c, before, display.TextProps{Strong: true})
			}
			display.Tag(c, match, display.TagProps{Color: display.TagInfo})
			if after != "" {
				display.Text(c, after, display.TextProps{Strong: true})
			}
			return
		}
	}
	display.Text(c, auth.Name, display.TextProps{Strong: true, Rows: 1}).
		Shrink(1).Tooltip(auth.Name)
}

// rowMenu builds the type-trimmed context menu.
func (a *App) rowMenu(auth *vault.Authenticator) []overlay.MenuItem {
	if auth.Pending {
		return []overlay.MenuItem{
			{Key: "complete", Label: i18n.T("row.completeEnrollment"), Icon: lucide.ShieldCheck()},
			{Divider: true},
			{Key: "delete", Label: i18n.T("row.delete"), Icon: lucide.Trash2(), Danger: true},
		}
	}
	items := []overlay.MenuItem{
		{Key: "show", Label: i18n.T("row.showCode"), Icon: lucide.Eye()},
		{Key: "copy", Label: i18n.T("row.copyCode"), Icon: lucide.Copy()},
		{Divider: true},
		{Key: "edit", Label: i18n.T("row.edit"), Icon: lucide.SquarePen()},
	}

	if auth.Type != secret.TypeHOTP {
		items = append(items, overlay.MenuItem{
			Key: "autorefresh", Label: i18n.T("row.autoRefresh"), Icon: lucide.RefreshCw(),
		})
	}
	items = append(items, overlay.MenuItem{
		Key: "copyoncode", Label: i18n.T("row.copyOnNewCode"), Icon: lucide.Clipboard(),
	})
	items = append(items, overlay.MenuItem{
		Key: "hotkey", Label: i18n.T("row.shortcutKey"), Icon: lucide.Keyboard(),
	})
	items = append(items, overlay.MenuItem{Divider: true})

	lockLabel := i18n.T("row.lock")
	if auth.Locked {
		lockLabel = i18n.T("row.unlock")
	}
	items = append(items, overlay.MenuItem{Key: "lock", Label: lockLabel, Icon: lucide.Lock()})

	switch auth.Type {
	case secret.TypeTOTP, secret.TypeHOTP:
		items = append(items, overlay.MenuItem{
			Key: "secret", Label: i18n.T("row.showSecret"), Icon: lucide.KeyRound(),
		})
	case secret.TypeBattleNet:
		items = append(items, overlay.MenuItem{
			Key: "serial", Label: i18n.T("row.showSerial"), Icon: lucide.Shield(),
		})
	case secret.TypeSteam:
		items = append(items,
			overlay.MenuItem{Key: "steam", Label: i18n.T("row.showSteam"), Icon: lucide.Gamepad2()},
			overlay.MenuItem{Key: "confirmations", Label: i18n.T("row.confirmations"), Icon: lucide.ShieldCheck()},
		)
	}

	items = append(items, overlay.MenuItem{Divider: true},
		overlay.MenuItem{Key: "delete", Label: i18n.T("row.delete"), Icon: lucide.Trash2(), Danger: true})
	return items
}

// handleRowAction dispatches a row menu or hover action.
func (a *App) handleRowAction(c *myui.Context, auth *vault.Authenticator, key string) {
	switch key {
	case "complete":
		a.openSteamEnrollResume(auth)
	case "show":
		if auth.Pending {
			a.openSteamEnrollResume(auth)
			return
		}
		a.showRowCode(auth)
	case "copy":
		if auth.Pending {
			a.openSteamEnrollResume(auth)
			return
		}
		a.copyRowCode(c, auth, false)
	case "edit":
		a.openEditDialog(auth)
	case "autorefresh":
		auth.AutoRefresh = !auth.AutoRefresh
		auth.UpdatedAt = a.now
		a.saveVault()
	case "copyoncode":
		auth.CopyOnCode = !auth.CopyOnCode
		auth.UpdatedAt = a.now
		a.saveVault()
	case "lock":
		a.lockAuth = auth
		a.lockUnlocking = auth.Locked
		a.lockPassword = ""
		a.lockError = ""
		a.lockOpen = true
	case "hotkey":
		a.hotkeyAuth = auth
		a.hotkeyValue = ""
		a.hotkeyAction = "copy"
		a.hotkeyError = ""
		a.hotkeyOpen = true
	case "secret":
		a.openSecretDialog(auth)
	case "serial", "steam":
		a.infoAuth = auth
		a.infoOpen = true
	case "confirmations":
		a.openSteamDialog(auth)
	case "delete":
		a.deleteAuth = auth
		a.deleteOpen = true
	}
}

// showRowCode reveals the code, asking for the lock password first when the
// authenticator is locked.
func (a *App) showRowCode(auth *vault.Authenticator) {
	if auth.Locked {
		a.lockAuth = auth
		a.lockUnlocking = true
		a.lockCopyAfter = true
		a.lockPassword = ""
		a.lockError = ""
		a.lockOpen = true
		return
	}
	a.model.ShowCode(auth, a.now)
	if auth.Type == secret.TypeHOTP {
		a.saveVault()
	}
}

// copyRowCode copies the code, asking for the lock password first when
// needed.
func (a *App) copyRowCode(c *myui.Context, auth *vault.Authenticator, afterUnlock bool) {
	if auth.Locked {
		if !afterUnlock {
			a.lockAuth = auth
			a.lockUnlocking = true
			a.lockCopyAfter = true
			a.lockPassword = ""
			a.lockError = ""
			a.lockOpen = true
			return
		}
		return
	}
	a.copyCode(c, auth)
}

// openSecretDialog shows the secret dialog for an unlocked authenticator.
func (a *App) openSecretDialog(auth *vault.Authenticator) {
	if auth.Locked {
		a.lockAuth = auth
		a.lockUnlocking = true
		a.lockCopyAfter = false
		a.lockPassword = ""
		a.lockError = ""
		a.lockOpen = true
		return
	}
	a.secretAuth = auth
	a.secretOpen = true
}
