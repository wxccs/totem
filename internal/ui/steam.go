package ui

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"
	"github.com/lobehub/lobe-mygo/pkg/lucide"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/steam"
	"github.com/wxccs/totem/internal/vault"
)

// steamSession is the persisted subset of the Steam session state.
type steamSession struct {
	SteamID      string `json:"steamid"`
	OAuthToken   string `json:"oauthtoken"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ConfAction   string `json:"conf_action,omitempty"`
	ConfMinutes  int    `json:"conf_minutes,omitempty"`
}

// steamDialogState is the trade-confirmation dialog state.
type steamDialogState struct {
	open      bool
	authID    string
	username  string
	password  string
	twoFactor string
	remember  bool

	busy          bool
	loggedIn      bool
	errorMsg      string
	status        string
	confirmations []steam.Confirmation

	pollMinutes float64
	pollAction  string
}

// openSteamDialog initializes the confirmation dialog for an authenticator.
func (a *App) openSteamDialog(auth *vault.Authenticator) {
	if auth == nil || auth.Type != secret.TypeSteam {
		return
	}
	a.steamDlg = steamDialogState{
		open:        true,
		authID:      auth.ID,
		remember:    true,
		pollMinutes: float64(a.settings.Steam.PollMinutes),
		pollAction:  a.settings.Steam.PollAction,
	}
	a.steamClient = steam.New(steam.Config{Proxy: a.steamProxy()})
	a.configureSteamClient(auth)

	var session steamSession
	if auth.Extras.Steam != nil && len(auth.Extras.Steam.SessionData) > 0 {
		_ = json.Unmarshal(auth.Extras.Steam.SessionData, &session)
		if session.ConfAction != "" {
			a.steamDlg.pollAction = session.ConfAction
		}
		if session.ConfMinutes > 0 {
			a.steamDlg.pollMinutes = float64(session.ConfMinutes)
		}
	}

	if session.OAuthToken != "" && session.SteamID != "" {
		a.steamDlg.loggedIn = true
		a.steamDlg.status = i18n.T("steam.connected")
		client := a.steamClient
		a.runSteamAsync(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := client.RefreshSession(ctx); err != nil {
				return
			}
			confirmations, err := listSteamConfirmations(ctx, client)
			if err != nil {
				return
			}
			a.bgResults <- func() {
				a.steamDlg.confirmations = confirmations
			}
		})
	}
}

// configureSteamClient fills the client account from the authenticator.
func (a *App) configureSteamClient(auth *vault.Authenticator) {
	account := steam.Account{DeviceID: ""}
	if auth.Extras.Steam != nil {
		account.DeviceID = auth.Extras.Steam.DeviceID
		account.ServerTimeDiff = auth.Extras.Steam.ServerTimeDiff
	}

	var steamData struct {
		IdentitySecret string `json:"identity_secret"`
	}
	if auth.Extras.Steam != nil && len(auth.Extras.Steam.SteamData) > 0 {
		_ = json.Unmarshal(auth.Extras.Steam.SteamData, &steamData)
	}
	account.IdentitySecret = steamData.IdentitySecret

	var session steamSession
	if auth.Extras.Steam != nil && len(auth.Extras.Steam.SessionData) > 0 {
		_ = json.Unmarshal(auth.Extras.Steam.SessionData, &session)
	}
	account.SteamID = session.SteamID
	account.AccessToken = session.OAuthToken
	account.RefreshToken = session.RefreshToken

	a.steamClient.SetAccount(account)
}

// listSteamConfirmations lists pending confirmations, renewing the
// session when Steam no longer accepts the stored access token and
// retrying once.
func listSteamConfirmations(ctx context.Context, client *steam.Client) ([]steam.Confirmation, error) {
	confirmations, err := client.ListConfirmations(ctx)
	if err == nil {
		return confirmations, nil
	}
	if errors.Is(err, steam.ErrNotLoggedIn) {
		if renewErr := client.RenewSession(ctx); renewErr != nil {
			return nil, err
		}
	} else if refreshErr := client.RefreshSession(ctx); refreshErr != nil {
		return nil, err
	}
	return client.ListConfirmations(ctx)
}

// runSteamAsync starts background work that reports back on the main thread.
func (a *App) runSteamAsync(work func()) {
	a.steamDlg.busy = true
	go func() {
		defer func() {
			a.bgResults <- func() { a.steamDlg.busy = false }
		}()
		work()
	}()
}

// steamAuthenticator returns the dialog's authenticator.
func (a *App) steamAuthenticator() *vault.Authenticator {
	if a.vault == nil {
		return nil
	}
	for _, auth := range a.vault.Authenticators {
		if auth.ID == a.steamDlg.authID {
			return auth
		}
	}
	return nil
}

// steamLogin starts the mobile login flow.
func (a *App) steamLogin() {
	auth := a.steamAuthenticator()
	if auth == nil || a.steamClient == nil {
		return
	}
	username := strings.TrimSpace(a.steamDlg.username)
	password := a.steamDlg.password
	if username == "" || password == "" {
		a.steamDlg.errorMsg = i18n.T("steam.loginRequired")
		return
	}
	a.steamDlg.errorMsg = ""
	a.steamDlg.status = i18n.T("steam.loggingIn")

	remember := a.steamDlg.remember
	manualCode := strings.TrimSpace(a.steamDlg.twoFactor)
	authCopy := auth

	a.runSteamAsync(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		result, err := a.steamClient.Login(ctx, username, password, func() (string, error) {
			if manualCode != "" {
				return manualCode, nil
			}
			return otp.Steam(authCopy.Secret, time.Now().UnixMilli(), steamDiffOf(authCopy))
		})
		if err != nil {
			a.bgResults <- func() {
				a.steamDlg.errorMsg = steamErrorText(err)
				a.steamDlg.status = ""
			}
			return
		}

		if err := a.steamClient.RefreshSession(ctx); err != nil {
			a.bgResults <- func() {
				a.steamDlg.errorMsg = i18n.Errorf(err)
			}
			return
		}

		confirmations, err := a.steamClient.ListConfirmations(ctx)
		a.bgResults <- func() {
			a.steamDlg.loggedIn = true
			a.steamDlg.status = i18n.T("steam.connected")
			a.steamDlg.password = ""
			a.steamDlg.twoFactor = ""
			if err == nil {
				a.steamDlg.confirmations = confirmations
			}
			if remember {
				a.persistSteamSession(result)
			}
		}
	})
}

// steamErrorText maps Steam errors to localized messages.
func steamErrorText(err error) string {
	switch {
	case errors.Is(err, steam.ErrInvalidCredentials):
		return i18n.T("steam.error.credentials")
	case errors.Is(err, steam.ErrTwoFactorRequired):
		return i18n.T("steam.error.twoFactor")
	case errors.Is(err, steam.ErrCaptchaRequired):
		return i18n.T("steam.error.captcha")
	case errors.Is(err, steam.ErrEmailAuthRequired):
		return i18n.T("steam.error.email")
	case errors.Is(err, steam.ErrSteamRejected):
		return i18n.T("steam.error.rejected")
	default:
		return i18n.Errorf(err)
	}
}

// persistSteamSession stores the session state in the vault extras.
func (a *App) persistSteamSession(result *steam.LoginResult) {
	auth := a.steamAuthenticator()
	if auth == nil {
		return
	}
	if auth.Extras.Steam == nil {
		auth.Extras.Steam = &vault.SteamExtras{}
	}
	session := steamSession{
		SteamID:      result.SteamID,
		OAuthToken:   result.AccessToken,
		RefreshToken: result.RefreshToken,
		ConfAction:   a.steamDlg.pollAction,
		ConfMinutes:  int(a.steamDlg.pollMinutes),
	}
	data, err := json.Marshal(session)
	if err != nil {
		return
	}
	auth.Extras.Steam.SessionData = data
	auth.UpdatedAt = a.now
	a.saveVault()
}

// steamRefresh reloads the confirmation list.
func (a *App) steamRefresh() {
	if a.steamClient == nil {
		return
	}
	client := a.steamClient
	a.steamDlg.status = i18n.T("steam.refreshing")
	a.runSteamAsync(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		confirmations, err := listSteamConfirmations(ctx, client)
		a.bgResults <- func() {
			if err != nil {
				a.steamDlg.errorMsg = i18n.Errorf(err)
				a.steamDlg.status = ""
				return
			}
			a.steamDlg.confirmations = confirmations
			a.steamDlg.status = ""
		}
	})
}

// steamAct accepts or denies one confirmation.
func (a *App) steamAct(confirmation steam.Confirmation, accept bool) {
	if a.steamClient == nil {
		return
	}
	a.runSteamAsync(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		var err error
		if accept {
			err = a.steamClient.AcceptConfirmation(ctx, confirmation)
		} else {
			err = a.steamClient.DenyConfirmation(ctx, confirmation)
		}
		a.bgResults <- func() {
			if err != nil {
				a.steamDlg.errorMsg = i18n.Errorf(err)
				return
			}
			remaining := make([]steam.Confirmation, 0, len(a.steamDlg.confirmations))
			for _, item := range a.steamDlg.confirmations {
				if item.ID != confirmation.ID {
					remaining = append(remaining, item)
				}
			}
			a.steamDlg.confirmations = remaining
		}
	})
}

// steamActAll accepts or denies every pending confirmation in reverse
// order with the protocol throttle.
func (a *App) steamActAll(accept bool) {
	if a.steamClient == nil || len(a.steamDlg.confirmations) == 0 {
		return
	}
	pending := append([]steam.Confirmation(nil), a.steamDlg.confirmations...)
	a.runSteamAsync(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		for index := len(pending) - 1; index >= 0; index-- {
			if index != len(pending)-1 {
				steam.DefaultThrottle()
			}
			if accept {
				_ = a.steamClient.AcceptConfirmation(ctx, pending[index])
			} else {
				_ = a.steamClient.DenyConfirmation(ctx, pending[index])
			}
		}
		a.bgResults <- func() {
			a.steamDlg.confirmations = nil
			a.steamDlg.status = i18n.T("steam.done")
		}
	})
}

// viewSteamDialog renders the trade-confirmation dialog.
func (a *App) viewSteamDialog(c *myui.Context) {
	if !a.steamDlg.open {
		return
	}
	dlg := &a.steamDlg

	feedback.Modal(c, &dlg.open, feedback.ModalProps{
		Title: i18n.T("steam.title"), Width: 560, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			if !dlg.loggedIn {
				a.viewSteamLogin(c, dlg)
				return
			}
			a.viewSteamConfirmations(c, dlg)
		})
	})

	if !dlg.open {
		a.steamClient = nil
		a.steamDlg = steamDialogState{}
	}
}

// viewSteamLogin renders the login form.
func (a *App) viewSteamLogin(c *myui.Context, dlg *steamDialogState) {
	submit := func() {
		if !dlg.busy {
			a.steamLogin()
		}
	}

	myui.Column(c).Gap(8).Children(func() {
		display.Text(c, i18n.T("steam.loginHint"), display.TextProps{
			Type: display.TextSecondary, FontSize: 12,
		})
		field.Input(c, &dlg.username, field.InputProps{
			Placeholder: i18n.T("steam.username"),
		}).AutoFocus().OnSubmit(submit)
		field.InputPassword(c, &dlg.password, field.InputProps{
			Placeholder: i18n.T("steam.password"),
		}).OnSubmit(submit)
		field.Input(c, &dlg.twoFactor, field.InputProps{
			Placeholder: i18n.T("steam.twoFactorHint"),
		}).OnSubmit(submit)
		myui.Row(c).AlignItems(myui.Center).Children(func() {
			display.Text(c, i18n.T("steam.remember"), display.TextProps{}).Grow(1)
			choice.Checkbox(c, &dlg.remember, "", choice.CheckboxProps{})
		})
		if dlg.errorMsg != "" {
			feedback.Alert(c, dlg.errorMsg, feedback.AlertProps{Type: feedback.Error})
		}
		if dlg.busy {
			display.Text(c, dlg.status, display.TextProps{Type: display.TextSecondary})
		}
		myui.Row(c).Gap(8).Children(func() {
			if action.Button(c, i18n.T("steam.login"), action.ButtonProps{
				Variant: action.Primary,
			}).Clicked() && !dlg.busy {
				a.steamLogin()
			}
			if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
				dlg.open = false
			}
		})
	})
}

// viewSteamConfirmations renders the pending confirmation list.
func (a *App) viewSteamConfirmations(c *myui.Context, dlg *steamDialogState) {
	if dlg.errorMsg != "" {
		feedback.Alert(c, dlg.errorMsg, feedback.AlertProps{Type: feedback.Error})
	}

	myui.Row(c).Gap(8).AlignItems(myui.Center).Children(func() {
		display.Text(c, i18n.T("steam.pending"), display.TextProps{Strong: true}).Grow(1)
		if dlg.busy {
			display.Text(c, dlg.status, display.TextProps{Type: display.TextSecondary, FontSize: 12})
		}
		if action.Button(c, i18n.T("steam.refresh"), action.ButtonProps{}).Clicked() && !dlg.busy {
			a.steamRefresh()
		}
	})

	if len(dlg.confirmations) == 0 {
		display.Empty(c, display.EmptyProps{
			Icon:  lucide.Check(),
			Title: i18n.T("steam.noConfirmations"),
		})
	}

	for _, confirmation := range dlg.confirmations {
		confirmationCopy := confirmation
		myui.Row(c).Key("conf-" + confirmation.ID).Gap(8).AlignItems(myui.Center).
			PaddingY(6).Children(func() {
			myui.Column(c).Grow(1).Gap(2).Children(func() {
				display.Text(c, confirmation.Title, display.TextProps{Strong: true, Rows: 1})
				secondary := strings.TrimSpace(confirmation.Secondary())
				if secondary != "" {
					display.Text(c, secondary, display.TextProps{
						Type: display.TextSecondary, FontSize: 12, Rows: 1,
					})
				}
			})
			if action.ActionIcon(c, lucide.Check(), action.ActionIconProps{
				Title: i18n.T("steam.accept"),
			}).Clicked() {
				a.steamAct(confirmationCopy, true)
			}
			if action.ActionIcon(c, lucide.X(), action.ActionIconProps{
				Title: i18n.T("steam.deny"), Danger: true,
			}).Clicked() {
				a.steamAct(confirmationCopy, false)
			}
		})
	}

	if len(dlg.confirmations) > 0 {
		feedback.Alert(c, i18n.T("steam.acceptAllWarning"), feedback.AlertProps{
			Type: feedback.Warning, NoIcon: true,
		})
		myui.Row(c).Gap(8).Children(func() {
			if action.Button(c, i18n.T("steam.acceptAll"), action.ButtonProps{
				Variant: action.Primary,
			}).Clicked() && !dlg.busy {
				a.steamActAll(true)
			}
			if action.Button(c, i18n.T("steam.denyAll"), action.ButtonProps{}).Clicked() && !dlg.busy {
				a.steamActAll(false)
			}
		})
	}

	a.viewSteamPolling(c, dlg)

	if action.Button(c, i18n.T("common.close"), action.ButtonProps{}).Clicked() {
		dlg.open = false
	}
}

// viewSteamPolling renders the polling settings.
func (a *App) viewSteamPolling(c *myui.Context, dlg *steamDialogState) {
	actionOptions := []field.SelectOption{
		{Value: "notify", Label: i18n.T("steam.poll.notify")},
		{Value: "autoconfirm", Label: i18n.T("steam.poll.autoconfirm")},
		{Value: "silent", Label: i18n.T("steam.poll.silent")},
	}

	myui.Row(c).Gap(12).AlignItems(myui.Center).Children(func() {
		field.InputNumber(c, &dlg.pollMinutes, field.InputNumberProps{
			Min: 1, Max: 1440, Precision: 0,
			Placeholder: i18n.T("steam.pollMinutes"),
		}).Width(160)
		field.Select(c, &dlg.pollAction, field.SelectProps{Options: actionOptions}).Width(180)
		if action.Button(c, i18n.T("steam.saveSettings"), action.ButtonProps{}).Clicked() {
			a.settings.Steam.PollMinutes = int(dlg.pollMinutes)
			a.settings.Steam.PollAction = dlg.pollAction
			a.saveSettings()
			a.persistSteamSession(&steam.LoginResult{
				SteamID:      a.steamClient.Account().SteamID,
				AccessToken:  a.steamClient.Account().AccessToken,
				RefreshToken: a.steamClient.Account().RefreshToken,
			})
		}
	})

	if dlg.pollAction == "autoconfirm" || dlg.pollAction == "silent" {
		feedback.Alert(c, i18n.T("steam.autoconfirmWarning"), feedback.AlertProps{
			Type: feedback.Warning,
		})
	}
}

// steamDiffOf returns the stored Steam server-time offset.
func steamDiffOf(auth *vault.Authenticator) int64 {
	if auth.Extras.Steam == nil {
		return 0
	}
	return auth.Extras.Steam.ServerTimeDiff
}

// steamPollTick polls one Steam account when due.
func (a *App) steamPollTick() {
	if a.settings.Steam.PollAction == "" || a.vault == nil {
		return
	}
	// Only the first Steam authenticator with a remembered session polls;
	// a single account is polled serially per the protocol.
	for _, auth := range a.vault.Authenticators {
		if auth.Type != secret.TypeSteam || auth.Locked || auth.Extras.Steam == nil {
			continue
		}
		if len(auth.Extras.Steam.SessionData) == 0 {
			continue
		}
		if a.steamPollerFor(auth) != nil {
			return
		}
		a.startSteamPoller(auth)
	}
}

// steamPollerFor reports the active poller for an authenticator.
func (a *App) steamPollerFor(auth *vault.Authenticator) *steam.Poller {
	return a.steamPollers[auth.ID]
}

// startSteamPoller begins background polling for one authenticator.
func (a *App) startSteamPoller(auth *vault.Authenticator) {
	client := steam.New(steam.Config{Proxy: a.steamProxy()})
	a.configureSteamClientWith(client, auth)

	minutes := a.settings.Steam.PollMinutes
	if minutes <= 0 {
		minutes = 5
	}
	action := steam.Action(a.settings.Steam.PollAction)
	poller := &steam.Poller{
		Action:   action,
		Throttle: steam.DefaultThrottle,
		List: func(ctx context.Context) ([]steam.Confirmation, error) {
			return listSteamConfirmations(ctx, client)
		},
		Accept: func(ctx context.Context, confirmation steam.Confirmation) error {
			return client.AcceptConfirmation(ctx, confirmation)
		},
		OnNew: func(confirmations []steam.Confirmation) {
			a.bgResults <- func() {
				a.errorBanner = i18n.Format("steam.newConfirmations", map[string]string{
					"count": strconv.Itoa(len(confirmations)),
				})
			}
		},
		OnError: func(err error) {
			a.bgResults <- func() {
				a.errorBanner = i18n.Errorf(err)
			}
		},
	}
	a.steamPollers[auth.ID] = poller

	interval := time.Duration(minutes) * time.Minute
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-a.steamPollStop:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				_ = poller.Step(ctx)
				cancel()
			}
		}
	}()
}

// configureSteamClientWith fills a client account from an authenticator.
func (a *App) configureSteamClientWith(client *steam.Client, auth *vault.Authenticator) {
	if auth.Extras.Steam == nil {
		return
	}
	var steamData struct {
		IdentitySecret string `json:"identity_secret"`
	}
	if len(auth.Extras.Steam.SteamData) > 0 {
		_ = json.Unmarshal(auth.Extras.Steam.SteamData, &steamData)
	}
	var session steamSession
	if len(auth.Extras.Steam.SessionData) > 0 {
		_ = json.Unmarshal(auth.Extras.Steam.SessionData, &session)
	}
	client.SetAccount(steam.Account{
		SteamID:        session.SteamID,
		AccessToken:    session.OAuthToken,
		RefreshToken:   session.RefreshToken,
		IdentitySecret: steamData.IdentitySecret,
		DeviceID:       auth.Extras.Steam.DeviceID,
		ServerTimeDiff: auth.Extras.Steam.ServerTimeDiff,
	})
}
