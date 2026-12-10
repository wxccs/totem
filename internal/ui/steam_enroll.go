package ui

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	myui "github.com/egoist/mygo/ui"
	"github.com/google/uuid"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/steam"
	"github.com/wxccs/totem/internal/vault"
)

// Enrollment wizard steps.
const (
	enrollStepCredentials = "credentials"
	enrollStepCode        = "code"
	enrollStepActivation  = "activation"
	enrollStepDone        = "done"
)

// steamEnrollState is the "create Steam Guard authenticator" dialog state.
type steamEnrollState struct {
	open bool
	step string

	username   string
	password   string
	code       string
	activation string

	busy     bool
	errorMsg string
	status   string

	// codeType is the Steam Guard code the login needs (2 email, 3
	// device); nextStep is ETwoFactorNextStep of the enrollment.
	codeType int
	nextStep int
	authID   string

	// gen invalidates background results when the dialog restarts, so a
	// cancelled sign-in never creates an authenticator.
	gen int

	client  *steam.Client
	session *steam.LoginSession
}

// newSteamClient builds the client for enrollment; tests replace it.
func (a *App) newSteamClient() *steam.Client {
	if a.steamClientFactory != nil {
		return a.steamClientFactory()
	}
	return steam.New(steam.Config{Proxy: a.steamProxy()})
}

// openSteamEnrollment starts the create-authenticator flow.
func (a *App) openSteamEnrollment() {
	gen := a.enroll.gen + 1
	a.enroll = steamEnrollState{open: true, step: enrollStepCredentials, gen: gen}
}

// openSteamEnrollResume finishes the activation of a pending entry.
func (a *App) openSteamEnrollResume(auth *vault.Authenticator) {
	if auth == nil || auth.Type != secret.TypeSteam || !auth.Pending {
		return
	}
	client := a.newSteamClient()
	a.configureSteamClientWith(client, auth)
	step := 0
	if auth.Extras.Steam != nil {
		step = auth.Extras.Steam.EnrollmentStep
	}
	a.enroll = steamEnrollState{
		open: true, step: enrollStepActivation, authID: auth.ID,
		nextStep: step, username: auth.Name, client: client,
		gen: a.enroll.gen + 1,
	}
}

// viewSteamEnroll renders the enrollment dialog.
func (a *App) viewSteamEnroll(c *myui.Context) {
	if !a.enroll.open {
		return
	}
	enroll := &a.enroll

	feedback.Modal(c, &enroll.open, feedback.ModalProps{
		Title: i18n.T("steam.enroll.title"), Width: 460, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			switch enroll.step {
			case enrollStepCode:
				a.viewSteamEnrollCode(c, enroll)
			case enrollStepActivation:
				a.viewSteamEnrollActivation(c, enroll)
			case enrollStepDone:
				a.viewSteamEnrollDone(c, enroll)
			default:
				a.viewSteamEnrollCredentials(c, enroll)
			}
		})
	})

	if !enroll.open {
		if pending := a.authenticatorByID(enroll.authID); pending != nil && pending.Pending {
			a.updateBanner = i18n.T("steam.enroll.pendingSaved")
		}
		gen := enroll.gen + 1
		a.enroll = steamEnrollState{gen: gen}
	}
}

// viewSteamEnrollCredentials renders the sign-in step.
func (a *App) viewSteamEnrollCredentials(c *myui.Context, enroll *steamEnrollState) {
	submit := func() {
		if !enroll.busy {
			a.submitSteamEnrollCredentials()
		}
	}

	display.Text(c, i18n.T("steam.enroll.hint"), display.TextProps{
		Type: display.TextSecondary, FontSize: 12,
	})
	field.Input(c, &enroll.username, field.InputProps{
		Placeholder: i18n.T("steam.username"),
	}).AutoFocus().OnSubmit(submit)
	field.InputPassword(c, &enroll.password, field.InputProps{
		Placeholder: i18n.T("steam.password"),
	}).OnSubmit(submit)
	a.viewSteamEnrollFooter(c, enroll, i18n.T("steam.enroll.begin"), submit)
}

// viewSteamEnrollCode renders the Steam Guard login code step.
func (a *App) viewSteamEnrollCode(c *myui.Context, enroll *steamEnrollState) {
	hint := i18n.T("steam.enroll.codeHintEmail")
	if enroll.codeType == 3 {
		hint = i18n.T("steam.enroll.codeHintDevice")
	}
	submit := func() {
		if !enroll.busy {
			a.submitSteamEnrollCode()
		}
	}

	display.Text(c, hint, display.TextProps{
		Type: display.TextSecondary, FontSize: 12,
	})
	field.Input(c, &enroll.code, field.InputProps{
		Placeholder: i18n.T("steam.enroll.code"),
	}).AutoFocus().OnSubmit(submit)
	a.viewSteamEnrollFooter(c, enroll, i18n.T("common.ok"), submit)
}

// viewSteamEnrollActivation renders the activation code step.
func (a *App) viewSteamEnrollActivation(c *myui.Context, enroll *steamEnrollState) {
	hint := i18n.T("steam.enroll.activationHintEmail")
	if enroll.nextStep == 2 {
		hint = i18n.T("steam.enroll.activationHintSMS")
	}
	submit := func() {
		if !enroll.busy {
			a.submitSteamEnrollActivation(strings.TrimSpace(enroll.activation))
		}
	}

	display.Text(c, hint, display.TextProps{
		Type: display.TextSecondary, FontSize: 12,
	})
	field.Input(c, &enroll.activation, field.InputProps{
		Placeholder: i18n.T("steam.enroll.activation"),
	}).AutoFocus().OnSubmit(submit)
	a.viewSteamEnrollFooter(c, enroll, i18n.T("steam.enroll.complete"), submit)
}

// viewSteamEnrollDone renders the completion step.
func (a *App) viewSteamEnrollDone(c *myui.Context, enroll *steamEnrollState) {
	display.Text(c, i18n.T("steam.enroll.done"), display.TextProps{})
	myui.Row(c).Gap(8).Justify(myui.End).Children(func() {
		if action.Button(c, i18n.T("common.close"), action.ButtonProps{Variant: action.Primary}).Clicked() {
			enroll.open = false
		}
	})
}

// viewSteamEnrollFooter renders the status, error and dialog buttons.
func (a *App) viewSteamEnrollFooter(c *myui.Context, enroll *steamEnrollState, submitLabel string, submit func()) {
	if enroll.errorMsg != "" {
		feedback.Alert(c, enroll.errorMsg, feedback.AlertProps{Type: feedback.Error})
	}
	if enroll.busy && enroll.status != "" {
		display.Text(c, enroll.status, display.TextProps{Type: display.TextSecondary, FontSize: 12})
	}
	myui.Row(c).Gap(8).Justify(myui.End).Children(func() {
		if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
			enroll.open = false
		}
		if action.Button(c, submitLabel, action.ButtonProps{Variant: action.Primary}).Clicked() && !enroll.busy {
			submit()
		}
	})
}

// submitSteamEnrollCredentials starts the Steam login.
func (a *App) submitSteamEnrollCredentials() {
	const fn = "internal.ui.App.submitSteamEnrollCredentials"
	log := logging.WithFn(a.logger, fn)

	enroll := &a.enroll
	enroll.errorMsg = ""
	enroll.username = strings.TrimSpace(enroll.username)
	if enroll.username == "" || enroll.password == "" {
		enroll.errorMsg = i18n.T("steam.loginRequired")
		return
	}
	client := a.newSteamClient()
	enroll.client = client
	username, password := enroll.username, enroll.password
	gen := enroll.gen
	enroll.busy = true
	enroll.status = i18n.T("steam.enroll.busyLogin")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		session, err := client.BeginLogin(ctx, username, password)
		a.bgResults <- func() {
			if a.enroll.gen != gen {
				return
			}
			enroll.busy = false
			enroll.status = ""
			if err != nil {
				log.Warn("Steam login start failed", "error", err)
				enroll.errorMsg = steamErrorText(err)
				return
			}
			enroll.session = session
			enroll.codeType = session.RequiredCodeType()
			if enroll.codeType == 0 {
				a.startSteamEnrollPolling(gen)
				return
			}
			enroll.step = enrollStepCode
		}
	}()
}

// submitSteamEnrollCode submits the Steam Guard login code and starts
// polling for the session tokens.
func (a *App) submitSteamEnrollCode() {
	enroll := &a.enroll
	enroll.errorMsg = ""
	code := strings.TrimSpace(enroll.code)
	if code == "" {
		enroll.errorMsg = i18n.T("steam.enroll.codeRequired")
		return
	}
	session, client := enroll.session, enroll.client
	if session == nil || client == nil {
		enroll.errorMsg = i18n.Errorf(errors.New("login session is missing"))
		return
	}
	gen := enroll.gen
	enroll.busy = true
	enroll.status = i18n.T("steam.enroll.busyLogin")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := session.SubmitCode(ctx, code); err != nil {
			a.bgResults <- func() {
				if a.enroll.gen != gen {
					return
				}
				enroll.busy = false
				enroll.status = ""
				enroll.errorMsg = steamErrorText(err)
			}
			return
		}
		a.bgResults <- func() {
			if a.enroll.gen != gen {
				return
			}
			a.startSteamEnrollPolling(gen)
		}
	}()
}

// startSteamEnrollPolling waits for the login tokens and then creates the
// authenticator. Main thread only.
func (a *App) startSteamEnrollPolling(gen int) {
	enroll := &a.enroll
	session, client := enroll.session, enroll.client
	if session == nil || client == nil {
		return
	}
	enroll.busy = true
	enroll.status = i18n.T("steam.enroll.busyLogin")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		result, err := session.Poll(ctx)
		a.bgResults <- func() {
			if a.enroll.gen != gen {
				return
			}
			if err != nil {
				enroll.busy = false
				enroll.status = ""
				enroll.errorMsg = steamErrorText(err)
				return
			}
			a.beginSteamEnrollment(result, gen)
		}
	}()
}

// beginSteamEnrollment adds the mobile authenticator and stores the entry
// in the vault immediately as pending, so a failed activation can resume.
func (a *App) beginSteamEnrollment(result *steam.LoginResult, gen int) {
	const fn = "internal.ui.App.beginSteamEnrollment"
	log := logging.WithFn(a.logger, fn)

	enroll := &a.enroll
	client := enroll.client
	if client == nil {
		return
	}
	enroll.busy = true
	enroll.status = i18n.T("steam.enroll.busyCreate")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		deviceID := "android:" + uuid.NewString()
		enrollment, err := client.AddAuthenticator(ctx, deviceID)
		a.bgResults <- func() {
			if a.enroll.gen != gen {
				return
			}
			if err != nil {
				enroll.busy = false
				enroll.status = ""
				switch {
				case errors.Is(err, steam.ErrPhoneRequired):
					enroll.errorMsg = i18n.T("steam.enroll.phoneRequired")
				default:
					log.Warn("adding the Steam authenticator failed", "error", err)
					enroll.errorMsg = steamErrorText(err)
				}
				return
			}
			auth, authErr := a.storePendingSteamAuth(result, enrollment, deviceID)
			if authErr != nil {
				enroll.busy = false
				enroll.status = ""
				enroll.errorMsg = i18n.Errorf(authErr)
				return
			}
			enroll.authID = auth.ID
			enroll.nextStep = enrollment.NextStep
			log.Info("Steam authenticator added; waiting for activation",
				"nextStep", enrollment.NextStep)
			if enrollment.NextStep == 2 || enrollment.NextStep == 3 {
				enroll.busy = false
				enroll.status = ""
				enroll.step = enrollStepActivation
				return
			}
			a.submitSteamEnrollActivation("")
		}
	}()
}

// storePendingSteamAuth writes the not-yet-activated authenticator into
// the vault. Main thread only.
func (a *App) storePendingSteamAuth(result *steam.LoginResult, enrollment *steam.EnrollmentResult, deviceID string) (*vault.Authenticator, error) {
	if a.vault == nil {
		return nil, errors.New("vault is locked")
	}
	secretBytes, err := steam.DecodeBase64Secret(enrollment.SharedSecret)
	if err != nil {
		return nil, err
	}
	steamData, err := json.Marshal(map[string]string{
		"identity_secret": enrollment.IdentitySecret,
	})
	if err != nil {
		return nil, err
	}
	sessionData, err := json.Marshal(steamSession{
		SteamID:      result.SteamID,
		OAuthToken:   result.AccessToken,
		RefreshToken: result.RefreshToken,
	})
	if err != nil {
		return nil, err
	}

	auth := &vault.Authenticator{
		ID:        uuid.NewString(),
		Order:     a.vault.NextOrder,
		Name:      a.enroll.username,
		Issuer:    "Steam",
		Type:      secret.TypeSteam,
		Secret:    secretBytes,
		Digits:    5,
		Period:    30,
		Algorithm: "SHA1",
		Icon:      vault.Icon{Kind: "preset", Value: "default"},
		CreatedAt: a.now,
		UpdatedAt: a.now,
		Pending:   true,
		Extras: vault.Extras{Steam: &vault.SteamExtras{
			DeviceID:       deviceID,
			SteamData:      steamData,
			SessionData:    sessionData,
			EnrollmentStep: enrollment.NextStep,
		}},
	}
	a.vault.Authenticators = append(a.vault.Authenticators, auth)
	a.vault.NextOrder++
	a.vault.UpdatedAt = a.now
	a.saveVault()
	return auth, nil
}

// submitSteamEnrollActivation finalizes the enrollment with the activation
// code and promotes the pending entry.
func (a *App) submitSteamEnrollActivation(code string) {
	const fn = "internal.ui.App.submitSteamEnrollActivation"
	log := logging.WithFn(a.logger, fn)

	enroll := &a.enroll
	enroll.errorMsg = ""
	auth := a.authenticatorByID(enroll.authID)
	if auth == nil || auth.Extras.Steam == nil {
		enroll.errorMsg = i18n.Errorf(errors.New("pending authenticator is missing"))
		return
	}
	client := enroll.client
	if client == nil {
		enroll.errorMsg = i18n.Errorf(errors.New("steam client is missing"))
		return
	}
	shared := append([]byte(nil), auth.Secret...)
	enroll.busy = true
	enroll.status = i18n.T("steam.enroll.busyActivate")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		// A resumed enrollment may hold an access token near expiry; the
		// refresh token renews it before the final steps.
		_ = client.RefreshSession(ctx)
		err := client.FinalizeEnrollment(ctx, code, func(unixSeconds int64) (string, error) {
			return otp.Steam(shared, unixSeconds*1000, 0)
		}, 10)
		a.bgResults <- func() {
			enroll.busy = false
			enroll.status = ""
			if err != nil {
				log.Warn("finalizing the Steam enrollment failed", "error", err)
				switch {
				case errors.Is(err, steam.ErrActivationCodeRejected):
					enroll.errorMsg = i18n.T("steam.enroll.activationRejected")
				default:
					enroll.errorMsg = steamErrorText(err)
				}
				return
			}

			auth.Pending = false
			auth.Extras.Steam.EnrollmentStep = 0
			auth.UpdatedAt = a.now
			account := client.Account()
			if sessionData, err := json.Marshal(steamSession{
				SteamID:      account.SteamID,
				OAuthToken:   account.AccessToken,
				RefreshToken: account.RefreshToken,
			}); err == nil {
				auth.Extras.Steam.SessionData = sessionData
			}
			a.saveVault()

			// Best effort: the "authenticator added" email.
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				if err := client.SendEnrollmentEmail(ctx); err != nil {
					log.Warn("sending the enrollment email failed", "error", err)
				}
			}()

			log.Info("Steam enrollment complete", "name", auth.Name)
			enroll.step = enrollStepDone
		}
	}()
}

// authenticatorByID finds a vault entry.
func (a *App) authenticatorByID(id string) *vault.Authenticator {
	if a.vault == nil {
		return nil
	}
	for _, auth := range a.vault.Authenticators {
		if auth.ID == id {
			return auth
		}
	}
	return nil
}
