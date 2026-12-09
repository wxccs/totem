package ui

import (
	"errors"
	"strings"
	"time"

	myui "github.com/egoist/mygo/ui"
	"github.com/google/uuid"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"
	"github.com/lobehub/lobe-mygo/pkg/nav"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/otpauth"
	"github.com/wxccs/totem/internal/qr"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

type wizardTemplate struct {
	Key        string
	LabelKey   string
	Type       secret.Type
	Issuer     string
	ImportOnly bool
}

// errEmptySecret is reported when the wizard input decodes to no bytes.
var errEmptySecret = errors.New("empty Base32 secret")

var wizardTemplates = []wizardTemplate{
	{Key: "generic-totp", LabelKey: "wizard.template.genericTOTP", Type: secret.TypeTOTP},
	{Key: "hotp", LabelKey: "wizard.template.hotp", Type: secret.TypeHOTP},
	{Key: "google", LabelKey: "wizard.template.google", Type: secret.TypeTOTP, Issuer: "Google"},
	{Key: "microsoft", LabelKey: "wizard.template.microsoft", Type: secret.TypeTOTP, Issuer: "Microsoft"},
	{Key: "guildwars", LabelKey: "wizard.template.guildwars", Type: secret.TypeTOTP, Issuer: "Guild Wars 2"},
	{Key: "okta", LabelKey: "wizard.template.okta", Type: secret.TypeTOTP, Issuer: "Okta Verify"},
	{Key: "steam", LabelKey: "wizard.template.steam", Type: secret.TypeSteam, Issuer: "Steam", ImportOnly: true},
	{Key: "battlenet", LabelKey: "wizard.template.battlenet", Type: secret.TypeBattleNet, Issuer: "Battle.net", ImportOnly: true},
	{Key: "trion", LabelKey: "wizard.template.trion", Type: secret.TypeTrion, Issuer: "Trion", ImportOnly: true},
}

// wizardState is the add-authenticator wizard state.
type wizardState struct {
	open bool
	step int

	templateKey string
	typ         secret.Type
	name        string
	issuer      string

	secretText  string
	secretBytes []byte
	uri         string
	qrSource    string
	metadata    map[string]string

	digits    float64
	period    float64
	algorithm string
	counter   float64

	icon        string
	customIcon  string
	iconError   string
	verifyMatch bool
	errorMsg    string
}

// openWizard resets and opens the wizard.
func (a *App) openWizard() {
	a.wizard = wizardState{
		open: true, step: 0,
		digits: 6, period: 30, algorithm: string(otp.SHA1),
		icon: "default",
	}
}

// findTemplate returns a template by key.
func findTemplate(key string) (wizardTemplate, bool) {
	for _, template := range wizardTemplates {
		if template.Key == key {
			return template, true
		}
	}
	return wizardTemplate{}, false
}

// viewWizard renders the wizard modal.
func (a *App) viewWizard(c *myui.Context) {
	w := &a.wizard
	if !w.open {
		return
	}

	feedback.Modal(c, &w.open, feedback.ModalProps{
		Title: i18n.T("wizard.title"), Width: 600, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(16).Children(func() {
			nav.Steps(c, nav.StepsProps{
				Items: []nav.StepItem{
					{Title: i18n.T("wizard.step.template")},
					{Title: i18n.T("wizard.step.input")},
					{Title: i18n.T("wizard.step.verify")},
					{Title: i18n.T("wizard.step.details")},
				},
				Current: w.step,
			})

			switch w.step {
			case 0:
				a.viewWizardTemplate(c, w)
			case 1:
				a.viewWizardInput(c, w)
			case 2:
				a.viewWizardVerify(c, w)
			case 3:
				a.viewWizardDetails(c, w)
			}

			if w.errorMsg != "" {
				feedback.Alert(c, w.errorMsg, feedback.AlertProps{Type: feedback.Error})
			}

			myui.Row(c).Gap(8).AlignItems(myui.Center).Children(func() {
				if w.step > 0 {
					if action.Button(c, i18n.T("common.back"), action.ButtonProps{}).Clicked() {
						w.step--
						w.errorMsg = ""
					}
				}
				myui.Spacer(c)
				if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
					w.open = false
				}
				if w.step < 3 {
					if action.Button(c, i18n.T("common.next"), action.ButtonProps{Variant: action.Primary}).Clicked() {
						a.wizardNext(w)
					}
				} else {
					if action.Button(c, i18n.T("common.finish"), action.ButtonProps{Variant: action.Primary}).Clicked() {
						a.wizardFinish(c, w)
					}
				}
			})
		})
	})
}

// viewWizardTemplate renders step 1: template selection.
func (a *App) viewWizardTemplate(c *myui.Context, w *wizardState) {
	items := make([]display.ListItem, 0, len(wizardTemplates))
	for _, template := range wizardTemplates {
		item := display.ListItem{
			Key:   template.Key,
			Label: i18n.T(template.LabelKey),
		}
		if template.ImportOnly {
			item.Description = i18n.T("wizard.input.importOnly")
		}
		items = append(items, item)
	}

	if key := display.List(c, display.ListProps{Items: items, Active: w.templateKey, Compact: true}); key != "" {
		w.templateKey = key
		w.errorMsg = ""
	}

	display.Text(c, i18n.T("wizard.compat"), display.TextProps{
		Type: display.TextSecondary, FontSize: 12,
	})
}

// viewWizardInput renders step 2: secret, URI or QR input.
func (a *App) viewWizardInput(c *myui.Context, w *wizardState) {
	template, _ := findTemplate(w.templateKey)
	if template.ImportOnly {
		feedback.Alert(c, i18n.T("wizard.input.importOnly"), feedback.AlertProps{Type: feedback.Warning})
		return
	}

	field.Input(c, &w.secretText, field.InputProps{
		Placeholder: i18n.T("wizard.input.secretLabel"),
	})
	field.Input(c, &w.uri, field.InputProps{
		Placeholder: i18n.T("wizard.input.uriLabel"),
	})

	myui.Row(c).Gap(8).AlignItems(myui.Center).Children(func() {
		field.Input(c, &w.qrSource, field.InputProps{
			Placeholder: i18n.T("wizard.input.qrLabel"),
		}).Grow(1)
		if action.Button(c, i18n.T("wizard.input.qrDecode"), action.ButtonProps{}).Clicked() {
			a.decodeWizardQR(w)
		}
	})

	myui.Row(c).Gap(12).Children(func() {
		field.InputNumber(c, &w.digits, field.InputNumberProps{
			Min: 1, Max: 9, Precision: 0, Placeholder: i18n.T("wizard.details.digitsLabel"),
		}).Width(140)
		field.InputNumber(c, &w.period, field.InputNumberProps{
			Min: 1, Max: 3600, Precision: 0, Placeholder: i18n.T("wizard.details.periodLabel"),
		}).Width(160)

		algorithmOptions := []field.SelectOption{
			{Value: string(otp.SHA1), Label: string(otp.SHA1)},
			{Value: string(otp.SHA256), Label: string(otp.SHA256)},
			{Value: string(otp.SHA512), Label: string(otp.SHA512)},
		}
		field.Select(c, &w.algorithm, field.SelectProps{Options: algorithmOptions}).Width(160)
	})

	if w.typ == secret.TypeHOTP {
		field.InputNumber(c, &w.counter, field.InputNumberProps{
			Min: 0, Precision: 0, Placeholder: i18n.T("wizard.details.counterLabel"),
		}).Width(160)
	}
}

// viewWizardVerify renders step 3: two-phase code confirmation.
func (a *App) viewWizardVerify(c *myui.Context, w *wizardState) {
	code, err := wizardCode(w, a.now)
	if err != nil {
		feedback.Alert(c, i18n.Errorf(err), feedback.AlertProps{Type: feedback.Error})
		return
	}

	display.Text(c, i18n.Format("wizard.verify.prompt", map[string]string{
		"code": formatCode(code),
	}), display.TextProps{FontSize: 28, Code: true, Strong: true}).Font(codeFontFamily)

	choice.Checkbox(c, &w.verifyMatch, i18n.T("wizard.verify.match"), choice.CheckboxProps{})
}

// viewWizardDetails renders step 4: name and icon.
func (a *App) viewWizardDetails(c *myui.Context, w *wizardState) {
	field.Input(c, &w.name, field.InputProps{Placeholder: i18n.T("wizard.details.nameLabel")})
	field.Input(c, &w.issuer, field.InputProps{Placeholder: i18n.T("wizard.details.issuerLabel")})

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
	field.Select(c, &w.icon, field.SelectProps{Options: iconOptions})
	if w.icon == "custom" {
		myui.Row(c).Gap(8).AlignItems(myui.Center).Children(func() {
			if source := embeddedImage(w.customIcon); source != nil {
				display.Avatar(c, "", display.AvatarProps{
					Size: 40, Shape: display.AvatarCircle, Image: source,
				})
			}
			if action.Button(c, i18n.T("icon.choose"), action.ButtonProps{}).Clicked() {
				a.chooseOpenFile("image", []string{"png", "jpg", "jpeg"}, func(path string) {
					value, err := readIconBase64(path)
					if err != nil {
						w.iconError = i18n.T("icon.error")
						return
					}
					w.customIcon = value
					w.iconError = ""
				})
			}
		})
		if w.iconError != "" {
			feedback.Alert(c, w.iconError, feedback.AlertProps{Type: feedback.Error})
		}
	}
}

// wizardNext validates and advances the current step.
func (a *App) wizardNext(w *wizardState) {
	w.errorMsg = ""
	switch w.step {
	case 0:
		template, ok := findTemplate(w.templateKey)
		if !ok {
			w.errorMsg = i18n.T("wizard.input.importOnly")
			return
		}
		if template.ImportOnly {
			w.errorMsg = i18n.T("wizard.input.importOnly")
			return
		}
		w.typ = template.Type
		w.issuer = template.Issuer
		if w.name == "" {
			w.name = i18n.T(template.LabelKey)
		}
		w.step = 1
	case 1:
		if a.parseWizardInputs(w) {
			if duplicate := a.duplicateAuthenticator(w); duplicate != nil {
				w.errorMsg = i18n.Format("wizard.duplicate", map[string]string{
					"name": duplicate.Name,
				})
				return
			}
			w.step = 2
		}
	case 2:
		if !w.verifyMatch {
			w.errorMsg = i18n.T("wizard.verify.required")
			return
		}
		w.step = 3
	}
}

// parseWizardInputs validates the URI or Base32 secret.
func (a *App) parseWizardInputs(w *wizardState) bool {
	w.errorMsg = ""

	if strings.TrimSpace(w.uri) != "" {
		params, err := otpauth.Parse(strings.TrimSpace(w.uri))
		if err != nil {
			w.errorMsg = i18n.Format("wizard.input.secretError", map[string]string{"error": err.Error()})
			return false
		}
		applyWizardParams(w, params)
		return true
	}

	secretBytes, err := otp.DecodeBase32(w.secretText)
	if err != nil || len(secretBytes) == 0 {
		if err == nil {
			err = errEmptySecret
		}
		w.errorMsg = i18n.Format("wizard.input.secretError", map[string]string{"error": err.Error()})
		return false
	}
	w.secretBytes = secretBytes
	w.secretText = otp.EncodeBase32(secretBytes)
	w.metadata = nil
	return true
}

// decodeWizardQR decodes a QR image and fills the wizard fields.
func (a *App) decodeWizardQR(w *wizardState) {
	w.errorMsg = ""
	decoded, err := qr.DecodeSourceWith(strings.TrimSpace(w.qrSource), a.upstreamClient(10*time.Second))
	if err != nil {
		w.errorMsg = i18n.Format("wizard.input.decodeError", map[string]string{"error": err.Error()})
		return
	}
	params, err := otpauth.Parse(decoded)
	if err != nil {
		w.errorMsg = i18n.Format("wizard.input.secretError", map[string]string{"error": err.Error()})
		return
	}
	w.uri = decoded
	applyWizardParams(w, params)
}

// duplicateAuthenticator returns an existing entry with the same type and
// secret as the wizard's input, or nil when the entry is unique.
func (a *App) duplicateAuthenticator(w *wizardState) *vault.Authenticator {
	if a.vault == nil {
		return nil
	}
	return vault.FindDuplicate(a.vault.Authenticators, &vault.Authenticator{
		Type:   w.typ,
		Secret: w.secretBytes,
	})
}

// applyWizardParams copies parsed otpauth parameters into the wizard.
func applyWizardParams(w *wizardState, params *otpauth.Params) {
	w.typ = params.Type
	w.secretBytes = params.Secret
	w.secretText = otp.EncodeBase32(params.Secret)
	w.metadata = params.Metadata
	if params.Issuer != "" {
		w.issuer = params.Issuer
	}
	if params.Label != "" {
		w.name = params.Label
	}
	if params.Digits > 0 {
		w.digits = float64(params.Digits)
	}
	if params.Period > 0 {
		w.period = float64(params.Period)
	}
	if params.Algorithm != "" {
		w.algorithm = string(params.Algorithm)
	}
	w.counter = float64(params.Counter)
}

// wizardCode computes the verification code.
func wizardCode(w *wizardState, now time.Time) (string, error) {
	algorithm, err := otp.ParseAlgorithm(w.algorithm)
	if err != nil {
		algorithm = otp.SHA1
	}
	digits := int(w.digits)
	if digits < 1 || digits > 9 {
		digits = 6
	}
	period := int(w.period)
	if period <= 0 {
		period = 30
	}

	if w.typ == secret.TypeHOTP {
		return otp.HOTP(w.secretBytes, uint64(w.counter), otp.Config{
			Digits: digits, Algorithm: algorithm,
		})
	}
	return otp.TOTP(w.secretBytes, now.UnixMilli(), otp.Config{
		Period: period, Digits: digits, Algorithm: algorithm,
	})
}

// wizardFinish adds the authenticator to the vault.
func (a *App) wizardFinish(c *myui.Context, w *wizardState) {
	if len(w.secretBytes) == 0 {
		w.errorMsg = i18n.T("wizard.verify.required")
		return
	}
	if duplicate := a.duplicateAuthenticator(w); duplicate != nil {
		w.errorMsg = i18n.Format("wizard.duplicate", map[string]string{
			"name": duplicate.Name,
		})
		return
	}

	algorithm, err := otp.ParseAlgorithm(w.algorithm)
	if err != nil {
		algorithm = otp.SHA1
	}
	digits := int(w.digits)
	if digits < 1 || digits > 9 {
		digits = 6
	}
	period := int(w.period)
	if period <= 0 {
		period = 30
	}

	name := strings.TrimSpace(w.name)
	if name == "" {
		name = typeLabel(w.typ)
	}
	icon := w.icon
	if icon == "" {
		icon = "default"
	}
	iconKind := "preset"
	if icon == "custom" {
		if w.customIcon == "" {
			w.errorMsg = i18n.T("icon.error")
			return
		}
		iconKind = "embedded"
	}

	auth := &vault.Authenticator{
		ID:        uuid.NewString(),
		Order:     a.vault.NextOrder,
		Name:      name,
		Issuer:    strings.TrimSpace(w.issuer),
		Type:      w.typ,
		Secret:    append([]byte(nil), w.secretBytes...),
		Digits:    digits,
		Period:    period,
		Algorithm: string(algorithm),
		Counter:   uint64(w.counter),
		Icon: vault.Icon{Kind: iconKind, Value: func() string {
			if iconKind == "embedded" {
				return w.customIcon
			}
			return icon
		}()},
		Metadata:  w.metadata,
		CreatedAt: a.now,
		UpdatedAt: a.now,
	}
	a.vault.Authenticators = append(a.vault.Authenticators, auth)
	a.vault.NextOrder++
	a.vault.UpdatedAt = a.now
	a.saveVault()

	w.open = false
	feedback.ShowToast(c, feedback.ToastProps{
		Type: feedback.ToastSuccess, Title: i18n.T("wizard.added"),
	})
}
