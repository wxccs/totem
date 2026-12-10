package ui

import (
	"errors"
	"strconv"
	"strings"

	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/otpauthio"
	"github.com/wxccs/totem/internal/vault"
)

// openOtpAuthLink opens the "add from otpauth link" dialog.
func (a *App) openOtpAuthLink() {
	a.otpLink = ""
	a.otpLinkError = ""
	a.otpLinkOpen = true
}

// viewOtpAuthLink renders the otpauth link dialog.
func (a *App) viewOtpAuthLink(c *myui.Context) {
	if !a.otpLinkOpen {
		return
	}

	feedback.Modal(c, &a.otpLinkOpen, feedback.ModalProps{
		Title: i18n.T("otpAuthLink.title"), Width: 520, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			display.Text(c, i18n.T("otpAuthLink.hint"), display.TextProps{
				Type: display.TextSecondary, FontSize: 12,
			})
			field.Input(c, &a.otpLink, field.InputProps{
				Placeholder: i18n.T("otpAuthLink.placeholder"),
			}).AutoFocus().OnSubmit(a.submitOtpAuthLink)
			if a.otpLinkError != "" {
				feedback.Alert(c, a.otpLinkError, feedback.AlertProps{Type: feedback.Error})
			}
			myui.Row(c).Gap(8).Justify(myui.End).Children(func() {
				if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
					a.otpLinkOpen = false
				}
				if action.Button(c, i18n.T("common.ok"), action.ButtonProps{Variant: action.Primary}).Clicked() {
					a.submitOtpAuthLink()
				}
			})
		})
	})

	if !a.otpLinkOpen {
		a.otpLink = ""
		a.otpLinkError = ""
	}
}

// submitOtpAuthLink imports the pasted otpauth URI.
func (a *App) submitOtpAuthLink() {
	a.otpLinkError = ""
	link := strings.TrimSpace(a.otpLink)
	if link == "" {
		a.otpLinkError = i18n.T("otpAuthLink.empty")
		return
	}
	auth, err := otpauthio.FromURI(link)
	if err != nil {
		a.otpLinkError = i18n.Errorf(err)
		return
	}
	if a.vault == nil {
		a.otpLinkError = i18n.Errorf(errors.New("vault is locked"))
		return
	}

	added, renamed, skipped := vault.MergeAuthenticators(a.vault, []*vault.Authenticator{auth}, a.now)
	if added > 0 {
		a.saveVault()
	}
	message := i18n.Format("data.otpAuth.importDone", map[string]string{
		"added":   strconv.Itoa(added),
		"skipped": strconv.Itoa(skipped),
	})
	if renamed > 0 {
		message += " " + i18n.Format("data.winAuth.renamed", map[string]string{
			"renamed": strconv.Itoa(renamed),
		})
	}
	a.updateBanner = message
	a.otpLinkOpen = false
}
