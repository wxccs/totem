package ui

import (
	"strings"
	"time"

	mui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/feedback"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/otp"
	"github.com/wxccs/totem/internal/platform/clipboard"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

// codeFor computes the authenticator's current code without changing
// persisted state.
func (a *App) codeFor(auth *vault.Authenticator, now time.Time) (string, error) {
	algorithm := otp.SHA1
	if auth.Algorithm != "" {
		parsed, err := otp.ParseAlgorithm(auth.Algorithm)
		if err != nil {
			return "", err
		}
		algorithm = parsed
	}

	switch auth.Type {
	case secret.TypeTOTP:
		return otp.TOTP(auth.Secret, now.UnixMilli(), otp.Config{
			Period: auth.Period, Digits: auth.Digits, Algorithm: algorithm,
		})
	case secret.TypeHOTP:
		return otp.HOTP(auth.Secret, auth.Counter, otp.Config{
			Digits: auth.Digits, Algorithm: algorithm,
		})
	case secret.TypeSteam:
		return otp.Steam(auth.Secret, now.UnixMilli(), steamServerDiff(auth))
	case secret.TypeBattleNet:
		return otp.BattleNet(auth.Secret, now.UnixMilli(), 0)
	case secret.TypeTrion:
		return otp.Trion(auth.Secret, now.UnixMilli(), 0)
	default:
		return "", nil
	}
}

// steamServerDiff returns the stored Steam server-time offset.
func steamServerDiff(auth *vault.Authenticator) int64 {
	if auth.Extras.Steam == nil {
		return 0
	}
	return auth.Extras.Steam.ServerTimeDiff
}

// copyCode copies the raw code, without display spaces, to the clipboard.
func (a *App) copyCode(c *mui.Context, auth *vault.Authenticator) {
	code, err := a.codeFor(auth, a.now)
	if err != nil {
		a.errorBanner = i18n.Errorf(err)
		return
	}
	a.copyText(c, stripSpaces(code))
}

// copyText writes text to the clipboard and shows a toast.
func (a *App) copyText(c *mui.Context, text string) {
	_ = clipboard.WriteText(text)
	feedback.ShowToast(c, feedback.ToastProps{
		Type:    feedback.ToastSuccess,
		Title:   i18n.T("toast.codeCopied"),
		Timeout: 2 * time.Second,
	})
}

// formatCode inserts a space in the middle of codes longer than five
// characters.
func formatCode(code string) string {
	if len(code) <= 5 {
		return code
	}
	middle := len(code) / 2
	return code[:middle] + " " + code[middle:]
}

// stripSpaces removes the display spaces from a code.
func stripSpaces(code string) string {
	return strings.ReplaceAll(code, " ", "")
}

// typeLabel returns the localized type name.
func typeLabel(typ secret.Type) string {
	return i18n.T("type." + string(typ))
}

// fitLabel shortens label so it measures at most maxWidth DIPs at font,
// ending it with an ellipsis when it does not fit.
func fitLabel(label string, font mui.Font, maxWidth float32) string {
	if maxWidth <= 0 {
		return "…"
	}
	if width, _ := mui.ShapeText(label, font, 0).Size(); width <= maxWidth {
		return label
	}
	runes := []rune(label)
	best := ""
	// Binary search the longest prefix that still fits with the ellipsis.
	low, high := 1, len(runes)-1
	for low <= high {
		mid := (low + high) / 2
		candidate := string(runes[:mid]) + "…"
		if width, _ := mui.ShapeText(candidate, font, 0).Size(); width <= maxWidth {
			best = candidate
			low = mid + 1
		} else {
			high = mid - 1
		}
	}
	if best == "" {
		return "…"
	}
	return best
}
