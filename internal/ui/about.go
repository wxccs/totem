package ui

import (
	"runtime"
	"strings"

	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"

	"github.com/wxccs/totem/internal/i18n"
)

// defaultString returns value, or fallback when it is empty.
func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

// shortCommit trims a git hash to the usual seven characters.
func shortCommit(commit string) string {
	if len(commit) > 7 {
		return commit[:7]
	}
	return commit
}

// viewAbout renders the About dialog.
func (a *App) viewAbout(c *myui.Context) {
	if !a.aboutOpen {
		return
	}

	feedback.Modal(c, &a.aboutOpen, feedback.ModalProps{
		Title: i18n.T("about.title"), Width: 420, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(10).AlignItems(myui.Start).Children(func() {
			myui.Row(c).Gap(12).AlignItems(myui.Center).Children(func() {
				if source := presetImage("totem"); source != nil {
					display.Avatar(c, "", display.AvatarProps{
						Size: 64, Shape: display.AvatarCircle, Image: source,
					})
				}
				myui.Column(c).Gap(2).Children(func() {
					display.Text(c, "Totem", display.TextProps{Heading: 2, Strong: true})
					display.Text(c, i18n.T("about.tagline"), display.TextProps{
						Type: display.TextSecondary, FontSize: 12,
					})
				})
			})

			aboutRow(c, i18n.T("about.version"), a.version)
			aboutRow(c, i18n.T("about.commit"), shortCommit(a.commit))
			aboutRow(c, i18n.T("about.buildTime"), a.buildTime)
			aboutRow(c, i18n.T("about.goVersion"), runtime.Version())
			aboutRow(c, i18n.T("about.platform"), a.buildEnv)
			aboutRow(c, i18n.T("about.license"), "MIT")
			aboutRow(c, i18n.T("about.copyright"), "© 2026 The wxccs Team")

			myui.Link(c, "github.com/wxccs/totem", "https://github.com/wxccs/totem").FontSize(12)

			if action.Button(c, i18n.T("common.close"), action.ButtonProps{}).Clicked() {
				a.aboutOpen = false
			}
		})
	})
}

// aboutRow renders one label and value line.
func aboutRow(c *myui.Context, label, value string) {
	myui.Row(c).Gap(8).AlignItems(myui.Center).Children(func() {
		display.Text(c, label, display.TextProps{Type: display.TextSecondary, FontSize: 12}).Width(110)
		display.Text(c, value, display.TextProps{Code: true, FontSize: 12}).Tooltip(value).SingleLine()
	})
}
