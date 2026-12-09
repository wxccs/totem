// Package diagnostics builds a redacted support report: versions, settings
// summary and vault statistics without any secret material.
package diagnostics

import (
	"fmt"
	"sort"
	"strings"

	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/vault"
)

// Input carries the values included in the report.
type Input struct {
	Version   string
	GoVersion string
	OS        string
	Arch      string
	Settings  settings.Settings
	Vault     *vault.Vault
	VaultPath string
	VaultSize int64
}

// Generate renders the redacted diagnostics report.
func Generate(in Input) string {
	var builder strings.Builder

	fmt.Fprintf(&builder, "Totem %s\n", in.Version)
	fmt.Fprintf(&builder, "go: %s\n", in.GoVersion)
	fmt.Fprintf(&builder, "platform: %s/%s\n", in.OS, in.Arch)
	fmt.Fprintf(&builder, "settings:\n")
	fmt.Fprintf(&builder, "  language: %s\n", in.Settings.Language)
	fmt.Fprintf(&builder, "  theme: %s\n", in.Settings.Theme)
	fmt.Fprintf(&builder, "  viewMode: %s\n", in.Settings.ViewMode)
	fmt.Fprintf(&builder, "  timeSource: %s\n", in.Settings.TimeSource)
	fmt.Fprintf(&builder, "  trayEnabled: %t\n", in.Settings.TrayEnabled)
	fmt.Fprintf(&builder, "  closeToTray: %t\n", in.Settings.CloseToTray)
	fmt.Fprintf(&builder, "  autostart: %t\n", in.Settings.Autostart)
	fmt.Fprintf(&builder, "  defaultAction: %s\n", in.Settings.DefaultAction)
	fmt.Fprintf(&builder, "  steam:\n")
	fmt.Fprintf(&builder, "    pollMinutes: %d\n", in.Settings.Steam.PollMinutes)
	fmt.Fprintf(&builder, "    pollAction: %s\n", in.Settings.Steam.PollAction)
	fmt.Fprintf(&builder, "  updateCheck: enabled=%t frequency=%s\n",
		in.Settings.UpdateCheck.Enabled, in.Settings.UpdateCheck.Frequency)

	if in.Vault == nil {
		builder.WriteString("vault: not loaded\n")
		return builder.String()
	}

	counts := map[string]int{}
	locked := 0
	withHotkey := 0
	for _, auth := range in.Vault.Authenticators {
		counts[string(auth.Type)]++
		if auth.Locked {
			locked++
		}
		if auth.Hotkey != nil {
			withHotkey++
		}
	}

	types := make([]string, 0, len(counts))
	for typ := range counts {
		types = append(types, typ)
	}
	sort.Strings(types)

	fmt.Fprintf(&builder, "vault:\n")
	fmt.Fprintf(&builder, "  file: %s\n", in.VaultPath)
	fmt.Fprintf(&builder, "  vaultSize: %d\n", in.VaultSize)
	fmt.Fprintf(&builder, "  authenticators: %d\n", len(in.Vault.Authenticators))
	for _, typ := range types {
		fmt.Fprintf(&builder, "  %s: %d\n", typ, counts[typ])
	}
	fmt.Fprintf(&builder, "  locked: %d\n", locked)
	fmt.Fprintf(&builder, "  withHotkey: %d\n", withHotkey)
	return builder.String()
}
