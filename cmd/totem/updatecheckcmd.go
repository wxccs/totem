package main

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/netconfig"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/updatecheck"
)

// newUpdateCheckCmd builds the "update-check" subcommand.
func newUpdateCheckCmd(logger *slog.Logger, opts *options) *cobra.Command {
	const fn = "cmd.totem.newUpdateCheckCmd"
	log := logging.WithFn(logger, fn)

	return &cobra.Command{
		Use:   "update-check",
		Short: "Check for a newer totem release",
		RunE: func(cmd *cobra.Command, _ []string) error {
			log.Info("update check requested", "version", buildVersion)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			client, err := upstreamClientFromConfig(opts)
			if err != nil {
				return err
			}
			result, err := updatecheck.CheckWithClient(ctx, client, "", buildVersion)
			if err != nil {
				return err
			}
			if result.UpdateAvailable {
				writef(cmd.OutOrStdout(), "Update available: %s (%s)\n",
					result.LatestVersion, result.ReleaseURL)
				return nil
			}
			writef(cmd.OutOrStdout(), "totem %s is up to date.\n", buildVersion)
			return nil
		},
	}
}

// upstreamClientFromConfig builds the proxy-aware client from the saved
// settings, falling back to the system proxy when settings cannot load.
func upstreamClientFromConfig(opts *options) (*http.Client, error) {
	settingsPath := opts.configPath
	if settingsPath == "" {
		defaultPath, err := settings.DefaultPath()
		if err != nil {
			return netconfig.NewClient(netconfig.ModeSystem, "", 20*time.Second)
		}
		settingsPath = defaultPath
	}
	loaded, err := settings.Load(settingsPath)
	if err != nil {
		return netconfig.NewClient(netconfig.ModeSystem, "", 20*time.Second)
	}
	return netconfig.NewClient(loaded.Proxy.Mode, loaded.Proxy.URL, 20*time.Second)
}
