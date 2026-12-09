package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/spf13/cobra"

	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/updatecheck"
)

// newUpdateCheckCmd builds the "update-check" subcommand.
func newUpdateCheckCmd(logger *slog.Logger) *cobra.Command {
	const fn = "cmd.totem.newUpdateCheckCmd"
	log := logging.WithFn(logger, fn)

	return &cobra.Command{
		Use:   "update-check",
		Short: "Check for a newer totem release",
		RunE: func(cmd *cobra.Command, _ []string) error {
			log.Info("update check requested", "version", buildVersion)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			result, err := updatecheck.Check(ctx, "", buildVersion)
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
