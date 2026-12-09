package main

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/wxccs/totem/internal/logging"
	totemui "github.com/wxccs/totem/internal/ui"
)

// options holds global flag values shared by all subcommands.
type options struct {
	configPath string
	minimize   bool
}

// NewRootCmd builds the root command tree.
func NewRootCmd(logger *slog.Logger) *cobra.Command {
	const fn = "cmd.totem.NewRootCmd"
	log := logging.WithFn(logger, fn)

	opts := &options{}
	var showVersion bool

	root := &cobra.Command{
		Use:           "totem",
		Short:         "Cross-platform two-factor authenticator",
		Long:          "totem is a cross-platform two-factor authenticator that generates RFC 6238 / RFC 4226 codes and manages Steam trade confirmations.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if showVersion {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), currentVersionInfo().String())
				return err
			}
			return totemui.Run(totemui.Config{
				Logger:     logger,
				ConfigPath: opts.configPath,
				Minimize:   opts.minimize,
				Version:    buildVersion,
				Commit:     buildCommit,
				BuildTime:  buildTime,
				BuildEnv:   buildEnv,
			})
		},
	}

	root.PersistentFlags().StringVar(&opts.configPath, "config", "", "path to the settings file")
	root.PersistentFlags().BoolVar(&opts.minimize, "minimize", false, "start minimized")
	root.Flags().BoolVarP(&showVersion, "version", "v", false, "print version information and exit")

	root.AddCommand(newImportCmd(logger, opts))
	root.AddCommand(newExportCmd(logger, opts))
	root.AddCommand(newImportOtpAuthCmd(logger, opts))
	root.AddCommand(newDiagnosticsCmd(logger, opts))
	root.AddCommand(newUpdateCheckCmd(logger, opts))

	log.Debug("root command assembled")
	return root
}
