package main

import (
	"errors"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/wxccs/totem/internal/logging"
)

// newImportCmd builds the "import" subcommand. The WinAuth importer itself
// lands in milestone M2.
func newImportCmd(logger *slog.Logger) *cobra.Command {
	const fn = "cmd.totem.newImportCmd"
	log := logging.WithFn(logger, fn)

	return &cobra.Command{
		Use:   "import <winauth.xml>",
		Short: "Import authenticators from a WinAuth export file",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			log.Info("import requested", "source", args[0])
			return errors.New("WinAuth import is not implemented yet (planned for milestone M2)")
		},
	}
}
