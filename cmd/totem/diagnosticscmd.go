package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/wxccs/totem/internal/diagnostics"
	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/vault"
)

// newDiagnosticsCmd builds the "diagnostics" subcommand.
func newDiagnosticsCmd(logger *slog.Logger, opts *options) *cobra.Command {
	const fn = "cmd.totem.newDiagnosticsCmd"
	log := logging.WithFn(logger, fn)

	var output string
	cmd := &cobra.Command{
		Use:   "diagnostics",
		Short: "Export a redacted support report",
		RunE: func(cmd *cobra.Command, _ []string) error {
			log.Info("diagnostics requested", "output", output)
			return runDiagnostics(cmd, opts, output)
		},
	}
	cmd.Flags().StringVar(&output, "out", "", "write the report to this file instead of stdout")
	return cmd
}

// runDiagnostics collects the report inputs.
func runDiagnostics(cmd *cobra.Command, opts *options, output string) error {
	settingsPath := opts.configPath
	if settingsPath == "" {
		defaultPath, err := settings.DefaultPath()
		if err != nil {
			return err
		}
		settingsPath = defaultPath
	}

	loadedSettings, err := settings.Load(settingsPath)
	if err != nil {
		return err
	}

	vaultPath, err := resolveVaultPath(opts.configPath)
	if err != nil {
		return err
	}

	input := diagnostics.Input{
		Version:   buildVersion,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Settings:  *loadedSettings,
		VaultPath: vaultPath,
	}

	if info, statErr := os.Stat(vaultPath); statErr == nil {
		input.VaultSize = info.Size()
		prompt := newPrompter(cmd)
		loadedVault, _, loadErr := unlockExistingVault(prompt, vaultPath)
		if loadErr != nil {
			if !errors.Is(loadErr, vault.ErrWrongPassword) {
				return loadErr
			}
		} else {
			input.Vault = loadedVault
		}
	}

	report := diagnostics.Generate(input)

	if output == "" {
		writef(cmd.OutOrStdout(), "%s", report)
		return nil
	}
	if err := os.WriteFile(output, []byte(report), 0o600); err != nil {
		return fmt.Errorf("diagnostics: writing %s: %w", output, err)
	}
	writef(cmd.OutOrStdout(), "Diagnostics written to %s.\n", output)
	return nil
}
