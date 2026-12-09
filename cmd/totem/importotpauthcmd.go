package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/otpauthio"
	"github.com/wxccs/totem/internal/vault"
)

// newImportOtpAuthCmd builds the "import-otpauth" subcommand.
func newImportOtpAuthCmd(logger *slog.Logger, opts *options) *cobra.Command {
	const fn = "cmd.totem.newImportOtpAuthCmd"
	log := logging.WithFn(logger, fn)

	var zipFormat bool
	cmd := &cobra.Command{
		Use:   "import-otpauth <file>",
		Short: "Import authenticators from otpauth text or an encrypted zip",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			log.Info("otpauth import requested", "source", args[0], "zip", zipFormat)
			return runImportOtpAuth(cmd, opts, args[0], zipFormat, logger)
		},
	}
	cmd.Flags().BoolVar(&zipFormat, "zip", false, "read an AES-256 encrypted zip archive")
	return cmd
}

// runImportOtpAuth performs the interactive otpauth import flow.
func runImportOtpAuth(cmd *cobra.Command, opts *options, source string, zipFormat bool, logger *slog.Logger) error {
	const fn = "cmd.totem.runImportOtpAuth"
	log := logging.WithFn(logger, fn)

	vaultPath, err := resolveVaultPath(opts.configPath)
	if err != nil {
		return err
	}

	prompt := newPrompter(cmd)
	now := time.Now().UTC()
	loaded, vaultPassword, err := openOrCreateVault(prompt, vaultPath, now)
	if err != nil {
		return err
	}

	entries, err := readOtpAuthSource(prompt, source, zipFormat)
	if err != nil {
		return err
	}

	added, renamed, skipped := vault.MergeAuthenticators(loaded, entries, now)
	if err := vault.SaveFile(vaultPath, loaded, vaultPassword, importArgonParams); err != nil {
		return err
	}

	log.Info("otpauth import complete",
		"source", source, "added", added, "renamed", renamed, "skippedDuplicates", skipped)
	writef(prompt.out, "Imported %d authenticator(s) into %s.\n", added, vaultPath)
	if renamed > 0 {
		writef(prompt.out, "Renamed %d conflicting name(s).\n", renamed)
	}
	if skipped > 0 {
		writef(prompt.out, "Skipped %d duplicate(s).\n", skipped)
	}
	return nil
}

// readOtpAuthSource reads and parses a text or encrypted zip export.
func readOtpAuthSource(prompt *prompter, source string, zipFormat bool) ([]*vault.Authenticator, error) {
	if !zipFormat {
		file, err := os.Open(source)
		if err != nil {
			return nil, fmt.Errorf("import-otpauth: opening %s: %w", source, err)
		}
		defer func() { _ = file.Close() }()
		return otpauthio.ImportText(file)
	}

	password, err := prompt.password("Import zip password")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(password) == "" {
		return nil, errors.New("import-otpauth: the zip password must not be empty")
	}

	file, err := os.Open(source)
	if err != nil {
		return nil, fmt.Errorf("import-otpauth: opening %s: %w", source, err)
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("import-otpauth: stating %s: %w", source, err)
	}
	text, err := otpauthio.ImportZip(file, info.Size(), password)
	if err != nil {
		return nil, err
	}
	return otpauthio.ImportText(strings.NewReader(text))
}
