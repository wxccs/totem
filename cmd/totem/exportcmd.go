package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/otpauthio"
	"github.com/wxccs/totem/internal/vault"
)

// newExportCmd builds the "export" subcommand.
func newExportCmd(logger *slog.Logger, opts *options) *cobra.Command {
	const fn = "cmd.totem.newExportCmd"
	log := logging.WithFn(logger, fn)

	var format string
	var output string

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export authenticators as otpauth URIs (text or encrypted zip)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			log.Info("export requested", "format", format, "output", output)
			return runExport(cmd, opts, format, output)
		},
	}
	cmd.Flags().StringVar(&format, "format", "txt", "export format: txt or zip")
	cmd.Flags().StringVar(&output, "out", "", "output file path")
	return cmd
}

// runExport performs the interactive export flow.
func runExport(cmd *cobra.Command, opts *options, format, output string) error {
	if output == "" {
		return errors.New("export: --out is required")
	}
	if format != "txt" && format != "zip" {
		return fmt.Errorf("export: unsupported format %q", format)
	}

	vaultPath, err := resolveVaultPath(opts.configPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(vaultPath); err != nil {
		return errors.New("export: no vault found; import authenticators first")
	}

	prompt := newPrompter(cmd)
	loaded, _, err := unlockExistingVault(prompt, vaultPath)
	if err != nil {
		return err
	}

	exportable, relock, skipped, err := unlockLockedForExport(prompt, loaded)
	if err != nil {
		return err
	}
	defer relock()

	text, err := otpauthio.ExportText(exportable)
	if err != nil {
		return err
	}

	if format == "zip" {
		password, err := promptZipPassword(prompt)
		if err != nil {
			return err
		}
		var buffer bytes.Buffer
		if err := otpauthio.ExportZip(&buffer, text, password); err != nil {
			return err
		}
		if err := os.WriteFile(output, buffer.Bytes(), 0o600); err != nil {
			return fmt.Errorf("export: writing %s: %w", output, err)
		}
	} else {
		if err := os.WriteFile(output, []byte(text), 0o600); err != nil {
			return fmt.Errorf("export: writing %s: %w", output, err)
		}
	}

	writef(prompt.out, "Exported %d authenticator(s) to %s.\n", len(exportable), output)
	for _, name := range skipped {
		writef(prompt.out, "Skipped locked entry %q.\n", name)
	}
	return nil
}

// unlockExistingVault prompts for the vault password up to three times.
func unlockExistingVault(prompt *prompter, path string) (*vault.Vault, string, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		password, err := prompt.password("Vault password")
		if err != nil {
			return nil, "", err
		}
		loaded, err := vault.LoadFile(path, password)
		if err == nil {
			return loaded, password, nil
		}
		if !errors.Is(err, vault.ErrWrongPassword) {
			return nil, "", err
		}
		lastErr = err
		writef(prompt.out, "Wrong vault password.\n")
	}
	return nil, "", fmt.Errorf("too many invalid vault password attempts: %w", lastErr)
}

// lockedExportEntry remembers a payload for re-locking after export.
type lockedExportEntry struct {
	auth    *vault.Authenticator
	payload *vault.LockedPayload
}

// unlockLockedForExport asks for each locked authenticator's password and
// returns a function that restores them to the locked state afterwards.
func unlockLockedForExport(prompt *prompter, loaded *vault.Vault) (
	exportable []*vault.Authenticator,
	relock func(),
	skipped []string,
	err error,
) {
	var unlocked []lockedExportEntry

	exportable = make([]*vault.Authenticator, 0, len(loaded.Authenticators))
	for _, auth := range loaded.Authenticators {
		if !auth.Locked {
			exportable = append(exportable, auth)
			continue
		}

		payload := auth.LockedPayload
		success := false
		for attempt := 0; attempt < 3; attempt++ {
			password, promptErr := prompt.password(fmt.Sprintf("Lock password for %q", auth.Name))
			if promptErr != nil {
				err = promptErr
				relock = restoreLocked(unlocked)
				return
			}
			if unlockErr := vault.UnlockAuthenticator(auth, password); unlockErr == nil {
				success = true
				break
			}
			writef(prompt.out, "Wrong lock password.\n")
		}
		if !success {
			skipped = append(skipped, auth.Name)
			continue
		}
		unlocked = append(unlocked, lockedExportEntry{auth: auth, payload: payload})
		exportable = append(exportable, auth)
	}

	relock = restoreLocked(unlocked)
	return exportable, relock, skipped, nil
}

// restoreLocked returns a function that puts unlocked authenticators back
// under their original lock payloads.
func restoreLocked(entries []lockedExportEntry) func() {
	return func() {
		for _, entry := range entries {
			entry.auth.Secret = nil
			entry.auth.Extras = vault.Extras{}
			entry.auth.Locked = true
			entry.auth.LockedPayload = entry.payload
		}
	}
}

// promptZipPassword asks for and confirms a new zip password.
func promptZipPassword(prompt *prompter) (string, error) {
	for attempt := 0; attempt < 3; attempt++ {
		password, err := prompt.password("Export zip password")
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(password) == "" {
			writef(prompt.out, "The zip password must not be empty.\n")
			continue
		}
		confirmation, err := prompt.password("Confirm zip password")
		if err != nil {
			return "", err
		}
		if password != confirmation {
			writef(prompt.out, "Passwords do not match.\n")
			continue
		}
		return password, nil
	}
	return "", errors.New("unable to choose a zip password")
}
