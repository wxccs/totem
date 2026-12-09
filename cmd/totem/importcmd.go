package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/vault"
	"github.com/wxccs/totem/internal/winauthimport"
)

// importArgonParams is a package variable so CLI tests can use cheap
// parameters; production always uses the vault defaults.
var importArgonParams = crypto.DefaultArgon2Params()

// newImportCmd builds the "import" subcommand that merges a WinAuth export
// into the totem vault.
func newImportCmd(logger *slog.Logger, opts *options) *cobra.Command {
	const fn = "cmd.totem.newImportCmd"
	log := logging.WithFn(logger, fn)

	return &cobra.Command{
		Use:   "import <winauth.xml>",
		Short: "Import authenticators from a WinAuth export file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			log.Info("import requested", "source", args[0])
			return runImport(cmd, opts, args[0], logger)
		},
	}
}

// writef writes formatted output, deliberately ignoring the writer error.
func writef(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

// prompter reads passwords either from a terminal (hidden) or from the
// command input stream (tests and pipes).
type prompter struct {
	reader *bufio.Reader
	out    io.Writer
	file   *os.File
}

func newPrompter(cmd *cobra.Command) *prompter {
	in := cmd.InOrStdin()
	p := &prompter{
		reader: bufio.NewReader(in),
		out:    cmd.OutOrStdout(),
	}
	if file, ok := in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		p.file = file
	}
	return p
}

// password prompts for a password without echoing it on a terminal.
func (p *prompter) password(label string) (string, error) {
	writef(p.out, "%s: ", label)
	if p.file != nil {
		secret, err := term.ReadPassword(int(p.file.Fd()))
		writef(p.out, "\n")
		if err != nil {
			return "", fmt.Errorf("reading password: %w", err)
		}
		return string(secret), nil
	}

	line, err := p.reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", fmt.Errorf("reading password: %w", err)
	}
	return strings.TrimSpace(line), nil
}

// runImport performs the full interactive import flow.
func runImport(cmd *cobra.Command, opts *options, source string, logger *slog.Logger) error {
	const fn = "cmd.totem.runImport"
	log := logging.WithFn(logger, fn)

	vaultPath, err := resolveVaultPath(opts.configPath)
	if err != nil {
		return err
	}
	prompt := newPrompter(cmd)
	now := time.Now().UTC()

	v, vaultPassword, err := openOrCreateVault(prompt, vaultPath, now)
	if err != nil {
		return err
	}

	result, err := importWithRetries(prompt, source)
	if err != nil {
		return err
	}

	merged, added, renamed := winauthimport.MergeIntoVault(v, result.Authenticators, now)
	if err := vault.SaveFile(vaultPath, merged, vaultPassword, importArgonParams); err != nil {
		return err
	}

	log.Info("import complete",
		"source", source, "added", added, "renamed", renamed,
		"skipped", len(result.Warnings))

	writef(prompt.out, "Imported %d authenticator(s) into %s.\n", added, vaultPath)
	if renamed > 0 {
		writef(prompt.out, "Renamed %d conflicting name(s).\n", renamed)
	}
	if len(result.Warnings) > 0 {
		writef(prompt.out, "Skipped entries:\n")
		for _, warning := range result.Warnings {
			writef(prompt.out, "  - %s\n", warning)
		}
	}
	return nil
}

// importWithRetries prompts for the WinAuth password up to three times.
func importWithRetries(prompt *prompter, source string) (*winauthimport.Result, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		password, err := prompt.password("WinAuth password (leave empty for plaintext files)")
		if err != nil {
			return nil, err
		}
		result, err := winauthimport.ImportFile(source, winauthimport.Options{Password: password})
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, winauthimport.ErrWrongPassword) {
			return nil, err
		}
		lastErr = err
		writef(prompt.out, "Wrong WinAuth password.\n")
	}
	return nil, fmt.Errorf("too many invalid WinAuth password attempts: %w", lastErr)
}

// openOrCreateVault loads an existing vault or creates a new one, prompting
// for the path in both cases.
func openOrCreateVault(prompt *prompter, path string, now time.Time) (*vault.Vault, string, error) {
	if _, err := os.Stat(path); err == nil {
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

	for attempt := 0; attempt < 3; attempt++ {
		password, err := prompt.password("New vault password")
		if err != nil {
			return nil, "", err
		}
		if password == "" {
			writef(prompt.out, "Vault password must not be empty.\n")
			continue
		}
		confirmation, err := prompt.password("Confirm vault password")
		if err != nil {
			return nil, "", err
		}
		if password != confirmation {
			writef(prompt.out, "Passwords do not match.\n")
			continue
		}
		return &vault.Vault{
			Version:        1,
			UpdatedAt:      now,
			NextOrder:      0,
			Authenticators: []*vault.Authenticator{},
		}, password, nil
	}
	return nil, "", errors.New("unable to choose a vault password")
}

// resolveVaultPath derives vault.bin from the global --config path.
func resolveVaultPath(configPath string) (string, error) {
	if configPath != "" {
		return filepath.Join(filepath.Dir(configPath), "vault.bin"), nil
	}
	dir, err := settings.DefaultDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "vault.bin"), nil
}
