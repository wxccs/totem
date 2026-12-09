package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/vault"
)

const (
	cliVaultPassword   = "cli-fixture-vault-password"
	cliWinauthPassword = "totem-fixture-password-do-not-use"
)

func useCheapArgonParams(t *testing.T) {
	t.Helper()
	previous := importArgonParams
	importArgonParams = crypto.Argon2Params{MemoryKiB: 1024, Iterations: 2, Parallelism: 1}
	t.Cleanup(func() { importArgonParams = previous })
}

func runImportCommand(t *testing.T, configPath, input string, args ...string) (string, error) {
	t.Helper()

	root := NewRootCmd(discardLogger())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetIn(strings.NewReader(input))
	root.SetArgs(append([]string{"--config", configPath}, args...))

	err := root.Execute()
	return out.String(), err
}

func TestImportCommandCreatesVault(t *testing.T) {
	useCheapArgonParams(t)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "settings.json")
	vaultPath := filepath.Join(dir, "vault.bin")

	input := strings.Join([]string{
		cliVaultPassword,
		cliVaultPassword,
		cliWinauthPassword,
	}, "\n") + "\n"

	out, err := runImportCommand(t, configPath, input,
		"import", filepath.Join("..", "..", "testdata", "winauth_password.xml"))
	if err != nil {
		t.Fatalf("import command: %v\noutput: %s", err, out)
	}

	loaded, err := vault.LoadFile(vaultPath, cliVaultPassword)
	if err != nil {
		t.Fatalf("loading created vault: %v", err)
	}
	if len(loaded.Authenticators) != 7 {
		t.Errorf("vault has %d authenticators, want 7", len(loaded.Authenticators))
	}
	if !strings.Contains(out, "Imported 7 authenticator(s)") {
		t.Errorf("output missing import summary: %s", out)
	}
	if !strings.Contains(out, "HOTP Account") {
		t.Errorf("output missing skipped per-auth warning: %s", out)
	}
}

func TestImportCommandPlaintextFile(t *testing.T) {
	useCheapArgonParams(t)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "settings.json")
	vaultPath := filepath.Join(dir, "vault.bin")

	input := strings.Join([]string{
		cliVaultPassword,
		cliVaultPassword,
		"", // empty password marks a plaintext WinAuth file
	}, "\n") + "\n"

	_, err := runImportCommand(t, configPath, input,
		"import", filepath.Join("..", "..", "testdata", "winauth_plain.xml"))
	if err != nil {
		t.Fatalf("plaintext import: %v", err)
	}

	loaded, err := vault.LoadFile(vaultPath, cliVaultPassword)
	if err != nil {
		t.Fatalf("loading created vault: %v", err)
	}
	if len(loaded.Authenticators) != 8 {
		t.Errorf("vault has %d authenticators, want 8", len(loaded.Authenticators))
	}
}

func TestImportCommandRejectsWrongVaultPassword(t *testing.T) {
	useCheapArgonParams(t)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "settings.json")
	vaultPath := filepath.Join(dir, "vault.bin")

	emptyVault := &vault.Vault{Version: 1, Authenticators: []*vault.Authenticator{}}
	if err := vault.SaveFile(vaultPath, emptyVault, cliVaultPassword, importArgonParams); err != nil {
		t.Fatalf("seeding vault: %v", err)
	}

	input := "wrong\nwrong\nwrong\n"
	_, err := runImportCommand(t, configPath, input,
		"import", filepath.Join("..", "..", "testdata", "winauth_plain.xml"))
	if err == nil {
		t.Fatal("wrong vault password unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "too many invalid vault password attempts") {
		t.Errorf("unexpected error: %v", err)
	}
}
