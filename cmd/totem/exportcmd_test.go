package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

func seedVaultForExport(t *testing.T, configPath, password string) {
	t.Helper()
	seed := &vault.Vault{
		Version:   1,
		UpdatedAt: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC),
		NextOrder: 2,
		Authenticators: []*vault.Authenticator{
			{ID: "a1", Name: "TOTP Account", Issuer: "Example", Type: secret.TypeTOTP, Secret: []byte("12345678901234567890"), Digits: 6, Period: 30, Algorithm: "SHA1",
				Metadata: map[string]string{"color": "blue"}},
			{ID: "a2", Name: "HOTP Account", Type: secret.TypeHOTP, Secret: []byte("12345678901234567890"), Digits: 6, Period: 30, Algorithm: "SHA1", Counter: 5},
		},
	}
	vaultPath := filepath.Join(filepath.Dir(configPath), "vault.bin")
	if err := vault.SaveFile(vaultPath, seed, password, importArgonParams); err != nil {
		t.Fatalf("seeding vault: %v", err)
	}
}

func executeCommand(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	root := NewRootCmd(discardLogger())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetIn(strings.NewReader(input))
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func TestExportImportTextRoundTrip(t *testing.T) {
	useCheapArgonParams(t)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "settings.json")
	seedVaultForExport(t, configPath, "vault-password")
	exportPath := filepath.Join(dir, "authenticators.txt")

	if _, err := executeCommand(t, "vault-password\n",
		"--config", configPath, "export", "--out", exportPath); err != nil {
		t.Fatalf("export: %v", err)
	}

	data, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("reading export: %v", err)
	}
	if !strings.Contains(string(data), "otpauth://totp/") || !strings.Contains(string(data), "otpauth://hotp/") {
		t.Errorf("export does not contain URIs: %s", data)
	}
	if !strings.Contains(string(data), "color=blue") {
		t.Errorf("export does not contain metadata: %s", data)
	}

	secondDir := t.TempDir()
	secondConfig := filepath.Join(secondDir, "settings.json")
	input := "new-vault-password\nnew-vault-password\n"
	if _, err := executeCommand(t, input,
		"--config", secondConfig, "import-otpauth", exportPath); err != nil {
		t.Fatalf("import-otpauth: %v", err)
	}

	loaded, err := vault.LoadFile(filepath.Join(secondDir, "vault.bin"), "new-vault-password")
	if err != nil {
		t.Fatalf("loading imported vault: %v", err)
	}
	if len(loaded.Authenticators) != 2 {
		t.Errorf("imported %d authenticators, want 2", len(loaded.Authenticators))
	}
	var importedTOTP *vault.Authenticator
	for _, auth := range loaded.Authenticators {
		if auth.Type == secret.TypeTOTP {
			importedTOTP = auth
		}
	}
	if importedTOTP == nil || importedTOTP.Metadata["color"] != "blue" {
		t.Errorf("imported metadata = %+v", importedTOTP)
	}

	output, err := executeCommand(t, "new-vault-password\n",
		"--config", secondConfig, "import-otpauth", exportPath)
	if err != nil {
		t.Fatalf("re-importing: %v", err)
	}
	if !strings.Contains(output, "Skipped 2 duplicate(s)") {
		t.Errorf("duplicate report missing: %q", output)
	}
	reloaded, err := vault.LoadFile(filepath.Join(secondDir, "vault.bin"), "new-vault-password")
	if err != nil {
		t.Fatalf("reloading vault: %v", err)
	}
	if len(reloaded.Authenticators) != 2 {
		t.Errorf("re-import duplicated entries: %d", len(reloaded.Authenticators))
	}
}

func TestExportImportZipRoundTrip(t *testing.T) {
	useCheapArgonParams(t)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "settings.json")
	seedVaultForExport(t, configPath, "vault-password")
	exportPath := filepath.Join(dir, "authenticators.zip")

	input := "vault-password\nzip-password\nzip-password\n"
	if _, err := executeCommand(t, input,
		"--config", configPath, "export", "--format", "zip", "--out", exportPath); err != nil {
		t.Fatalf("zip export: %v", err)
	}

	secondDir := t.TempDir()
	secondConfig := filepath.Join(secondDir, "settings.json")
	importInput := "new-vault-password\nnew-vault-password\nzip-password\n"
	if _, err := executeCommand(t, importInput,
		"--config", secondConfig, "import-otpauth", "--zip", exportPath); err != nil {
		t.Fatalf("zip import: %v", err)
	}

	loaded, err := vault.LoadFile(filepath.Join(secondDir, "vault.bin"), "new-vault-password")
	if err != nil {
		t.Fatalf("loading imported vault: %v", err)
	}
	if len(loaded.Authenticators) != 2 {
		t.Errorf("imported %d authenticators, want 2", len(loaded.Authenticators))
	}
}
