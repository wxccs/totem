package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

const testPassword = "fixture-backup-password"

func testPayload() (vaultData, settingsData []byte) {
	return []byte("TOTEMVAULT-fixture-bytes"), []byte(`{"language":"en"}`)
}

func TestExportImportRoundTrip(t *testing.T) {
	vaultData, settingsData := testPayload()

	var buffer bytes.Buffer
	created := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	if err := Export(&buffer, vaultData, settingsData, testPassword, created); err != nil {
		t.Fatalf("Export: %v", err)
	}

	archive, err := Import(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), testPassword)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if !bytes.Equal(archive.Vault, vaultData) {
		t.Errorf("vault payload mismatch")
	}
	if !bytes.Equal(archive.Settings, settingsData) {
		t.Errorf("settings payload mismatch")
	}
	if !archive.Created.Equal(created) {
		t.Errorf("created = %v, want %v", archive.Created, created)
	}
}

func TestImportWrongPassword(t *testing.T) {
	vaultData, settingsData := testPayload()

	var buffer bytes.Buffer
	if err := Export(&buffer, vaultData, settingsData, testPassword, time.Now()); err != nil {
		t.Fatalf("Export: %v", err)
	}

	if _, err := Import(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), "wrong"); err == nil {
		t.Error("wrong password unexpectedly opened the backup")
	}
}

func TestExportRequiresPassword(t *testing.T) {
	if err := Export(&bytes.Buffer{}, []byte("v"), []byte("s"), "", time.Now()); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("empty password error = %v, want ErrWeakPassword", err)
	}
	if err := Export(&bytes.Buffer{}, []byte("v"), []byte("s"), "short", time.Now()); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("short password error = %v, want ErrWeakPassword", err)
	}
}

func TestExportRequiresPayloads(t *testing.T) {
	var buffer bytes.Buffer
	if err := Export(&buffer, nil, []byte("s"), testPassword, time.Now()); err == nil {
		t.Error("missing vault payload unexpectedly exported")
	}
	if err := Export(&buffer, []byte("v"), nil, testPassword, time.Now()); err == nil {
		t.Error("missing settings payload unexpectedly exported")
	}
}

func TestImportRejectsMissingManifest(t *testing.T) {
	var buffer bytes.Buffer
	if err := writeZip(&buffer, map[string][]byte{
		VaultName:    []byte("v"),
		SettingsName: []byte("s"),
	}, testPassword); err != nil {
		t.Fatalf("writeZip: %v", err)
	}

	if _, err := Import(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), testPassword); err == nil {
		t.Error("archive without a manifest unexpectedly imported")
	}
}

func TestImportRejectsUnknownFormat(t *testing.T) {
	manifest, _ := json.Marshal(Manifest{Format: "other", Version: 1})

	var buffer bytes.Buffer
	if err := writeZip(&buffer, map[string][]byte{
		ManifestName: manifest,
		VaultName:    []byte("v"),
		SettingsName: []byte("s"),
	}, testPassword); err != nil {
		t.Fatalf("writeZip: %v", err)
	}

	if _, err := Import(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), testPassword); err == nil {
		t.Error("unknown format unexpectedly imported")
	}
}

func TestImportRejectsMissingFiles(t *testing.T) {
	manifest, _ := json.Marshal(Manifest{Format: FormatName, Version: FormatVersion})

	var buffer bytes.Buffer
	if err := writeZip(&buffer, map[string][]byte{
		ManifestName: manifest,
		VaultName:    []byte("v"),
	}, testPassword); err != nil {
		t.Fatalf("writeZip: %v", err)
	}

	if _, err := Import(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()), testPassword); err == nil {
		t.Error("archive without settings.json unexpectedly imported")
	}
}

func TestImportRejectsEmptyFile(t *testing.T) {
	if _, err := Import(bytes.NewReader(nil), 0, testPassword); err == nil {
		t.Error("empty file unexpectedly imported")
	}
}
