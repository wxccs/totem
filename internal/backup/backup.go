// Package backup exports and imports totem's own configuration archives:
// the encrypted vault plus settings.json in a password-protected zip.
package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	yekazip "github.com/yeka/zip"
)

const (
	// FormatName is the manifest format identifier.
	FormatName = "totem-backup"
	// FormatVersion is the current archive format version.
	FormatVersion = 1
	// ManifestName is the manifest file inside the archive.
	ManifestName = "manifest.json"
	// VaultName is the vault file inside the archive.
	VaultName = "vault.bin"
	// SettingsName is the settings file inside the archive.
	SettingsName = "settings.json"
	// minPasswordLen is the minimum archive password length.
	minPasswordLen = 8
)

// Errors returned by backup operations.
var (
	// ErrWeakPassword reports an empty or too-short archive password.
	ErrWeakPassword = errors.New("backup: the archive password must be at least 8 characters")
	// ErrInvalidArchive reports a file that is not a totem backup.
	ErrInvalidArchive = errors.New("backup: invalid totem backup archive")
)

// Manifest describes a backup archive.
type Manifest struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Created string `json:"created"`
}

// Archive is a decoded backup.
type Archive struct {
	Vault    []byte
	Settings []byte
	Created  time.Time
}

// Export writes a password-protected archive with the vault and settings.
func Export(w io.Writer, vaultData, settingsData []byte, password string, created time.Time) error {
	if len([]rune(password)) < minPasswordLen {
		return ErrWeakPassword
	}
	if len(vaultData) == 0 {
		return errors.New("backup: missing vault data")
	}
	if len(settingsData) == 0 {
		return errors.New("backup: missing settings data")
	}

	manifest, err := json.Marshal(Manifest{
		Format:  FormatName,
		Version: FormatVersion,
		Created: created.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("backup: encoding manifest: %w", err)
	}

	return writeZip(w, map[string][]byte{
		ManifestName: manifest,
		VaultName:    vaultData,
		SettingsName: settingsData,
	}, password)
}

// Import reads a backup archive.
func Import(reader io.ReaderAt, size int64, password string) (*Archive, error) {
	if size <= 0 {
		return nil, ErrInvalidArchive
	}
	archive, err := yekazip.NewReader(reader, size)
	if err != nil {
		return nil, fmt.Errorf("%w: opening zip: %w", ErrInvalidArchive, err)
	}

	files := map[string][]byte{}
	for _, file := range archive.File {
		file.SetPassword(password)
		entry, openErr := file.Open()
		if openErr != nil {
			return nil, fmt.Errorf("backup: opening %s (wrong password?): %w", file.Name, openErr)
		}
		data, readErr := io.ReadAll(io.LimitReader(entry, 64<<20))
		_ = entry.Close()
		if readErr != nil {
			return nil, fmt.Errorf("backup: reading %s (wrong password?): %w", file.Name, readErr)
		}
		files[file.Name] = data
	}

	var manifest Manifest
	if err := json.Unmarshal(files[ManifestName], &manifest); err != nil {
		return nil, fmt.Errorf("%w: missing or invalid manifest", ErrInvalidArchive)
	}
	if manifest.Format != FormatName || manifest.Version != FormatVersion {
		return nil, fmt.Errorf("%w: unsupported format %q version %d",
			ErrInvalidArchive, manifest.Format, manifest.Version)
	}
	if len(files[VaultName]) == 0 || len(files[SettingsName]) == 0 {
		return nil, fmt.Errorf("%w: missing vault or settings", ErrInvalidArchive)
	}

	created, _ := time.Parse(time.RFC3339, strings.TrimSpace(manifest.Created))
	return &Archive{
		Vault:    files[VaultName],
		Settings: files[SettingsName],
		Created:  created,
	}, nil
}

// writeZip writes named files into an AES-256 zip.
func writeZip(w io.Writer, files map[string][]byte, password string) error {
	archive := yekazip.NewWriter(w)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	// Stable order keeps exports reproducible.
	sortStrings(names)

	for _, name := range names {
		entry, err := archive.Encrypt(name, password, yekazip.AES256Encryption)
		if err != nil {
			return fmt.Errorf("backup: creating %s: %w", name, err)
		}
		if _, err := io.Copy(entry, bytes.NewReader(files[name])); err != nil {
			return fmt.Errorf("backup: writing %s: %w", name, err)
		}
	}
	if err := archive.Close(); err != nil {
		return fmt.Errorf("backup: closing archive: %w", err)
	}
	return nil
}

// sortStrings sorts short string slices without importing sort at call
// sites.
func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
