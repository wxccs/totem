// Package vault implements the encrypted totem vault format, atomic file
// persistence and per-authenticator locks.
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/secret"
)

const (
	magic         = "TOTEMVAULT"
	formatVersion = uint16(1)
	fileVersion   = 1

	keySourcePassword = "password"
	keySourceKeyring  = "keyring"
)

// Errors returned by vault operations.
var (
	ErrInvalidVault        = errors.New("vault: invalid vault data")
	ErrWrongPassword       = errors.New("vault: wrong password or corrupt vault")
	ErrUnsupportedKey      = errors.New("vault: unsupported key source")
	ErrAlreadyLocked       = errors.New("vault: authenticator is already locked")
	ErrNotLocked           = errors.New("vault: authenticator is not locked")
	ErrInvalidLockPassword = errors.New("vault: invalid lock password")
)

// Vault is the decrypted vault document.
type Vault struct {
	Version        int              `json:"version"`
	UpdatedAt      time.Time        `json:"updatedAt"`
	NextOrder      int              `json:"nextOrder"`
	Authenticators []*Authenticator `json:"authenticators"`
}

// Authenticator is one stored authenticator entry.
type Authenticator struct {
	ID          string      `json:"id"`
	Order       int         `json:"order"`
	Name        string      `json:"name"`
	Issuer      string      `json:"issuer"`
	Type        secret.Type `json:"type"`
	Secret      []byte      `json:"secret"`
	Digits      int         `json:"digits"`
	Period      int         `json:"period"`
	Algorithm   string      `json:"algorithm"`
	Counter     uint64      `json:"counter,omitempty"`
	AutoRefresh bool        `json:"autoRefresh"`
	CopyOnCode  bool        `json:"copyOnCode"`
	Icon        Icon        `json:"icon"`
	Hotkey      *Hotkey     `json:"hotkey"`
	CreatedAt   time.Time   `json:"createdAt"`
	UpdatedAt   time.Time   `json:"updatedAt"`
	Extras      Extras      `json:"extras"`
	// Metadata carries otpauth query parameters that totem does not
	// interpret, so third-party fields survive import and export.
	Metadata map[string]string `json:"metadata,omitempty"`
	Locked   bool              `json:"locked"`
	// Pending marks a Steam enrollment that has not completed activation
	// yet. Its secrets are stored so a failed activation can be resumed,
	// but it generates no codes and is skipped by automation.
	Pending bool `json:"pending,omitempty"`
	// LockedPayload carries the independently encrypted secret and extras
	// while an authenticator is locked.
	LockedPayload *LockedPayload `json:"lockedPayload,omitempty"`
}

// Icon identifies a preset icon name or an embedded icon payload.
type Icon struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Hotkey is an optional per-authenticator global hotkey.
type Hotkey struct {
	Key    string   `json:"key"`
	Mods   []string `json:"mods"`
	Action string   `json:"action"`
}

// Extras holds type-specific data.
type Extras struct {
	BattleNet *BattleNetExtras `json:"battlenet,omitempty"`
	Steam     *SteamExtras     `json:"steam,omitempty"`
	Trion     *TrionExtras     `json:"trion,omitempty"`
}

// BattleNetExtras holds the Battle.net serial and restore-code state.
type BattleNetExtras struct {
	Serial              string `json:"serial"`
	RestoreCodeVerified bool   `json:"restoreCodeVerified"`
}

// SteamExtras holds the Steam serial-derived state.
type SteamExtras struct {
	DeviceID       string          `json:"deviceId"`
	SteamData      json.RawMessage `json:"steamData,omitempty"`
	SessionData    json.RawMessage `json:"sessionData,omitempty"`
	ServerTimeDiff int64           `json:"serverTimeDiffMs,omitempty"`
	// EnrollmentStep is the pending enrollment's ETwoFactorNextStep (2
	// SMS code, 3 email code); 0 when no activation step is pending.
	EnrollmentStep int `json:"enrollmentStep,omitempty"`
}

// TrionExtras holds the Trion serial and device identifier.
type TrionExtras struct {
	Serial   string `json:"serial"`
	DeviceID string `json:"deviceId"`
}

// LockedPayload stores an independently encrypted authenticator secret
// under its own passphrase.
type LockedPayload struct {
	KDF        string       `json:"kdf"`
	Argon2     argon2Header `json:"argon2"`
	Salt       string       `json:"salt"`
	Cipher     string       `json:"cipher"`
	Nonce      string       `json:"nonce"`
	Ciphertext string       `json:"ciphertext"`
}

type argon2Header struct {
	MemoryKiB   uint32 `json:"memoryKiB"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
}

type header struct {
	KDF       string       `json:"kdf"`
	Argon2    argon2Header `json:"argon2"`
	Salt      string       `json:"salt"`
	Cipher    string       `json:"cipher"`
	Nonce     string       `json:"nonce"`
	KeySource string       `json:"keySource"`
	Created   string       `json:"created"`
}

type lockedContent struct {
	Secret []byte `json:"secret"`
	Extras Extras `json:"extras"`
}

// SealPassword encrypts a vault with an Argon2id-derived password key.
func SealPassword(v *Vault, password string, params crypto.Argon2Params) ([]byte, error) {
	salt, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	key, err := crypto.DeriveArgon2Key([]byte(password), salt, params)
	if err != nil {
		return nil, fmt.Errorf("vault: deriving password key: %w", err)
	}
	return sealWithKey(v, key, keySourcePassword, salt, params)
}

// SealKey encrypts a vault with a raw 32-byte key (keyring mode).
func SealKey(v *Vault, key []byte) ([]byte, error) {
	if len(key) != crypto.AESGCMKeyLen {
		return nil, fmt.Errorf("%w: raw key must be %d bytes", ErrInvalidVault, crypto.AESGCMKeyLen)
	}
	salt, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	return sealWithKey(v, key, keySourceKeyring, salt, crypto.Argon2Params{})
}

// OpenPassword decrypts a password-protected vault.
func OpenPassword(data []byte, password string) (*Vault, error) {
	h, aad, ciphertext, err := parseEnvelope(data)
	if err != nil {
		return nil, err
	}
	if h.KeySource != keySourcePassword {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedKey, h.KeySource)
	}
	salt, err := base64.StdEncoding.DecodeString(h.Salt)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding salt: %w", ErrInvalidVault, err)
	}
	key, err := crypto.DeriveArgon2Key([]byte(password), salt, crypto.Argon2Params{
		MemoryKiB:   h.Argon2.MemoryKiB,
		Iterations:  h.Argon2.Iterations,
		Parallelism: h.Argon2.Parallelism,
	})
	if err != nil {
		return nil, fmt.Errorf("vault: deriving password key: %w", err)
	}
	return openWithKey(h, aad, ciphertext, key)
}

// OpenKey decrypts a vault encrypted with a raw key (keyring mode).
func OpenKey(data, key []byte) (*Vault, error) {
	h, aad, ciphertext, err := parseEnvelope(data)
	if err != nil {
		return nil, err
	}
	if h.KeySource != keySourceKeyring {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedKey, h.KeySource)
	}
	return openWithKey(h, aad, ciphertext, key)
}

// sealWithKey builds the vault envelope and encrypts the vault JSON.
func sealWithKey(v *Vault, key []byte, keySource string, salt []byte, params crypto.Argon2Params) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil vault", ErrInvalidVault)
	}
	if v.Version == 0 {
		v.Version = fileVersion
	}

	plaintext, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("vault: encoding vault JSON: %w", err)
	}

	nonce, err := randomBytes(crypto.AESGCMNonceLen)
	if err != nil {
		return nil, err
	}

	kdf := "argon2id"
	if keySource == keySourceKeyring {
		kdf = "none"
	}
	h := header{
		KDF: kdf,
		Argon2: argon2Header{
			MemoryKiB:   params.MemoryKiB,
			Iterations:  params.Iterations,
			Parallelism: params.Parallelism,
		},
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Cipher:    "aes-256-gcm",
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		KeySource: keySource,
		Created:   time.Now().UTC().Format(time.RFC3339),
	}

	headerJSON, err := json.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("vault: encoding header JSON: %w", err)
	}

	aad := buildAAD(headerJSON)
	ciphertext, err := crypto.SealAESGCM(key, nonce, plaintext, aad)
	if err != nil {
		return nil, fmt.Errorf("vault: encrypting vault: %w", err)
	}

	out := make([]byte, 0, len(aad)+len(ciphertext))
	out = append(out, aad...)
	out = append(out, ciphertext...)
	return out, nil
}

// buildAAD constructs the authenticated data prefix
// magic||version||hdrLen||header.
func buildAAD(headerJSON []byte) []byte {
	aad := make([]byte, 0, len(magic)+2+4+len(headerJSON))
	aad = append(aad, []byte(magic)...)
	aad = append(aad, byte(formatVersion>>8), byte(formatVersion))
	hdrLen := make([]byte, 4)
	binary.BigEndian.PutUint32(hdrLen, uint32(len(headerJSON)))
	aad = append(aad, hdrLen...)
	aad = append(aad, headerJSON...)
	return aad
}

// parseEnvelope validates the vault envelope and splits it into the
// authenticated prefix, the header and the ciphertext.
func parseEnvelope(data []byte) (header, []byte, []byte, error) {
	var h header

	if len(data) < len(magic)+2+4+1 {
		return h, nil, nil, fmt.Errorf("%w: too short", ErrInvalidVault)
	}
	if string(data[:len(magic)]) != magic {
		return h, nil, nil, fmt.Errorf("%w: bad magic", ErrInvalidVault)
	}
	if version := binary.BigEndian.Uint16(data[10:12]); version != formatVersion {
		return h, nil, nil, fmt.Errorf("%w: unsupported format version %d", ErrInvalidVault, version)
	}

	hdrLen := binary.BigEndian.Uint32(data[12:16])
	end := uint64(16) + uint64(hdrLen)
	if hdrLen == 0 || end > uint64(len(data)) {
		return h, nil, nil, fmt.Errorf("%w: invalid header length", ErrInvalidVault)
	}
	if end == uint64(len(data)) {
		return h, nil, nil, fmt.Errorf("%w: missing ciphertext", ErrInvalidVault)
	}

	headerJSON := data[16:end]
	if err := json.Unmarshal(headerJSON, &h); err != nil {
		return h, nil, nil, fmt.Errorf("%w: decoding header: %w", ErrInvalidVault, err)
	}
	if h.Cipher != "aes-256-gcm" {
		return h, nil, nil, fmt.Errorf("%w: unsupported cipher %q", ErrInvalidVault, h.Cipher)
	}

	return h, data[:end], data[end:], nil
}

// openWithKey decrypts and decodes the vault document.
func openWithKey(h header, aad, ciphertext, key []byte) (*Vault, error) {
	nonce, err := base64.StdEncoding.DecodeString(h.Nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding nonce: %w", ErrInvalidVault, err)
	}

	plaintext, err := crypto.OpenAESGCM(key, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrWrongPassword
	}

	var v Vault
	if err := json.Unmarshal(plaintext, &v); err != nil {
		return nil, fmt.Errorf("%w: decoding vault JSON: %w", ErrInvalidVault, err)
	}
	if v.Version != fileVersion {
		return nil, fmt.Errorf("%w: unsupported vault version %d", ErrInvalidVault, v.Version)
	}
	return &v, nil
}

// LockAuthenticator clears the plaintext secret and extras, storing them
// under an independent Argon2id/AES-256-GCM payload.
func LockAuthenticator(a *Authenticator, password string, params crypto.Argon2Params) error {
	if a == nil {
		return fmt.Errorf("%w: nil authenticator", ErrInvalidVault)
	}
	if a.Locked {
		return ErrAlreadyLocked
	}

	salt, err := randomBytes(16)
	if err != nil {
		return err
	}
	key, err := crypto.DeriveArgon2Key([]byte(password), salt, params)
	if err != nil {
		return fmt.Errorf("vault: deriving lock key: %w", err)
	}
	nonce, err := randomBytes(crypto.AESGCMNonceLen)
	if err != nil {
		return err
	}

	content, err := json.Marshal(lockedContent{Secret: a.Secret, Extras: a.Extras})
	if err != nil {
		return fmt.Errorf("vault: encoding locked content: %w", err)
	}
	ciphertext, err := crypto.SealAESGCM(key, nonce, content, lockAAD(a.ID))
	if err != nil {
		return fmt.Errorf("vault: encrypting locked content: %w", err)
	}

	a.Locked = true
	a.LockedPayload = &LockedPayload{
		KDF: "argon2id",
		Argon2: argon2Header{
			MemoryKiB:   params.MemoryKiB,
			Iterations:  params.Iterations,
			Parallelism: params.Parallelism,
		},
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Cipher:     "aes-256-gcm",
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	a.Secret = nil
	a.Extras = Extras{}
	return nil
}

// UnlockAuthenticator restores the secret and extras of a locked
// authenticator.
func UnlockAuthenticator(a *Authenticator, password string) error {
	if a == nil || !a.Locked || a.LockedPayload == nil {
		return ErrNotLocked
	}
	p := a.LockedPayload

	salt, err := base64.StdEncoding.DecodeString(p.Salt)
	if err != nil {
		return fmt.Errorf("%w: decoding lock salt: %w", ErrInvalidVault, err)
	}
	key, err := crypto.DeriveArgon2Key([]byte(password), salt, crypto.Argon2Params{
		MemoryKiB:   p.Argon2.MemoryKiB,
		Iterations:  p.Argon2.Iterations,
		Parallelism: p.Argon2.Parallelism,
	})
	if err != nil {
		return fmt.Errorf("vault: deriving lock key: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(p.Nonce)
	if err != nil {
		return fmt.Errorf("%w: decoding lock nonce: %w", ErrInvalidVault, err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(p.Ciphertext)
	if err != nil {
		return fmt.Errorf("%w: decoding lock ciphertext: %w", ErrInvalidVault, err)
	}

	plaintext, err := crypto.OpenAESGCM(key, nonce, ciphertext, lockAAD(a.ID))
	if err != nil {
		return ErrInvalidLockPassword
	}

	var content lockedContent
	if err := json.Unmarshal(plaintext, &content); err != nil {
		return fmt.Errorf("%w: decoding locked content: %w", ErrInvalidVault, err)
	}

	a.Secret = content.Secret
	a.Extras = content.Extras
	a.Locked = false
	a.LockedPayload = nil
	return nil
}

// lockAAD binds the locked payload to its authenticator identifier.
func lockAAD(id string) []byte {
	return []byte("totem-lock:" + id)
}

// SaveFile seals a vault with a password and writes it atomically.
func SaveFile(path string, v *Vault, password string, params crypto.Argon2Params) error {
	data, err := SealPassword(v, password, params)
	if err != nil {
		return err
	}
	return SaveAtomic(path, data)
}

// SaveFileWithKey seals a vault with a raw key and writes it atomically.
func SaveFileWithKey(path string, v *Vault, key []byte) error {
	data, err := SealKey(v, key)
	if err != nil {
		return err
	}
	return SaveAtomic(path, data)
}

// LoadFile opens a password-protected vault, falling back to the .bak
// copy when the primary file is missing, empty, corrupt or unreadable.
func LoadFile(path, password string) (*Vault, error) {
	return loadWith(path, func(data []byte) (*Vault, error) {
		return OpenPassword(data, password)
	})
}

// LoadFileWithKey opens a raw-key vault with the same backup fallback.
func LoadFileWithKey(path string, key []byte) (*Vault, error) {
	return loadWith(path, func(data []byte) (*Vault, error) {
		return OpenKey(data, key)
	})
}

func loadWith(path string, open func([]byte) (*Vault, error)) (*Vault, error) {
	primary, primaryErr := readIfPresent(path)
	var primaryDecodeErr error
	if primaryErr == nil {
		v, err := open(primary)
		if err == nil {
			return v, nil
		}
		primaryDecodeErr = err
	}

	backup, backupErr := readIfPresent(path + ".bak")
	if backupErr != nil {
		switch {
		case primaryErr != nil:
			return nil, primaryErr
		case primaryDecodeErr != nil:
			return nil, primaryDecodeErr
		default:
			return nil, fmt.Errorf("%w: no usable vault file", ErrInvalidVault)
		}
	}

	v, err := open(backup)
	if err != nil {
		if primaryDecodeErr != nil {
			return nil, primaryDecodeErr
		}
		return nil, err
	}
	return v, nil
}

// readIfPresent reads a non-empty file.
func readIfPresent(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("vault: reading %s: %w", path, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty file %s", ErrInvalidVault, path)
	}
	return data, nil
}

// SaveAtomic writes data through vault.bin.tmp, rotates the previous file
// to vault.bin.bak and renames the temporary file into place.
func SaveAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("vault: creating directory %s: %w", dir, err)
	}

	tmpPath := path + ".tmp"
	if err := writeFileSynced(tmpPath, data); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	if _, err := os.Stat(path); err == nil {
		_ = os.Remove(path + ".bak")
		if err := os.Rename(path, path+".bak"); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("vault: rotating backup: %w", err)
		}
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("vault: installing vault file: %w", err)
	}

	if dirHandle, err := os.Open(dir); err == nil {
		_ = dirHandle.Sync()
		_ = dirHandle.Close()
	}
	return nil
}

// writeFileSynced writes data to a new 0600 file and fsyncs it.
func writeFileSynced(path string, data []byte) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("vault: opening temporary file: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("vault: writing temporary file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("vault: syncing temporary file: %w", err)
	}
	return nil
}

// randomBytes returns n cryptographically random bytes.
func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("vault: generating random bytes: %w", err)
	}
	return buf, nil
}

// FindDuplicate returns the first authenticator with the same type and an
// identical secret as candidate, or nil when none matches. Entries without
// a readable secret, such as locked authenticators, cannot be compared and
// never match.
func FindDuplicate(auths []*Authenticator, candidate *Authenticator) *Authenticator {
	if candidate == nil || candidate.Locked || len(candidate.Secret) == 0 {
		return nil
	}
	for _, auth := range auths {
		if auth == nil || auth.Locked || len(auth.Secret) == 0 {
			continue
		}
		if auth.Type == candidate.Type && bytes.Equal(auth.Secret, candidate.Secret) {
			return auth
		}
	}
	return nil
}

// MergeAuthenticators appends entries to the vault, skipping entries whose
// type and secret already exist, resolving duplicate names with a numeric
// suffix and replacing empty or colliding IDs. It returns how many entries
// were added, how many names changed and how many duplicates were skipped.
func MergeAuthenticators(v *Vault, entries []*Authenticator, now time.Time) (added, renamed, skipped int) {
	if v == nil {
		return 0, 0, 0
	}
	if v.Version == 0 {
		v.Version = fileVersion
	}

	usedIDs := make(map[string]bool, len(v.Authenticators))
	usedNames := make(map[string]bool, len(v.Authenticators))
	for _, existing := range v.Authenticators {
		usedIDs[existing.ID] = true
		usedNames[existing.Name] = true
	}

	added, renamed = 0, 0
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		if FindDuplicate(v.Authenticators, entry) != nil {
			skipped++
			continue
		}

		name := entry.Name
		if name == "" {
			name = entry.Issuer
		}
		if name == "" {
			name = string(entry.Type)
		}
		if usedNames[name] {
			for suffix := 2; ; suffix++ {
				candidate := fmt.Sprintf("%s (%d)", name, suffix)
				if !usedNames[candidate] {
					name = candidate
					renamed++
					break
				}
			}
		}

		entry.Name = name

		if entry.ID == "" || usedIDs[entry.ID] {
			entry.ID = uuid.NewString()
		}
		entry.Order = v.NextOrder
		if entry.CreatedAt.IsZero() {
			entry.CreatedAt = now
		}
		entry.UpdatedAt = now

		v.Authenticators = append(v.Authenticators, entry)
		usedIDs[entry.ID] = true
		usedNames[name] = true
		v.NextOrder++
		added++
	}

	v.UpdatedAt = now
	return added, renamed, skipped
}
