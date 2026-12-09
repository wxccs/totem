// Package winauthimport implements the one-shot WinAuth XML importer,
// including the WINAUTH3 password-layer decryption.
package winauthimport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

const winauth3MagicHex = "57494E4155544833"

// Errors returned by the importer.
var (
	ErrWrongPassword         = errors.New("winauthimport: wrong password or corrupt import data")
	ErrUnsupportedProtection = errors.New("winauthimport: unsupported protection mode")
	ErrUnsupportedType       = errors.New("winauthimport: unsupported authenticator type")
	ErrInvalidXML            = errors.New("winauthimport: invalid WinAuth XML")
)

// Options configures an import run. Passwords are never persisted.
type Options struct {
	// Password unlocks the configuration-level encryption.
	Password string
	// PerAuthenticatorPasswords unlocks independently encrypted
	// authenticator data, keyed by authenticator GUID.
	PerAuthenticatorPasswords map[string]string
}

// ImportedAuthenticator is one authenticator decoded from the WinAuth file.
type ImportedAuthenticator struct {
	ID          string
	Name        string
	Issuer      string
	Type        secret.Type
	Secret      []byte
	Digits      int
	Period      int
	Algorithm   string
	Counter     uint64
	AutoRefresh bool
	CopyOnCode  bool
	Icon        vault.Icon
	Hotkey      *vault.Hotkey
	CreatedAt   time.Time
	Extras      vault.Extras
}

// Result is the outcome of an import run.
type Result struct {
	Authenticators []*ImportedAuthenticator
	Warnings       []string
}

type xmlRoot struct {
	XMLName        xml.Name            `xml:"WinAuth"`
	Version        string              `xml:"version,attr"`
	Encrypted      string              `xml:"encrypted,attr"`
	SHA1           string              `xml:"sha1,attr"`
	Data           *xmlData            `xml:"data"`
	Authenticators []*xmlAuthenticator `xml:"WinAuthAuthenticator"`
	Inner          string              `xml:",chardata"`
}

type xmlConfig struct {
	XMLName        xml.Name            `xml:"config"`
	Authenticators []*xmlAuthenticator `xml:"WinAuthAuthenticator"`
}

type xmlData struct {
	Encrypted string `xml:"encrypted,attr"`
	SHA1      string `xml:"sha1,attr"`
	Value     string `xml:",chardata"`
}

type xmlAuthenticator struct {
	ID                string               `xml:"id,attr"`
	Type              string               `xml:"type,attr"`
	Name              string               `xml:"name"`
	Created           int64                `xml:"created"`
	AutoRefresh       string               `xml:"autorefresh"`
	AllowCopy         string               `xml:"allowcopy"`
	CopyOnCode        string               `xml:"copyoncode"`
	HideSerial        string               `xml:"hideserial"`
	Skin              string               `xml:"skin"`
	Hotkey            *xmlHotkey           `xml:"hotkey"`
	AuthenticatorData xmlAuthenticatorData `xml:"authenticatordata"`
}

type xmlAuthenticatorData struct {
	Encrypted           string `xml:"encrypted,attr"`
	Inner               string `xml:",chardata"`
	ServerTimeDiff      int64  `xml:"servertimediff"`
	LastServerTime      int64  `xml:"lastservertime"`
	SecretData          string `xml:"secretdata"`
	RestoreCodeVerified string `xml:"restorecodeverified"`
}

type xmlHotkey struct {
	Modifiers string `xml:"modifiers"`
	Key       string `xml:"key"`
	Action    string `xml:"action"`
}

// ImportFile reads and imports a WinAuth XML file.
func ImportFile(path string, opts Options) (*Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("winauthimport: reading %s: %w", path, err)
	}
	return ImportXML(data, opts)
}

// ImportXML decodes a WinAuth XML document and imports its authenticators.
// Entries that cannot be decoded are reported as warnings instead of failing
// the whole import.
func ImportXML(data []byte, opts Options) (*Result, error) {
	root, cfg, err := parseDocument(data)
	if err != nil {
		return nil, err
	}

	var authenticators []*xmlAuthenticator
	switch {
	case root != nil && strings.TrimSpace(root.Encrypted) != "":
		if err := checkProtectionFlags(root.Encrypted); err != nil {
			return nil, err
		}
		inner, err := decryptPayload(root.Inner, opts.Password)
		if err != nil {
			return nil, err
		}
		authenticators, err = parseAuthenticators(inner)
		if err != nil {
			return nil, err
		}
	case root != nil && root.Data != nil && strings.TrimSpace(root.Data.Encrypted) != "":
		if err := checkProtectionFlags(root.Data.Encrypted); err != nil {
			return nil, err
		}
		inner, err := decryptPayload(root.Data.Value, opts.Password)
		if err != nil {
			return nil, err
		}
		authenticators, err = parseAuthenticators(inner)
		if err != nil {
			return nil, err
		}
	case root != nil:
		authenticators = root.Authenticators
	case cfg != nil:
		authenticators = cfg.Authenticators
	default:
		return nil, fmt.Errorf("%w: no authenticator data found", ErrInvalidXML)
	}

	return convertAll(authenticators, opts), nil
}

// parseDocument identifies the top-level root element.
func parseDocument(data []byte) (*xmlRoot, *xmlConfig, error) {
	var probe struct {
		XMLName xml.Name
	}
	if err := xml.Unmarshal(data, &probe); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidXML, err)
	}

	switch probe.XMLName.Local {
	case "WinAuth":
		var root xmlRoot
		if err := xml.Unmarshal(data, &root); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrInvalidXML, err)
		}
		return &root, nil, nil
	case "config":
		var cfg xmlConfig
		if err := xml.Unmarshal(data, &cfg); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrInvalidXML, err)
		}
		return nil, &cfg, nil
	default:
		return nil, nil, fmt.Errorf("%w: unexpected root element %q", ErrInvalidXML, probe.XMLName.Local)
	}
}

// parseAuthenticators parses a decrypted inner configuration document.
func parseAuthenticators(data []byte) ([]*xmlAuthenticator, error) {
	root, cfg, err := parseDocument(data)
	if err != nil {
		return nil, err
	}
	if cfg != nil {
		return cfg.Authenticators, nil
	}
	return root.Authenticators, nil
}

// checkProtectionFlags rejects protection modes that cannot be decrypted
// cross-platform.
func checkProtectionFlags(flags string) error {
	for _, flag := range strings.ToLower(flags) {
		switch flag {
		case 'y', '?', ' ', '\t', '\r', '\n':
			// Password protection is supported.
		case 'u', 'm':
			return fmt.Errorf("%w: DPAPI machine/user protection cannot be decrypted on this platform; use Change Protection in WinAuth on the original Windows machine to switch to password-only protection and copy the file again, or export otpauth text and import that", ErrUnsupportedProtection)
		case 'a', 'b':
			return fmt.Errorf("%w: YubiKey protection is not supported yet", ErrUnsupportedProtection)
		default:
			return fmt.Errorf("%w: unknown protection flag %q", ErrUnsupportedProtection, string(flag))
		}
	}
	return nil
}

// decryptPayload decodes a hex payload in either WINAUTH3 or legacy v2
// format and returns the inner XML bytes.
func decryptPayload(raw, password string) ([]byte, error) {
	trimmed := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty ciphertext", ErrWrongPassword)
	}

	if strings.HasPrefix(strings.ToUpper(trimmed), winauth3MagicHex) {
		return decryptWINAUTH3(trimmed, password)
	}
	return decryptLegacyV2(trimmed, password)
}

// decryptWINAUTH3 decrypts the password layer of the v3 layout and verifies
// the SHA-256 integrity hash. WinAuth variants differ in whether the layer
// carries its own salt prefix and in what the hash covers (the raw inner
// bytes or their hex text, in either case), so every documented combination
// is tried and only an integrity match is accepted.
func decryptWINAUTH3(raw, password string) ([]byte, error) {
	const headerLen = len(winauth3MagicHex)
	if len(raw) < headerLen+16+64+16 {
		return nil, fmt.Errorf("%w: truncated WINAUTH3 payload", ErrWrongPassword)
	}

	body := raw[headerLen:]
	hashHex := body[16:80]
	layered := body[80:]
	if len(layered) < 16 {
		return nil, fmt.Errorf("%w: truncated password layer", ErrWrongPassword)
	}

	salt, err := hex.DecodeString(body[:16])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid sequence salt", ErrWrongPassword)
	}

	type layerVariant struct {
		salt   []byte
		cipher []byte
	}
	variants := make([]layerVariant, 0, 2)
	if layerSalt, err := hex.DecodeString(layered[:16]); err == nil {
		if ciphertext, err := hex.DecodeString(layered[16:]); err == nil && len(ciphertext) > 0 {
			variants = append(variants, layerVariant{salt: layerSalt, cipher: ciphertext})
		}
	}
	if ciphertext, err := hex.DecodeString(layered); err == nil && len(ciphertext) > 0 {
		variants = append(variants, layerVariant{salt: salt, cipher: ciphertext})
	}

	for _, variant := range variants {
		key := crypto.DerivePBKDF2Key([]byte(password), variant.salt,
			crypto.PBKDF2Iterations, crypto.PBKDF2KeyLen)
		plaintext, err := crypto.DecryptBlowfishECBISO10126(key, variant.cipher)
		if err != nil {
			continue
		}
		for _, inner := range payloadCandidates(plaintext) {
			if integrityMatches(hashHex, inner, salt, variant.salt) {
				return inner, nil
			}
		}
	}
	return nil, ErrWrongPassword
}

// payloadCandidates interprets decrypted layer bytes as the inner XML: a
// hex text (WinAuth's Convert.ToHexString output) or the raw bytes.
func payloadCandidates(plaintext []byte) [][]byte {
	candidates := make([][]byte, 0, 2)
	trimmed := strings.TrimSpace(string(plaintext))
	if trimmed != "" && len(trimmed)%2 == 0 && isHexText(trimmed) {
		if decoded, err := hex.DecodeString(trimmed); err == nil {
			candidates = append(candidates, decoded)
		}
	}
	candidates = append(candidates, plaintext)
	return candidates
}

// isHexText reports whether every byte is an ASCII hex digit.
func isHexText(text string) bool {
	for _, r := range text {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

// integrityMatches checks the SHA-256 integrity hash over a salt and the
// inner payload, trying the raw bytes and their upper- and lower-case hex
// text.
func integrityMatches(expectedHex string, inner []byte, salts ...[]byte) bool {
	lower := hex.EncodeToString(inner)
	representations := [][]byte{
		inner,
		[]byte(lower),
		[]byte(strings.ToUpper(lower)),
	}
	for _, salt := range salts {
		if len(salt) == 0 {
			continue
		}
		for _, representation := range representations {
			hash := sha256.New()
			hash.Write(salt)
			hash.Write(representation)
			if strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expectedHex) {
				return true
			}
		}
	}
	return false
}

// decryptLegacyV2 decrypts the v2 layout with the MD5-derived key.
func decryptLegacyV2(raw, password string) ([]byte, error) {
	if len(raw) < 16+16 {
		return nil, fmt.Errorf("%w: truncated v2 payload", ErrWrongPassword)
	}
	salt, err := hex.DecodeString(raw[:16])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid v2 salt", ErrWrongPassword)
	}
	ciphertext, err := hex.DecodeString(raw[16:])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid v2 ciphertext", ErrWrongPassword)
	}

	key := crypto.DeriveLegacyKey([]byte(password), salt)
	plaintextHex, err := crypto.DecryptBlowfishECBISO10126(key, ciphertext)
	if err != nil {
		return nil, ErrWrongPassword
	}
	innerXML, err := hex.DecodeString(string(plaintextHex))
	if err != nil {
		return nil, ErrWrongPassword
	}
	return innerXML, nil
}

// convertAll converts every parsed authenticator, collecting per-entry
// failures as warnings.
func convertAll(authenticators []*xmlAuthenticator, opts Options) *Result {
	result := &Result{}
	for _, ax := range authenticators {
		imported, err := convertAuthenticator(ax, opts)
		if err != nil {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("skipped authenticator %q: %v", ax.Name, err))
			continue
		}
		result.Authenticators = append(result.Authenticators, imported)
	}
	return result
}

type typeInfo struct {
	Type   secret.Type
	Issuer string
}

func mapWinAuthType(name string) (typeInfo, bool) {
	switch strings.TrimPrefix(name, "WinAuth.") {
	case "GoogleAuthenticator":
		return typeInfo{Type: secret.TypeTOTP, Issuer: "Google"}, true
	case "MicrosoftAuthenticator":
		return typeInfo{Type: secret.TypeTOTP, Issuer: "Microsoft"}, true
	case "GuildWarsAuthenticator":
		return typeInfo{Type: secret.TypeTOTP, Issuer: "Guild Wars 2"}, true
	case "OktaVerifyAuthenticator":
		return typeInfo{Type: secret.TypeTOTP, Issuer: "Okta Verify"}, true
	case "HOTPAuthenticator":
		return typeInfo{Type: secret.TypeHOTP}, true
	case "BattleNetAuthenticator":
		return typeInfo{Type: secret.TypeBattleNet, Issuer: "Battle.net"}, true
	case "SteamAuthenticator":
		return typeInfo{Type: secret.TypeSteam, Issuer: "Steam"}, true
	case "TrionAuthenticator":
		return typeInfo{Type: secret.TypeTrion, Issuer: "Trion"}, true
	default:
		return typeInfo{}, false
	}
}

// convertAuthenticator converts one XML authenticator.
func convertAuthenticator(ax *xmlAuthenticator, opts Options) (*ImportedAuthenticator, error) {
	info, ok := mapWinAuthType(ax.Type)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedType, ax.Type)
	}

	authData := ax.AuthenticatorData
	if strings.TrimSpace(authData.Encrypted) != "" {
		if err := checkProtectionFlags(authData.Encrypted); err != nil {
			return nil, err
		}
		dataPassword := opts.PerAuthenticatorPasswords[ax.ID]
		if dataPassword == "" {
			dataPassword = opts.Password
		}
		plaintext, err := decryptPayload(authData.Inner, dataPassword)
		if err != nil {
			return nil, fmt.Errorf("per-authenticator password required: %w", err)
		}
		var decrypted xmlAuthenticatorData
		if err := xml.Unmarshal(plaintext, &decrypted); err != nil {
			return nil, fmt.Errorf("%w: decoding per-authenticator data: %w", ErrInvalidXML, err)
		}
		authData = decrypted
	}

	secretData, err := secret.Parse(authData.SecretData, info.Type)
	if err != nil {
		return nil, fmt.Errorf("decoding SecretData: %w", err)
	}

	iconKind := "preset"
	iconValue := strings.TrimSpace(ax.Skin)
	if strings.HasPrefix(iconValue, "base64:") {
		iconKind = "embedded"
		iconValue = strings.TrimPrefix(iconValue, "base64:")
	}
	if iconValue == "" {
		iconValue = string(info.Type)
	}

	var hotkey *vault.Hotkey
	if ax.Hotkey != nil {
		mods := []string{}
		if trimmed := strings.TrimSpace(ax.Hotkey.Modifiers); trimmed != "" {
			mods = []string{trimmed}
		}
		hotkey = &vault.Hotkey{
			Key:    strings.TrimSpace(ax.Hotkey.Key),
			Mods:   mods,
			Action: strings.TrimSpace(ax.Hotkey.Action),
		}
	}

	imported := &ImportedAuthenticator{
		ID:          strings.TrimSpace(ax.ID),
		Name:        strings.TrimSpace(ax.Name),
		Issuer:      info.Issuer,
		Type:        info.Type,
		Secret:      secretData.Secret,
		Digits:      secretData.Digits,
		Period:      secretData.Period,
		Algorithm:   string(secretData.Algorithm),
		Counter:     secretData.Counter,
		AutoRefresh: parseXMLBool(ax.AutoRefresh),
		CopyOnCode:  parseXMLBool(ax.CopyOnCode),
		Icon:        vault.Icon{Kind: iconKind, Value: iconValue},
		Hotkey:      hotkey,
	}
	if ax.Created > 0 {
		imported.CreatedAt = time.UnixMilli(ax.Created).UTC()
	}

	switch info.Type {
	case secret.TypeBattleNet:
		imported.Extras.BattleNet = &vault.BattleNetExtras{
			Serial:              string(secretData.Serial),
			RestoreCodeVerified: parseXMLBool(authData.RestoreCodeVerified),
		}
	case secret.TypeSteam:
		steamExtras := &vault.SteamExtras{
			DeviceID:       string(secretData.DeviceID),
			ServerTimeDiff: authData.ServerTimeDiff,
		}
		if len(secretData.SteamData) > 0 {
			steamExtras.SteamData = append([]byte(nil), secretData.SteamData...)
		}
		if len(secretData.SessionData) > 0 {
			steamExtras.SessionData = append([]byte(nil), secretData.SessionData...)
		}
		imported.Extras.Steam = steamExtras
	case secret.TypeTrion:
		imported.Extras.Trion = &vault.TrionExtras{
			Serial:   string(secretData.Serial),
			DeviceID: string(secretData.DeviceID),
		}
	}

	return imported, nil
}

// parseXMLBool interprets WinAuth's textual boolean fields.
func parseXMLBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes":
		return true
	default:
		return false
	}
}

// MergeIntoVault appends imported authenticators to the vault, resolving
// duplicate names with a " (2)" suffix and replacing colliding IDs.
// It returns the updated vault, the number of added entries and the number
// of entries whose names were changed.
func MergeIntoVault(v *vault.Vault, imported []*ImportedAuthenticator, now time.Time) (*vault.Vault, int, int) {
	if v == nil {
		return nil, 0, 0
	}
	if v.Version == 0 {
		v.Version = 1
	}

	usedIDs := make(map[string]bool, len(v.Authenticators))
	usedNames := make(map[string]bool, len(v.Authenticators))
	for _, existing := range v.Authenticators {
		usedIDs[existing.ID] = true
		usedNames[existing.Name] = true
	}

	added, renamed := 0, 0
	for _, imp := range imported {
		if imp == nil {
			continue
		}

		name := imp.Name
		if name == "" {
			name = imp.Issuer
		}
		if name == "" {
			name = string(imp.Type)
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

		id := imp.ID
		if id == "" || usedIDs[id] {
			id = uuid.NewString()
		}

		createdAt := imp.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}

		auth := &vault.Authenticator{
			ID:          id,
			Order:       v.NextOrder,
			Name:        name,
			Issuer:      imp.Issuer,
			Type:        imp.Type,
			Secret:      append([]byte(nil), imp.Secret...),
			Digits:      imp.Digits,
			Period:      imp.Period,
			Algorithm:   imp.Algorithm,
			Counter:     imp.Counter,
			AutoRefresh: imp.AutoRefresh,
			CopyOnCode:  imp.CopyOnCode,
			Icon:        imp.Icon,
			Hotkey:      imp.Hotkey,
			CreatedAt:   createdAt,
			UpdatedAt:   now,
			Extras:      imp.Extras,
		}

		v.Authenticators = append(v.Authenticators, auth)
		usedIDs[id] = true
		usedNames[name] = true
		v.NextOrder++
		added++
	}

	v.UpdatedAt = now
	return v, added, renamed
}
