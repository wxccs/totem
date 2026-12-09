package ui

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"

	myui "github.com/egoist/mygo/ui"

	"github.com/wxccs/totem/assets"
	"github.com/wxccs/totem/internal/vault"
)

// maxIconFileBytes bounds custom icon uploads.
const maxIconFileBytes = 512 << 10

// ErrIconFile reports an unreadable, unsupported or oversized icon image.
var ErrIconFile = errors.New("ui: the image could not be read or is larger than 512 KB")

// iconCache keeps decoded images by preset name or embedded payload hash so
// rows do not decode per frame.
var iconCache sync.Map

// presetImage decodes a preset brand logo, caching the result. WinAuth
// skin names such as "GoogleAuthenticatorIcon" are normalized to the
// preset names ("google").
func presetImage(name string) myui.ImageSource {
	canonical := canonicalPresetName(name)
	if canonical == "" {
		return nil
	}
	if cached, ok := iconCache.Load("preset:" + canonical); ok {
		return cached.(myui.ImageSource)
	}
	data, ok := assets.PresetIcon(canonical)
	if !ok {
		return nil
	}
	source, err := myui.DecodeImage(data)
	if err != nil {
		return nil
	}
	iconCache.Store("preset:"+canonical, source)
	return source
}

// canonicalPresetName maps a stored icon value to a bundled preset name.
func canonicalPresetName(name string) string {
	lowered := strings.ToLower(strings.TrimSpace(name))
	if lowered == "" || lowered == "default" {
		return ""
	}
	for _, suffix := range []string{"authenticatoricon", "authenticator", "icon"} {
		lowered = strings.TrimSuffix(lowered, suffix)
	}
	lowered = strings.TrimRight(lowered, "_- ")
	switch lowered {
	case "battle.net", "battlenet":
		return "battlenet"
	case "guild wars 2", "guildwars2", "guildwars":
		return "guildwars"
	case "okta verify", "oktaverify", "okta":
		return "okta"
	case "totem", "google", "microsoft", "steam", "trion", "dropbox", "github":
		return lowered
	default:
		return ""
	}
}

// embeddedImage decodes a Base64 image stored in the vault.
func embeddedImage(value string) myui.ImageSource {
	if value == "" {
		return nil
	}
	digest := sha256.Sum256([]byte(value))
	key := "embedded:" + hex.EncodeToString(digest[:16])
	if cached, ok := iconCache.Load(key); ok {
		return cached.(myui.ImageSource)
	}

	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(value)
		if err != nil {
			return nil
		}
	}
	source, err := myui.DecodeImage(data)
	if err != nil {
		return nil
	}
	iconCache.Store(key, source)
	return source
}

// iconSource resolves the image an authenticator displays, if any.
func iconSource(auth *vault.Authenticator) myui.ImageSource {
	if auth == nil {
		return nil
	}
	if auth.Icon.Kind == "embedded" {
		return embeddedImage(auth.Icon.Value)
	}
	return presetImage(auth.Icon.Value)
}

// readIconBase64 validates an image file and returns it as Base64.
func readIconBase64(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxIconFileBytes || info.Size() == 0 {
		return "", ErrIconFile
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", ErrIconFile
	}
	if _, err := myui.DecodeImage(data); err != nil {
		return "", ErrIconFile
	}
	return base64.StdEncoding.EncodeToString(data), nil
}
