// Package settings loads and saves the non-secret application settings
// stored in settings.json under the OS user-config directory.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

// Settings holds every non-secret application preference.
type Settings struct {
	Language       string        `json:"language" mapstructure:"language"`
	Theme          string        `json:"theme" mapstructure:"theme"`
	TrayEnabled    bool          `json:"trayEnabled" mapstructure:"trayEnabled"`
	CloseToTray    bool          `json:"closeToTray" mapstructure:"closeToTray"`
	Autostart      bool          `json:"autostart" mapstructure:"autostart"`
	AlwaysOnTop    bool          `json:"alwaysOnTop" mapstructure:"alwaysOnTop"`
	DefaultAction  string        `json:"defaultAction" mapstructure:"defaultAction"`
	TimeSource     string        `json:"timeSource" mapstructure:"timeSource"`
	ViewMode       string        `json:"viewMode" mapstructure:"viewMode"`
	CollapsedTypes []string      `json:"collapsedTypes" mapstructure:"collapsedTypes"`
	Proxy          ProxySettings `json:"proxy" mapstructure:"proxy"`
	Window         Window        `json:"window" mapstructure:"window"`
	Steam          SteamSettings `json:"steam" mapstructure:"steam"`
	UpdateCheck    UpdateCheck   `json:"updateCheck" mapstructure:"updateCheck"`
}

// Window stores the main-window geometry.
type Window struct {
	X         int  `json:"x" mapstructure:"x"`
	Y         int  `json:"y" mapstructure:"y"`
	W         int  `json:"w" mapstructure:"w"`
	H         int  `json:"h" mapstructure:"h"`
	Maximized bool `json:"maximized" mapstructure:"maximized"`
}

// ProxySettings configures how upstream HTTP requests choose a proxy.
type ProxySettings struct {
	// Mode is "system", "none" or "manual".
	Mode string `json:"mode" mapstructure:"mode"`
	// URL is the proxy address used in manual mode, such as
	// "http://127.0.0.1:8080" or "socks5://127.0.0.1:1080".
	URL string `json:"url" mapstructure:"url"`
}

// SteamSettings configures trade-confirmation polling.
type SteamSettings struct {
	PollMinutes int    `json:"pollMinutes" mapstructure:"pollMinutes"`
	PollAction  string `json:"pollAction" mapstructure:"pollAction"`
}

// UpdateCheck configures the update checker.
type UpdateCheck struct {
	Enabled   bool   `json:"enabled" mapstructure:"enabled"`
	Frequency string `json:"frequency" mapstructure:"frequency"`
}

// File names used beside settings.json.
const (
	// SettingsFileName is the non-secret settings file name.
	SettingsFileName = "settings.json"
	// VaultFileName is the encrypted vault file name.
	VaultFileName = "vault.bin"
)

// Default returns the default settings.
func Default() Settings {
	return Settings{
		Language:       "en",
		Theme:          "auto",
		TrayEnabled:    true,
		CloseToTray:    false,
		Autostart:      false,
		AlwaysOnTop:    false,
		DefaultAction:  "copy",
		TimeSource:     "system",
		ViewMode:       "flat",
		CollapsedTypes: []string{},
		Proxy:          ProxySettings{Mode: "system"},
		Window:         Window{},
		Steam:          SteamSettings{PollMinutes: 5, PollAction: "notify"},
		UpdateCheck:    UpdateCheck{Enabled: true, Frequency: "daily"},
	}
}

// DefaultDir returns the OS user-config directory for totem.
func DefaultDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("settings: locating user config directory: %w", err)
	}
	return filepath.Join(base, "totem"), nil
}

// DefaultPath returns the default settings.json path.
func DefaultPath() (string, error) {
	dir, err := DefaultDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, SettingsFileName), nil
}

// ResolvePaths chooses the settings and vault files for a run. An explicit
// settings path always wins and keeps the vault beside it. Otherwise, when
// both settings.json and vault.bin exist in the current working directory,
// that portable pair is used. In every other case the OS user-config
// directory is used, and it is created when missing.
func ResolvePaths(explicitSettingsPath string) (settingsPath, vaultPath string, err error) {
	if explicitSettingsPath != "" {
		return explicitSettingsPath, filepath.Join(filepath.Dir(explicitSettingsPath), VaultFileName), nil
	}

	if cwd, getwdErr := os.Getwd(); getwdErr == nil {
		localSettings := filepath.Join(cwd, SettingsFileName)
		localVault := filepath.Join(cwd, VaultFileName)
		if fileExists(localSettings) && fileExists(localVault) {
			return localSettings, localVault, nil
		}
	}

	dir, err := DefaultDir()
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("settings: creating config directory: %w", err)
	}
	return filepath.Join(dir, SettingsFileName), filepath.Join(dir, VaultFileName), nil
}

// fileExists reports whether path names an existing regular file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// Load reads settings from path. A missing file is created with defaults.
// Invalid enum values fall back to their defaults.
func Load(path string) (*Settings, error) {
	if path == "" {
		return nil, errors.New("settings: empty path")
	}

	current := Default()
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("json")

	if err := v.ReadInConfig(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if saveErr := Save(path, &current); saveErr != nil {
				return nil, saveErr
			}
			return &current, nil
		}
		return nil, fmt.Errorf("settings: reading %s: %w", path, err)
	}

	if err := v.Unmarshal(&current); err != nil {
		return nil, fmt.Errorf("settings: decoding %s: %w", path, err)
	}
	normalize(&current)
	return &current, nil
}

// Save writes settings as indented JSON with 0600 permissions.
func Save(path string, s *Settings) error {
	if path == "" {
		return errors.New("settings: empty path")
	}
	if s == nil {
		return errors.New("settings: nil settings")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("settings: creating config directory: %w", err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("settings: encoding settings: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("settings: writing %s: %w", path, err)
	}
	return nil
}

// normalize replaces unknown enum values and out-of-range numbers with
// defaults.
func normalize(s *Settings) {
	if s.Language == "" {
		s.Language = "en"
	}
	if !oneOf(s.Theme, "auto", "light", "dark") {
		s.Theme = "auto"
	}
	if !oneOf(s.DefaultAction, "notify", "copy") {
		s.DefaultAction = "copy"
	}
	if !oneOf(s.TimeSource, "system", "ntp") {
		s.TimeSource = "system"
	}
	if !oneOf(s.ViewMode, "flat", "grouped") {
		s.ViewMode = "flat"
	}
	if s.CollapsedTypes == nil {
		s.CollapsedTypes = []string{}
	}
	if !oneOf(s.Proxy.Mode, "system", "none", "manual") {
		s.Proxy.Mode = "system"
	}
	if s.Proxy.Mode != "manual" {
		s.Proxy.URL = ""
	} else {
		s.Proxy.URL = strings.TrimSpace(s.Proxy.URL)
	}
	if s.Steam.PollMinutes <= 0 {
		s.Steam.PollMinutes = 5
	}
	if !oneOf(s.Steam.PollAction, "notify", "autoconfirm", "silent") {
		s.Steam.PollAction = "notify"
	}
	if s.UpdateCheck.Frequency == "" {
		s.UpdateCheck.Frequency = "daily"
	}
}

// oneOf reports whether value is one of the allowed strings.
func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
