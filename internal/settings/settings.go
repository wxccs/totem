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
	"reflect"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"

	"github.com/wxccs/totem/internal/platform/apppath"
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
	// Windows holds one window geometry per machine, keyed by MachineID,
	// so a settings file shared between machines keeps them apart.
	Windows     map[string]Window `json:"window" mapstructure:"window"`
	Steam       SteamSettings     `json:"steam" mapstructure:"steam"`
	UpdateCheck UpdateCheck       `json:"updateCheck" mapstructure:"updateCheck"`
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
		Windows:        map[string]Window{},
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
// settings path always wins and keeps the vault beside it. Otherwise the
// first candidate directory that holds both settings.json and vault.bin is
// used: the current working directory, the executable's directory, then the
// folder containing a macOS .app bundle. In every other case the OS
// user-config directory is used, and it is created when missing.
func ResolvePaths(explicitSettingsPath string) (settingsPath, vaultPath string, err error) {
	if explicitSettingsPath != "" {
		return explicitSettingsPath, filepath.Join(filepath.Dir(explicitSettingsPath), VaultFileName), nil
	}

	cwd, _ := os.Getwd()
	executable, _ := os.Executable()
	executable = apppath.OriginalExecutable(executable)
	defaultDir, err := DefaultDir()
	if err != nil {
		return "", "", err
	}
	return resolvePaths(cwd, executable, defaultDir)
}

// resolvePaths picks the first candidate directory that holds both files.
func resolvePaths(cwd, executable, defaultDir string) (settingsPath, vaultPath string, err error) {
	for _, dir := range candidateDirs(cwd, executable) {
		localSettings := filepath.Join(dir, SettingsFileName)
		localVault := filepath.Join(dir, VaultFileName)
		if fileExists(localSettings) && fileExists(localVault) {
			return localSettings, localVault, nil
		}
	}

	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		return "", "", fmt.Errorf("settings: creating config directory: %w", err)
	}
	return filepath.Join(defaultDir, SettingsFileName), filepath.Join(defaultDir, VaultFileName), nil
}

// candidateDirs lists the directories checked for a portable pair: the
// current working directory, the executable's directory and the folder
// containing a macOS .app bundle.
func candidateDirs(cwd, executable string) []string {
	dirs := make([]string, 0, 3)
	appendDir := func(dir string) {
		if dir == "" {
			return
		}
		for _, existing := range dirs {
			if existing == dir {
				return
			}
		}
		dirs = append(dirs, dir)
	}

	appendDir(cwd)
	if executable != "" {
		appendDir(filepath.Dir(executable))
		if container, ok := appBundleContainer(executable); ok {
			appendDir(container)
		}
	}
	return dirs
}

// appBundleContainer returns the directory containing a macOS .app bundle
// when executable lives at <bundle>.app/Contents/MacOS/<name>.
func appBundleContainer(executable string) (string, bool) {
	dir := filepath.Dir(executable)
	if filepath.Base(dir) != "MacOS" {
		return "", false
	}
	contents := filepath.Dir(dir)
	if filepath.Base(contents) != "Contents" {
		return "", false
	}
	bundle := filepath.Dir(contents)
	if !strings.HasSuffix(strings.ToLower(filepath.Base(bundle)), ".app") {
		return "", false
	}
	return filepath.Dir(bundle), true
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

	legacyFlat := hasLegacyWindowShape(v.Get("window"))
	if err := v.Unmarshal(&current, viper.DecodeHook(mapstructure.ComposeDecodeHookFunc(
		mapstructure.StringToTimeDurationHookFunc(),
		mapstructure.StringToSliceHookFunc(","),
		windowStatesDecodeHook,
	))); err != nil {
		return nil, fmt.Errorf("settings: decoding %s: %w", path, err)
	}
	normalize(&current)
	// Migrate when the program opens: a flat geometry becomes this
	// machine's entry and is written back. Writing fails on a read-only
	// folder, which still keeps the in-memory migration.
	if legacyFlat {
		_ = Save(path, &current)
	}
	return &current, nil
}

// windowStatesDecodeHook accepts the flat window geometry older versions
// stored in settings.json and wraps it under this machine's id. Machines
// without their own entry after the migration use the default geometry.
func windowStatesDecodeHook(from, to reflect.Value) (any, error) {
	if to.Type() != windowStatesType || from.Kind() != reflect.Map {
		return from.Interface(), nil
	}
	raw, legacy := legacyWindowShape(from.Interface())
	if !legacy {
		return from.Interface(), nil
	}
	return map[string]any{MachineID(): raw}, nil
}

// hasLegacyWindowShape reports whether raw is the flat geometry older
// versions stored, rather than the machine-keyed object.
func hasLegacyWindowShape(raw any) bool {
	_, legacy := legacyWindowShape(raw)
	return legacy
}

// legacyWindowShape returns the flat geometry in raw, if that is its shape.
func legacyWindowShape(raw any) (map[string]any, bool) {
	shaped, ok := raw.(map[string]any)
	if !ok || shaped == nil {
		return nil, false
	}
	value, found := shaped["x"]
	if !found {
		return nil, false
	}
	if _, nested := value.(map[string]any); nested {
		return nil, false
	}
	return shaped, true
}

// windowStatesType is the type of Settings.Windows.
var windowStatesType = reflect.TypeFor[map[string]Window]()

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

// MergeWindowStates overlays this machine's in-memory geometry on the
// entries other machines saved in settingsPath, so saving one machine's
// window does not roll back another's.
func MergeWindowStates(settingsPath string, local map[string]Window, machineID string) map[string]Window {
	merged, ok := readWindowStates(settingsPath)
	if !ok {
		merged = make(map[string]Window, len(local))
		for key, state := range local {
			merged[key] = state
		}
	}
	if state, ok := local[machineID]; ok {
		merged[machineID] = state
	}
	return merged
}

// readWindowStates reads the machine window entries currently stored in
// settingsPath; ok is false when the file is missing, unreadable or still
// holds the legacy flat window geometry.
func readWindowStates(settingsPath string) (map[string]Window, bool) {
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		return nil, false
	}
	var stored struct {
		Windows map[string]Window `json:"window"`
	}
	if err := json.Unmarshal(data, &stored); err != nil || stored.Windows == nil {
		return nil, false
	}
	return stored.Windows, true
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
	if s.Windows == nil {
		s.Windows = map[string]Window{}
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
