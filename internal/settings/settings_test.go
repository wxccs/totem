package settings

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadCreatesDefaultsWhenMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "totem", "settings.json")

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(*loaded, Default()) {
		t.Errorf("loaded = %+v, want defaults", *loaded)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("default settings file was not created: %v", err)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")

	original := Default()
	original.Language = "zh-CN"
	original.Theme = "dark"
	original.CloseToTray = true
	original.AlwaysOnTop = true
	original.DefaultAction = "notify"
	original.TimeSource = "ntp"
	original.ViewMode = "grouped"
	original.CollapsedTypes = []string{"steam", "hotp"}
	original.Proxy = ProxySettings{Mode: "manual", URL: "http://127.0.0.1:8080"}
	original.Window = Window{X: 10, Y: 20, W: 900, H: 700, Maximized: true}
	original.Steam = SteamSettings{PollMinutes: 3, PollAction: "autoconfirm"}
	original.UpdateCheck = UpdateCheck{Enabled: false, Frequency: "weekly"}

	if err := Save(path, &original); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(*loaded, original) {
		t.Errorf("round trip mismatch:\ngot  %+v\nwant %+v", *loaded, original)
	}
}

func TestLoadPartiallyPopulatedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	partial := []byte(`{
  "theme": "dark",
  "window": {"x": 1, "y": 2, "w": 800, "h": 600, "maximized": false}
}`)
	if err := os.WriteFile(path, partial, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defaults := Default()
	if loaded.Language != defaults.Language {
		t.Errorf("language = %q, want default %q", loaded.Language, defaults.Language)
	}
	if loaded.Theme != "dark" {
		t.Errorf("theme = %q, want dark", loaded.Theme)
	}
	if loaded.Window.W != 800 || loaded.Window.H != 600 {
		t.Errorf("window = %+v", loaded.Window)
	}
	if loaded.Steam.PollMinutes != defaults.Steam.PollMinutes {
		t.Errorf("poll minutes = %d, want %d", loaded.Steam.PollMinutes, defaults.Steam.PollMinutes)
	}
}

func TestLoadNormalizesInvalidValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	invalid := []byte(`{
  "language": "",
  "theme": "blue",
  "defaultAction": "explode",
  "timeSource": "gps",
  "viewMode": "table",
  "proxy": {"mode": "bogus", "url": "  "},
  "steam": {"pollMinutes": -1, "pollAction": "chaos"}
}`)
	if err := os.WriteFile(path, invalid, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defaults := Default()
	if loaded.Proxy.Mode != defaults.Proxy.Mode {
		t.Errorf("proxy mode = %q, want %q", loaded.Proxy.Mode, defaults.Proxy.Mode)
	}
	if loaded.Language != defaults.Language ||
		loaded.Theme != defaults.Theme ||
		loaded.DefaultAction != defaults.DefaultAction ||
		loaded.TimeSource != defaults.TimeSource ||
		loaded.ViewMode != defaults.ViewMode ||
		loaded.Steam.PollMinutes != defaults.Steam.PollMinutes ||
		loaded.Steam.PollAction != defaults.Steam.PollAction {
		t.Errorf("invalid values were not normalized: %+v", *loaded)
	}
}

func TestSettingsFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := Save(path, ptrTo(Default())); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("settings permissions = %o, want 600", mode)
	}
}

func TestDefaultPaths(t *testing.T) {
	dir, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	if dir == "" {
		t.Fatal("DefaultDir returned an empty path")
	}
	path, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	if filepath.Base(path) != "settings.json" {
		t.Errorf("DefaultPath = %q", path)
	}
}

func TestLoadRejectsEmptyPath(t *testing.T) {
	if _, err := Load(""); err == nil {
		t.Error("Load with an empty path unexpectedly succeeded")
	}
}

func ptrTo[T any](v T) *T {
	return &v
}

func TestResolvePathsPrefersCurrentDirectory(t *testing.T) {
	local := t.TempDir()
	defaultBase := t.TempDir()
	t.Setenv("HOME", defaultBase)
	t.Setenv("XDG_CONFIG_HOME", defaultBase)

	writeTestFile(t, filepath.Join(local, SettingsFileName), `{}`)
	writeTestFile(t, filepath.Join(local, VaultFileName), "fake vault")
	t.Chdir(local)

	settingsPath, vaultPath, err := ResolvePaths("")
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	if settingsPath != filepath.Join(local, SettingsFileName) {
		t.Errorf("settings path = %q, want the current directory", settingsPath)
	}
	if vaultPath != filepath.Join(local, VaultFileName) {
		t.Errorf("vault path = %q, want the current directory", vaultPath)
	}
}

func TestResolvePathsFallsBackToDefaultWhenLocalPairIncomplete(t *testing.T) {
	local := t.TempDir()
	defaultBase := t.TempDir()
	t.Setenv("HOME", defaultBase)
	t.Setenv("XDG_CONFIG_HOME", defaultBase)

	writeTestFile(t, filepath.Join(local, SettingsFileName), `{}`)
	t.Chdir(local)

	settingsPath, vaultPath, err := ResolvePaths("")
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	defaultDir, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	if settingsPath != filepath.Join(defaultDir, SettingsFileName) {
		t.Errorf("settings path = %q, want the default directory", settingsPath)
	}
	if vaultPath != filepath.Join(defaultDir, VaultFileName) {
		t.Errorf("vault path = %q, want the default directory", vaultPath)
	}
}

func TestResolvePathsCreatesDefaultDirectory(t *testing.T) {
	local := t.TempDir()
	defaultBase := t.TempDir()
	t.Setenv("HOME", defaultBase)
	t.Setenv("XDG_CONFIG_HOME", defaultBase)
	t.Chdir(local)

	if _, _, err := ResolvePaths(""); err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	defaultDir, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	info, err := os.Stat(defaultDir)
	if err != nil {
		t.Fatalf("default directory was not created: %v", err)
	}
	if !info.IsDir() {
		t.Errorf("%s is not a directory", defaultDir)
	}
}

func TestResolvePathsExplicitPathWins(t *testing.T) {
	local := t.TempDir()
	explicitDir := t.TempDir()
	writeTestFile(t, filepath.Join(local, SettingsFileName), `{}`)
	writeTestFile(t, filepath.Join(local, VaultFileName), "fake vault")
	t.Chdir(local)

	explicit := filepath.Join(explicitDir, SettingsFileName)
	settingsPath, vaultPath, err := ResolvePaths(explicit)
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	if settingsPath != explicit {
		t.Errorf("settings path = %q, want explicit %q", settingsPath, explicit)
	}
	if vaultPath != filepath.Join(explicitDir, VaultFileName) {
		t.Errorf("vault path = %q, want beside the explicit settings file", vaultPath)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProxySettingsRoundTripAndDefaults(t *testing.T) {
	if got := Default().Proxy; got.Mode != "system" || got.URL != "" {
		t.Errorf("default proxy = %+v, want system without URL", got)
	}

	path := filepath.Join(t.TempDir(), "settings.json")
	original := Default()
	original.Proxy = ProxySettings{Mode: "manual", URL: "socks5://127.0.0.1:1080"}
	if err := Save(path, &original); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Proxy != original.Proxy {
		t.Errorf("proxy round trip = %+v, want %+v", loaded.Proxy, original.Proxy)
	}
}
