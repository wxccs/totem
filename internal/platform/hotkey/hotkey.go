// Package hotkey registers per-authenticator global shortcuts through
// MyGo's native global shortcut API.
package hotkey

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/egoist/mygo"

	"github.com/wxccs/totem/internal/vault"
)

// ErrConflict reports an accelerator already registered by this app.
var ErrConflict = errors.New("hotkey: shortcut already registered")

// Manager tracks and registers global shortcuts.
type Manager struct {
	mu         sync.Mutex
	registered map[string]bool
}

// NewManager returns an empty manager.
func NewManager() *Manager {
	return &Manager{registered: map[string]bool{}}
}

// Register binds an accelerator to fn.
func (m *Manager) Register(accelerator string, fn func()) error {
	accelerator = strings.TrimSpace(accelerator)
	if accelerator == "" {
		return errors.New("hotkey: empty accelerator")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.registered[accelerator] || mygo.GlobalShortcut.IsRegistered(accelerator) {
		return ErrConflict
	}
	if err := mygo.GlobalShortcut.Register(accelerator, fn); err != nil {
		return fmt.Errorf("hotkey: registering %s: %w", accelerator, err)
	}
	m.registered[accelerator] = true
	return nil
}

// Registered lists the accelerators this manager currently holds.
func (m *Manager) Registered() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	accelerators := make([]string, 0, len(m.registered))
	for accelerator := range m.registered {
		accelerators = append(accelerators, accelerator)
	}
	return accelerators
}

// UnregisterAll releases every shortcut this manager registered.
func (m *Manager) UnregisterAll() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for accelerator := range m.registered {
		mygo.GlobalShortcut.Unregister(accelerator)
		delete(m.registered, accelerator)
	}
}

// Accelerator converts the persisted hotkey form into a MyGo accelerator
// string. It accepts both "mod+shift+k" style bindings and WinAuth's raw
// modifier bitmask plus virtual-key code.
func Accelerator(h *vault.Hotkey) (string, bool) {
	if h == nil || strings.TrimSpace(h.Key) == "" {
		return "", false
	}

	key := strings.TrimSpace(h.Key)
	if strings.Contains(key, "+") {
		if normalized, ok := normalizeAccelerator(key); ok {
			return normalized, true
		}
		return "", false
	}

	modifiers := uint64(0)
	for _, mod := range h.Mods {
		value, err := strconv.ParseUint(strings.TrimSpace(mod), 10, 8)
		if err == nil {
			modifiers |= value
		}
	}

	prefixes := make([]string, 0, 4)
	if modifiers&1 != 0 {
		prefixes = append(prefixes, "Alt")
	}
	if modifiers&2 != 0 {
		prefixes = append(prefixes, "Ctrl")
	}
	if modifiers&4 != 0 {
		prefixes = append(prefixes, "Shift")
	}
	if modifiers&8 != 0 {
		prefixes = append(prefixes, "Super")
	}

	name, ok := virtualKeyName(key)
	if !ok {
		return "", false
	}
	prefixes = append(prefixes, name)
	return strings.Join(prefixes, "+"), true
}

// normalizeAccelerator rewrites a Lobe-style binding into MyGo's spelling.
func normalizeAccelerator(binding string) (string, bool) {
	parts := strings.Split(binding, "+")
	if len(parts) < 2 {
		return "", false
	}

	modifiers := make([]string, 0, len(parts)-1)
	var key string
	for _, part := range parts {
		token := strings.TrimSpace(part)
		switch strings.ToLower(token) {
		case "mod":
			modifiers = append(modifiers, "CmdOrCtrl")
		case "ctrl", "control":
			modifiers = append(modifiers, "Ctrl")
		case "alt", "option":
			modifiers = append(modifiers, "Alt")
		case "shift":
			modifiers = append(modifiers, "Shift")
		case "super", "win", "cmd", "command":
			modifiers = append(modifiers, "Super")
		default:
			key = normalizeAcceleratorKey(token)
		}
	}
	if key == "" {
		return "", false
	}
	modifiers = append(modifiers, key)
	return strings.Join(modifiers, "+"), true
}

// normalizeAcceleratorKey canonicalizes key names for MyGo.
func normalizeAcceleratorKey(token string) string {
	switch strings.ToLower(token) {
	case "space":
		return "Space"
	case "enter", "return":
		return "Enter"
	case "escape", "esc":
		return "Escape"
	case "tab":
		return "Tab"
	case "plus":
		return "+"
	default:
		if len(token) == 1 {
			return strings.ToUpper(token)
		}
		upper := strings.ToUpper(token)
		if strings.HasPrefix(upper, "F") && len(upper) <= 3 {
			if _, err := strconv.Atoi(upper[1:]); err == nil {
				return upper
			}
		}
		return token
	}
}

// virtualKeyName maps a WinAuth virtual-key code to an accelerator key name.
func virtualKeyName(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	value = strings.TrimPrefix(value, "0x")
	value = strings.TrimPrefix(value, "0X")

	code, err := strconv.ParseUint(value, 16, 16)
	if err != nil {
		// A single printable character is already an accelerator key.
		if len(raw) == 1 {
			return strings.ToUpper(raw), true
		}
		return "", false
	}

	switch {
	case code >= 'A' && code <= 'Z':
		return string(rune(code)), true
	case code >= '0' && code <= '9':
		return string(rune(code)), true
	case code >= 0x70 && code <= 0x7B:
		return fmt.Sprintf("F%d", int(code-0x6F)), true
	case code == 0x20:
		return "Space", true
	case code == 0x0D:
		return "Enter", true
	case code == 0x1B:
		return "Escape", true
	case code == 0x09:
		return "Tab", true
	default:
		return "", false
	}
}
