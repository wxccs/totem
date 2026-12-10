package settings

import (
	"os"
	"strings"
	"sync"
)

// MachineID returns a stable unique id for this machine, taken from the
// operating system's machine identifier (IOPlatformUUID on macOS,
// MachineGuid on Windows, machine-id on Linux) and reduced to a settings
// key, so a settings file shared between machines keeps them apart. When
// the system exposes no identifier, the sanitized host name is used.
func MachineID() string {
	machineIDOnce.Do(func() {
		if raw, err := platformMachineID(); err == nil {
			machineIDValue = normalizeMachineID(raw)
		}
		if machineIDValue == "" {
			machineIDValue = fallbackMachineID()
		}
	})
	return machineIDValue
}

var (
	machineIDOnce  sync.Once
	machineIDValue string
)

// fallbackMachineID returns the sanitized, lowercased host name.
func fallbackMachineID() string {
	host, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	if id := normalizeMachineID(host); id != "" {
		return id
	}
	return "unknown"
}

// normalizeMachineID keeps letters, digits, '-', '_' and '.', trims
// separators from the ends, and lowercases the id, so settings keys
// compare reliably across files written by different systems.
func normalizeMachineID(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.Trim(raw, "{}")
	var builder strings.Builder
	for _, char := range raw {
		switch {
		case char >= 'a' && char <= 'z',
			char >= '0' && char <= '9',
			char == '-', char == '_', char == '.':
			builder.WriteRune(char)
		}
	}
	safe := strings.Trim(builder.String(), "._-")
	return safe
}
