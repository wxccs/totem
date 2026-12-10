//go:build linux

package settings

import (
	"errors"
	"os"
	"strings"
)

// platformMachineID reads the systemd or dbus machine id.
func platformMachineID() (string, error) {
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		id := strings.TrimSpace(string(data))
		if id != "" && id != "uninitialized" {
			return id, nil
		}
	}
	return "", errors.New("settings: no machine-id file found")
}
