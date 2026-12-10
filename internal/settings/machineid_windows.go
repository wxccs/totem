//go:build windows

package settings

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// platformMachineID reads MachineGuid from the registry.
func platformMachineID() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", fmt.Errorf("settings: opening the registry machine id: %w", err)
	}
	defer func() { _ = key.Close() }()

	guid, _, err := key.GetStringValue("MachineGuid")
	if err != nil {
		return "", fmt.Errorf("settings: reading MachineGuid: %w", err)
	}
	if strings.TrimSpace(guid) == "" {
		return "", fmt.Errorf("settings: MachineGuid is empty")
	}
	return guid, nil
}
