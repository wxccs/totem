//go:build !darwin && !windows && !linux

package settings

import "errors"

// platformMachineID is unsupported on this platform; MachineID falls back
// to the sanitized host name.
func platformMachineID() (string, error) {
	return "", errors.New("settings: no machine id is available on this platform")
}
