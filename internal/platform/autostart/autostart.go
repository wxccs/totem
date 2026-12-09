// Package autostart enables or disables launching totem when the user logs
// in.
package autostart

// SetEnabled enables or disables login autostart for the given executable.
func SetEnabled(enabled bool, execPath string) error {
	return setEnabled(enabled, execPath)
}
